use aether_proto::{
    derive_short_code_from_pubkey, format_short_code_pretty, normalize_short_code,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use zeroize::Zeroizing;

pub mod release;
pub use release::{
    generate_release_signing_key, is_safe_release_asset_name, official_release_verify_keys,
    parse_release_signing_key_hex, sign_release_manifest_bytes, verify_official_release_manifest,
    verify_release_manifest_bytes, ReleaseAssetEntry, ReleaseDeltaEntry, ReleaseManifest,
    ReleaseSignatureEnvelope, ReleaseVerifyKey, DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI,
    OFFICIAL_RELEASE_REPO, OFFICIAL_RELEASE_VERIFY_KEYS, RELEASE_DEFAULT_KEY_ID,
    RELEASE_MANIFEST_DOMAIN_V1, RELEASE_MANIFEST_FILENAME, RELEASE_MANIFEST_SCHEMA_V1,
    RELEASE_MANIFEST_SIG_FILENAME,
};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("PAKE negotiation failed or malformed peer message")]
    PakeHandshakeFailed,
    #[error("key confirmation MAC mismatch (incorrect passcode or MITM detected)")]
    ConfirmationMacMismatch,
    #[error("invalid short code in transcript")]
    InvalidShortCode,
    #[error("key storage I/O error: {0}")]
    StorageIo(#[from] std::io::Error),
    #[error("key unseal failed: {0}")]
    UnsealFailed(String),
    #[error("release signature verification failed: {0}")]
    ReleaseVerificationFailed(String),
}

/// Persistent Ed25519 device identity protected at rest via Windows DPAPI on Windows hosts.
pub struct DeviceIdentity {
    signing_key: SigningKey,
    short_code: String,
}

impl DeviceIdentity {
    pub fn generate_ephemeral() -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        OsRng.fill(&mut *secret);
        Self::from_secret_bytes(&secret)
    }

    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(secret);
        let short_code = derive_short_code_from_pubkey(signing_key.verifying_key().as_bytes(), 0);
        Self {
            signing_key,
            short_code,
        }
    }

    pub fn save_with_scope(&self, key_file: &Path, machine_scope: bool) -> Result<(), CryptoError> {
        if let Some(parent) = key_file.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let sealed = seal_secret_bytes_scoped(self.signing_key.as_bytes(), machine_scope)?;
        std::fs::write(key_file, sealed)?;
        Ok(())
    }

    pub fn load_or_create(key_file: &Path) -> Result<Self, CryptoError> {
        Self::load_or_create_with_scope(key_file, false)
    }

    pub fn load_or_create_with_scope(
        key_file: &Path,
        machine_scope: bool,
    ) -> Result<Self, CryptoError> {
        if key_file.exists() {
            let sealed = std::fs::read(key_file)?;
            let raw = unseal_secret_bytes(&sealed)?;
            let arr: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::UnsealFailed("invalid 32-byte key length".into()))?;
            let signing_key = SigningKey::from_bytes(&arr);
            let short_code =
                derive_short_code_from_pubkey(signing_key.verifying_key().as_bytes(), 0);
            Ok(Self {
                signing_key,
                short_code,
            })
        } else {
            let id = Self::generate_ephemeral();
            if let Some(parent) = key_file.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let sealed = seal_secret_bytes_scoped(id.signing_key.as_bytes(), machine_scope)?;
            std::fs::write(key_file, sealed)?;
            Ok(id)
        }
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn short_code(&self) -> &str {
        &self.short_code
    }
}

/// Generates a random 6-digit one-time verification passcode.
pub fn generate_6digit_passcode() -> String {
    let val: u32 = OsRng.gen_range(100_000..=999_999);
    format!("{val:06}")
}

/// Generates a random 32-byte challenge nonce for trusted Ed25519 device authentication.
pub fn generate_auth_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    OsRng.fill(&mut nonce);
    nonce
}

fn trusted_auth_transcript(
    viewer_pubkey: &[u8; 32],
    host_pubkey: &[u8; 32],
    short_code: &str,
    nonce: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let normalized = normalize_short_code(short_code).map_err(|_| CryptoError::InvalidShortCode)?;
    let mut h = blake3::Hasher::new();
    h.update(b"aetherdesk-trusted-auth-v1:");
    h.update(viewer_pubkey);
    h.update(b":");
    h.update(host_pubkey);
    h.update(b":");
    h.update(normalized.as_bytes());
    h.update(b":");
    h.update(nonce);
    Ok(*h.finalize().as_bytes())
}

pub fn sign_trusted_auth_challenge(
    signing_key: &SigningKey,
    host_pubkey: &[u8; 32],
    short_code: &str,
    nonce: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let viewer_pubkey = signing_key.verifying_key().to_bytes();
    let msg = trusted_auth_transcript(&viewer_pubkey, host_pubkey, short_code, nonce)?;
    let sig: Signature = signing_key.sign(&msg);
    Ok(sig.to_bytes().to_vec())
}

pub fn verify_trusted_auth_response(
    viewer_pubkey: &[u8; 32],
    host_pubkey: &[u8; 32],
    short_code: &str,
    nonce: &[u8; 32],
    signature_bytes: &[u8],
) -> Result<(), CryptoError> {
    let sig_arr: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| CryptoError::ConfirmationMacMismatch)?;
    let vk = VerifyingKey::from_bytes(viewer_pubkey)
        .map_err(|_| CryptoError::ConfirmationMacMismatch)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = trusted_auth_transcript(viewer_pubkey, host_pubkey, short_code, nonce)?;
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::ConfirmationMacMismatch)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPeerEntry {
    pub endpoint_id_hex: String,
    pub short_code: String,
    #[serde(default)]
    pub alias: String,
    pub added_at_unix: u64,
}

/// Persistent local whitelist of Viewer Ed25519 public keys allowed to connect without entering
/// the 6-digit one-time verification code.
#[derive(Debug, Clone)]
pub struct TrustedPeerStore {
    file_path: PathBuf,
}

impl TrustedPeerStore {
    pub fn with_path(file_path: PathBuf) -> Self {
        Self { file_path }
    }

    pub fn path(&self) -> &Path {
        &self.file_path
    }

    pub fn list(&self) -> Vec<TrustedPeerEntry> {
        let mut items: Vec<TrustedPeerEntry> = self.load_map().into_values().collect();
        items.sort_by(|a, b| b.added_at_unix.cmp(&a.added_at_unix));
        items
    }

    pub fn is_trusted_bytes(&self, pubkey: &[u8; 32]) -> bool {
        let key_hex = hex::encode(pubkey);
        self.load_map().contains_key(&key_hex)
    }

    pub fn trust_pubkey(
        &self,
        pubkey: &[u8; 32],
        alias: String,
    ) -> Result<TrustedPeerEntry, CryptoError> {
        let endpoint_id_hex = hex::encode(pubkey);
        let short_code = derive_short_code_from_pubkey(pubkey, 0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let entry = TrustedPeerEntry {
            endpoint_id_hex: endpoint_id_hex.clone(),
            short_code,
            alias: alias.trim().to_string(),
            added_at_unix: now,
        };
        let mut map = self.load_map();
        map.insert(endpoint_id_hex, entry.clone());
        self.save_map(&map)?;
        Ok(entry)
    }

    pub fn trust_hex(&self, hex_id: &str, alias: String) -> Result<TrustedPeerEntry, CryptoError> {
        let cleaned: String = hex_id.chars().filter(|c| !c.is_whitespace()).collect();
        let raw = hex::decode(&cleaned)
            .map_err(|_| CryptoError::UnsealFailed("invalid hex EndpointId".into()))?;
        let pubkey: [u8; 32] = raw
            .try_into()
            .map_err(|_| CryptoError::UnsealFailed("EndpointId must be 32 bytes".into()))?;
        VerifyingKey::from_bytes(&pubkey)
            .map_err(|_| CryptoError::UnsealFailed("invalid Ed25519 public key".into()))?;
        self.trust_pubkey(&pubkey, alias)
    }

    pub fn revoke(&self, endpoint_id_hex: &str) -> Result<bool, CryptoError> {
        let mut map = self.load_map();
        let removed = map.remove(&endpoint_id_hex.trim().to_ascii_lowercase()).is_some();
        if removed {
            self.save_map(&map)?;
        }
        Ok(removed)
    }

    fn load_map(&self) -> BTreeMap<String, TrustedPeerEntry> {
        std::fs::read(&self.file_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save_map(&self, map: &BTreeMap<String, TrustedPeerEntry>) -> Result<(), CryptoError> {
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_vec_pretty(map)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        std::fs::write(&self.file_path, json)?;
        Ok(())
    }
}

/// DPAPI-sealed persistent unattended access passcode store.
#[derive(Debug, Clone)]
pub struct UnattendedPasscodeStore {
    file_path: PathBuf,
    machine_scope: bool,
}

impl UnattendedPasscodeStore {
    pub fn with_path(file_path: PathBuf, machine_scope: bool) -> Self {
        Self {
            file_path,
            machine_scope,
        }
    }

    pub fn load(&self) -> Option<String> {
        let sealed = std::fs::read(&self.file_path).ok()?;
        let raw = unseal_secret_bytes(&sealed).ok()?;
        let s = String::from_utf8(raw.to_vec()).ok()?;
        let trimmed = s.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    pub fn save(&self, passcode: &str) -> Result<(), CryptoError> {
        let trimmed = passcode.trim();
        if trimmed.is_empty() {
            return self.clear();
        }
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let sealed = seal_secret_bytes_scoped(trimmed.as_bytes(), self.machine_scope)?;
        let tmp_name = format!(
            "{}.{}.tmp",
            self.file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unattended_passcode"),
            std::process::id()
        );
        let tmp_path = self.file_path.with_file_name(tmp_name);
        if std::fs::write(&tmp_path, &sealed).is_ok() {
            if std::fs::rename(&tmp_path, &self.file_path).is_err() {
                let _ = std::fs::remove_file(&tmp_path);
                std::fs::write(&self.file_path, &sealed)?;
            }
        } else {
            std::fs::write(&self.file_path, &sealed)?;
        }
        Ok(())
    }

    pub fn clear(&self) -> Result<(), CryptoError> {
        if self.file_path.exists() {
            std::fs::remove_file(&self.file_path)?;
        }
        Ok(())
    }
}

/// Normalizes a 9-digit Luhn short code (`"712-904-331"`, `"712904331@signal"`), a compact or
/// legacy `aether://` direct-connect ticket, or a pure LAN IP (`"192.168.1.50"`) into a canonical
/// peer key so saved credentials unify across formats.
pub fn canonical_peer_key(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip, _port)) = aether_proto::parse_direct_ip_target(trimmed) {
        return Some(format!("ip:{ip}"));
    }
    if trimmed.starts_with("aether://") {
        if let Ok(ticket) = aether_proto::decode_compact_ticket(trimmed) {
            return normalize_short_code(&ticket.short_code)
                .ok()
                .or_else(|| Some(derive_short_code_from_pubkey(&ticket.pubkey, 0)));
        }
        return None;
    }
    let code_part = trimmed.split('@').next().unwrap_or(trimmed);
    normalize_short_code(code_part).ok()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SavedPeerAuthPayload {
    #[serde(default)]
    last_target: String,
    #[serde(default)]
    passcodes_by_peer: BTreeMap<String, String>,
}

/// DPAPI-sealed persistent store for the last connected remote target and per-peer connection
/// passcodes, keyed by [`canonical_peer_key`] so 9-digit codes and `aether://` tickets share one entry.
#[derive(Debug, Clone)]
pub struct SavedPeerAuthStore {
    file_path: PathBuf,
    machine_scope: bool,
}

impl SavedPeerAuthStore {
    pub fn with_path(file_path: PathBuf, machine_scope: bool) -> Self {
        Self {
            file_path,
            machine_scope,
        }
    }

    pub fn path(&self) -> &Path {
        &self.file_path
    }

    pub fn last_target(&self) -> Option<String> {
        let data = self.load_payload();
        let trimmed = data.last_target.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn get_passcode(&self, target: &str) -> Option<String> {
        let key = canonical_peer_key(target)?;
        let data = self.load_payload();
        let pwd = data.passcodes_by_peer.get(&key)?.trim();
        if pwd.is_empty() {
            None
        } else {
            Some(pwd.to_string())
        }
    }

    pub fn record_connect_attempt(&self, target: &str, passcode: &str) -> Result<(), CryptoError> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let mut data = self.load_payload();
        data.last_target = if !trimmed.starts_with("aether://") && !trimmed.contains('@') {
            if let Ok(norm) = normalize_short_code(trimmed) {
                format_short_code_pretty(&norm)
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };
        if let Some(key) = canonical_peer_key(trimmed) {
            let clean_pwd = passcode.trim();
            if !clean_pwd.is_empty() {
                data.passcodes_by_peer.insert(key, clean_pwd.to_string());
            }
        }
        self.save_payload(&data)
    }

    pub fn clear_passcode(&self, target: &str) -> Result<(), CryptoError> {
        let Some(key) = canonical_peer_key(target) else {
            return Ok(());
        };
        let mut data = self.load_payload();
        if data.passcodes_by_peer.remove(&key).is_some() {
            self.save_payload(&data)?;
        }
        Ok(())
    }

    pub fn remove_peer(&self, target: &str) -> Result<(), CryptoError> {
        let key = canonical_peer_key(target);
        let mut data = self.load_payload();
        let mut changed = false;
        if let Some(ref k) = key {
            if data.passcodes_by_peer.remove(k).is_some() {
                changed = true;
            }
        }
        let last_matches = !data.last_target.is_empty()
            && ((key.is_some() && canonical_peer_key(&data.last_target) == key)
                || data.last_target.trim() == target.trim());
        if last_matches {
            data.last_target.clear();
            changed = true;
        }
        if changed {
            self.save_payload(&data)?;
        }
        Ok(())
    }

    fn load_payload(&self) -> SavedPeerAuthPayload {
        std::fs::read(&self.file_path)
            .ok()
            .and_then(|sealed| unseal_secret_bytes(&sealed).ok())
            .and_then(|raw| serde_json::from_slice::<SavedPeerAuthPayload>(&raw).ok())
            .unwrap_or_default()
    }

    fn save_payload(&self, payload: &SavedPeerAuthPayload) -> Result<(), CryptoError> {
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_vec(payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let sealed = seal_secret_bytes_scoped(&json, self.machine_scope)?;
        let tmp_name = format!(
            "{}.{}.tmp",
            self.file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("peer_credentials"),
            std::process::id()
        );
        let tmp_path = self.file_path.with_file_name(tmp_name);
        if std::fs::write(&tmp_path, &sealed).is_ok() {
            if std::fs::rename(&tmp_path, &self.file_path).is_err() {
                let _ = std::fs::remove_file(&tmp_path);
                std::fs::write(&self.file_path, &sealed)?;
            }
        } else {
            std::fs::write(&self.file_path, &sealed)?;
        }
        Ok(())
    }
}

fn build_transcript_identities(
    viewer_pubkey: &[u8; 32],
    host_pubkey: &[u8; 32],
    short_code: &str,
) -> Result<(Identity, Identity), CryptoError> {
    let normalized = normalize_short_code(short_code).map_err(|_| CryptoError::InvalidShortCode)?;

    let mut viewer_ctx = blake3::Hasher::new();
    viewer_ctx.update(b"aetherdesk-spake2-viewer-v1:");
    viewer_ctx.update(viewer_pubkey);
    viewer_ctx.update(b":");
    viewer_ctx.update(normalized.as_bytes());

    let mut host_ctx = blake3::Hasher::new();
    host_ctx.update(b"aetherdesk-spake2-host-v1:");
    host_ctx.update(host_pubkey);
    host_ctx.update(b":");
    host_ctx.update(normalized.as_bytes());

    Ok((
        Identity::new(viewer_ctx.finalize().as_bytes()),
        Identity::new(host_ctx.finalize().as_bytes()),
    ))
}

fn derive_confirmation_macs(shared_secret: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let master = blake3::derive_key("aetherdesk-pake-master-v1", shared_secret);
    let client_mac = blake3::keyed_hash(&master, b"viewer-confirm-mac").into();
    let server_mac = blake3::keyed_hash(&master, b"host-confirm-mac").into();
    let session_audit_key = blake3::keyed_hash(&master, b"session-audit-key").into();
    (client_mac, server_mac, session_audit_key)
}

/// Viewer-side (Party A) transcript-bound SPAKE2 handshake state.
pub struct ViewerPakeHandshake {
    state_a: Spake2<Ed25519Group>,
    outbound_msg_a: Vec<u8>,
}

impl ViewerPakeHandshake {
    pub fn initiate(
        passcode: &str,
        viewer_pubkey: &[u8; 32],
        host_pubkey: &[u8; 32],
        short_code: &str,
    ) -> Result<Self, CryptoError> {
        let (id_a, id_b) = build_transcript_identities(viewer_pubkey, host_pubkey, short_code)?;
        let clean_pass: String = passcode.chars().filter(|c| !c.is_whitespace()).collect();
        let (state_a, outbound_msg_a) =
            Spake2::<Ed25519Group>::start_a(&Password::new(clean_pass.as_bytes()), &id_a, &id_b);
        Ok(Self {
            state_a,
            outbound_msg_a,
        })
    }

    pub fn complete_challenge(
        self,
        inbound_msg_b: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32], ViewerVerifier), CryptoError> {
        let shared = self
            .state_a
            .finish(inbound_msg_b)
            .map_err(|_| CryptoError::PakeHandshakeFailed)?;
        let (client_mac, expected_server_mac, session_audit_key) =
            derive_confirmation_macs(&shared);
        Ok((
            self.outbound_msg_a,
            client_mac,
            ViewerVerifier {
                expected_server_mac,
                session_audit_key,
            },
        ))
    }
}

pub struct ViewerVerifier {
    expected_server_mac: [u8; 32],
    session_audit_key: [u8; 32],
}

impl ViewerVerifier {
    pub fn verify_host_mac(self, server_mac: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        if constant_time_eq(&self.expected_server_mac, server_mac) {
            Ok(self.session_audit_key)
        } else {
            Err(CryptoError::ConfirmationMacMismatch)
        }
    }
}

/// Host-side (Party B) transcript-bound SPAKE2 handshake state.
pub struct HostPakeHandshake {
    state_b: Spake2<Ed25519Group>,
    pub outbound_msg_b: Vec<u8>,
}

impl HostPakeHandshake {
    pub fn start_challenge(
        passcode: &str,
        viewer_pubkey: &[u8; 32],
        host_pubkey: &[u8; 32],
        short_code: &str,
    ) -> Result<Self, CryptoError> {
        let (id_a, id_b) = build_transcript_identities(viewer_pubkey, host_pubkey, short_code)?;
        let clean_pass: String = passcode.chars().filter(|c| !c.is_whitespace()).collect();
        let (state_b, outbound_msg_b) =
            Spake2::<Ed25519Group>::start_b(&Password::new(clean_pass.as_bytes()), &id_a, &id_b);
        Ok(Self {
            state_b,
            outbound_msg_b,
        })
    }

    pub fn verify_viewer_response(
        self,
        inbound_msg_a: &[u8],
        viewer_mac: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        let shared = self
            .state_b
            .finish(inbound_msg_a)
            .map_err(|_| CryptoError::PakeHandshakeFailed)?;
        let (expected_client_mac, server_mac, session_audit_key) =
            derive_confirmation_macs(&shared);
        if !constant_time_eq(&expected_client_mac, viewer_mac) {
            return Err(CryptoError::ConfirmationMacMismatch);
        }
        Ok((server_mac, session_audit_key))
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x) ^ std::hint::black_box(y);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(target_os = "windows")]
pub fn seal_secret_bytes(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    seal_secret_bytes_scoped(secret, false)
}

#[cfg(target_os = "windows")]
pub fn seal_secret_bytes_scoped(secret: &[u8], machine_scope: bool) -> Result<Vec<u8>, CryptoError> {
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: secret.len() as u32,
            pbData: secret.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        let flags = if machine_scope {
            CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        } else {
            CRYPTPROTECT_UI_FORBIDDEN
        };
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            flags,
            &mut out_blob,
        )
        .map_err(|e| CryptoError::UnsealFailed(format!("DPAPI CryptProtectData failed: {e}")))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(windows::Win32::Foundation::HLOCAL(
            out_blob.pbData as *mut std::ffi::c_void,
        ));
        Ok(result)
    }
}

#[cfg(target_os = "windows")]
pub fn unseal_secret_bytes(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: sealed.len() as u32,
            pbData: sealed.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| CryptoError::UnsealFailed(format!("DPAPI CryptUnprotectData failed: {e}")))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = Zeroizing::new(slice.to_vec());
        let _ = LocalFree(windows::Win32::Foundation::HLOCAL(
            out_blob.pbData as *mut std::ffi::c_void,
        ));
        Ok(result)
    }
}

#[cfg(not(target_os = "windows"))]
mod posix_seal {
    use super::CryptoError;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    use rand::{rngs::OsRng, Rng};
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use zeroize::Zeroizing;

    const SEAL_MAGIC: &[u8; 8] = b"AESEAL01";
    const SEAL_AAD: &[u8] = b"aetherdesk-posix-seal-v1";

    static MASTER_KEY: OnceLock<[u8; 32]> = OnceLock::new();

    #[cfg(target_os = "macos")]
    fn try_macos_keychain_key() -> Option<[u8; 32]> {
        use std::ffi::c_void;
        use std::ptr;

        type CFTypeRef = *const c_void;
        type CFStringRef = *const c_void;
        type CFDataRef = *const c_void;
        type CFDictionaryRef = *const c_void;
        type CFMutableDictionaryRef = *mut c_void;
        type CFAllocatorRef = *const c_void;
        type OSStatus = i32;

        #[link(name = "CoreFoundation", kind = "framework")]
        extern "C" {
            static kCFAllocatorDefault: CFAllocatorRef;
            static kCFBooleanTrue: CFTypeRef;
            static kCFTypeDictionaryKeyCallBacks: c_void;
            static kCFTypeDictionaryValueCallBacks: c_void;
            fn CFDictionaryCreateMutable(
                allocator: CFAllocatorRef,
                capacity: isize,
                key_cb: *const c_void,
                val_cb: *const c_void,
            ) -> CFMutableDictionaryRef;
            fn CFDictionarySetValue(
                dict: CFMutableDictionaryRef,
                key: CFTypeRef,
                val: CFTypeRef,
            );
            fn CFStringCreateWithBytes(
                alloc: CFAllocatorRef,
                bytes: *const u8,
                num_bytes: isize,
                encoding: u32,
                is_external: u8,
            ) -> CFStringRef;
            fn CFDataCreate(
                allocator: CFAllocatorRef,
                bytes: *const u8,
                length: isize,
            ) -> CFDataRef;
            fn CFDataGetLength(the_data: CFDataRef) -> isize;
            fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
            fn CFRelease(cf: CFTypeRef);
        }

        #[link(name = "Security", kind = "framework")]
        extern "C" {
            static kSecClass: CFStringRef;
            static kSecClassGenericPassword: CFStringRef;
            static kSecAttrService: CFStringRef;
            static kSecAttrAccount: CFStringRef;
            static kSecValueData: CFStringRef;
            static kSecReturnData: CFStringRef;
            static kSecMatchLimit: CFStringRef;
            static kSecMatchLimitOne: CFStringRef;
            static kSecUseAuthenticationUI: CFStringRef;
            static kSecUseAuthenticationUISkip: CFStringRef;
            fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
            fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        }

        const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
        const SERVICE: &[u8] = b"com.yijinglab.AetherDesk";
        const ACCOUNT: &[u8] = b"master-seal-key-v1";

        unsafe {
            let service_cf = CFStringCreateWithBytes(
                kCFAllocatorDefault,
                SERVICE.as_ptr(),
                SERVICE.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            );
            let account_cf = CFStringCreateWithBytes(
                kCFAllocatorDefault,
                ACCOUNT.as_ptr(),
                ACCOUNT.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            );
            if service_cf.is_null() || account_cf.is_null() {
                if !service_cf.is_null() {
                    CFRelease(service_cf);
                }
                if !account_cf.is_null() {
                    CFRelease(account_cf);
                }
                return None;
            }

            let query = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            if query.is_null() {
                CFRelease(service_cf);
                CFRelease(account_cf);
                return None;
            }
            CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
            CFDictionarySetValue(query, kSecAttrService, service_cf);
            CFDictionarySetValue(query, kSecAttrAccount, account_cf);
            CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
            CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
            CFDictionarySetValue(query, kSecUseAuthenticationUI, kSecUseAuthenticationUISkip);

            let mut out_item: CFTypeRef = ptr::null();
            let status = SecItemCopyMatching(query as CFDictionaryRef, &mut out_item);
            CFRelease(query as CFTypeRef);

            if status == 0 && !out_item.is_null() {
                let len = CFDataGetLength(out_item as CFDataRef);
                let ptr_bytes = CFDataGetBytePtr(out_item as CFDataRef);
                let res = if len == 32 && !ptr_bytes.is_null() {
                    let mut key = [0u8; 32];
                    ptr::copy_nonoverlapping(ptr_bytes, key.as_mut_ptr(), 32);
                    Some(key)
                } else {
                    None
                };
                CFRelease(out_item);
                CFRelease(service_cf);
                CFRelease(account_cf);
                return res;
            }

            // Item not found (-25300): try creating a fresh random 256-bit key in login Keychain.
            if status == -25300 {
                let mut key = [0u8; 32];
                OsRng.fill(&mut key);
                let data_cf = CFDataCreate(kCFAllocatorDefault, key.as_ptr(), 32);
                let add_dict = CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    0,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                let stored = if !data_cf.is_null() && !add_dict.is_null() {
                    CFDictionarySetValue(add_dict, kSecClass, kSecClassGenericPassword);
                    CFDictionarySetValue(add_dict, kSecAttrService, service_cf);
                    CFDictionarySetValue(add_dict, kSecAttrAccount, account_cf);
                    CFDictionarySetValue(add_dict, kSecValueData, data_cf);
                    SecItemAdd(add_dict as CFDictionaryRef, ptr::null_mut()) == 0
                } else {
                    false
                };
                if !data_cf.is_null() {
                    CFRelease(data_cf);
                }
                if !add_dict.is_null() {
                    CFRelease(add_dict as CFTypeRef);
                }
                CFRelease(service_cf);
                CFRelease(account_cf);
                if stored {
                    return Some(key);
                }
                return None;
            }

            CFRelease(service_cf);
            CFRelease(account_cf);
            None
        }
    }

    fn key_file_candidates() -> Vec<PathBuf> {
        let mut out = Vec::new();
        #[cfg(target_os = "macos")]
        {
            if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                out.push(
                    PathBuf::from(home)
                        .join("Library")
                        .join("Application Support")
                        .join("AetherDesk")
                        .join(".master_seal.key"),
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|x| !x.is_empty()) {
                out.push(PathBuf::from(xdg).join("aetherdesk").join(".master_seal.key"));
            }
            if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                out.push(
                    PathBuf::from(home)
                        .join(".local")
                        .join("share")
                        .join("aetherdesk")
                        .join(".master_seal.key"),
                );
            }
            if let Some(xdg_rt) = std::env::var_os("XDG_RUNTIME_DIR").filter(|x| !x.is_empty()) {
                out.push(
                    PathBuf::from(xdg_rt)
                        .join("aetherdesk")
                        .join(".master_seal.key"),
                );
            }
        }
        // Never use world-writable `/tmp` for the master seal key (prevents pre-creation hijack).
        out
    }

    fn load_or_create_file_key() -> [u8; 32] {
        use std::io::{Read, Write};
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let my_uid = unsafe { libc::geteuid() };
        for path in key_file_candidates() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
            {
                if let Ok(meta) = f.metadata() {
                    if meta.is_file()
                        && meta.uid() == my_uid
                        && (meta.mode() & 0o077) == 0
                        && meta.len() == 32
                    {
                        let mut k = [0u8; 32];
                        if f.read_exact(&mut k).is_ok() {
                            return k;
                        }
                    }
                }
            }
        }

        let mut fresh = [0u8; 32];
        OsRng.fill(&mut fresh);
        for path in key_file_candidates() {
            if let Some(parent) = path.parent() {
                if std::fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
                    continue;
                }
                if std::fs::create_dir_all(parent).is_ok() {
                    let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&path)
            {
                if f.write_all(&fresh).is_ok() {
                    let _ = f.sync_all();
                    return fresh;
                }
            }
        }
        fresh
    }

    fn mix_machine_binding(raw_key: [u8; 32]) -> [u8; 32] {
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(&raw_key);
        for id_path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(mid) = std::fs::read_to_string(id_path) {
                let trimmed = mid.trim();
                if !trimmed.is_empty() {
                    material.extend_from_slice(trimmed.as_bytes());
                    break;
                }
            }
        }
        blake3::derive_key("aetherdesk-posix-seal-key-v1", &material)
    }

    fn master_key() -> [u8; 32] {
        *MASTER_KEY.get_or_init(|| {
            #[cfg(target_os = "macos")]
            if let Some(k) = try_macos_keychain_key() {
                return mix_machine_binding(k);
            }
            mix_machine_binding(load_or_create_file_key())
        })
    }

    pub fn seal(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key = master_key();
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| CryptoError::UnsealFailed("invalid ChaCha20Poly1305 key".into()))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill(&mut nonce_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: secret,
                    aad: SEAL_AAD,
                },
            )
            .map_err(|_| CryptoError::UnsealFailed("ChaCha20Poly1305 seal failed".into()))?;
        let mut out = Vec::with_capacity(SEAL_MAGIC.len() + nonce_bytes.len() + ct.len());
        out.extend_from_slice(SEAL_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn unseal(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if sealed.starts_with(SEAL_MAGIC) {
            if sealed.len() < SEAL_MAGIC.len() + 12 + 16 {
                return Err(CryptoError::UnsealFailed(
                    "truncated sealed secret payload".into(),
                ));
            }
            let nonce_bytes = &sealed[SEAL_MAGIC.len()..SEAL_MAGIC.len() + 12];
            let ct = &sealed[SEAL_MAGIC.len() + 12..];
            let key = master_key();
            let cipher = ChaCha20Poly1305::new_from_slice(&key)
                .map_err(|_| CryptoError::UnsealFailed("invalid ChaCha20Poly1305 key".into()))?;
            let pt = cipher
                .decrypt(
                    Nonce::from_slice(nonce_bytes),
                    Payload {
                        msg: ct,
                        aad: SEAL_AAD,
                    },
                )
                .map_err(|_| {
                    CryptoError::UnsealFailed(
                        "sealed secret authentication failed (wrong host or tampered data)".into(),
                    )
                })?;
            return Ok(Zeroizing::new(pt));
        }
        // Preserve seamless migration for legacy 32-byte raw POSIX identity keys created prior to v0.2.115.
        if sealed.len() == 32 {
            return Ok(Zeroizing::new(sealed.to_vec()));
        }
        Err(CryptoError::UnsealFailed(
            "unrecognized sealed secret header".into(),
        ))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn seal_secret_bytes(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    posix_seal::seal(secret)
}

#[cfg(not(target_os = "windows"))]
pub fn seal_secret_bytes_scoped(secret: &[u8], _machine_scope: bool) -> Result<Vec<u8>, CryptoError> {
    posix_seal::seal(secret)
}

#[cfg(not(target_os = "windows"))]
pub fn unseal_secret_bytes(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    posix_seal::unseal(sealed)
}

/// Constant-time comparison for 32-byte cryptographic digests / MACs.
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Parses an optional `"sha256:"` prefix followed by 64 hexadecimal characters into a 32-byte digest.
pub fn parse_sha256_digest(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .trim();
    if hex_part.len() != 64 {
        return None;
    }
    let decoded = hex::decode(hex_part).ok()?;
    decoded.try_into().ok()
}

/// Computes the standard FIPS 180-4 SHA-256 digest of `data` in pure Rust (zero extra dependencies).
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    #[inline(always)]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let full_blocks = data.len() / 64;
    for i in 0..full_blocks {
        let off = i * 64;
        let block: &[u8; 64] = data[off..off + 64].try_into().unwrap();
        compress(&mut state, block);
    }

    let rem = &data[full_blocks * 64..];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() < 56 {
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut state, &tail);
    } else {
        compress(&mut state, &tail);
        let mut tail2 = [0u8; 64];
        tail2[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut state, &tail2);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_digest(data))
}

#[derive(Debug, Serialize, Deserialize)]
struct UpdatePasscodeLeasePayload {
    passcode: String,
    target_version: String,
    issued_at_unix_ms: u64,
    nonce: [u8; 16],
    mac: [u8; 32],
}

fn normalize_semver_core(ver: &str) -> &str {
    ver.trim().trim_start_matches(['v', 'V'])
}

fn compute_update_lease_mac(
    passcode: &str,
    target_version: &str,
    issued_at_unix_ms: u64,
    nonce: &[u8; 16],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"aetherdesk-update-passcode-lease-v1:");
    h.update(passcode.as_bytes());
    h.update(b":");
    h.update(normalize_semver_core(target_version).as_bytes());
    h.update(b":");
    h.update(&issued_at_unix_ms.to_le_bytes());
    h.update(b":");
    h.update(nonce);
    *h.finalize().as_bytes()
}

/// Seals a one-time, version-bound, short-TTL 6-digit temporary passcode lease via Windows DPAPI
/// so the freshly self-updated binary can preserve the pre-update connection passcode while normal
/// restarts always rotate the temporary passcode.
pub fn seal_update_passcode_lease(
    passcode: &str,
    target_version: &str,
    issued_at_unix_ms: u64,
    machine_scope: bool,
) -> Result<Vec<u8>, CryptoError> {
    let clean_pass = passcode.trim();
    if clean_pass.len() != 6 || !clean_pass.chars().all(|c| c.is_ascii_digit()) {
        return Err(CryptoError::UnsealFailed(
            "update passcode lease requires a 6-digit ASCII passcode".into(),
        ));
    }
    let clean_ver = normalize_semver_core(target_version);
    if clean_ver.is_empty() {
        return Err(CryptoError::UnsealFailed(
            "update passcode lease requires a non-empty target version".into(),
        ));
    }
    let mut nonce = [0u8; 16];
    OsRng.fill(&mut nonce);
    let mac = compute_update_lease_mac(clean_pass, clean_ver, issued_at_unix_ms, &nonce);
    let payload = UpdatePasscodeLeasePayload {
        passcode: clean_pass.to_string(),
        target_version: clean_ver.to_string(),
        issued_at_unix_ms,
        nonce,
        mac,
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|e| CryptoError::UnsealFailed(format!("serialize lease failed: {e}")))?;
    seal_secret_bytes_scoped(&json, machine_scope)
}

/// Unseals and strictly verifies a one-time DPAPI update passcode lease against the currently
/// running binary version (`running_version`) and TTL (`max_ttl_ms`).
pub fn unseal_update_passcode_lease(
    sealed: &[u8],
    running_version: &str,
    now_unix_ms: u64,
    max_ttl_ms: u64,
) -> Option<String> {
    let raw = unseal_secret_bytes(sealed).ok()?;
    let payload: UpdatePasscodeLeasePayload = serde_json::from_slice(&raw).ok()?;
    if payload.passcode.len() != 6 || !payload.passcode.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let expected_mac = compute_update_lease_mac(
        &payload.passcode,
        &payload.target_version,
        payload.issued_at_unix_ms,
        &payload.nonce,
    );
    if !constant_time_eq_32(&expected_mac, &payload.mac) {
        return None;
    }
    if normalize_semver_core(&payload.target_version) != normalize_semver_core(running_version) {
        return None;
    }
    if now_unix_ms.saturating_add(5_000) < payload.issued_at_unix_ms {
        return None;
    }
    if now_unix_ms.saturating_sub(payload.issued_at_unix_ms) > max_ttl_ms {
        return None;
    }
    Some(payload.passcode)
}

#[derive(Debug, Serialize, Deserialize)]
struct UpdateViewerRelaunchLeasePayload {
    specs_json: Vec<u8>,
    target_version: String,
    issued_at_unix_ms: u64,
    nonce: [u8; 16],
    mac: [u8; 32],
}

fn compute_update_viewer_lease_mac(
    specs_json: &[u8],
    target_version: &str,
    issued_at_unix_ms: u64,
    nonce: &[u8; 16],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"aetherdesk-update-viewer-relaunch-lease-v1:");
    h.update(specs_json);
    h.update(b":");
    h.update(normalize_semver_core(target_version).as_bytes());
    h.update(b":");
    h.update(&issued_at_unix_ms.to_le_bytes());
    h.update(b":");
    h.update(nonce);
    *h.finalize().as_bytes()
}

/// Seals a one-time, version-bound, short-TTL active Viewer launch-spec list via Windows DPAPI
/// (or platform-protected secret store) so self-updating Launcher seamlessly relaunches open
/// `--internal-viewer` windows onto the newly installed binary without leaking passcodes to disk.
pub fn seal_update_viewer_relaunch_lease(
    specs_json: &[u8],
    target_version: &str,
    issued_at_unix_ms: u64,
    machine_scope: bool,
) -> Result<Vec<u8>, CryptoError> {
    if specs_json.is_empty() || specs_json.len() > 256 * 1024 {
        return Err(CryptoError::UnsealFailed(
            "update viewer relaunch lease payload size out of bounds".into(),
        ));
    }
    let clean_ver = normalize_semver_core(target_version);
    if clean_ver.is_empty() {
        return Err(CryptoError::UnsealFailed(
            "update viewer relaunch lease requires a non-empty target version".into(),
        ));
    }
    let mut nonce = [0u8; 16];
    OsRng.fill(&mut nonce);
    let mac = compute_update_viewer_lease_mac(specs_json, clean_ver, issued_at_unix_ms, &nonce);
    let payload = UpdateViewerRelaunchLeasePayload {
        specs_json: specs_json.to_vec(),
        target_version: clean_ver.to_string(),
        issued_at_unix_ms,
        nonce,
        mac,
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|e| CryptoError::UnsealFailed(format!("serialize viewer lease failed: {e}")))?;
    seal_secret_bytes_scoped(&json, machine_scope)
}

/// Unseals and strictly verifies a one-time active Viewer relaunch lease against the running
/// binary version (`running_version`) and TTL (`max_ttl_ms`).
pub fn unseal_update_viewer_relaunch_lease(
    sealed: &[u8],
    running_version: &str,
    now_unix_ms: u64,
    max_ttl_ms: u64,
) -> Option<Vec<u8>> {
    let raw = unseal_secret_bytes(sealed).ok()?;
    let payload: UpdateViewerRelaunchLeasePayload = serde_json::from_slice(&raw).ok()?;
    if payload.specs_json.is_empty() || payload.specs_json.len() > 256 * 1024 {
        return None;
    }
    let expected_mac = compute_update_viewer_lease_mac(
        &payload.specs_json,
        &payload.target_version,
        payload.issued_at_unix_ms,
        &payload.nonce,
    );
    if !constant_time_eq_32(&expected_mac, &payload.mac) {
        return None;
    }
    if normalize_semver_core(&payload.target_version) != normalize_semver_core(running_version) {
        return None;
    }
    if now_unix_ms.saturating_add(5_000) < payload.issued_at_unix_ms {
        return None;
    }
    if now_unix_ms.saturating_sub(payload.issued_at_unix_ms) > max_ttl_ms {
        return None;
    }
    Some(payload.specs_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spake2_valid_handshake() {
        let viewer_id = DeviceIdentity::generate_ephemeral();
        let host_id = DeviceIdentity::generate_ephemeral();
        let pass = "849201";

        let host_hs = HostPakeHandshake::start_challenge(
            pass,
            &viewer_id.public_bytes(),
            &host_id.public_bytes(),
            host_id.short_code(),
        )
        .unwrap();

        let viewer_hs = ViewerPakeHandshake::initiate(
            pass,
            &viewer_id.public_bytes(),
            &host_id.public_bytes(),
            host_id.short_code(),
        )
        .unwrap();

        let (msg_a, client_mac, verifier) = viewer_hs
            .complete_challenge(&host_hs.outbound_msg_b)
            .unwrap();

        let (server_mac, host_session_key) = host_hs
            .verify_viewer_response(&msg_a, &client_mac)
            .unwrap();

        let viewer_session_key = verifier.verify_host_mac(&server_mac).unwrap();
        assert_eq!(viewer_session_key, host_session_key);
    }

    #[test]
    fn test_spake2_rejects_mitm_pubkey_substitution() {
        let viewer_id = DeviceIdentity::generate_ephemeral();
        let real_host_id = DeviceIdentity::generate_ephemeral();
        let mitm_attacker_id = DeviceIdentity::generate_ephemeral();
        let pass = "849201";

        // Viewer thinks it's talking to MITM pubkey returned by a rogue signal server,
        // while real host binds its own real_host_id into the transcript.
        let host_hs = HostPakeHandshake::start_challenge(
            pass,
            &viewer_id.public_bytes(),
            &real_host_id.public_bytes(),
            real_host_id.short_code(),
        )
        .unwrap();

        let viewer_hs = ViewerPakeHandshake::initiate(
            pass,
            &viewer_id.public_bytes(),
            &mitm_attacker_id.public_bytes(),
            real_host_id.short_code(),
        )
        .unwrap();

        let (msg_a, client_mac, _) = viewer_hs
            .complete_challenge(&host_hs.outbound_msg_b)
            .unwrap();

        let result = host_hs.verify_viewer_response(&msg_a, &client_mac);
        assert!(result.is_err());
    }

    #[test]
    fn test_trusted_auth_signature_and_stores_roundtrip() {
        let viewer_id = DeviceIdentity::generate_ephemeral();
        let host_id = DeviceIdentity::generate_ephemeral();
        let attacker_id = DeviceIdentity::generate_ephemeral();
        let nonce = generate_auth_nonce();

        let sig = sign_trusted_auth_challenge(
            viewer_id.signing_key(),
            &host_id.public_bytes(),
            host_id.short_code(),
            &nonce,
        )
        .unwrap();

        verify_trusted_auth_response(
            &viewer_id.public_bytes(),
            &host_id.public_bytes(),
            host_id.short_code(),
            &nonce,
            &sig,
        )
        .unwrap();

        // Wrong host or wrong viewer pubkey must fail verification
        assert!(verify_trusted_auth_response(
            &attacker_id.public_bytes(),
            &host_id.public_bytes(),
            host_id.short_code(),
            &nonce,
            &sig,
        )
        .is_err());

        let base = std::env::temp_dir().join(format!("aether_crypto_m2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let trust_store = TrustedPeerStore::with_path(base.join("trusted_peers.json"));
        let entry = trust_store
            .trust_pubkey(&viewer_id.public_bytes(), "Office Laptop".into())
            .unwrap();
        assert!(trust_store.is_trusted_bytes(&viewer_id.public_bytes()));
        assert!(!trust_store.is_trusted_bytes(&attacker_id.public_bytes()));
        assert_eq!(trust_store.list().len(), 1);
        assert!(trust_store.revoke(&entry.endpoint_id_hex).unwrap());
        assert!(!trust_store.is_trusted_bytes(&viewer_id.public_bytes()));

        let pass_store = UnattendedPasscodeStore::with_path(base.join("unattended.dpapi"), false);
        assert_eq!(pass_store.load(), None);
        pass_store.save("MySecretPIN99").unwrap();
        assert_eq!(pass_store.load().as_deref(), Some("MySecretPIN99"));
        pass_store.clear().unwrap();
        assert_eq!(pass_store.load(), None);

        let migrated_path = base.join("machine_identity.dpapi");
        host_id.save_with_scope(&migrated_path, true).unwrap();
        let reloaded = DeviceIdentity::load_or_create_with_scope(&migrated_path, true).unwrap();
        assert_eq!(reloaded.public_bytes(), host_id.public_bytes());
        assert_eq!(reloaded.short_code(), host_id.short_code());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_sha256_nist_vectors_and_parse() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56-byte input exercises the 2-block tail padding branch.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let parsed = parse_sha256_digest(
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .unwrap();
        assert!(constant_time_eq_32(&parsed, &sha256_digest(b"abc")));
        assert!(!constant_time_eq_32(&parsed, &sha256_digest(b"abd")));
        assert!(parse_sha256_digest("sha256:deadbeef").is_none());
    }

    #[test]
    fn test_update_passcode_lease_ttl_and_version_binding() {
        let t0 = 1_700_000_000_000u64;
        let sealed = seal_update_passcode_lease("482910", "v0.2.111", t0, false).unwrap();

        // Matching version within TTL succeeds.
        assert_eq!(
            unseal_update_passcode_lease(&sealed, "0.2.111", t0 + 15_000, 120_000).as_deref(),
            Some("482910")
        );
        // Mismatched version is rejected (prevents reuse if update failed/reverted).
        assert_eq!(
            unseal_update_passcode_lease(&sealed, "0.2.110", t0 + 15_000, 120_000),
            None
        );
        // Expired TTL is rejected (prevents reuse across later normal restarts).
        assert_eq!(
            unseal_update_passcode_lease(&sealed, "0.2.111", t0 + 125_000, 120_000),
            None
        );
        // Tampered payload is rejected.
        let mut tampered = sealed.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert_eq!(
            unseal_update_passcode_lease(&tampered, "0.2.111", t0 + 1_000, 120_000),
            None
        );
    }

    #[test]
    fn test_update_viewer_relaunch_lease_ttl_and_version_binding() {
        let t0 = 1_700_000_000_000u64;
        let sample = br#"[{"target":"123456789","passcode":"654321"}]"#;
        let sealed = seal_update_viewer_relaunch_lease(sample, "v0.2.119", t0, false).unwrap();

        assert_eq!(
            unseal_update_viewer_relaunch_lease(&sealed, "0.2.119", t0 + 10_000, 120_000)
                .as_deref(),
            Some(sample.as_slice())
        );
        assert_eq!(
            unseal_update_viewer_relaunch_lease(&sealed, "0.2.118", t0 + 10_000, 120_000),
            None
        );
        assert_eq!(
            unseal_update_viewer_relaunch_lease(&sealed, "0.2.119", t0 + 125_000, 120_000),
            None
        );
    }

    #[test]
    fn test_saved_peer_auth_store_roundtrip_ticket_unification_and_clear() {
        let host_id = DeviceIdentity::generate_ephemeral();
        let raw_code = host_id.short_code().to_string();
        let pretty_code = format_short_code_pretty(&raw_code);
        let ticket = format!(
            "aether://{}?relay=http://47.107.85.52:3340/&code={}",
            hex::encode(host_id.public_bytes()),
            raw_code
        );

        assert_eq!(canonical_peer_key(&raw_code).as_deref(), Some(raw_code.as_str()));
        assert_eq!(
            canonical_peer_key(&pretty_code).as_deref(),
            Some(raw_code.as_str())
        );
        assert_eq!(
            canonical_peer_key(&ticket).as_deref(),
            Some(raw_code.as_str())
        );
        assert_eq!(canonical_peer_key(""), None);

        let base = std::env::temp_dir().join(format!("aether_peer_auth_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let store_path = base.join("peer_credentials.dpapi");

        let store = SavedPeerAuthStore::with_path(store_path.clone(), false);
        assert_eq!(store.last_target(), None);
        assert_eq!(store.get_passcode(&pretty_code), None);

        // Save via raw 9-digit code -> last_target stored pretty, retrievable via both code and aether:// ticket.
        store.record_connect_attempt(&raw_code, "482910").unwrap();
        let reloaded = SavedPeerAuthStore::with_path(store_path.clone(), false);
        assert_eq!(reloaded.last_target().as_deref(), Some(pretty_code.as_str()));
        assert_eq!(reloaded.get_passcode(&pretty_code).as_deref(), Some("482910"));
        assert_eq!(reloaded.get_passcode(&ticket).as_deref(), Some("482910"));

        // Empty passcode attempt (e.g. whitelist retry) preserves existing saved password while updating last_target.
        reloaded.record_connect_attempt(&ticket, "").unwrap();
        assert_eq!(reloaded.last_target().as_deref(), Some(ticket.as_str()));
        assert_eq!(reloaded.get_passcode(&pretty_code).as_deref(), Some("482910"));

        // Clearing password on auth error removes only the password, keeping last_target.
        reloaded.clear_passcode(&pretty_code).unwrap();
        assert_eq!(reloaded.get_passcode(&pretty_code), None);
        assert_eq!(reloaded.get_passcode(&ticket), None);
        assert_eq!(reloaded.last_target().as_deref(), Some(ticket.as_str()));

        // Re-save and then remove_peer clears both password and matching last_target.
        reloaded.record_connect_attempt(&pretty_code, "991122").unwrap();
        reloaded.remove_peer(&ticket).unwrap();
        assert_eq!(reloaded.get_passcode(&pretty_code), None);
        assert_eq!(reloaded.last_target(), None);

        // Compact encrypted aether:// ticket must resolve to the exact same canonical peer key,
        // and pure LAN IP targets must persist cleanly under `ip:<addr>` without mangling.
        let compact = aether_proto::encode_compact_ticket(&aether_proto::CompactTicket {
            pubkey: host_id.public_bytes(),
            short_code: raw_code.clone(),
            relay_url: Some("http://47.107.85.52:3340/".into()),
            direct_addrs: vec!["192.168.1.50:54321".parse().unwrap()],
        });
        assert!(compact.len() <= 96);
        assert_eq!(
            canonical_peer_key(&compact).as_deref(),
            Some(raw_code.as_str())
        );
        assert_eq!(
            canonical_peer_key("192.168.1.50").as_deref(),
            Some("ip:192.168.1.50")
        );
        reloaded
            .record_connect_attempt("192.168.1.50", "LanPass!1")
            .unwrap();
        assert_eq!(reloaded.last_target().as_deref(), Some("192.168.1.50"));
        assert_eq!(
            reloaded.get_passcode("192.168.1.50").as_deref(),
            Some("LanPass!1")
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
