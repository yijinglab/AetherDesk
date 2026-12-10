use aether_proto::{derive_short_code_from_pubkey, normalize_short_code};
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
        std::fs::write(&self.file_path, sealed)?;
        Ok(())
    }

    pub fn clear(&self) -> Result<(), CryptoError> {
        if self.file_path.exists() {
            std::fs::remove_file(&self.file_path)?;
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

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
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
pub fn seal_secret_bytes(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(secret.to_vec())
}

#[cfg(not(target_os = "windows"))]
pub fn seal_secret_bytes_scoped(secret: &[u8], _machine_scope: bool) -> Result<Vec<u8>, CryptoError> {
    Ok(secret.to_vec())
}

#[cfg(not(target_os = "windows"))]
pub fn unseal_secret_bytes(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    Ok(Zeroizing::new(sealed.to_vec()))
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
}
