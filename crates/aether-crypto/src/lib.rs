use aether_proto::{derive_short_code_from_pubkey, normalize_short_code};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::Rng;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::path::Path;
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
        let signing_key = SigningKey::from_bytes(&secret);
        let short_code = derive_short_code_from_pubkey(signing_key.verifying_key().as_bytes(), 0);
        Self {
            signing_key,
            short_code,
        }
    }

    pub fn load_or_create(key_file: &Path) -> Result<Self, CryptoError> {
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
                std::fs::create_dir_all(parent)?;
            }
            let sealed = seal_secret_bytes(id.signing_key.as_bytes())?;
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
fn seal_secret_bytes(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: secret.len() as u32,
            pbData: secret.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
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
fn unseal_secret_bytes(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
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
fn seal_secret_bytes(secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(secret.to_vec())
}

#[cfg(not(target_os = "windows"))]
fn unseal_secret_bytes(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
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
}
