use crate::{constant_time_eq_32, parse_sha256_digest, sha256_digest, sha256_hex, CryptoError};
use aether_proto::parse_semver_tag;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Authoritative signed release manifest filename uploaded to GitHub Releases.
pub const RELEASE_MANIFEST_FILENAME: &str = "release-manifest.json";
/// Detached Ed25519 signature envelope filename uploaded alongside `release-manifest.json`.
pub const RELEASE_MANIFEST_SIG_FILENAME: &str = "release-manifest.json.sig";
/// Domain-separation prefix prepended to raw `release-manifest.json` bytes before Ed25519 signing.
pub const RELEASE_MANIFEST_DOMAIN_V1: &[u8] = b"aetherdesk-release-manifest-v1\n";
/// Current schema version for `ReleaseManifest` and `ReleaseSignatureEnvelope`.
pub const RELEASE_MANIFEST_SCHEMA_V1: u32 = 1;
/// Primary embedded release signing key identifier.
pub const RELEASE_DEFAULT_KEY_ID: &str = "v1-2026";
/// Official GitHub repository identifier bound into every signed release manifest.
pub const OFFICIAL_RELEASE_REPO: &str = "yijinglab/AetherDesk";
/// Delta container format identifier produced by `aether-delta` (bidiff + Brotli inside `AEPATCH1`).
pub const DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI: &str = "aepatch1-bidiff-brotli";

/// A pinned Ed25519 release verification public key compiled into official AetherDesk clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseVerifyKey {
    pub id: &'static str,
    pub pubkey: [u8; 32],
}

/// Official AetherDesk Ed25519 release verification keys.
///
/// Key rotation workflow:
/// 1. Append the new key with a fresh `id` (e.g. `"v2-2027"`) to this slice and ship a release
///    still signed with the previous key so existing clients learn the new public key.
/// 2. Switch CI `AETHER_RELEASE_SIGNING_KEY` + `--key-id` to the new key on the following release.
/// 3. Retire older keys only after deployed clients have rotated past the transition release.
pub const OFFICIAL_RELEASE_VERIFY_KEYS: &[ReleaseVerifyKey] = &[ReleaseVerifyKey {
    id: RELEASE_DEFAULT_KEY_ID,
    // Hex: d4c2ff92be2cafaf2a9b1d8b1ff9e3485151a9c01afbeaaf83f82dbc7d5bf23a
    pubkey: [
        0xd4, 0xc2, 0xff, 0x92, 0xbe, 0x2c, 0xaf, 0xaf, 0x2a, 0x9b, 0x1d, 0x8b, 0x1f, 0xf9, 0xe3,
        0x48, 0x51, 0x51, 0xa9, 0xc0, 0x1a, 0xfb, 0xea, 0xaf, 0x83, 0xf8, 0x2d, 0xbc, 0x7d, 0x5b,
        0xf2, 0x3a,
    ],
}];

/// Returns the built-in official Ed25519 release verification keys.
pub fn official_release_verify_keys() -> &'static [ReleaseVerifyKey] {
    OFFICIAL_RELEASE_VERIFY_KEYS
}

/// Authoritative metadata for a single release asset in [`ReleaseManifest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseAssetEntry {
    pub size: u64,
    /// Lowercase 64-character hexadecimal SHA-256 digest.
    pub sha256: String,
}

/// Authoritative metadata for a binary delta patch in [`ReleaseManifest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseDeltaEntry {
    /// Target full asset filename (e.g. `"aether-desktop.exe"`).
    pub target_asset: String,
    /// Source release version tag (e.g. `"v0.2.133"`).
    pub from_version: String,
    /// Exact lowercase 64-hex SHA-256 digest of the source binary.
    pub from_sha256: String,
    /// Exact byte size of the source binary.
    pub from_size: u64,
    /// Exact lowercase 64-hex SHA-256 digest of the reconstructed target binary.
    pub to_sha256: String,
    /// Exact byte size of the reconstructed target binary.
    pub to_size: u64,
    /// Release asset filename of the delta patch (e.g. `"aether-desktop.exe.from-v0.2.133.aetherpatch"`).
    pub patch_asset: String,
    /// Exact byte size of the delta patch file.
    pub patch_size: u64,
    /// Exact lowercase 64-hex SHA-256 digest of the delta patch file.
    pub patch_sha256: String,
    /// Patch container format identifier (e.g. `"aepatch1-bidiff-brotli"`).
    pub format: String,
}

/// Ed25519-signed release manifest describing full assets and differential update patches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema: u32,
    pub repo: String,
    pub version: String,
    pub published_at_unix: u64,
    #[serde(default)]
    pub key_id: String,
    pub assets: BTreeMap<String, ReleaseAssetEntry>,
    #[serde(default)]
    pub deltas: Vec<ReleaseDeltaEntry>,
}

/// Detached Ed25519 signature envelope (`release-manifest.json.sig`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseSignatureEnvelope {
    pub schema: u32,
    pub key_id: String,
    pub algorithm: String,
    /// Lowercase 128-character hexadecimal Ed25519 signature over
    /// `RELEASE_MANIFEST_DOMAIN_V1 || raw_manifest_bytes`.
    pub signature_hex: String,
    /// Lowercase 64-character hexadecimal SHA-256 of `raw_manifest_bytes`.
    pub manifest_sha256: String,
}

impl ReleaseManifest {
    /// Looks up a release asset by filename (case-insensitive) and returns `(size, sha256)`.
    pub fn find_asset(&self, asset_name: &str) -> Option<(u64, [u8; 32])> {
        let entry = self
            .assets
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(asset_name))
            .map(|(_, v)| v)?;
        let digest = parse_sha256_digest(&entry.sha256)?;
        Some((entry.size, digest))
    }

    /// Finds a delta patch entry targeting `target_asset` whose source cryptographic identity
    /// (`from_sha256` and `from_size`) matches the currently installed executable on disk.
    pub fn find_delta_for_base(
        &self,
        target_asset: &str,
        base_sha256: &[u8; 32],
        base_size: u64,
    ) -> Option<&ReleaseDeltaEntry> {
        self.deltas.iter().find(|delta| {
            if !delta.target_asset.eq_ignore_ascii_case(target_asset) {
                return false;
            }
            if delta.from_size != base_size {
                return false;
            }
            parse_sha256_digest(&delta.from_sha256)
                .is_some_and(|expected| constant_time_eq_32(&expected, base_sha256))
        })
    }
}

/// Generates a fresh random Ed25519 release signing keypair (`(SigningKey, public_key_bytes)`).
pub fn generate_release_signing_key() -> (SigningKey, [u8; 32]) {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill(&mut *seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    (signing_key, pubkey)
}

/// Parses a 64-hex-character Ed25519 private seed (with optional `"ed25519:"` prefix) into a [`SigningKey`].
pub fn parse_release_signing_key_hex(raw: &str) -> Result<SigningKey, CryptoError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("ed25519:")
        .or_else(|| trimmed.strip_prefix("ED25519:"))
        .unwrap_or(trimmed)
        .trim();
    if hex_part.len() != 64 {
        return Err(CryptoError::ReleaseVerificationFailed(
            "Ed25519 signing seed must be exactly 64 hex characters (32 bytes)".into(),
        ));
    }
    let decoded = Zeroizing::new(hex::decode(hex_part).map_err(|_| {
        CryptoError::ReleaseVerificationFailed("Ed25519 signing seed contains invalid hex".into())
    })?);
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&seed))
}

/// Validates that an asset filename inside a signed manifest is a plain leaf filename with no path traversal.
pub fn is_safe_release_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn build_signed_payload(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(RELEASE_MANIFEST_DOMAIN_V1.len() + manifest_bytes.len());
    msg.extend_from_slice(RELEASE_MANIFEST_DOMAIN_V1);
    msg.extend_from_slice(manifest_bytes);
    msg
}

/// Signs the exact serialized bytes of `release-manifest.json` using Ed25519 with domain separation.
pub fn sign_release_manifest_bytes(
    manifest_bytes: &[u8],
    signing_key: &SigningKey,
    key_id: &str,
) -> Result<ReleaseSignatureEnvelope, CryptoError> {
    let clean_key_id = key_id.trim();
    if clean_key_id.is_empty() {
        return Err(CryptoError::ReleaseVerificationFailed(
            "key_id must not be empty".into(),
        ));
    }
    let msg = build_signed_payload(manifest_bytes);
    let sig: Signature = signing_key.sign(&msg);
    Ok(ReleaseSignatureEnvelope {
        schema: RELEASE_MANIFEST_SCHEMA_V1,
        key_id: clean_key_id.to_string(),
        algorithm: "ed25519".to_string(),
        signature_hex: hex::encode(sig.to_bytes()),
        manifest_sha256: sha256_hex(manifest_bytes),
    })
}

/// Strictly verifies a detached Ed25519 signature envelope against raw `release-manifest.json`
/// bytes using `trusted_keys`, then parses and cross-validates every asset and delta entry.
pub fn verify_release_manifest_bytes(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    trusted_keys: &[ReleaseVerifyKey],
    expected_repo: &str,
    expected_version: Option<&str>,
) -> Result<ReleaseManifest, CryptoError> {
    if manifest_bytes.is_empty() || manifest_bytes.len() > 2 * 1024 * 1024 {
        return Err(CryptoError::ReleaseVerificationFailed(
            "manifest byte length out of bounds".into(),
        ));
    }
    if sig_bytes.is_empty() || sig_bytes.len() > 16 * 1024 {
        return Err(CryptoError::ReleaseVerificationFailed(
            "signature envelope byte length out of bounds".into(),
        ));
    }

    let envelope: ReleaseSignatureEnvelope = serde_json::from_slice(sig_bytes).map_err(|e| {
        CryptoError::ReleaseVerificationFailed(format!("invalid signature envelope JSON: {e}"))
    })?;
    if envelope.schema != RELEASE_MANIFEST_SCHEMA_V1 {
        return Err(CryptoError::ReleaseVerificationFailed(format!(
            "unsupported signature envelope schema {}",
            envelope.schema
        )));
    }
    if !envelope.algorithm.eq_ignore_ascii_case("ed25519") {
        return Err(CryptoError::ReleaseVerificationFailed(format!(
            "unsupported signature algorithm {:?}",
            envelope.algorithm
        )));
    }

    let trusted = trusted_keys
        .iter()
        .find(|k| k.id == envelope.key_id)
        .ok_or_else(|| {
            CryptoError::ReleaseVerificationFailed(format!(
                "untrusted release signing key_id {:?}",
                envelope.key_id
            ))
        })?;

    let expected_manifest_hash = parse_sha256_digest(&envelope.manifest_sha256).ok_or_else(|| {
        CryptoError::ReleaseVerificationFailed("malformed manifest_sha256 in signature envelope".into())
    })?;
    let actual_manifest_hash = sha256_digest(manifest_bytes);
    if !constant_time_eq_32(&expected_manifest_hash, &actual_manifest_hash) {
        return Err(CryptoError::ReleaseVerificationFailed(
            "manifest SHA-256 does not match signature envelope".into(),
        ));
    }

    let sig_raw = hex::decode(envelope.signature_hex.trim()).map_err(|_| {
        CryptoError::ReleaseVerificationFailed("malformed hex signature_hex".into())
    })?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| {
        CryptoError::ReleaseVerificationFailed("Ed25519 signature must be exactly 64 bytes".into())
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    let vk = VerifyingKey::from_bytes(&trusted.pubkey).map_err(|_| {
        CryptoError::ReleaseVerificationFailed("invalid pinned Ed25519 verifying key".into())
    })?;

    let msg = build_signed_payload(manifest_bytes);
    vk.verify_strict(&msg, &sig).map_err(|_| {
        CryptoError::ReleaseVerificationFailed(
            "Ed25519 cryptographic signature verification failed".into(),
        )
    })?;

    let manifest: ReleaseManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
        CryptoError::ReleaseVerificationFailed(format!("invalid release manifest JSON: {e}"))
    })?;
    if manifest.schema != RELEASE_MANIFEST_SCHEMA_V1 {
        return Err(CryptoError::ReleaseVerificationFailed(format!(
            "unsupported release manifest schema {}",
            manifest.schema
        )));
    }
    if manifest.repo != expected_repo {
        return Err(CryptoError::ReleaseVerificationFailed(format!(
            "manifest repo {:?} does not match expected {:?}",
            manifest.repo, expected_repo
        )));
    }
    if !manifest.key_id.is_empty() && manifest.key_id != envelope.key_id {
        return Err(CryptoError::ReleaseVerificationFailed(format!(
            "manifest key_id {:?} mismatches signature key_id {:?}",
            manifest.key_id, envelope.key_id
        )));
    }

    let manifest_ver = parse_semver_tag(&manifest.version).ok_or_else(|| {
        CryptoError::ReleaseVerificationFailed(format!(
            "invalid semver version {:?} in manifest",
            manifest.version
        ))
    })?;
    if let Some(exp_ver) = expected_version {
        let parsed_exp = parse_semver_tag(exp_ver).ok_or_else(|| {
            CryptoError::ReleaseVerificationFailed(format!("invalid expected version {exp_ver:?}"))
        })?;
        if manifest_ver != parsed_exp {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "manifest version {} does not match expected {}",
                manifest.version, exp_ver
            )));
        }
    }

    if manifest.assets.is_empty() {
        return Err(CryptoError::ReleaseVerificationFailed(
            "release manifest contains no assets".into(),
        ));
    }
    for (name, asset) in &manifest.assets {
        if !is_safe_release_asset_name(name) {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "unsafe asset filename {name:?} in manifest"
            )));
        }
        if asset.size == 0 {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "asset {name:?} has zero size in manifest"
            )));
        }
        if parse_sha256_digest(&asset.sha256).is_none() {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "asset {name:?} has invalid SHA-256 digest in manifest"
            )));
        }
    }

    for delta in &manifest.deltas {
        if !is_safe_release_asset_name(&delta.target_asset)
            || !is_safe_release_asset_name(&delta.patch_asset)
        {
            return Err(CryptoError::ReleaseVerificationFailed(
                "unsafe target_asset or patch_asset filename in delta entry".into(),
            ));
        }
        if parse_semver_tag(&delta.from_version).is_none() {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "invalid delta from_version {:?}",
                delta.from_version
            )));
        }
        let from_sha = parse_sha256_digest(&delta.from_sha256);
        let to_sha = parse_sha256_digest(&delta.to_sha256);
        let patch_sha = parse_sha256_digest(&delta.patch_sha256);
        if from_sha.is_none() || to_sha.is_none() || patch_sha.is_none() {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "invalid SHA-256 digest in delta entry {}",
                delta.patch_asset
            )));
        }
        if delta.from_size == 0 || delta.to_size == 0 || delta.patch_size == 0 {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "zero size in delta entry {}",
                delta.patch_asset
            )));
        }
        let Some((target_size, target_sha)) = manifest.find_asset(&delta.target_asset) else {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "delta target_asset {:?} missing from manifest assets",
                delta.target_asset
            )));
        };
        if target_size != delta.to_size || !constant_time_eq_32(&target_sha, &to_sha.unwrap()) {
            return Err(CryptoError::ReleaseVerificationFailed(format!(
                "delta target metadata mismatch for {}",
                delta.target_asset
            )));
        }
        if let Some((listed_patch_size, listed_patch_sha)) = manifest.find_asset(&delta.patch_asset)
        {
            if listed_patch_size != delta.patch_size
                || !constant_time_eq_32(&listed_patch_sha, &patch_sha.unwrap())
            {
                return Err(CryptoError::ReleaseVerificationFailed(format!(
                    "delta patch metadata mismatch for {}",
                    delta.patch_asset
                )));
            }
        }
    }

    Ok(manifest)
}

/// Verifies `release-manifest.json` + `release-manifest.json.sig` against the built-in official
/// AetherDesk Ed25519 verification keys (`yijinglab/AetherDesk`).
pub fn verify_official_release_manifest(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    expected_version: Option<&str>,
) -> Result<ReleaseManifest, CryptoError> {
    verify_release_manifest_bytes(
        manifest_bytes,
        sig_bytes,
        OFFICIAL_RELEASE_VERIFY_KEYS,
        OFFICIAL_RELEASE_REPO,
        expected_version,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_official_release_verify_key_rfc8032_cross_check() {
        // Cross-check the pinned official Ed25519 verifying key ("v1-2026") against a known
        // RFC 8032 signature over `b"aetherdesk-release-manifest-v1\n{}"`.
        let key = &OFFICIAL_RELEASE_VERIFY_KEYS[0];
        assert_eq!(key.id, RELEASE_DEFAULT_KEY_ID);
        let vk = VerifyingKey::from_bytes(&key.pubkey).unwrap();
        let sig_bytes = hex::decode(
            "bed34a0e06f730d24d20091362c817a6a3575baf22a6f384e1b41e09eac3c5e0\
             549af00d1630e82ffb05e2a3af8d24f5aed66375b1ee08a37a4adecf9016330e",
        )
        .unwrap();
        let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
        let sig = Signature::from_bytes(&sig_arr);
        let payload = build_signed_payload(b"{}");
        vk.verify_strict(&payload, &sig).unwrap();
    }

    #[test]
    fn test_release_manifest_sign_verify_and_tamper_rejection() {
        let (sk, pk) = generate_release_signing_key();
        let seed_hex = hex::encode(sk.to_bytes());
        let parsed_sk = parse_release_signing_key_hex(&format!("ed25519:{seed_hex}")).unwrap();
        assert_eq!(parsed_sk.verifying_key().to_bytes(), pk);

        let keys = [ReleaseVerifyKey {
            id: "test-key-1",
            pubkey: pk,
        }];

        let old_sha = sha256_hex(b"old-desktop-binary");
        let new_sha = sha256_hex(b"new-desktop-binary");
        let patch_sha = sha256_hex(b"delta-patch-bytes");

        let mut assets = BTreeMap::new();
        assets.insert(
            "aether-desktop.exe".to_string(),
            ReleaseAssetEntry {
                size: 34_630_656,
                sha256: new_sha.clone(),
            },
        );
        assets.insert(
            "aether-desktop.exe.from-v0.2.133.aetherpatch".to_string(),
            ReleaseAssetEntry {
                size: 2_450_120,
                sha256: patch_sha.clone(),
            },
        );

        let manifest = ReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA_V1,
            repo: OFFICIAL_RELEASE_REPO.to_string(),
            version: "v0.2.134".to_string(),
            published_at_unix: 1_797_220_000,
            key_id: "test-key-1".to_string(),
            assets,
            deltas: vec![ReleaseDeltaEntry {
                target_asset: "aether-desktop.exe".to_string(),
                from_version: "v0.2.133".to_string(),
                from_sha256: old_sha.clone(),
                from_size: 34_600_000,
                to_sha256: new_sha,
                to_size: 34_630_656,
                patch_asset: "aether-desktop.exe.from-v0.2.133.aetherpatch".to_string(),
                patch_size: 2_450_120,
                patch_sha256: patch_sha,
                format: DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI.to_string(),
            }],
        };

        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig_env = sign_release_manifest_bytes(&manifest_bytes, &sk, "test-key-1").unwrap();
        let sig_bytes = serde_json::to_vec_pretty(&sig_env).unwrap();

        let verified = verify_release_manifest_bytes(
            &manifest_bytes,
            &sig_bytes,
            &keys,
            OFFICIAL_RELEASE_REPO,
            Some("v0.2.134"),
        )
        .unwrap();
        assert_eq!(verified, manifest);

        // Matching base binary SHA-256 + size resolves the delta.
        let base_digest = sha256_digest(b"old-desktop-binary");
        assert!(verified
            .find_delta_for_base("aether-desktop.exe", &base_digest, 34_600_000)
            .is_some());
        assert!(verified
            .find_delta_for_base("aether-desktop.exe", &base_digest, 34_600_001)
            .is_none());

        // Version mismatch (anti-replay / anti-downgrade) must fail.
        assert!(verify_release_manifest_bytes(
            &manifest_bytes,
            &sig_bytes,
            &keys,
            OFFICIAL_RELEASE_REPO,
            Some("v0.2.135"),
        )
        .is_err());

        // Any 1-byte tamper in manifest bytes must fail.
        let mut tampered_manifest = manifest_bytes.clone();
        tampered_manifest[10] ^= 0x01;
        assert!(verify_release_manifest_bytes(
            &tampered_manifest,
            &sig_bytes,
            &keys,
            OFFICIAL_RELEASE_REPO,
            Some("v0.2.134"),
        )
        .is_err());

        // Untrusted signing key must fail.
        let (rogue_sk, _) = generate_release_signing_key();
        let rogue_env =
            sign_release_manifest_bytes(&manifest_bytes, &rogue_sk, "test-key-1").unwrap();
        let rogue_sig_bytes = serde_json::to_vec_pretty(&rogue_env).unwrap();
        assert!(verify_release_manifest_bytes(
            &manifest_bytes,
            &rogue_sig_bytes,
            &keys,
            OFFICIAL_RELEASE_REPO,
            Some("v0.2.134"),
        )
        .is_err());
    }
}
