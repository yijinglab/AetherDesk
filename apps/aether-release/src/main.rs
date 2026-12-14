use aether_crypto::{
    generate_release_signing_key, is_safe_release_asset_name, parse_release_signing_key_hex,
    sha256_hex, sign_release_manifest_bytes, verify_official_release_manifest,
    verify_release_manifest_bytes, ReleaseAssetEntry, ReleaseDeltaEntry, ReleaseManifest,
    ReleaseVerifyKey, OFFICIAL_RELEASE_REPO, OFFICIAL_RELEASE_VERIFY_KEYS,
    RELEASE_DEFAULT_KEY_ID, RELEASE_MANIFEST_FILENAME, RELEASE_MANIFEST_SCHEMA_V1,
    RELEASE_MANIFEST_SIG_FILENAME,
};
use aether_delta::{apply_patch, create_patch_with_quality, DEFAULT_BROTLI_QUALITY, PATCH_FORMAT_ID};
use aether_proto::parse_semver_tag;
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_RELEASE_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const SHA256SUMS_FILENAME: &str = "SHA256SUMS.txt";

#[derive(Debug, Parser)]
#[command(
    name = "aether-release",
    about = "AetherDesk release signing (Ed25519) and binary differential patch utility"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a fresh Ed25519 release signing keypair (keep seed strictly in GitHub Secrets!)
    Keygen {
        /// Key identifier embedded in manifests and signature envelopes
        #[arg(long, default_value = RELEASE_DEFAULT_KEY_ID)]
        key_id: String,
    },
    /// Create and self-verify an AEPATCH1 binary delta patch between two files
    Diff {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Brotli compression quality (1..=11)
        #[arg(long, default_value_t = DEFAULT_BROTLI_QUALITY)]
        quality: u32,
    },
    /// Apply and cryptographically verify an AEPATCH1 binary delta patch
    Apply {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        patch: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate delta patches, SHA256SUMS.txt, and Ed25519-signed release-manifest.json(.sig)
    PackageRelease {
        /// Directory containing flattened release artifacts
        #[arg(long)]
        release_dir: PathBuf,
        /// Target semver release version tag (e.g. v0.2.134)
        #[arg(long)]
        version: String,
        /// Canonical GitHub repository name bound into the signed manifest
        #[arg(long, default_value = OFFICIAL_RELEASE_REPO)]
        repo: String,
        /// Signing key identifier matching the pinned client verification key
        #[arg(long, default_value = RELEASE_DEFAULT_KEY_ID)]
        key_id: String,
        /// Immediately previous formal release version tag (e.g. v0.2.133) for delta generation
        #[arg(long)]
        prev_version: Option<String>,
        /// Directory containing previous release desktop binaries matching `--delta-asset` names
        #[arg(long)]
        prev_dir: Option<PathBuf>,
        /// Asset filenames eligible for differential patch generation (repeatable)
        #[arg(long = "delta-asset")]
        delta_assets: Vec<String>,
        /// Brotli compression quality (1..=11) for delta patches
        #[arg(long, default_value_t = DEFAULT_BROTLI_QUALITY)]
        quality: u32,
        /// Skip publishing a delta patch if its size exceeds this percentage of the full binary
        #[arg(long, default_value_t = 75)]
        max_delta_ratio_pct: u64,
        /// Environment variable holding the 64-hex Ed25519 signing seed
        #[arg(long, default_value = "AETHER_RELEASE_SIGNING_KEY")]
        signing_key_env: String,
        /// Fail with an error if the signing key environment variable is empty/unset
        #[arg(long, default_value_t = false)]
        require_signing: bool,
    },
    /// Verify a release-manifest.json against release-manifest.json.sig
    VerifyManifest {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        sig: PathBuf,
        /// Optional expected semver tag to enforce
        #[arg(long)]
        version: Option<String>,
        /// Optional custom 64-hex Ed25519 public key (defaults to official built-in keys)
        #[arg(long)]
        pubkey_hex: Option<String>,
        /// Key ID paired with `--pubkey-hex`
        #[arg(long, default_value = RELEASE_DEFAULT_KEY_ID)]
        key_id: String,
        #[arg(long, default_value = OFFICIAL_RELEASE_REPO)]
        repo: String,
    },
}

fn format_rust_pubkey_bytes(pk: &[u8; 32]) -> String {
    let items: Vec<String> = pk.iter().map(|b| format!("0x{b:02x}")).collect();
    let mut lines = Vec::new();
    for chunk in items.chunks(12) {
        lines.push(format!("        {},", chunk.join(", ")));
    }
    format!("[\n{}\n    ]", lines.join("\n"))
}

fn cmd_keygen(key_id: &str) {
    let (sk, pk) = generate_release_signing_key();
    let seed_hex = hex::encode(sk.to_bytes());
    let pub_hex = hex::encode(pk);
    println!("=== AetherDesk Ed25519 Release Signing Keypair ===");
    println!("Key ID: {key_id}");
    println!();
    println!("[PRIVATE - Save ONLY in GitHub Repository Secrets as AETHER_RELEASE_SIGNING_KEY]");
    println!("{seed_hex}");
    println!();
    println!("[PUBLIC - Safe to embed in crates/aether-crypto/src/release.rs]");
    println!("Hex: {pub_hex}");
    println!("Rust ReleaseVerifyKey entry:");
    println!("ReleaseVerifyKey {{");
    println!("    id: \"{key_id}\",");
    println!("    pubkey: {},", format_rust_pubkey_bytes(&pk));
    println!("}},");
}

fn cmd_diff(old_path: &Path, new_path: &Path, out_path: &Path, quality: u32) -> Result<()> {
    let old_bytes =
        fs::read(old_path).with_context(|| format!("failed to read old file {}", old_path.display()))?;
    let new_bytes =
        fs::read(new_path).with_context(|| format!("failed to read new file {}", new_path.display()))?;

    let patch = create_patch_with_quality(&old_bytes, &new_bytes, quality)
        .context("failed to generate binary delta patch")?;

    // Always verify byte-for-byte roundtrip before writing output.
    let rebuilt = apply_patch(&old_bytes, &patch, MAX_RELEASE_BINARY_BYTES)
        .context("self-verification of generated delta patch failed")?;
    if rebuilt != new_bytes {
        bail!("self-verification mismatch: reconstructed binary does not match target");
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, &patch)
        .with_context(|| format!("failed to write patch {}", out_path.display()))?;

    let ratio = (patch.len() as f64 * 100.0) / (new_bytes.len().max(1) as f64);
    println!(
        "Created & verified delta patch {} ({} bytes -> {} bytes; patch {} bytes = {:.1}% of full)",
        out_path.display(),
        old_bytes.len(),
        new_bytes.len(),
        patch.len(),
        ratio
    );
    Ok(())
}

fn cmd_apply(old_path: &Path, patch_path: &Path, out_path: &Path) -> Result<()> {
    let old_bytes =
        fs::read(old_path).with_context(|| format!("failed to read old file {}", old_path.display()))?;
    let patch_bytes = fs::read(patch_path)
        .with_context(|| format!("failed to read patch file {}", patch_path.display()))?;

    let rebuilt = apply_patch(&old_bytes, &patch_bytes, MAX_RELEASE_BINARY_BYTES)
        .context("failed to apply and verify delta patch")?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, &rebuilt)
        .with_context(|| format!("failed to write reconstructed file {}", out_path.display()))?;

    println!(
        "Applied & verified delta patch -> {} ({} bytes, sha256={})",
        out_path.display(),
        rebuilt.len(),
        sha256_hex(&rebuilt)
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_package_release(
    release_dir: &Path,
    version: &str,
    repo: &str,
    key_id: &str,
    prev_version: Option<&str>,
    prev_dir: Option<&Path>,
    delta_assets: &[String],
    quality: u32,
    max_delta_ratio_pct: u64,
    signing_key_env: &str,
    require_signing: bool,
) -> Result<()> {
    if !release_dir.is_dir() {
        bail!("release directory does not exist: {}", release_dir.display());
    }

    let raw_key = std::env::var(signing_key_env).unwrap_or_default();
    let trimmed_key = raw_key.trim();
    let signing_key = if trimmed_key.is_empty() {
        if require_signing {
            bail!(
                "missing required Ed25519 release signing key in environment variable {signing_key_env}"
            );
        }
        eprintln!(
            "[aether-release] WARNING: {signing_key_env} is not set; skipping Ed25519 release-manifest.json and delta patches (emitting SHA256SUMS.txt only)."
        );
        None
    } else {
        let sk = parse_release_signing_key_hex(trimmed_key).with_context(|| {
            format!("invalid Ed25519 signing key in environment variable {signing_key_env}")
        })?;
        Some(sk)
    };

    // Clean any stale metadata files before scanning.
    for meta in [
        SHA256SUMS_FILENAME,
        RELEASE_MANIFEST_FILENAME,
        RELEASE_MANIFEST_SIG_FILENAME,
    ] {
        let p = release_dir.join(meta);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }

    // Generate verified differential patches only when Ed25519 signing is active AND the version
    // is a formal semver release with an immediately previous formal release available.
    let mut deltas = Vec::new();
    let is_semver_release = parse_semver_tag(version).is_some();
    if signing_key.is_some() && is_semver_release {
        if let (Some(prev_ver), Some(prev_root)) = (prev_version, prev_dir) {
            let prev_ver_clean = prev_ver.trim();
            if parse_semver_tag(prev_ver_clean).is_some() && prev_root.is_dir() {
                for asset_name in delta_assets {
                    if !is_safe_release_asset_name(asset_name) {
                        bail!("unsafe --delta-asset filename: {asset_name:?}");
                    }
                    let old_path = prev_root.join(asset_name);
                    let new_path = release_dir.join(asset_name);
                    if !old_path.is_file() || !new_path.is_file() {
                        eprintln!(
                            "[aether-release] skipping delta for {asset_name}: missing old or new binary"
                        );
                        continue;
                    }
                    let old_bytes = fs::read(&old_path)?;
                    let new_bytes = fs::read(&new_path)?;
                    if old_bytes.is_empty() || new_bytes.is_empty() {
                        continue;
                    }
                    let from_sha256 = sha256_hex(&old_bytes);
                    let to_sha256 = sha256_hex(&new_bytes);
                    if from_sha256 == to_sha256 {
                        eprintln!(
                            "[aether-release] skipping delta for {asset_name}: identical to {prev_ver_clean}"
                        );
                        continue;
                    }

                    eprintln!(
                        "[aether-release] generating delta {asset_name} ({prev_ver_clean} -> {version})..."
                    );
                    let patch_bytes = create_patch_with_quality(&old_bytes, &new_bytes, quality)
                        .with_context(|| format!("failed to diff {asset_name}"))?;

                    let rebuilt = apply_patch(&old_bytes, &patch_bytes, MAX_RELEASE_BINARY_BYTES)
                        .with_context(|| {
                            format!("self-verification failed for generated delta {asset_name}")
                        })?;
                    if rebuilt != new_bytes {
                        bail!(
                            "delta self-verification mismatch for {asset_name} ({prev_ver_clean} -> {version})"
                        );
                    }

                    let pct = (patch_bytes.len() as u64).saturating_mul(100)
                        / (new_bytes.len() as u64).max(1);
                    if pct > max_delta_ratio_pct {
                        eprintln!(
                            "[aether-release] skipping delta for {asset_name}: patch is {pct}% of full binary (> {max_delta_ratio_pct}%)"
                        );
                        continue;
                    }

                    let patch_asset = format!("{asset_name}.from-{prev_ver_clean}.aetherpatch");
                    if !is_safe_release_asset_name(&patch_asset) {
                        bail!("generated unsafe patch filename: {patch_asset:?}");
                    }
                    fs::write(release_dir.join(&patch_asset), &patch_bytes)?;
                    let patch_sha256 = sha256_hex(&patch_bytes);

                    eprintln!(
                        "[aether-release] verified {patch_asset}: {} -> {} bytes (patch {} bytes, {pct}% of full)",
                        old_bytes.len(),
                        new_bytes.len(),
                        patch_bytes.len()
                    );

                    deltas.push(ReleaseDeltaEntry {
                        target_asset: asset_name.clone(),
                        from_version: prev_ver_clean.to_string(),
                        from_sha256,
                        from_size: old_bytes.len() as u64,
                        to_sha256,
                        to_size: new_bytes.len() as u64,
                        patch_asset,
                        patch_size: patch_bytes.len() as u64,
                        patch_sha256,
                        format: PATCH_FORMAT_ID.to_string(),
                    });
                }
            }
        }
    }

    // Enumerate every regular file in release_dir, compute deterministic SHA-256 + exact size.
    let mut assets = BTreeMap::new();
    for entry in fs::read_dir(release_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(
            name,
            SHA256SUMS_FILENAME | RELEASE_MANIFEST_FILENAME | RELEASE_MANIFEST_SIG_FILENAME
        ) {
            continue;
        }
        if !is_safe_release_asset_name(name) {
            bail!("unsafe filename found in release directory: {name:?}");
        }
        let data = fs::read(&path)?;
        assets.insert(
            name.to_string(),
            ReleaseAssetEntry {
                size: data.len() as u64,
                sha256: sha256_hex(&data),
            },
        );
    }

    if assets.is_empty() {
        bail!("no release assets found in {}", release_dir.display());
    }

    // Write unified SHA256SUMS.txt (sorted by filename for backwards compatibility).
    let mut sums_buf = String::new();
    for (name, meta) in &assets {
        sums_buf.push_str(&format!("{}  {}\n", meta.sha256, name));
    }
    fs::write(release_dir.join(SHA256SUMS_FILENAME), sums_buf.as_bytes())?;

    // Emit and strictly self-verify Ed25519-signed release-manifest.json(.sig) on semver releases.
    if let Some(sk) = signing_key {
        if !is_semver_release {
            eprintln!(
                "[aether-release] non-semver tag {version:?}: emitted SHA256SUMS.txt only (skipping versioned release-manifest.json)."
            );
            return Ok(());
        }

        let published_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let manifest = ReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA_V1,
            repo: repo.to_string(),
            version: version.to_string(),
            published_at_unix,
            key_id: key_id.to_string(),
            assets,
            deltas,
        };

        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        manifest_bytes.push(b'\n');

        let sig_env = sign_release_manifest_bytes(&manifest_bytes, &sk, key_id)
            .context("failed to sign release-manifest.json")?;
        let mut sig_bytes = serde_json::to_vec_pretty(&sig_env)?;
        sig_bytes.push(b'\n');

        // Self-verify against the signing key's own public key.
        let own_key = [ReleaseVerifyKey {
            id: Box::leak(key_id.to_string().into_boxed_str()),
            pubkey: sk.verifying_key().to_bytes(),
        }];
        verify_release_manifest_bytes(&manifest_bytes, &sig_bytes, &own_key, repo, Some(version))
            .context("self-verification of freshly signed release-manifest.json failed")?;

        // If `key_id` is pinned in official client keys and repo is official, verify exact key match!
        if repo == OFFICIAL_RELEASE_REPO
            && OFFICIAL_RELEASE_VERIFY_KEYS.iter().any(|k| k.id == key_id)
        {
            verify_official_release_manifest(&manifest_bytes, &sig_bytes, Some(version)).context(
                "Ed25519 signing key in CI secret does NOT match the pinned public key compiled into AetherDesk clients!",
            )?;
        }

        fs::write(release_dir.join(RELEASE_MANIFEST_FILENAME), &manifest_bytes)?;
        fs::write(release_dir.join(RELEASE_MANIFEST_SIG_FILENAME), &sig_bytes)?;

        println!(
            "[aether-release] Signed & verified {} + {} (version={}, key_id={}, assets={}, deltas={})",
            RELEASE_MANIFEST_FILENAME,
            RELEASE_MANIFEST_SIG_FILENAME,
            manifest.version,
            key_id,
            manifest.assets.len(),
            manifest.deltas.len()
        );
    }

    Ok(())
}

fn cmd_verify_manifest(
    manifest_path: &Path,
    sig_path: &Path,
    version: Option<&str>,
    pubkey_hex: Option<&str>,
    key_id: &str,
    repo: &str,
) -> Result<()> {
    let manifest_bytes = fs::read(manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    let sig_bytes =
        fs::read(sig_path).with_context(|| format!("failed to read {}", sig_path.display()))?;

    let verified = if let Some(pk_hex) = pubkey_hex {
        let raw = hex::decode(pk_hex.trim()).context("invalid --pubkey-hex")?;
        let pubkey: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("--pubkey-hex must decode to exactly 32 bytes"))?;
        let keys = [ReleaseVerifyKey {
            id: Box::leak(key_id.to_string().into_boxed_str()),
            pubkey,
        }];
        verify_release_manifest_bytes(&manifest_bytes, &sig_bytes, &keys, repo, version)?
    } else {
        verify_official_release_manifest(&manifest_bytes, &sig_bytes, version)?
    };

    println!(
        "Ed25519 verification OK: repo={} version={} key_id={} assets={} deltas={}",
        verified.repo,
        verified.version,
        verified.key_id,
        verified.assets.len(),
        verified.deltas.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen { key_id } => {
            cmd_keygen(&key_id);
            Ok(())
        }
        Commands::Diff {
            old,
            new,
            out,
            quality,
        } => cmd_diff(&old, &new, &out, quality),
        Commands::Apply { old, patch, out } => cmd_apply(&old, &patch, &out),
        Commands::PackageRelease {
            release_dir,
            version,
            repo,
            key_id,
            prev_version,
            prev_dir,
            delta_assets,
            quality,
            max_delta_ratio_pct,
            signing_key_env,
            require_signing,
        } => cmd_package_release(
            &release_dir,
            &version,
            &repo,
            &key_id,
            prev_version.as_deref(),
            prev_dir.as_deref(),
            &delta_assets,
            quality,
            max_delta_ratio_pct,
            &signing_key_env,
            require_signing,
        ),
        Commands::VerifyManifest {
            manifest,
            sig,
            version,
            pubkey_hex,
            key_id,
            repo,
        } => cmd_verify_manifest(
            &manifest,
            &sig,
            version.as_deref(),
            pubkey_hex.as_deref(),
            &key_id,
            &repo,
        ),
    }
}
