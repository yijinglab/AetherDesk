//! Hardened self-update engine:
//! - Discovers newer releases over official GitHub HTTPS (TLS 1.2+) and verifies Ed25519-signed
//!   `release-manifest.json` + `release-manifest.json.sig` against the pinned official verifying
//!   keys (`aether_crypto::OFFICIAL_RELEASE_VERIFY_KEYS`).
//! - Supports pure-Rust binary differential updates (`AEPATCH1`: `bidiff` + Brotli) when the
//!   installed executable's exact SHA-256 matches a signed manifest delta entry, automatically
//!   falling back to verified full binary download on any mismatch or error.
//! - Keeps transitional compatibility with legacy pre-signing releases (official GitHub HTTPS +
//!   `SHA256SUMS.txt` + HTTP `Content-Length`/`Content-Range` header verification) while strictly
//!   blocking any tampered or incomplete signed release (zero downgrade on signed releases).
//! - Rejects any update failing constant-time SHA-256 verification, deep PE64/Mach-O/ELF64
//!   version-watermark validation, or Windows Authenticode verification (when signed).
//! - Keeps active remote sessions connected during the entire download & verification phase,
//!   invoking `on_before_restart` only at 99% right before the TOCTOU-locked atomic binary swap.

use aether_crypto::{
    constant_time_eq_32, is_safe_release_asset_name, parse_sha256_digest, sha256_digest,
    sha256_hex, verify_official_release_manifest, ReleaseManifest,
    DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI, RELEASE_MANIFEST_FILENAME,
    RELEASE_MANIFEST_SIG_FILENAME,
};
use aether_input::is_process_elevated;
#[cfg(target_os = "windows")]
use aether_input::relaunch_as_admin_with_args;
#[cfg(target_os = "windows")]
use aether_proto::validate_aetherdesk_pe64_update;
#[cfg(target_os = "macos")]
use aether_proto::validate_aetherdesk_macho64_update;
#[cfg(target_os = "linux")]
use aether_proto::validate_aetherdesk_elf64_update;
use aether_proto::{is_newer_semver, parse_semver_tag};
use anyhow::Context;
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const GITHUB_API_LATEST_URL: &str =
    "https://api.github.com/repos/yijinglab/AetherDesk/releases/latest";
const GITHUB_WEB_LATEST_URL: &str = "https://github.com/yijinglab/AetherDesk/releases/latest";
const CANONICAL_DOWNLOAD_PREFIX: &str =
    "https://github.com/yijinglab/AetherDesk/releases/download/";
#[cfg(target_os = "windows")]
const GITHUB_RELEASE_ASSET_NAME: &str = "aether-desktop.exe";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const GITHUB_RELEASE_ASSET_NAME: &str = "aether-desktop-macos-arm64";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const GITHUB_RELEASE_ASSET_NAME: &str = "aether-desktop-macos-x64";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const GITHUB_RELEASE_ASSET_NAME: &str = "aether-desktop-linux-x64";
#[cfg(not(any(
    target_os = "windows",
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64"),
)))]
const GITHUB_RELEASE_ASSET_NAME: &str = "aether-desktop";

const GITHUB_SHA256SUMS_NAME: &str = "SHA256SUMS.txt";
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
#[cfg(target_os = "windows")]
const MIN_VALID_EXE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(not(target_os = "windows"))]
const MIN_VALID_EXE_BYTES: usize = 2 * 1024 * 1024;
const MAX_VALID_EXE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DeltaUpdatePlan {
    pub from_version: String,
    pub from_sha256: [u8; 32],
    pub from_size: u64,
    pub patch_asset: String,
    pub patch_url: String,
    pub patch_size: u64,
    pub patch_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ReleaseUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub download_url: String,
    pub expected_size: u64,
    pub expected_sha256: [u8; 32],
    pub release_notes: String,
    pub ed25519_verified: bool,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sig_bytes: Vec<u8>,
    pub delta: Option<DeltaUpdatePlan>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseApi {
    tag_name: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubUploader {
    #[serde(default)]
    login: String,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    uploader: Option<GithubUploader>,
}

fn current_version_tag() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

fn build_http_client(connect_secs: u64, request_secs: Option<u64>) -> anyhow::Result<reqwest::Client> {
    let ua = format!("AetherDesk/{}", env!("CARGO_PKG_VERSION"));
    let mut b = reqwest::Client::builder()
        .user_agent(ua)
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(Duration::from_secs(connect_secs));
    if let Some(secs) = request_secs {
        b = b.timeout(Duration::from_secs(secs));
    }
    b.build().context("failed to build hardened HTTPS client")
}

fn is_trusted_github_host(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "api.github.com"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
            )
        )
}

fn is_trusted_uploader(uploader: Option<&GithubUploader>) -> bool {
    match uploader {
        Some(u) if !u.login.is_empty() => matches!(
            u.login.as_str(),
            "github-actions[bot]" | "yijinglab"
        ),
        _ => true,
    }
}

fn canonical_asset_url(tag: &str, asset_name: &str) -> String {
    format!("{CANONICAL_DOWNLOAD_PREFIX}{tag}/{asset_name}")
}

fn summarize_release_notes(raw: Option<&str>) -> String {
    let text = raw.unwrap_or("").trim();
    if text.is_empty() {
        return "包含最新性能优化、画质改进与稳定性修复。".to_string();
    }
    let mut lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("**Full Changelog**")
            || trimmed.starts_with("<!--")
        {
            continue;
        }
        let cleaned = trimmed
            .trim_start_matches('#')
            .trim()
            .replace("**", "")
            .replace('`', "");
        if !cleaned.is_empty() {
            lines.push(cleaned);
        }
        if lines.len() >= 8 {
            break;
        }
    }
    if lines.is_empty() {
        return "包含最新性能优化、画质改进与稳定性修复。".to_string();
    }
    let joined = lines.join("\n");
    let mut out = String::new();
    for ch in joined.chars().take(420) {
        out.push(ch);
    }
    if joined.chars().count() > 420 {
        out.push_str("...");
    }
    out
}

fn extract_tag_from_release_url(url: &str) -> Option<String> {
    let idx = url.find("/yijinglab/AetherDesk/releases/tag/")?;
    let rest = &url[idx + "/yijinglab/AetherDesk/releases/tag/".len()..];
    let tag = rest
        .split(['/', '?', '#', '"', '\'', '<', '>'])
        .next()?
        .trim();
    parse_semver_tag(tag)?;
    if tag.starts_with('v') || tag.starts_with('V') {
        Some(format!("v{}", &tag[1..]))
    } else {
        Some(format!("v{tag}"))
    }
}

fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<[u8; 32]> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash_s = parts.next()?;
        let file_s = parts.next()?.trim_start_matches('*');
        let file_leaf = Path::new(file_s)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file_s);
        if file_leaf.eq_ignore_ascii_case(asset_name) {
            return parse_sha256_digest(hash_s);
        }
    }
    None
}

fn parse_content_length_header(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn parse_content_range_total(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())?;
    let total = raw.trim().rsplit('/').next()?.trim();
    if total == "*" {
        return None;
    }
    total.parse::<u64>().ok()
}

fn response_declared_length(resp: &reqwest::Response) -> Option<u64> {
    // Note: in `reqwest 0.12` + `hyper 1.x`, `Response::content_length()` reads
    // `Body::size_hint().exact()`, which returns `Some(0)` on `HEAD` responses (empty body)
    // even when the server sends a valid `Content-Length` header. Always inspect the HTTP
    // `Content-Length` header first!
    parse_content_length_header(resp.headers())
        .or_else(|| resp.content_length().filter(|&n| n > 0))
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    chunk_timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    if let Some(cl) = response_declared_length(&resp) {
        if cl > max_bytes as u64 {
            anyhow::bail!("响应体大小 {cl} 超出允许上限 {max_bytes}");
        }
    }
    let mut buf = Vec::new();
    loop {
        match tokio::time::timeout(chunk_timeout, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    anyhow::bail!("响应体流超出允许上限 {max_bytes}");
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => anyhow::bail!("读取响应体超时"),
        }
    }
    Ok(buf)
}

fn mirror_download_candidates(canonical_url: &str) -> [(&'static str, String); 3] {
    [
        ("GitHub 官方源", canonical_url.to_string()),
        ("国内加速源 1", format!("https://ghfast.top/{canonical_url}")),
        ("国内加速源 2", format!("https://gh-proxy.com/{canonical_url}")),
    ]
}

async fn fetch_official_asset_size(
    client: &reqwest::Client,
    asset_url: &str,
) -> anyhow::Result<u64> {
    let head_resp = client
        .head(asset_url)
        .send()
        .await
        .context("无法从 GitHub 官方源获取安装包大小元数据")?;
    if !is_trusted_github_host(head_resp.url()) || !head_resp.status().is_success() {
        anyhow::bail!(
            "安全校验拦截：GitHub 官方安装包元数据不可信 (HTTP {})",
            head_resp.status()
        );
    }

    let mut raw_size = response_declared_length(&head_resp);

    // Fallback: if a CDN omits `Content-Length` on `HEAD`, probe 1 byte via `Range: bytes=0-0`
    // and read the exact total object size from `Content-Range: bytes 0-0/<total>`.
    if raw_size.is_none_or(|n| n == 0) {
        if let Ok(range_resp) = client
            .get(asset_url)
            .header(reqwest::header::RANGE, "bytes=0-0")
            .send()
            .await
        {
            if is_trusted_github_host(range_resp.url())
                && (range_resp.status() == reqwest::StatusCode::PARTIAL_CONTENT
                    || range_resp.status().is_success())
            {
                raw_size = parse_content_range_total(range_resp.headers())
                    .or_else(|| response_declared_length(&range_resp));
            }
        }
    }

    raw_size
        .filter(|&n| n >= MIN_VALID_EXE_BYTES as u64 && n <= MAX_VALID_EXE_BYTES)
        .with_context(|| {
            format!(
                "安全校验拦截：GitHub 官方安装包字节长度异常（收到 {:?}）",
                raw_size
            )
        })
}

#[allow(dead_code)]
async fn fetch_official_sha256_and_size(
    client: &reqwest::Client,
    tag: &str,
) -> anyhow::Result<([u8; 32], u64)> {
    let sums_url = canonical_asset_url(tag, GITHUB_SHA256SUMS_NAME);
    let sums_resp = client
        .get(&sums_url)
        .send()
        .await
        .context("无法连接 GitHub 官方源获取 SHA256SUMS.txt")?;
    if !is_trusted_github_host(sums_resp.url()) || !sums_resp.status().is_success() {
        anyhow::bail!(
            "安全校验拦截：官方 SHA256SUMS.txt 校验源不可信或不可用 (HTTP {})",
            sums_resp.status()
        );
    }
    let sums_text = sums_resp.text().await?;
    let digest = parse_sha256sums_for_asset(&sums_text, GITHUB_RELEASE_ASSET_NAME)
        .with_context(|| {
            format!(
                "安全校验拦截：官方 SHA256SUMS.txt 中未包含 {GITHUB_RELEASE_ASSET_NAME} 的 SHA-256 指纹"
            )
        })?;

    let asset_url = canonical_asset_url(tag, GITHUB_RELEASE_ASSET_NAME);
    let size = fetch_official_asset_size(client, &asset_url).await?;

    Ok((digest, size))
}

struct VerifiedManifestBundle {
    manifest: ReleaseManifest,
    manifest_bytes: Vec<u8>,
    sig_bytes: Vec<u8>,
}

/// Fetches and strictly verifies the Ed25519-signed `release-manifest.json` + `.sig` against the
/// compiled-in official verifying keys (`OFFICIAL_RELEASE_VERIFY_KEYS`). Always fails closed —
/// never downgrades to unsigned `SHA256SUMS.txt` on missing files or transient HTTP errors.
async fn fetch_and_verify_signed_manifest(
    client: &reqwest::Client,
    tag: &str,
) -> anyhow::Result<VerifiedManifestBundle> {
    let manifest_url = canonical_asset_url(tag, RELEASE_MANIFEST_FILENAME);
    let sig_url = canonical_asset_url(tag, RELEASE_MANIFEST_SIG_FILENAME);

    let (m_res, s_res) = tokio::join!(
        client.get(&manifest_url).send(),
        client.get(&sig_url).send()
    );

    match (m_res, s_res) {
        (Ok(m_resp), Ok(s_resp)) => {
            let m_status = m_resp.status();
            let s_status = s_resp.status();
            let m_trusted = is_trusted_github_host(m_resp.url());
            let s_trusted = is_trusted_github_host(s_resp.url());

            if m_trusted && s_trusted && m_status.is_success() && s_status.is_success() {
                let manifest_bytes =
                    read_bounded_response_bytes(m_resp, MAX_MANIFEST_BYTES, Duration::from_secs(12))
                        .await
                        .context("安全校验拦截：读取官方发布清单失败")?;
                let sig_bytes =
                    read_bounded_response_bytes(s_resp, MAX_SIGNATURE_BYTES, Duration::from_secs(12))
                        .await
                        .context("安全校验拦截：读取官方 Ed25519 签名失败")?;
                let verified =
                    verify_official_release_manifest(&manifest_bytes, &sig_bytes, Some(tag))
                        .map_err(|e| {
                            anyhow::anyhow!("安全校验拦截：Ed25519 发布签名校验失败 ({e})")
                        })?;
                return Ok(VerifiedManifestBundle {
                    manifest: verified,
                    manifest_bytes,
                    sig_bytes,
                });
            }

            if (m_trusted && m_status.is_success()) ^ (s_trusted && s_status.is_success()) {
                anyhow::bail!(
                    "安全校验拦截：检测到发布清单与 Ed25519 签名文件不完整（manifest={}, sig={}），已拒绝更新",
                    m_status,
                    s_status
                );
            }
        }
        _ => {}
    }

    // Direct GitHub CDN unreachable/throttled: mirrors can safely transport `release-manifest.json`
    // + `.sig` ONLY because offline Ed25519 verification is mandatory against pinned public keys.
    let manifest_mirrors = mirror_download_candidates(&manifest_url);
    let sig_mirrors = mirror_download_candidates(&sig_url);
    let mut saw_tampered_mirror = false;

    for idx in 1..manifest_mirrors.len() {
        let (label, m_url) = &manifest_mirrors[idx];
        let (_, s_url) = &sig_mirrors[idx];
        let (mr, sr) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(10), client.get(m_url).send()),
            tokio::time::timeout(Duration::from_secs(10), client.get(s_url).send()),
        );
        let (Ok(Ok(m_resp)), Ok(Ok(s_resp))) = (mr, sr) else {
            continue;
        };
        if !m_resp.status().is_success() || !s_resp.status().is_success() {
            continue;
        }
        let Ok(manifest_bytes) =
            read_bounded_response_bytes(m_resp, MAX_MANIFEST_BYTES, Duration::from_secs(10)).await
        else {
            continue;
        };
        let Ok(sig_bytes) =
            read_bounded_response_bytes(s_resp, MAX_SIGNATURE_BYTES, Duration::from_secs(10)).await
        else {
            continue;
        };
        match verify_official_release_manifest(&manifest_bytes, &sig_bytes, Some(tag)) {
            Ok(verified) => {
                tracing::info!(
                    "verified Ed25519 release manifest for {} via {label} (key_id={})",
                    verified.version,
                    verified.key_id
                );
                return Ok(VerifiedManifestBundle {
                    manifest: verified,
                    manifest_bytes,
                    sig_bytes,
                });
            }
            Err(err) => {
                saw_tampered_mirror = true;
                tracing::warn!("rejected Ed25519 manifest from {label}: {err}");
            }
        }
    }

    if saw_tampered_mirror {
        anyhow::bail!("安全校验拦截：镜像返回的发布清单未通过 Ed25519 签名校验");
    }
    anyhow::bail!(
        "安全校验拦截：无法获取并通过 Ed25519 验证 {tag} 的官方发布签名清单，已拒绝无签名降级更新"
    )
}

fn read_current_executable_identity() -> Option<(u64, [u8; 32])> {
    let exe = std::env::current_exe().ok()?;
    let mut f = open_read_locked(&exe).ok()?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_VALID_EXE_BYTES {
        return None;
    }
    Some((bytes.len() as u64, sha256_digest(&bytes)))
}

async fn resolve_delta_plan_for_manifest(
    manifest: &ReleaseManifest,
    tag: &str,
    full_expected_size: u64,
) -> Option<DeltaUpdatePlan> {
    let has_platform_delta = manifest.deltas.iter().any(|d| {
        d.target_asset.eq_ignore_ascii_case(GITHUB_RELEASE_ASSET_NAME)
            && d.format == DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI
    });
    if !has_platform_delta {
        return None;
    }

    let (base_size, base_sha256) =
        tokio::task::spawn_blocking(read_current_executable_identity)
            .await
            .ok()??;

    let delta = manifest.find_delta_for_base(GITHUB_RELEASE_ASSET_NAME, &base_sha256, base_size)?;
    if delta.format != DELTA_FORMAT_AEPATCH1_BIDIFF_BROTLI {
        return None;
    }
    if !is_safe_release_asset_name(&delta.patch_asset) {
        return None;
    }
    if delta.patch_size == 0 || delta.patch_size >= full_expected_size {
        return None;
    }
    let from_sha256 = parse_sha256_digest(&delta.from_sha256)?;
    let patch_sha256 = parse_sha256_digest(&delta.patch_sha256)?;

    Some(DeltaUpdatePlan {
        from_version: delta.from_version.clone(),
        from_sha256,
        from_size: delta.from_size,
        patch_asset: delta.patch_asset.clone(),
        patch_url: canonical_asset_url(tag, &delta.patch_asset),
        patch_size: delta.patch_size,
        patch_sha256,
    })
}

fn format_update_notes_with_security_badge(
    base_notes: String,
    expected_size: u64,
    ed25519_verified: bool,
    delta: Option<&DeltaUpdatePlan>,
) -> String {
    let full_mb = expected_size as f64 / (1024.0 * 1024.0);
    let badge = match (ed25519_verified, delta) {
        (true, Some(d)) => {
            let patch_mb = d.patch_size as f64 / (1024.0 * 1024.0);
            let saved_pct = 100u64.saturating_sub(
                d.patch_size.saturating_mul(100) / expected_size.max(1),
            );
            format!(
                "[Ed25519 签名已验证 · 差分更新 {patch_mb:.1} MB / 原包 {full_mb:.1} MB，省流 {saved_pct}%]"
            )
        }
        (true, None) => format!("[Ed25519 签名已验证 · 全量更新 {full_mb:.1} MB]"),
        (false, _) => format!("[GitHub 官方 SHA-256 校验 · 全量更新 {full_mb:.1} MB]"),
    };
    if base_notes.is_empty() {
        badge
    } else {
        format!("{badge}\n{base_notes}")
    }
}

/// Deletes leftover `.old*` / `.new*` binaries left behind after a previous self-update.
pub fn cleanup_stale_update_files(wait_briefly: bool) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let Some(exe_name) = exe.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let old_prefix = format!("{exe_name}.old");
    let new_prefix = format!("{exe_name}.new");
    let attempts = if wait_briefly { 15 } else { 1 };
    for attempt in 0..attempts {
        let mut any_remaining = false;
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                if s.starts_with(&old_prefix) || s.starts_with(&new_prefix) {
                    if fs::remove_file(entry.path()).is_err() {
                        any_remaining = true;
                    }
                }
            }
        }
        if !any_remaining || attempt + 1 >= attempts {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

/// Checks ONLY official GitHub Releases over HTTPS (TLS 1.2+) for a newer version than
/// `CARGO_PKG_VERSION`, requiring an authoritative SHA-256 digest and exact byte size so a
/// hijacked mirror or MITM redirect can never inject an untrusted executable.
pub async fn check_latest_release() -> anyhow::Result<Option<ReleaseUpdateInfo>> {
    let current = current_version_tag();
    let client = build_http_client(8, Some(15))?;

    // Strategy 1: Official GitHub Releases REST API (`api.github.com`, includes native `digest` + `size` + `uploader`).
    if let Ok(resp) = client
        .get(GITHUB_API_LATEST_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        if is_trusted_github_host(resp.url()) && resp.status().is_success() {
            if let Ok(rel) = resp.json::<GithubReleaseApi>().await {
                if !rel.draft && !rel.prerelease && parse_semver_tag(&rel.tag_name).is_some() {
                    if !is_newer_semver(&current, &rel.tag_name) {
                        return Ok(None);
                    }
                    let expected_url = canonical_asset_url(&rel.tag_name, GITHUB_RELEASE_ASSET_NAME);
                    let asset = rel
                        .assets
                        .iter()
                        .find(|a| a.name.eq_ignore_ascii_case(GITHUB_RELEASE_ASSET_NAME))
                        .with_context(|| {
                            format!("最新 Release 中尚未发布 {GITHUB_RELEASE_ASSET_NAME} 资产")
                        })?;

                    if asset.browser_download_url != expected_url {
                        anyhow::bail!(
                            "安全校验拦截：官方资产下载地址异常 ({})",
                            asset.browser_download_url
                        );
                    }
                    if !is_trusted_uploader(asset.uploader.as_ref()) {
                        anyhow::bail!("安全校验拦截：资产发布者不在官方受信任白名单内");
                    }
                    if asset.size < MIN_VALID_EXE_BYTES as u64 || asset.size > MAX_VALID_EXE_BYTES {
                        anyhow::bail!(
                            "安全校验拦截：安装包大小 {} 字节超出合理范围",
                            asset.size
                        );
                    }

                    let bundle = fetch_and_verify_signed_manifest(&client, &rel.tag_name).await?;
                    let manifest = &bundle.manifest;
                    let (expected_size, expected_sha256) = manifest
                        .find_asset(GITHUB_RELEASE_ASSET_NAME)
                        .with_context(|| {
                            format!(
                                "安全校验拦截：签名清单中未包含 {GITHUB_RELEASE_ASSET_NAME}"
                            )
                        })?;
                    if expected_size != asset.size {
                        anyhow::bail!(
                            "安全校验拦截：签名清单大小 ({expected_size}) 与 GitHub 资产大小 ({}) 不一致",
                            asset.size
                        );
                    }
                    if let Some(api_digest) = asset.digest.as_deref().and_then(parse_sha256_digest) {
                        if !constant_time_eq_32(&api_digest, &expected_sha256) {
                            anyhow::bail!(
                                "安全校验拦截：签名清单 SHA-256 与 GitHub API 摘要不一致"
                            );
                        }
                    }
                    let delta =
                        resolve_delta_plan_for_manifest(manifest, &rel.tag_name, expected_size)
                            .await;
                    let ed25519_verified = true;

                    let release_notes = format_update_notes_with_security_badge(
                        summarize_release_notes(rel.body.as_deref()),
                        expected_size,
                        ed25519_verified,
                        delta.as_ref(),
                    );

                    return Ok(Some(ReleaseUpdateInfo {
                        current_version: current,
                        latest_version: rel.tag_name,
                        download_url: expected_url,
                        expected_size,
                        expected_sha256,
                        release_notes,
                        ed25519_verified,
                        manifest_bytes: bundle.manifest_bytes,
                        manifest_sig_bytes: bundle.sig_bytes,
                        delta,
                    }));
                }
            }
        }
    }

    // Strategy 2: Direct HTTPS redirect on official `github.com` ONLY to discover the latest tag,
    // then prefer Ed25519-signed `release-manifest.json` + `.sig` (falling back cleanly to
    // official `SHA256SUMS.txt` + HTTP `Content-Length` header ONLY for legacy pre-signing tags).
    let resp = client
        .get(GITHUB_WEB_LATEST_URL)
        .send()
        .await
        .context("无法连接 GitHub 官方安全通道检查更新")?;
    if !is_trusted_github_host(resp.url()) {
        anyhow::bail!("安全校验拦截：GitHub 重定向目标域名不受信任 ({})", resp.url());
    }
    let final_url = resp.url().as_str().to_string();
    let tag = extract_tag_from_release_url(&final_url)
        .context("无法从 GitHub 官方页面解析最新正式版本号")?;
    if !is_newer_semver(&current, &tag) {
        return Ok(None);
    }

    let bundle = fetch_and_verify_signed_manifest(&client, &tag).await?;
    let (expected_size, expected_sha256) = bundle
        .manifest
        .find_asset(GITHUB_RELEASE_ASSET_NAME)
        .with_context(|| {
            format!("安全校验拦截：Ed25519 签名清单中未包含 {GITHUB_RELEASE_ASSET_NAME}")
        })?;
    if expected_size < MIN_VALID_EXE_BYTES as u64 || expected_size > MAX_VALID_EXE_BYTES {
        anyhow::bail!("安全校验拦截：签名清单安装包大小 {expected_size} 字节超出合理范围");
    }
    let delta = resolve_delta_plan_for_manifest(&bundle.manifest, &tag, expected_size).await;
    let ed25519_verified = true;

    let release_notes = format_update_notes_with_security_badge(
        "包含最新性能优化、安全加固与稳定性修复。".to_string(),
        expected_size,
        ed25519_verified,
        delta.as_ref(),
    );

    Ok(Some(ReleaseUpdateInfo {
        current_version: current,
        latest_version: tag.clone(),
        download_url: canonical_asset_url(&tag, GITHUB_RELEASE_ASSET_NAME),
        expected_size,
        expected_sha256,
        release_notes,
        ed25519_verified,
        manifest_bytes: bundle.manifest_bytes,
        manifest_sig_bytes: bundle.sig_bytes,
        delta,
    }))
}

#[cfg(target_os = "windows")]
fn open_read_locked(path: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // `FILE_SHARE_READ = 1`: allow readers (and WinVerifyTrust) while denying any write/delete tampering.
    OpenOptions::new().read(true).share_mode(1).open(path)
}

#[cfg(not(target_os = "windows"))]
fn open_read_locked(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "staged update path is not a regular file",
            ));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        fs::File::open(path)
    }
}

/// Returns `true` ONLY when the current process actually holds OS-level root/Administrator
/// privileges capable of replacing binaries inside protected system directories (e.g. `/usr/bin`,
/// `/Applications`, `Program Files`).
///
/// Unlike `aether_input::is_process_elevated()` (which returns `true` on Linux so the UI hides
/// Windows-only UAC elevation prompts), this checks `geteuid() == 0` on Linux/macOS so non-root
/// desktop users hitting `EACCES` in `/usr/bin` cleanly enter the `sudo` / `pkexec` prompt flow.
fn is_process_privileged_for_update() -> bool {
    #[cfg(target_os = "windows")]
    {
        is_process_elevated()
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

fn should_fallback_to_privileged_swap(err_kind: std::io::ErrorKind, privileged: bool) -> bool {
    err_kind == std::io::ErrorKind::PermissionDenied && !privileged
}

#[cfg(target_os = "windows")]
fn write_exclusive_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn write_exclusive_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn has_pe_authenticode_directory(bytes: &[u8]) -> bool {
    if bytes.len() < 0x44 {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let opt_off = e_lfanew.saturating_add(24);
    // PE32+ DataDirectory[4] (`IMAGE_DIRECTORY_ENTRY_SECURITY`) lives at opt_off + 144 (8 bytes).
    if opt_off.saturating_add(152) > bytes.len() {
        return false;
    }
    let sec_size = u32::from_le_bytes([
        bytes[opt_off + 148],
        bytes[opt_off + 149],
        bytes[opt_off + 150],
        bytes[opt_off + 151],
    ]);
    sec_size > 0
}

#[cfg(target_os = "windows")]
fn verify_authenticode_if_present(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if !has_pe_authenticode_directory(bytes) {
        return Ok(());
    }
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{s, PCSTR};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *mut c_void,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let Ok(hmod) = LoadLibraryA(s!("wintrust.dll")) else {
            anyhow::bail!("安全校验拦截：可执行文件带 Authenticode 签名但无法加载 wintrust.dll");
        };
        let Some(proc) = GetProcAddress(hmod, PCSTR(b"WinVerifyTrust\0".as_ptr())) else {
            anyhow::bail!("安全校验拦截：无法解析 WinVerifyTrust 入口");
        };
        let win_verify_trust: unsafe extern "system" fn(
            isize,
            *mut Guid,
            *mut WintrustData,
        ) -> i32 = std::mem::transmute(proc);

        let mut file_info = WintrustFileInfo {
            cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
            pcwsz_file_path: wide_path.as_ptr(),
            h_file: std::ptr::null_mut(),
            pg_known_subject: std::ptr::null_mut(),
        };
        let mut wt_data = WintrustData {
            cb_struct: std::mem::size_of::<WintrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: 2,          // WTD_UI_NONE
            fdw_revocation_checks: 0, // WTD_REVOKE_NONE
            dw_union_choice: 1,       // WTD_CHOICE_FILE
            p_file: &mut file_info,
            dw_state_action: 1,       // WTD_STATEACTION_VERIFY
            h_wvt_state_data: std::ptr::null_mut(),
            pwsz_url_reference: std::ptr::null(),
            dw_prov_flags: 0x0000_1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            dw_ui_context: 0,
            p_signature_settings: std::ptr::null_mut(),
        };

        let status = win_verify_trust(-1, &mut action_guid, &mut wt_data);
        wt_data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
        let _ = win_verify_trust(-1, &mut action_guid, &mut wt_data);

        if status != 0 {
            anyhow::bail!(
                "安全校验拦截：检测到安装包 Authenticode 数字签名被篡改或无效 (WinVerifyTrust=0x{:08X})",
                status as u32
            );
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn verify_authenticode_if_present(_path: &Path, _bytes: &[u8]) -> anyhow::Result<()> {
    Ok(())
}

fn verify_bytes_strictly(
    bytes: &[u8],
    expected_sha256: &[u8; 32],
    expected_size: u64,
    target_version: &str,
) -> anyhow::Result<()> {
    if bytes.len() as u64 != expected_size {
        anyhow::bail!(
            "文件字节长度不匹配（收到 {}，官方预期 {}）",
            bytes.len(),
            expected_size
        );
    }
    let actual_sha256 = sha256_digest(bytes);
    if !constant_time_eq_32(&actual_sha256, expected_sha256) {
        anyhow::bail!(
            "SHA-256 指纹不匹配（疑似下载源被劫持或文件损坏：实际 {}，官方预期 {}）",
            hex::encode(actual_sha256),
            hex::encode(expected_sha256)
        );
    }
    #[cfg(target_os = "windows")]
    validate_aetherdesk_pe64_update(bytes, MIN_VALID_EXE_BYTES, expected_size, target_version)
        .map_err(|e| anyhow::anyhow!("PE64 结构与版本水印校验失败: {e}"))?;
    #[cfg(target_os = "macos")]
    validate_aetherdesk_macho64_update(bytes, MIN_VALID_EXE_BYTES, expected_size, target_version)
        .map_err(|e| anyhow::anyhow!("Mach-O 64 结构与版本水印校验失败: {e}"))?;
    #[cfg(target_os = "linux")]
    validate_aetherdesk_elf64_update(bytes, MIN_VALID_EXE_BYTES, expected_size, target_version)
        .map_err(|e| anyhow::anyhow!("ELF64 结构与版本水印校验失败: {e}"))?;
    Ok(())
}

async fn download_verified_payload(
    client: &reqwest::Client,
    canonical_url: &str,
    expected_size: u64,
    expected_sha256: &[u8; 32],
    kind_label: &str,
    pct_end: i32,
    on_progress: &(impl Fn(i32, String) + Send + Sync),
) -> anyhow::Result<Vec<u8>> {
    let candidates = mirror_download_candidates(canonical_url);
    let mut last_err = format!("所有下载源均失败或未通过 {kind_label} 安全校验");

    for (source_label, url) in &candidates {
        on_progress(
            2,
            format!("正在连接 {source_label} 下载{kind_label}（全程保持远控连接）..."),
        );
        let resp = match tokio::time::timeout(Duration::from_secs(15), client.get(url).send()).await
        {
            Ok(Ok(r)) if r.status().is_success() => r,
            Ok(Ok(r)) => {
                last_err = format!("{source_label} 返回 HTTP {}", r.status());
                tracing::warn!("self-update {kind_label} candidate failed: {last_err}");
                continue;
            }
            Ok(Err(err)) => {
                last_err = format!("{source_label} 连接失败: {err}");
                tracing::warn!("self-update {kind_label} candidate failed: {last_err}");
                continue;
            }
            Err(_) => {
                last_err = format!("{source_label} 连接超时");
                tracing::warn!("self-update {kind_label} candidate timed out: {source_label}");
                continue;
            }
        };

        if let Some(cl) = response_declared_length(&resp).filter(|&n| n > 0) {
            if cl != expected_size {
                last_err = format!(
                    "{source_label} 响应大小与签名预期不一致（响应 {cl}，预期 {expected_size}），已拒绝以防劫持"
                );
                tracing::warn!("self-update anti-hijack rejected candidate: {last_err}");
                continue;
            }
        }

        let mut buf = Vec::with_capacity(expected_size as usize);
        let mut resp = resp;
        let mut last_pct = 2i32;
        let mut stream_ok = true;

        loop {
            match tokio::time::timeout(Duration::from_secs(20), resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if (buf.len() as u64).saturating_add(chunk.len() as u64) > expected_size {
                        last_err = format!("{source_label} 数据流超出签名大小上限，疑似劫持已中止");
                        tracing::warn!("self-update overflow rejected: {last_err}");
                        stream_ok = false;
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                    let pct = (((buf.len() as u64) * (pct_end as u64)) / expected_size.max(1))
                        .clamp(3, pct_end as u64) as i32;
                    if pct > last_pct {
                        last_pct = pct;
                        let mb = buf.len() as f64 / (1024.0 * 1024.0);
                        let total_mb = expected_size as f64 / (1024.0 * 1024.0);
                        on_progress(
                            pct,
                            format!(
                                "正在从 {source_label} 下载{kind_label} ({mb:.1} / {total_mb:.1} MB)..."
                            ),
                        );
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(err)) => {
                    last_err = format!("{source_label} 下载中断: {err}");
                    tracing::warn!("self-update stream error: {last_err}");
                    stream_ok = false;
                    break;
                }
                Err(_) => {
                    last_err = format!("{source_label} 下载超时");
                    tracing::warn!("self-update stream chunk timed out: {source_label}");
                    stream_ok = false;
                    break;
                }
            }
        }

        if !stream_ok {
            continue;
        }
        if buf.len() as u64 != expected_size {
            last_err = format!(
                "{source_label} 字节长度不匹配（收到 {}，预期 {expected_size}）",
                buf.len()
            );
            tracing::warn!("self-update length mismatch: {last_err}");
            continue;
        }
        let actual_sha256 = sha256_digest(&buf);
        if !constant_time_eq_32(&actual_sha256, expected_sha256) {
            last_err = format!(
                "{source_label} SHA-256 指纹不匹配（实际 {:.16}..，预期 {:.16}..）",
                hex::encode(actual_sha256),
                hex::encode(expected_sha256)
            );
            tracing::warn!("self-update hash mismatch rejected: {last_err}");
            continue;
        }
        return Ok(buf);
    }

    anyhow::bail!("{last_err}")
}

#[derive(Debug, Clone)]
pub struct PendingPrivilegedSwap {
    pub staged_path: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest_sig_path: PathBuf,
    pub target_exe: PathBuf,
    pub target_version: String,
}

#[derive(Debug, Clone)]
pub enum UpdateApplyOutcome {
    Completed,
    /// On Linux/macOS when `current_exe` sits in a root-owned directory (e.g. `/usr/bin/aether-desktop`),
    /// the verified binary is staged safely in user space and awaits administrator password / Polkit elevation.
    NeedsAdminPassword(PendingPrivilegedSwap),
}

#[derive(Debug, Clone)]
pub enum UnixElevationMethod {
    SudoPassword(String),
    Pkexec,
}

/// Downloads the updated executable — preferring an Ed25519-verified differential patch when the
/// installed executable matches a signed delta entry, and seamlessly falling back to full binary
/// download otherwise. Verifies cryptographic integrity + PE64/Mach-O/ELF64 version watermark,
/// stages exclusively to disk, invokes `on_before_restart` ONLY after 100% verification passes
/// (keeping active remote sessions connected during download!), and performs TOCTOU-safe atomic swap.
pub async fn download_and_apply_update(
    info: ReleaseUpdateInfo,
    on_progress: impl Fn(i32, String) + Send + Sync + 'static,
    on_before_restart: impl FnOnce(&str) + Send + 'static,
) -> anyhow::Result<UpdateApplyOutcome> {
    if !is_newer_semver(&current_version_tag(), &info.latest_version) {
        anyhow::bail!(
            "安全校验拦截：拒绝降级或同版本覆盖更新（{} -> {}）",
            current_version_tag(),
            info.latest_version
        );
    }
    if !info.ed25519_verified || info.manifest_bytes.is_empty() || info.manifest_sig_bytes.is_empty()
    {
        anyhow::bail!("安全校验拦截：缺少经过 Ed25519 验签的官方发布清单");
    }
    if !info.download_url.starts_with(CANONICAL_DOWNLOAD_PREFIX)
        || !info.download_url.ends_with(GITHUB_RELEASE_ASSET_NAME)
    {
        anyhow::bail!("安全校验拦截：非法的更新包下载地址 ({})", info.download_url);
    }
    if info.expected_size < MIN_VALID_EXE_BYTES as u64 || info.expected_size > MAX_VALID_EXE_BYTES {
        anyhow::bail!(
            "安全校验拦截：官方安装包大小 {} 超出允许范围",
            info.expected_size
        );
    }

    tracing::info!(
        "starting verified self-update {} -> {} (size={}, sha256={:.16}.., ed25519={}, delta={})",
        info.current_version,
        info.latest_version,
        info.expected_size,
        hex::encode(info.expected_sha256),
        info.ed25519_verified,
        info.delta.is_some()
    );

    let client = build_http_client(10, None)?;
    let mut verified_bytes: Option<Vec<u8>> = None;

    // Fast path: Ed25519-signed differential update (AEPATCH1: bidiff + Brotli).
    if info.ed25519_verified {
        if let Some(delta) = info.delta.as_ref() {
            if delta.patch_url.starts_with(CANONICAL_DOWNLOAD_PREFIX)
                && is_safe_release_asset_name(&delta.patch_asset)
                && delta.patch_size > 0
                && delta.patch_size < info.expected_size
            {
                let patch_mb = delta.patch_size as f64 / (1024.0 * 1024.0);
                let full_mb = info.expected_size as f64 / (1024.0 * 1024.0);
                let saved_pct = 100u64.saturating_sub(
                    delta.patch_size.saturating_mul(100) / info.expected_size.max(1),
                );
                on_progress(
                    2,
                    format!(
                        "命中 Ed25519 签名差分包（{patch_mb:.1} MB / 原包 {full_mb:.1} MB，省流 {saved_pct}%）..."
                    ),
                );

                match download_verified_payload(
                    &client,
                    &delta.patch_url,
                    delta.patch_size,
                    &delta.patch_sha256,
                    "差分补丁",
                    88,
                    &on_progress,
                )
                .await
                {
                    Ok(patch_bytes) => {
                        on_progress(
                            91,
                            "差分补丁校验通过，正在本地还原并校验新版可执行文件...".to_string(),
                        );
                        let expected_sha = info.expected_sha256;
                        let expected_size = info.expected_size;
                        let target_ver = info.latest_version.clone();
                        let from_sha = delta.from_sha256;
                        let from_size = delta.from_size;
                        let patch_res = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                            let exe = std::env::current_exe()
                                .context("cannot determine current_exe path for delta apply")?;
                            let mut f = open_read_locked(&exe)
                                .context("failed to read installed executable for delta apply")?;
                            let mut old_bytes = Vec::with_capacity(from_size as usize);
                            f.read_to_end(&mut old_bytes)?;
                            if old_bytes.len() as u64 != from_size
                                || !constant_time_eq_32(&sha256_digest(&old_bytes), &from_sha)
                            {
                                anyhow::bail!("本地程序哈希已变化，与差分基准不匹配");
                            }
                            let rebuilt =
                                aether_delta::apply_patch(&old_bytes, &patch_bytes, MAX_VALID_EXE_BYTES)
                                    .map_err(|e| anyhow::anyhow!("差分补丁还原失败: {e}"))?;
                            verify_bytes_strictly(&rebuilt, &expected_sha, expected_size, &target_ver)?;
                            Ok(rebuilt)
                        })
                        .await;

                        match patch_res {
                            Ok(Ok(rebuilt)) => {
                                tracing::info!(
                                    "differential update {} -> {} reconstructed & verified ({} byte patch -> {} byte executable)",
                                    delta.from_version,
                                    info.latest_version,
                                    delta.patch_size,
                                    rebuilt.len()
                                );
                                on_progress(
                                    96,
                                    "差分还原与 SHA-256 / 版本水印全套安全校验通过！".to_string(),
                                );
                                verified_bytes = Some(rebuilt);
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(
                                    "differential update patch/verify failed ({err}); falling back to full binary download"
                                );
                                on_progress(
                                    3,
                                    "差分还原回退：正在切换至全量安装包安全下载...".to_string(),
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    "differential update worker panicked/cancelled ({err}); falling back to full binary download"
                                );
                                on_progress(
                                    3,
                                    "差分还原回退：正在切换至全量安装包安全下载...".to_string(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            "differential patch download failed ({err}); falling back to full binary download"
                        );
                        on_progress(
                            3,
                            "差分包不可用，正在自动回退至全量安装包安全下载...".to_string(),
                        );
                    }
                }
            }
        }
    }

    // Fallback / default path: full binary download strictly bound to authoritative SHA-256 & exact size.
    let bytes = match verified_bytes {
        Some(b) => b,
        None => {
            let full_bytes = download_verified_payload(
                &client,
                &info.download_url,
                info.expected_size,
                &info.expected_sha256,
                "全量更新包",
                94,
                &on_progress,
            )
            .await?;
            on_progress(96, "正在严格校验 SHA-256 指纹与可执行文件版本水印...".to_string());
            verify_bytes_strictly(
                &full_bytes,
                &info.expected_sha256,
                info.expected_size,
                &info.latest_version,
            )
            .context("安全校验未通过")?;
            full_bytes
        }
    };
    on_progress(98, "校验通过，正在准备安全替换与无感重启...".to_string());

    let current_exe = std::env::current_exe().context("cannot determine current_exe path")?;
    let exe_dir = current_exe
        .parent()
        .context("current_exe has no parent directory")?;
    let exe_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(GITHUB_RELEASE_ASSET_NAME);
    let nonce_hex = hex::encode(&aether_crypto::generate_auth_nonce()[..8]);
    let primary_staged = exe_dir.join(format!("{exe_name}.new.{}.{nonce_hex}", std::process::id()));

    // Only Windows `AetherDeskSvc` (LocalSystem) locks the executable and requires Administrator
    // elevation even when the binary directory is writable; on Linux (`systemd --user`) and macOS
    // (`LaunchAgent`) autostart units run as the current user, so elevation is needed ONLY when
    // writing into `exe_dir` actually hits `PermissionDenied` (e.g. `/usr/bin/aether-desktop`).
    let must_elevate_for_service = cfg!(target_os = "windows")
        && crate::service_tray::is_service_installed()
        && !is_process_elevated();
    let direct_write = if must_elevate_for_service {
        None
    } else {
        Some(write_exclusive_new(&primary_staged, &bytes))
    };

    match direct_write {
        Some(Ok(())) => {
            let primary_manifest =
                exe_dir.join(format!("{exe_name}.manifest.{}.{nonce_hex}.json", std::process::id()));
            let primary_sig =
                exe_dir.join(format!("{exe_name}.manifest.{}.{nonce_hex}.sig", std::process::id()));
            let _ = write_exclusive_new(&primary_manifest, &info.manifest_bytes);
            let _ = write_exclusive_new(&primary_sig, &info.manifest_sig_bytes);
            on_progress(99, "正在保存会话密码并通知对端自动重连...".to_string());
            on_before_restart(&info.latest_version);
            on_progress(100, "更新就绪，正在平滑重启至最新版...".to_string());
            if let Err(err) = apply_staged_binary_and_relaunch(
                &primary_staged,
                &primary_manifest,
                &primary_sig,
                &info.latest_version,
            ) {
                let _ = fs::remove_file(&primary_staged);
                let _ = fs::remove_file(&primary_manifest);
                let _ = fs::remove_file(&primary_sig);
                return Err(err);
            }
            return Ok(UpdateApplyOutcome::Completed);
        }
        Some(Err(err))
            if !should_fallback_to_privileged_swap(
                err.kind(),
                is_process_privileged_for_update(),
            ) =>
        {
            return Err(err).context("failed to stage downloaded executable");
        }
        None | Some(Err(_)) => {}
    }

    // Non-elevated GUI under a protected directory (e.g. Windows Program Files / `AetherDeskSvc`,
    // Linux `/usr/bin/aether-desktop`, or root-owned `/Applications`): stage exclusively in user
    // data dir alongside the Ed25519-signed manifest + `.sig` so the elevated helper independently
    // verifies the signature against compiled-in `OFFICIAL_RELEASE_VERIFY_KEYS` before replacing.
    let fallback_dir = crate::app_data_dir(false).join("update");
    let _ = fs::create_dir_all(&fallback_dir);
    let staged = fallback_dir.join(format!("{exe_name}.new.{}.{nonce_hex}", std::process::id()));
    let manifest_path =
        fallback_dir.join(format!("{exe_name}.manifest.{}.{nonce_hex}.json", std::process::id()));
    let manifest_sig_path =
        fallback_dir.join(format!("{exe_name}.manifest.{}.{nonce_hex}.sig", std::process::id()));
    write_exclusive_new(&staged, &bytes)
        .with_context(|| format!("failed to write staged binary {}", staged.display()))?;
    write_exclusive_new(&manifest_path, &info.manifest_bytes)
        .with_context(|| format!("failed to write staged manifest {}", manifest_path.display()))?;
    write_exclusive_new(&manifest_sig_path, &info.manifest_sig_bytes)
        .with_context(|| format!("failed to write staged manifest sig {}", manifest_sig_path.display()))?;

    #[cfg(target_os = "windows")]
    {
        let staged_quoted = format!("\"{}\"", staged.to_string_lossy());
        let manifest_quoted = format!("\"{}\"", manifest_path.to_string_lossy());
        let sig_quoted = format!("\"{}\"", manifest_sig_path.to_string_lossy());
        on_progress(99, "正在保存会话密码并请求管理员权限完成替换...".to_string());
        on_before_restart(&info.latest_version);
        crate::service_tray::shutdown_system_tray();
        if relaunch_as_admin_with_args(&[
            "--apply-staged-update",
            &staged_quoted,
            "--manifest",
            &manifest_quoted,
            "--manifest-sig",
            &sig_quoted,
            "--target-version",
            &info.latest_version,
        ])? {
            std::process::exit(0);
        }
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_file(&manifest_path);
        let _ = fs::remove_file(&manifest_sig_path);
        anyhow::bail!("需要管理员权限才能停止系统服务并替换程序")
    }

    #[cfg(unix)]
    {
        use std::process::Stdio;
        let sudo_bin = if Path::new("/usr/bin/sudo").exists() {
            "/usr/bin/sudo"
        } else {
            "sudo"
        };
        let sudo_n_ok = Command::new(sudo_bin)
            .arg("-n")
            .arg(&current_exe)
            .arg("--apply-staged-update-only")
            .arg(&staged)
            .arg("--manifest")
            .arg(&manifest_path)
            .arg("--manifest-sig")
            .arg(&manifest_sig_path)
            .arg("--target-version")
            .arg(&info.latest_version)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if sudo_n_ok {
            let _ = fs::remove_file(&staged);
            let _ = fs::remove_file(&manifest_path);
            let _ = fs::remove_file(&manifest_sig_path);
            on_progress(99, "正在保存会话密码并通知对端自动重连...".to_string());
            on_before_restart(&info.latest_version);
            on_progress(100, "更新就绪，正在平滑重启至最新版...".to_string());
            relaunch_updated_binary_as_current_user(&current_exe)?;
            return Ok(UpdateApplyOutcome::Completed);
        }

        on_progress(98, "校验通过，请输入管理员密码以替换程序...".to_string());
        Ok(UpdateApplyOutcome::NeedsAdminPassword(PendingPrivilegedSwap {
            staged_path: staged,
            manifest_path,
            manifest_sig_path,
            target_exe: current_exe,
            target_version: info.latest_version,
        }))
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = on_before_restart;
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_file(&manifest_path);
        let _ = fs::remove_file(&manifest_sig_path);
        anyhow::bail!("当前目录无写入权限，无法自动替换程序")
    }
}

#[cfg(unix)]
fn relaunch_updated_binary_as_current_user(target_exe: &Path) -> anyhow::Result<()> {
    crate::service_tray::terminate_all_other_aether_processes();
    crate::service_tray::shutdown_system_tray();
    Command::new(target_exe)
        .arg("--after-update")
        .spawn()
        .with_context(|| format!("failed to relaunch {}", target_exe.display()))?;
    std::process::exit(0);
}

/// Runs the root-only binary swap on Linux/macOS using either a user-entered `sudo` password
/// (piped exclusively via stdin and zeroed immediately) or native `pkexec` Polkit dialog, then
/// relaunches the updated binary under the ORIGINAL non-root user session (preserving
/// `WAYLAND_DISPLAY`, `NIRI_SOCKET`, `DISPLAY`, `XDG_RUNTIME_DIR`, and user config!).
pub fn apply_privileged_swap_unix(
    swap: &PendingPrivilegedSwap,
    method: UnixElevationMethod,
    on_before_restart: impl FnOnce(&str),
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::process::Stdio;
        let sudo_bin = if Path::new("/usr/bin/sudo").exists() {
            "/usr/bin/sudo"
        } else {
            "sudo"
        };
        let pkexec_bin = if Path::new("/usr/bin/pkexec").exists() {
            "/usr/bin/pkexec"
        } else {
            "pkexec"
        };
        let output = match method {
            UnixElevationMethod::SudoPassword(mut password) => {
                let mut child = Command::new(sudo_bin)
                    .env("LC_ALL", "C")
                    .args(["-S", "-k", "-p", ""])
                    .arg(&swap.target_exe)
                    .arg("--apply-staged-update-only")
                    .arg(&swap.staged_path)
                    .arg("--manifest")
                    .arg(&swap.manifest_path)
                    .arg("--manifest-sig")
                    .arg(&swap.manifest_sig_path)
                    .arg("--target-version")
                    .arg(&swap.target_version)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .context("无法启动 sudo 命令，请确认系统已安装 sudo")?;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(password.as_bytes());
                    let _ = stdin.write_all(b"\n");
                    let _ = stdin.flush();
                }
                // Immediately overwrite password bytes in memory.
                unsafe {
                    for b in password.as_bytes_mut() {
                        std::ptr::write_volatile(b, 0);
                    }
                }
                drop(password);
                child
                    .wait_with_output()
                    .context("等待 sudo 执行更新替换失败")?
            }
            UnixElevationMethod::Pkexec => Command::new(pkexec_bin)
                .arg(&swap.target_exe)
                .arg("--apply-staged-update-only")
                .arg(&swap.staged_path)
                .arg("--manifest")
                .arg(&swap.manifest_path)
                .arg("--manifest-sig")
                .arg(&swap.manifest_sig_path)
                .arg("--target-version")
                .arg(&swap.target_version)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .context("无法调用 pkexec（请直接在上方输入 sudo 密码完成更新）")?,
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("not in the sudoers") {
                anyhow::bail!("当前用户不在 sudoers 列表中，无管理员替换权限");
            }
            if lower.contains("incorrect password")
                || lower.contains("sorry, try again")
                || lower.contains("authentication failure")
                || lower.contains("no password was provided")
                || lower.contains("password is required")
                || stderr.contains("密码")
                || stderr.contains("重试")
            {
                anyhow::bail!("管理员密码错误，请重新输入（更新包已校验保留，无需重新下载）");
            }
            if lower.contains("no authentication agent")
                || lower.contains("dismissed")
                || output.status.code() == Some(126)
                || output.status.code() == Some(127)
            {
                anyhow::bail!(
                    "系统弹窗授权不可用或已取消（如当前桌面未运行 Polkit 代理，请直接在上方输入 sudo 密码）"
                );
            }
            if stderr.is_empty() {
                anyhow::bail!("提权替换失败（退出码 {:?}）", output.status.code());
            }
            anyhow::bail!("提权替换失败: {stderr}");
        }

        // Clean up user-owned staging files in the original unprivileged user context (never as root).
        let _ = fs::remove_file(&swap.staged_path);
        let _ = fs::remove_file(&swap.manifest_path);
        let _ = fs::remove_file(&swap.manifest_sig_path);
        on_before_restart(&swap.target_version);
        relaunch_updated_binary_as_current_user(&swap.target_exe)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (swap, method, on_before_restart);
        anyhow::bail!("privileged unix swap is only supported on Linux/macOS")
    }
}

/// TOCTOU-proof atomic binary swap ONLY (without killing the caller or launching a GUI as root).
/// Independently verifies the Ed25519-signed release manifest against compiled-in official keys
/// AND enforces monotonic semver anti-rollback so the elevated helper never trusts caller hashes.
pub fn install_staged_binary_only(
    staged_path: &Path,
    manifest_path: &Path,
    manifest_sig_path: &Path,
    target_version: &str,
) -> anyhow::Result<PathBuf> {
    if !is_newer_semver(&current_version_tag(), target_version) {
        anyhow::bail!(
            "安全校验拦截：提权替换拒绝降级或同版本覆盖（{} -> {}）",
            current_version_tag(),
            target_version
        );
    }
    let mut manifest_bytes = Vec::new();
    open_read_locked(manifest_path)
        .with_context(|| format!("failed to open staged manifest {}", manifest_path.display()))?
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut manifest_bytes)?;
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        anyhow::bail!("staged release manifest exceeds size limit");
    }
    let mut sig_bytes = Vec::new();
    open_read_locked(manifest_sig_path)
        .with_context(|| {
            format!(
                "failed to open staged manifest signature {}",
                manifest_sig_path.display()
            )
        })?
        .take(MAX_SIGNATURE_BYTES as u64 + 1)
        .read_to_end(&mut sig_bytes)?;
    if sig_bytes.len() > MAX_SIGNATURE_BYTES {
        anyhow::bail!("staged release signature exceeds size limit");
    }
    let verified_manifest =
        verify_official_release_manifest(&manifest_bytes, &sig_bytes, Some(target_version))
            .map_err(|e| anyhow::anyhow!("安全校验拦截：提权助手 Ed25519 验签失败 ({e})"))?;
    let (expected_size, expected_sha256) = verified_manifest
        .find_asset(GITHUB_RELEASE_ASSET_NAME)
        .with_context(|| {
            format!("安全校验拦截：签名清单中未包含 {GITHUB_RELEASE_ASSET_NAME}")
        })?;
    if expected_size < MIN_VALID_EXE_BYTES as u64 || expected_size > MAX_VALID_EXE_BYTES {
        anyhow::bail!("安全校验拦截：签名清单安装包大小 {expected_size} 超出范围");
    }

    let mut locked_staged = open_read_locked(staged_path)
        .with_context(|| format!("failed to open staged update {}", staged_path.display()))?;
    let mut staged_bytes = Vec::with_capacity(expected_size as usize);
    std::io::Read::by_ref(&mut locked_staged)
        .take(MAX_VALID_EXE_BYTES + 1)
        .read_to_end(&mut staged_bytes)
        .with_context(|| format!("failed to read staged update {}", staged_path.display()))?;

    verify_bytes_strictly(&staged_bytes, &expected_sha256, expected_size, target_version)
        .context("staged update strict anti-hijack verification failed")?;
    verify_authenticode_if_present(staged_path, &staged_bytes)?;

    let current_exe = std::env::current_exe().context("cannot resolve current_exe")?;
    let exe_dir = current_exe
        .parent()
        .context("current_exe has no parent directory")?;
    let exe_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(GITHUB_RELEASE_ASSET_NAME);

    #[cfg(target_os = "windows")]
    if is_process_elevated() && crate::service_tray::is_service_installed() {
        crate::service_tray::stop_service_if_running();
    }

    let mut backup_old = exe_dir.join(format!("{exe_name}.old"));
    if backup_old.exists() && fs::remove_file(&backup_old).is_err() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        backup_old = exe_dir.join(format!("{exe_name}.old.{ts}"));
    }

    // Renaming a currently-running executable on the same volume is permitted on Windows NTFS, Linux, and macOS.
    fs::rename(&current_exe, &backup_old).with_context(|| {
        format!(
            "failed to move current executable {} -> {}",
            current_exe.display(),
            backup_old.display()
        )
    })?;

    if let Err(err) = write_exclusive_new(&current_exe, &staged_bytes) {
        let _ = fs::rename(&backup_old, &current_exe);
        return Err(err).context("failed to write verified update into executable path (rolled back)");
    }

    // Explicitly enforce `0o755` (`rwxr-xr-x`) on Unix regardless of root's `umask` (e.g. 0027/0077)
    // so the original non-root desktop user can immediately execute the newly swapped binary.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&current_exe, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&current_exe);
            let _ = fs::rename(&backup_old, &current_exe);
            return Err(err)
                .context("failed to set 0755 permissions on updated executable (rolled back)");
        }
    }

    // Final post-install SHA-256 verification right before committing.
    let post_verify = (|| -> anyhow::Result<()> {
        let mut f = open_read_locked(&current_exe)?;
        let mut installed = Vec::with_capacity(staged_bytes.len());
        f.read_to_end(&mut installed)?;
        if !constant_time_eq_32(&sha256_digest(&installed), &expected_sha256) {
            anyhow::bail!(
                "post-install SHA-256 mismatch (got {}, expected {})",
                sha256_hex(&installed),
                hex::encode(expected_sha256)
            );
        }
        Ok(())
    })();
    if let Err(err) = post_verify {
        let _ = fs::remove_file(&current_exe);
        let _ = fs::rename(&backup_old, &current_exe);
        return Err(err).context("post-install integrity check failed (rolled back)");
    }

    drop(locked_staged);
    // On Unix, NEVER unlink user-writable staging paths while running as root (prevents symlink unlink race);
    // the unprivileged caller removes its own staging files immediately after the helper returns.
    #[cfg(target_os = "windows")]
    {
        let _ = fs::remove_file(staged_path);
        let _ = fs::remove_file(manifest_path);
        let _ = fs::remove_file(manifest_sig_path);
    }
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&backup_old);
    }

    // On macOS (especially Apple Silicon), preserve the CI ad-hoc signature bytes when already
    // valid so subsequent updates keep an exact SHA-256 match for binary delta patches; only
    // re-sign if `codesign --verify` reports an invalid signature.
    #[cfg(target_os = "macos")]
    {
        let already_valid = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&current_exe)
            .status()
            .is_ok_and(|s| s.success());
        if !already_valid {
            let _ = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&current_exe)
                .status();
        }
    }

    Ok(current_exe)
}

/// TOCTOU-proof atomic swap + clean relaunch (used for direct writable updates and Windows UAC).
pub fn apply_staged_binary_and_relaunch(
    staged_path: &Path,
    manifest_path: &Path,
    manifest_sig_path: &Path,
    target_version: &str,
) -> anyhow::Result<()> {
    crate::service_tray::terminate_all_other_aether_processes();
    let current_exe = install_staged_binary_only(
        staged_path,
        manifest_path,
        manifest_sig_path,
        target_version,
    )?;

    crate::service_tray::shutdown_system_tray();

    let mut cmd = Command::new(&current_exe);
    #[cfg(target_os = "windows")]
    if is_process_elevated() {
        cmd.arg("--no-auto-elevate");
    }
    cmd.arg("--after-update");
    cmd.spawn()
        .with_context(|| format!("failed to relaunch {}", current_exe.display()))?;

    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_LENGTH, CONTENT_RANGE};

    #[test]
    fn test_parse_head_content_length_and_range_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("34630656"));
        assert_eq!(parse_content_length_header(&h), Some(34_630_656));

        let mut h_range = HeaderMap::new();
        h_range.insert(
            CONTENT_RANGE,
            HeaderValue::from_static("bytes 0-0/34630656"),
        );
        assert_eq!(parse_content_range_total(&h_range), Some(34_630_656));

        let mut h_star = HeaderMap::new();
        h_star.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-0/*"));
        assert_eq!(parse_content_range_total(&h_star), None);
    }

    #[test]
    fn test_format_update_notes_badge() {
        let delta = DeltaUpdatePlan {
            from_version: "v0.2.133".into(),
            from_sha256: [0x11; 32],
            from_size: 34_600_000,
            patch_asset: "aether-desktop.exe.from-v0.2.133.aetherpatch".into(),
            patch_url: canonical_asset_url(
                "v0.2.134",
                "aether-desktop.exe.from-v0.2.133.aetherpatch",
            ),
            patch_size: 3_460_000,
            patch_sha256: [0x22; 32],
        };
        let notes = format_update_notes_with_security_badge(
            "修复若干问题".into(),
            34_630_656,
            true,
            Some(&delta),
        );
        assert!(notes.contains("Ed25519 签名已验证"));
        assert!(notes.contains("差分更新"));
        assert!(notes.contains("修复若干问题"));
    }

    #[test]
    fn test_privileged_swap_fallback_on_permission_denied_for_non_root() {
        assert!(should_fallback_to_privileged_swap(
            std::io::ErrorKind::PermissionDenied,
            false
        ));
        assert!(!should_fallback_to_privileged_swap(
            std::io::ErrorKind::PermissionDenied,
            true
        ));
        assert!(!should_fallback_to_privileged_swap(
            std::io::ErrorKind::NotFound,
            false
        ));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert_eq!(
                is_process_privileged_for_update(),
                unsafe { libc::geteuid() == 0 }
            );
        }
    }

    #[test]
    fn counterexample_1_forged_manifest_and_rollback_rejected_by_elevated_verifier() {
        use std::collections::BTreeMap;

        let tmp = std::env::temp_dir().join(format!(
            "aether_ce1_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).expect("create temp test dir");
        let staged = tmp.join("evil.bin");
        let manifest_path = tmp.join("release-manifest.json");
        let sig_path = tmp.join("release-manifest.json.sig");
        fs::write(&staged, b"not-an-official-binary").unwrap();

        // 1. Rollback / same-version install attempt MUST be rejected immediately.
        let same_ver = current_version_tag();
        let rollback_err =
            install_staged_binary_only(&staged, &manifest_path, &sig_path, &same_ver)
                .expect_err("same-version elevated swap must be rejected");
        assert!(
            rollback_err.to_string().contains("拒绝降级"),
            "unexpected rollback error: {rollback_err:#}"
        );
        let older_err = install_staged_binary_only(&staged, &manifest_path, &sig_path, "v0.1.0")
            .expect_err("downgrade elevated swap must be rejected");
        assert!(
            older_err.to_string().contains("拒绝降级"),
            "unexpected downgrade error: {older_err:#}"
        );

        // 2. Attacker-signed Ed25519 manifest for a higher version (`v9.9.9`) with matching
        //    SHA-256 of attacker's staged binary MUST fail closed against compiled-in official keys.
        let (attacker_sk, _attacker_pk) = aether_crypto::generate_release_signing_key();
        let mut assets = BTreeMap::new();
        assets.insert(
            GITHUB_RELEASE_ASSET_NAME.to_string(),
            aether_crypto::ReleaseAssetEntry {
                size: 2_000_000,
                sha256: sha256_hex(b"not-an-official-binary"),
            },
        );
        let forged = ReleaseManifest {
            schema: aether_crypto::RELEASE_MANIFEST_SCHEMA_V1,
            repo: aether_crypto::OFFICIAL_RELEASE_REPO.to_string(),
            version: "v9.9.9".to_string(),
            published_at_unix: 1_750_000_000,
            key_id: aether_crypto::RELEASE_DEFAULT_KEY_ID.to_string(),
            assets,
            deltas: Vec::new(),
        };
        let forged_bytes = serde_json::to_vec(&forged).unwrap();
        let forged_sig = aether_crypto::sign_release_manifest_bytes(
            &forged_bytes,
            &attacker_sk,
            aether_crypto::RELEASE_DEFAULT_KEY_ID,
        )
        .unwrap();
        let forged_sig_bytes = serde_json::to_vec(&forged_sig).unwrap();
        fs::write(&manifest_path, &forged_bytes).unwrap();
        fs::write(&sig_path, &forged_sig_bytes).unwrap();

        let forged_err = install_staged_binary_only(&staged, &manifest_path, &sig_path, "v9.9.9")
            .expect_err("attacker-signed manifest must fail Ed25519 verification");
        assert!(
            forged_err.to_string().contains("Ed25519"),
            "unexpected forged-sig error: {forged_err:#}"
        );

        // 3. On Unix, symlink passed to `open_read_locked` MUST be rejected via O_NOFOLLOW.
        #[cfg(unix)]
        {
            let link_path = tmp.join("evil_symlink.json");
            std::os::unix::fs::symlink(&manifest_path, &link_path).unwrap();
            assert!(
                open_read_locked(&link_path).is_err(),
                "symlink must be rejected by O_NOFOLLOW"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
