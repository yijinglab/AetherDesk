//! Hardened self-update engine:
//! - Queries ONLY official GitHub TLS endpoints (`api.github.com` / `github.com`, HTTPS-only,
//!   TLS 1.2+) to discover newer releases and obtain authoritative SHA-256 digests & exact sizes.
//! - Rejects any update lacking an official cryptographic SHA-256 fingerprint or failing
//!   constant-time SHA-256 verification, deep PE64/version-watermark validation, or Windows
//!   Authenticode verification (when signed).
//! - Keeps active remote sessions connected during the entire download & verification phase,
//!   invoking `on_before_restart` only at 99% right before the TOCTOU-locked atomic binary swap.

use aether_crypto::{constant_time_eq_32, parse_sha256_digest, sha256_digest, sha256_hex};
use aether_input::{is_process_elevated, relaunch_as_admin_with_args};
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
#[cfg(target_os = "windows")]
const MIN_VALID_EXE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(not(target_os = "windows"))]
const MIN_VALID_EXE_BYTES: usize = 2 * 1024 * 1024;
const MAX_VALID_EXE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReleaseUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub download_url: String,
    pub expected_size: u64,
    pub expected_sha256: [u8; 32],
    pub release_notes: String,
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
    let head_resp = client
        .head(&asset_url)
        .send()
        .await
        .context("无法从 GitHub 官方源获取安装包大小元数据")?;
    if !is_trusted_github_host(head_resp.url()) || !head_resp.status().is_success() {
        anyhow::bail!(
            "安全校验拦截：GitHub 官方安装包元数据不可信 (HTTP {})",
            head_resp.status()
        );
    }
    let size = head_resp
        .content_length()
        .filter(|&n| n >= MIN_VALID_EXE_BYTES as u64 && n <= MAX_VALID_EXE_BYTES)
        .context("安全校验拦截：GitHub 官方安装包字节长度异常")?;

    Ok((digest, size))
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

                    let expected_sha256 = match asset
                        .digest
                        .as_deref()
                        .and_then(parse_sha256_digest)
                    {
                        Some(d) => d,
                        None => fetch_official_sha256_and_size(&client, &rel.tag_name)
                            .await?
                            .0,
                    };

                    return Ok(Some(ReleaseUpdateInfo {
                        current_version: current,
                        latest_version: rel.tag_name,
                        download_url: expected_url,
                        expected_size: asset.size,
                        expected_sha256,
                        release_notes: summarize_release_notes(rel.body.as_deref()),
                    }));
                }
            }
        }
    }

    // Strategy 2: Direct HTTPS redirect on official `github.com` ONLY (never query third-party mirrors
    // for version metadata or checksums!) + official `SHA256SUMS.txt` + `HEAD` Content-Length.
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
    let (expected_sha256, expected_size) = fetch_official_sha256_and_size(&client, &tag).await?;
    Ok(Some(ReleaseUpdateInfo {
        current_version: current,
        latest_version: tag.clone(),
        download_url: canonical_asset_url(&tag, GITHUB_RELEASE_ASSET_NAME),
        expected_size,
        expected_sha256,
        release_notes: "包含最新性能优化、安全加固与稳定性修复。".to_string(),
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
    fs::File::open(path)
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
            return Ok(());
        };
        let Some(proc) = GetProcAddress(hmod, PCSTR(b"WinVerifyTrust\0".as_ptr())) else {
            return Ok(());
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

/// Downloads the updated executable (with optional mirror fallback strictly bound to the official
/// GitHub SHA-256 digest & exact size), verifies cryptographic integrity + PE64/version watermark,
/// stages it exclusively to disk, invokes `on_before_restart` ONLY after 100% verification passes
/// (keeping active remote sessions connected during download!), and performs TOCTOU-safe atomic swap.
pub async fn download_and_apply_update(
    info: ReleaseUpdateInfo,
    on_progress: impl Fn(i32, String) + Send + Sync + 'static,
    on_before_restart: impl FnOnce(&str) + Send + 'static,
) -> anyhow::Result<()> {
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

    // Mirrors are ONLY used as untrusted byte transport: every single downloaded byte is verified
    // against the authoritative official GitHub TLS SHA-256 digest + exact byte length + PE64 watermark.
    let candidates = [
        ("GitHub 官方源", info.download_url.clone()),
        ("国内加速源 1", format!("https://ghfast.top/{}", info.download_url)),
        ("国内加速源 2", format!("https://gh-proxy.com/{}", info.download_url)),
    ];
    tracing::info!(
        "starting verified self-update {} -> {} (size={}, sha256={:.16}..)",
        info.current_version,
        info.latest_version,
        info.expected_size,
        hex::encode(info.expected_sha256)
    );

    let client = build_http_client(10, None)?;
    let mut verified_bytes: Option<Vec<u8>> = None;
    let mut last_err = String::from("所有下载源均失败或未通过安全校验");

    for (source_label, url) in &candidates {
        on_progress(2, format!("正在连接 {source_label}（全程保持远控连接）..."));
        let resp = match tokio::time::timeout(Duration::from_secs(15), client.get(url).send()).await
        {
            Ok(Ok(r)) if r.status().is_success() => r,
            Ok(Ok(r)) => {
                last_err = format!("{source_label} 返回 HTTP {}", r.status());
                tracing::warn!("self-update candidate failed: {last_err}");
                continue;
            }
            Ok(Err(err)) => {
                last_err = format!("{source_label} 连接失败: {err}");
                tracing::warn!("self-update candidate failed: {last_err}");
                continue;
            }
            Err(_) => {
                last_err = format!("{source_label} 连接超时");
                tracing::warn!("self-update candidate timed out: {source_label}");
                continue;
            }
        };

        if let Some(cl) = resp.content_length().filter(|&n| n > 0) {
            if cl != info.expected_size {
                last_err = format!(
                    "{source_label} 响应大小与官方不一致（响应 {cl}，官方 {}），已拒绝以防劫持",
                    info.expected_size
                );
                tracing::warn!("self-update anti-hijack rejected candidate: {last_err}");
                continue;
            }
        }

        let mut buf = Vec::with_capacity(info.expected_size as usize);
        let mut resp = resp;
        let mut last_pct = 2i32;
        let mut stream_ok = true;

        loop {
            match tokio::time::timeout(Duration::from_secs(20), resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if (buf.len() as u64).saturating_add(chunk.len() as u64) > info.expected_size {
                        last_err = format!("{source_label} 数据流超出官方大小上限，疑似劫持已中止");
                        tracing::warn!("self-update overflow rejected: {last_err}");
                        stream_ok = false;
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                    let pct = (((buf.len() as u64) * 94) / info.expected_size).clamp(3, 94) as i32;
                    if pct > last_pct {
                        last_pct = pct;
                        let mb = buf.len() as f64 / (1024.0 * 1024.0);
                        on_progress(
                            pct,
                            format!("正在从 {source_label} 下载 ({mb:.1} MB)..."),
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

        on_progress(96, "正在严格校验 SHA-256 指纹与 PE64 版本水印...".to_string());
        match verify_bytes_strictly(&buf, &info.expected_sha256, info.expected_size, &info.latest_version) {
            Ok(()) => {
                verified_bytes = Some(buf);
                break;
            }
            Err(err) => {
                last_err = format!("{source_label} 安全校验未通过: {err}");
                tracing::warn!("self-update cryptographic verification rejected: {last_err}");
            }
        }
    }

    let bytes = verified_bytes.ok_or_else(|| anyhow::anyhow!("{last_err}"))?;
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

    let must_elevate_for_service =
        crate::service_tray::is_service_installed() && !is_process_elevated();
    let direct_write = if must_elevate_for_service {
        None
    } else {
        Some(write_exclusive_new(&primary_staged, &bytes))
    };

    match direct_write {
        Some(Ok(())) => {
            on_progress(99, "正在保存会话密码并通知对端自动重连...".to_string());
            on_before_restart(&info.latest_version);
            on_progress(100, "更新就绪，正在平滑重启至最新版...".to_string());
            if let Err(err) = apply_staged_binary_and_relaunch(
                &primary_staged,
                &info.expected_sha256,
                &info.latest_version,
            ) {
                let _ = fs::remove_file(&primary_staged);
                return Err(err);
            }
            return Ok(());
        }
        Some(Err(err))
            if err.kind() != std::io::ErrorKind::PermissionDenied || is_process_elevated() =>
        {
            return Err(err).context("failed to stage downloaded executable");
        }
        None | Some(Err(_)) => {}
    }

    // Non-elevated GUI under a protected directory or with `AetherDeskSvc` installed:
    // stage exclusively in %LOCALAPPDATA% and hand off SHA-256-pinned swap to elevated self.
    let fallback_dir = crate::app_data_dir(false).join("update");
    let _ = fs::create_dir_all(&fallback_dir);
    let staged = fallback_dir.join(format!("{exe_name}.new.{}.{nonce_hex}", std::process::id()));
    write_exclusive_new(&staged, &bytes)
        .with_context(|| format!("failed to write staged binary {}", staged.display()))?;
    let staged_quoted = format!("\"{}\"", staged.to_string_lossy());
    let sha_hex = hex::encode(info.expected_sha256);

    on_progress(99, "正在保存会话密码并请求管理员权限完成替换...".to_string());
    on_before_restart(&info.latest_version);
    crate::service_tray::shutdown_system_tray();
    if relaunch_as_admin_with_args(&[
        "--apply-staged-update",
        &staged_quoted,
        "--expected-sha256",
        &sha_hex,
        "--target-version",
        &info.latest_version,
    ])? {
        std::process::exit(0);
    }
    let _ = fs::remove_file(&staged);
    anyhow::bail!("需要管理员权限才能停止系统服务并替换程序")
}

/// TOCTOU-proof atomic swap:
/// 1. Locks `staged_path` with `FILE_SHARE_READ` (denying concurrent local writes), reads bytes
///    into memory, and strictly re-verifies SHA-256 + deep PE64 + version watermark + Authenticode.
/// 2. Stops `AetherDeskSvc` cleanly if running.
/// 3. Renames `current_exe` -> `backup_old`, writes the verified in-memory bytes directly into a
///    brand-new exclusively-locked `current_exe` (`create_new`, `share_mode(0)`), and re-verifies
///    the installed `current_exe`'s SHA-256 before spawning `--no-auto-elevate --after-update`
///    (automatically rolling back to `backup_old` on any error or hash mismatch).
pub fn apply_staged_binary_and_relaunch(
    staged_path: &Path,
    expected_sha256: &[u8; 32],
    target_version: &str,
) -> anyhow::Result<()> {
    let mut locked_staged = open_read_locked(staged_path)
        .with_context(|| format!("failed to open staged update {}", staged_path.display()))?;
    let mut staged_bytes = Vec::new();
    locked_staged
        .read_to_end(&mut staged_bytes)
        .with_context(|| format!("failed to read staged update {}", staged_path.display()))?;

    verify_bytes_strictly(
        &staged_bytes,
        expected_sha256,
        staged_bytes.len() as u64,
        target_version,
    )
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

    if is_process_elevated() && crate::service_tray::is_service_installed() {
        crate::service_tray::stop_service_if_running();
    }
    // Guarantee ZERO stale `aether-desktop.exe` processes (orphaned `--internal-viewer`,
    // `--headless-host`, `--clipboard-helper`, or old Launchers) survive across self-update so
    // `WH_KEYBOARD_LL` (Win / Alt+Tab) and `AetherDeskSvc` (`TokenUIAccess`) immediately run on
    // the freshly installed binary without ever needing a manual Task Manager kill!
    crate::service_tray::terminate_all_other_aether_processes();

    let mut backup_old = exe_dir.join(format!("{exe_name}.old"));
    if backup_old.exists() && fs::remove_file(&backup_old).is_err() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        backup_old = exe_dir.join(format!("{exe_name}.old.{ts}"));
    }

    // On Windows NTFS, renaming a currently-running executable on the same volume is permitted.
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

    // Final post-install SHA-256 verification right before launching the new binary.
    let post_verify = (|| -> anyhow::Result<()> {
        let mut f = open_read_locked(&current_exe)?;
        let mut installed = Vec::with_capacity(staged_bytes.len());
        f.read_to_end(&mut installed)?;
        if !constant_time_eq_32(&sha256_digest(&installed), expected_sha256) {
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
    let _ = fs::remove_file(staged_path);

    // On Apple Silicon (aarch64-apple-darwin), ad-hoc codesign the newly created executable inode
    // right after SHA-256 verification so AMFI never SIGKILLs the relaunched binary.
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&current_exe)
            .status();
    }

    crate::service_tray::shutdown_system_tray();

    let mut cmd = Command::new(&current_exe);
    if is_process_elevated() {
        cmd.arg("--no-auto-elevate");
    }
    cmd.arg("--after-update");
    cmd.spawn()
        .with_context(|| format!("failed to relaunch {}", current_exe.display()))?;

    std::process::exit(0);
}
