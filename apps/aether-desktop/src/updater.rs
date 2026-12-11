//! Self-update engine: checks GitHub Releases for newer versions, streams and PE64-verifies the
//! updated `aether-desktop.exe` (with automatic domestic mirror fallback if direct GitHub download
//! is slow or blocked), atomically replaces the running Windows executable, stops/refreshes
//! `AetherDeskSvc` if installed, and relaunches into the latest version.

use aether_input::{is_process_elevated, relaunch_as_admin_with_args};
use aether_proto::{is_newer_semver, parse_semver_tag, validate_pe64_executable};
use anyhow::Context;
use serde::Deserialize;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const GITHUB_API_LATEST_URL: &str =
    "https://api.github.com/repos/yijinglab/AetherDesk/releases/latest";
const GITHUB_WEB_LATEST_URL: &str = "https://github.com/yijinglab/AetherDesk/releases/latest";
const GITHUB_RELEASE_ASSET_NAME: &str = "aether-desktop.exe";
const MIN_VALID_EXE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReleaseUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub download_url: String,
    pub expected_size: Option<u64>,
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
struct GithubReleaseAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

fn current_version_tag() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

fn build_http_client(connect_secs: u64, request_secs: Option<u64>) -> anyhow::Result<reqwest::Client> {
    let ua = format!("AetherDesk/{}", env!("CARGO_PKG_VERSION"));
    let mut b = reqwest::Client::builder()
        .user_agent(ua)
        .connect_timeout(Duration::from_secs(connect_secs));
    if let Some(secs) = request_secs {
        b = b.timeout(Duration::from_secs(secs));
    }
    b.build().context("failed to build HTTP client")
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
    let idx = url.find("/releases/tag/")?;
    let rest = &url[idx + "/releases/tag/".len()..];
    let tag = rest.split(['/', '?', '#', '"', '\'', '<', '>']).next()?.trim();
    parse_semver_tag(tag)?;
    if tag.starts_with('v') || tag.starts_with('V') {
        Some(format!("v{}", &tag[1..]))
    } else {
        Some(format!("v{tag}"))
    }
}

/// Deletes leftover `.old*` / `.new` binaries left behind after a previous self-update.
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

/// Checks GitHub Releases for a newer version than `CARGO_PKG_VERSION`.
/// Falls back to direct web-redirect tag inspection (and domestic mirror) if `api.github.com` is
/// rate-limited (HTTP 403/429) or temporarily unreachable.
pub async fn check_latest_release() -> anyhow::Result<Option<ReleaseUpdateInfo>> {
    let current = current_version_tag();
    let client = build_http_client(8, Some(12))?;

    // Strategy 1: Official GitHub Releases REST API (gives exact asset size + release notes).
    if let Ok(resp) = client
        .get(GITHUB_API_LATEST_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(rel) = resp.json::<GithubReleaseApi>().await {
                if !rel.draft && !rel.prerelease && parse_semver_tag(&rel.tag_name).is_some() {
                    if !is_newer_semver(&current, &rel.tag_name) {
                        return Ok(None);
                    }
                    let asset = rel
                        .assets
                        .iter()
                        .find(|a| a.name.eq_ignore_ascii_case(GITHUB_RELEASE_ASSET_NAME));
                    let (download_url, expected_size) = if let Some(a) = asset {
                        (
                            a.browser_download_url.clone(),
                            (a.size > 0).then_some(a.size),
                        )
                    } else {
                        (
                            format!(
                                "https://github.com/yijinglab/AetherDesk/releases/download/{}/{GITHUB_RELEASE_ASSET_NAME}",
                                rel.tag_name
                            ),
                            None,
                        )
                    };
                    return Ok(Some(ReleaseUpdateInfo {
                        current_version: current,
                        latest_version: rel.tag_name,
                        download_url,
                        expected_size,
                        release_notes: summarize_release_notes(rel.body.as_deref()),
                    }));
                }
            }
        }
    }

    // Strategy 2: Follow `/releases/latest` redirect (immune to 60 req/hr unauthenticated API limit
    // and includes domestic mirror fallback when github.com is blocked/slow).
    let fallback_urls = [
        GITHUB_WEB_LATEST_URL.to_string(),
        format!("https://ghfast.top/{GITHUB_WEB_LATEST_URL}"),
    ];
    let mut last_err = String::from("无法连接 GitHub Releases");
    for probe_url in &fallback_urls {
        match client.get(probe_url).send().await {
            Ok(resp) => {
                let final_url = resp.url().as_str().to_string();
                let mut found_tag = extract_tag_from_release_url(&final_url);
                if found_tag.is_none() {
                    if let Ok(html) = resp.text().await {
                        found_tag = extract_tag_from_release_url(&html);
                    }
                }
                if let Some(tag) = found_tag {
                    if !is_newer_semver(&current, &tag) {
                        return Ok(None);
                    }
                    let download_url = format!(
                        "https://github.com/yijinglab/AetherDesk/releases/download/{tag}/{GITHUB_RELEASE_ASSET_NAME}"
                    );
                    return Ok(Some(ReleaseUpdateInfo {
                        current_version: current,
                        latest_version: tag,
                        download_url,
                        expected_size: None,
                        release_notes: "包含最新性能优化、界面升级与稳定性修复。".to_string(),
                    }));
                }
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
    }

    anyhow::bail!("{last_err}")
}

/// Downloads the updated executable with multi-source fallback + live progress reporting,
/// validates its PE64 structure, stages it to disk, and performs atomic in-place swap + restart.
pub async fn download_and_apply_update(
    info: ReleaseUpdateInfo,
    on_progress: impl Fn(i32, String) + Send + Sync + 'static,
) -> anyhow::Result<()> {
    let candidates = [
        ("GitHub 官方源", info.download_url.clone()),
        ("国内高速镜像 1", format!("https://ghfast.top/{}", info.download_url)),
        ("国内高速镜像 2", format!("https://gh-proxy.com/{}", info.download_url)),
    ];
    tracing::info!(
        "starting self-update {} -> {} ({})",
        info.current_version,
        info.latest_version,
        info.download_url
    );

    let client = build_http_client(10, None)?;
    let mut verified_bytes: Option<Vec<u8>> = None;
    let mut last_err = String::from("所有下载源均失败");

    for (source_label, url) in &candidates {
        on_progress(2, format!("正在连接 {source_label}..."));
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

        let total_hint = resp
            .content_length()
            .filter(|&n| n > 0)
            .or(info.expected_size);
        let mut buf = Vec::with_capacity(
            total_hint
                .map(|n| n.min(96 * 1024 * 1024) as usize)
                .unwrap_or(32 * 1024 * 1024),
        );
        let mut resp = resp;
        let mut last_pct = 2i32;
        let mut stream_ok = true;

        loop {
            match tokio::time::timeout(Duration::from_secs(20), resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    buf.extend_from_slice(&chunk);
                    let pct = if let Some(tot) = total_hint.filter(|&n| n > 0) {
                        (((buf.len() as u64) * 95) / tot).clamp(3, 95) as i32
                    } else {
                        ((buf.len() / (512 * 1024)).min(90) as i32).max(5)
                    };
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

        on_progress(96, "正在校验安装包完整性 (PE64)...".to_string());
        let expected_len = info.expected_size.or(total_hint);
        match validate_pe64_executable(&buf, MIN_VALID_EXE_BYTES, expected_len) {
            Ok(()) => {
                verified_bytes = Some(buf);
                break;
            }
            Err(err) => {
                last_err = format!("{source_label} 校验失败: {err}");
                tracing::warn!("self-update PE64 validation rejected: {last_err}");
            }
        }
    }

    let bytes = verified_bytes.ok_or_else(|| anyhow::anyhow!("{last_err}"))?;
    on_progress(98, "正在替换程序并准备自动重启...".to_string());

    let current_exe = std::env::current_exe().context("cannot determine current_exe path")?;
    let exe_dir = current_exe
        .parent()
        .context("current_exe has no parent directory")?;
    let exe_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(GITHUB_RELEASE_ASSET_NAME);
    let primary_staged = exe_dir.join(format!("{exe_name}.new"));

    match write_file_strict(&primary_staged, &bytes) {
        Ok(()) => {
            on_progress(100, "更新就绪，正在重启至最新版...".to_string());
            apply_staged_binary_and_relaunch(&primary_staged)
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied && !is_process_elevated() => {
            // Non-elevated user under a protected install directory (e.g. Program Files):
            // stage in %LOCALAPPDATA% and hand off atomic swap to an elevated self-instance.
            let fallback_dir = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("AetherDesk")
                .join("update");
            let _ = fs::create_dir_all(&fallback_dir);
            let staged = fallback_dir.join(format!("{exe_name}.new"));
            write_file_strict(&staged, &bytes)
                .with_context(|| format!("failed to write staged binary {}", staged.display()))?;
            let staged_str = staged.to_string_lossy().to_string();
            crate::service_tray::shutdown_system_tray();
            if relaunch_as_admin_with_args(&["--apply-staged-update", &staged_str])? {
                std::process::exit(0);
            }
            anyhow::bail!("需要管理员权限才能替换受保护目录中的程序")
        }
        Err(err) => Err(err).context("failed to stage downloaded executable"),
    }
}

fn write_file_strict(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = fs::File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Atomically swaps `staged_path` into the currently running executable path (with rollback on any
/// error), stops `AetherDeskSvc` cleanly if running, removes the old tray icon, spawns the updated
/// executable with `--no-auto-elevate --after-update`, and exits the old process.
pub fn apply_staged_binary_and_relaunch(staged_path: &Path) -> anyhow::Result<()> {
    let staged_bytes = fs::read(staged_path)
        .with_context(|| format!("failed to read staged update {}", staged_path.display()))?;
    validate_pe64_executable(&staged_bytes, MIN_VALID_EXE_BYTES, None)
        .map_err(|e| anyhow::anyhow!("staged update validation failed: {e}"))?;
    drop(staged_bytes);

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

    let mut backup_old = exe_dir.join(format!("{exe_name}.old"));
    if backup_old.exists() && fs::remove_file(&backup_old).is_err() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        backup_old = exe_dir.join(format!("{exe_name}.old.{ts}"));
    }

    // On Windows NTFS, renaming a currently-running executable on the same volume is permitted!
    fs::rename(&current_exe, &backup_old).with_context(|| {
        format!(
            "failed to move current executable {} -> {}",
            current_exe.display(),
            backup_old.display()
        )
    })?;

    let install_res = fs::rename(staged_path, &current_exe).or_else(|_| {
        fs::copy(staged_path, &current_exe).map(|_| {
            let _ = fs::remove_file(staged_path);
        })
    });
    if let Err(err) = install_res {
        // Mandatory rollback so we never leave the directory without `aether-desktop.exe`.
        let _ = fs::rename(&backup_old, &current_exe);
        return Err(err).context("failed to install updated executable (rolled back)");
    }

    crate::service_tray::shutdown_system_tray();

    let mut cmd = Command::new(&current_exe);
    cmd.arg("--no-auto-elevate").arg("--after-update");
    cmd.spawn()
        .with_context(|| format!("failed to relaunch {}", current_exe.display()))?;

    std::process::exit(0);
}
