//! Bidirectional rich clipboard bridge supporting UTF-8 text, lossless PNG images
//! (screenshots, browser "Copy Image", design tools, IM apps), and `CF_HDROP` multi-file/directory
//! copy-paste (`Ctrl+C` -> remote `Ctrl+V`).

use aether_proto::{
    MAX_CLIPBOARD_FILE_BATCH_BYTES, MAX_CLIPBOARD_FILE_BATCH_ITEMS, MAX_CLIPBOARD_IMAGE_PIXELS,
    MAX_CLIPBOARD_IMAGE_PNG_BYTES, MAX_CLIPBOARD_TEXT_BYTES,
};
use std::{
    collections::VecDeque,
    io::{Cursor, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

const POLL_INTERVAL: Duration = Duration::from_millis(80);
const STALE_BATCH_TTL: Duration = Duration::from_secs(2 * 3600);
const APPLY_SYNC_TIMEOUT: Duration = Duration::from_millis(1500);
const RECENT_FINGERPRINT_TTL: Duration = Duration::from_secs(3);
const RECENT_FINGERPRINT_CAP: usize = 16;
const CONTENT_HASH_FULL_LIMIT: u64 = 16 * 1024 * 1024;
const CONTENT_HASH_WINDOW_BYTES: usize = 1024 * 1024;

/// Local clipboard change captured by [`ClipboardBridge`].
#[derive(Debug, Clone)]
pub enum ClipboardItem {
    /// UTF-8 plain text (`<= MAX_CLIPBOARD_TEXT_BYTES`).
    Text(String),
    /// Lossless PNG-encoded RGBA8 image (`<= MAX_CLIPBOARD_IMAGE_PNG_BYTES`).
    ImagePng {
        width: u32,
        height: u32,
        png_bytes: Vec<u8>,
    },
    /// Local files and/or directories copied via `CF_HDROP` (`Ctrl+C` in Explorer / Desktop / IM apps).
    Files(Vec<PathBuf>),
    /// User-facing diagnostic notice when copied files exceed the automatic clipboard sync cap.
    OversizedNotice(String),
}

enum ClipboardWorkerCmd {
    ApplyText(String, Option<mpsc::SyncSender<()>>),
    ApplyImagePng(Vec<u8>, Option<mpsc::SyncSender<()>>),
    ApplyFiles(Vec<PathBuf>, Option<mpsc::SyncSender<()>>),
    RecheckNow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipboardFingerprint {
    Text([u8; 32]),
    Image([u8; 32]),
    Files([u8; 32]),
}

/// Returns `true` if `path` points inside Windows `systemprofile` or `%SystemRoot%` (`C:\Windows\...`),
/// which occurs when `--headless-host` runs under the `NT AUTHORITY\SYSTEM` Windows Service token.
/// Files staged under `systemprofile` cannot be read by non-elevated desktop apps (`explorer.exe`,
/// `WeChat.exe`, browsers) on `Ctrl+V`, so SYSTEM sessions must route staging to `%PUBLIC%` (`C:\Users\Public`).
pub fn is_windows_system_profile_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    lower.contains("\\system32\\config\\systemprofile")
        || lower.contains("\\syswow64\\config\\systemprofile")
        || lower.starts_with("c:\\windows\\")
}

/// Returns the isolated directory used to materialize incoming remote clipboard file batches
/// (`%LOCALAPPDATA%\AetherDesk\ClipboardCache` for interactive user processes, or
/// `%PUBLIC%\AetherDesk\ClipboardCache` when running under `NT AUTHORITY\SYSTEM`) so staged
/// `CF_HDROP` paths are always readable by desktop applications on `Ctrl+V` and never trigger echo loops.
pub fn clipboard_staging_root() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        // Under `NT AUTHORITY\SYSTEM` OR an Over-the-Shoulder UAC elevated admin process,
        // `%LOCALAPPDATA%` may point to a profile directory inaccessible to non-elevated desktop
        // apps (`explorer.exe`, `WeChat.exe`, browsers) on `Ctrl+V`; stage in `%PUBLIC%` instead.
        if !crate::is_process_elevated() {
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                if !local_app_data.as_os_str().is_empty()
                    && !is_windows_system_profile_path(&local_app_data)
                {
                    return local_app_data.join("AetherDesk").join("ClipboardCache");
                }
            }
        }
        let public_dir = std::env::var_os("PUBLIC")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
        return public_dir.join("AetherDesk").join("ClipboardCache");
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::temp_dir()
            .join("AetherDesk")
            .join("ClipboardCache")
    }
}

/// Removes staged `batch_*` and `drop_*` directories under `root` older than `max_age`.
pub fn cleanup_stale_clipboard_batches(root: &Path, max_age: Duration) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    let now = SystemTime::now();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if !s.starts_with("batch_") && !s.starts_with("drop_") {
            continue;
        }
        let expired = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age >= max_age);
        if expired {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Computes a deterministic BLAKE3 content hash over `(width, height, rgba_bytes)` so an image
/// round-tripped through lossless PNG + `CF_DIBV5` + `CF_DIB` matches identically and never echoes back.
pub fn rgba_fingerprint(width: u32, height: u32, rgba: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&width.to_le_bytes());
    hasher.update(&height.to_le_bytes());
    hasher.update(rgba);
    *hasher.finalize().as_bytes()
}

fn sampled_file_content_blake3(path: &Path, byte_len: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&byte_len.to_le_bytes());
    let Ok(mut file) = std::fs::File::open(path) else {
        return *hasher.finalize().as_bytes();
    };
    let mut buf = vec![0u8; 64 * 1024];
    if byte_len <= CONTENT_HASH_FULL_LIMIT {
        while let Ok(n) = file.read(&mut buf) {
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    } else {
        let offsets = [
            0u64,
            byte_len / 2,
            byte_len.saturating_sub(CONTENT_HASH_WINDOW_BYTES as u64),
        ];
        for off in offsets {
            if file.seek(SeekFrom::Start(off)).is_err() {
                continue;
            }
            let mut left = CONTENT_HASH_WINDOW_BYTES;
            while left > 0 {
                let want = left.min(buf.len());
                match file.read(&mut buf[..want]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        left -= n;
                    }
                }
            }
        }
    }
    *hasher.finalize().as_bytes()
}

fn hash_canonical_file_node(
    hasher: &mut blake3::Hasher,
    path: &Path,
    rel_name: &str,
    depth: usize,
    budget: &mut usize,
) {
    if depth > 16 || *budget == 0 {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    *budget = budget.saturating_sub(1);
    hasher.update(rel_name.as_bytes());
    hasher.update(&[0xFF, u8::from(ft.is_dir())]);
    if ft.is_file() {
        let len = meta.len();
        hasher.update(&len.to_le_bytes());
        hasher.update(&sampled_file_content_blake3(path, len));
    } else if ft.is_dir() {
        let Ok(rd) = std::fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<(String, PathBuf)> = rd
            .flatten()
            .map(|e| {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                (name, e.path())
            })
            .collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (child_name, child_path) in children {
            if *budget == 0 {
                break;
            }
            let child_rel = format!("{rel_name}/{child_name}");
            hash_canonical_file_node(hasher, &child_path, &child_rel, depth + 1, budget);
        }
    }
}

/// Computes a **path-independent and mtime-independent** content fingerprint over a `CF_HDROP`
/// selection `(sorted_rel_name, is_dir, byte_len, sampled_blake3)`. Because parent cache paths and
/// filesystem timestamps are excluded, identical files re-staged by AetherDesk (`ClipboardCache`)
/// or third-party cloud-clipboard tools (e.g. Oink `CloudFiles`, Windows Cloud Clipboard) always
/// produce the exact same 32-byte digest and never trigger clipboard echo loops.
pub fn files_fingerprint(paths: &[PathBuf]) -> [u8; 32] {
    let mut roots: Vec<(String, PathBuf)> = paths
        .iter()
        .map(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_else(|| p.to_string_lossy().to_ascii_lowercase());
            (name, p.clone())
        })
        .collect();
    roots.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = blake3::Hasher::new();
    let mut budget = MAX_CLIPBOARD_FILE_BATCH_ITEMS.max(256);
    for (name, path) in roots {
        hash_canonical_file_node(&mut hasher, &path, &name, 0, &mut budget);
    }
    *hasher.finalize().as_bytes()
}

#[derive(Default)]
struct RecentClipboardShield {
    entries: VecDeque<(ClipboardFingerprint, Instant)>,
}

impl RecentClipboardShield {
    fn prune(&mut self) {
        let now = Instant::now();
        while let Some((_, at)) = self.entries.front() {
            if now.saturating_duration_since(*at) >= RECENT_FINGERPRINT_TTL {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    fn record(&mut self, fp: ClipboardFingerprint) {
        self.prune();
        self.entries.retain(|(existing, _)| existing != &fp);
        if self.entries.len() >= RECENT_FINGERPRINT_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back((fp, Instant::now()));
    }

    fn contains(&mut self, fp: &ClipboardFingerprint) -> bool {
        self.prune();
        self.entries.iter().any(|(existing, _)| existing == fp)
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Compresses raw `RGBA8` (`width * height * 4` bytes) into a fast lossless PNG buffer.
pub fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> anyhow::Result<Vec<u8>> {
    if width == 0 || height == 0 {
        anyhow::bail!("empty clipboard image dimensions");
    }
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_CLIPBOARD_IMAGE_PIXELS {
        anyhow::bail!("clipboard image ({width}x{height}) exceeds 64MP pixel limit");
    }
    let expected = (pixels as usize)
        .checked_mul(4)
        .ok_or_else(|| anyhow::anyhow!("RGBA buffer size overflow"))?;
    if rgba.len() != expected {
        anyhow::bail!(
            "RGBA length mismatch: expected {expected} bytes for {width}x{height}, got {}",
            rgba.len()
        );
    }

    let mut out = Vec::with_capacity((expected / 4).min(4 * 1024 * 1024));
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        let mut writer = enc.write_header()?;
        writer.write_image_data(rgba)?;
        writer.finish()?;
    }
    if out.len() > MAX_CLIPBOARD_IMAGE_PNG_BYTES {
        anyhow::bail!(
            "encoded PNG ({} bytes) exceeds {} MiB limit",
            out.len(),
            MAX_CLIPBOARD_IMAGE_PNG_BYTES >> 20
        );
    }
    Ok(out)
}

/// Decodes a PNG image buffer into `(width, height, tight_rgba8_bytes)`.
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> anyhow::Result<(u32, u32, Vec<u8>)> {
    if png_bytes.is_empty() || png_bytes.len() > MAX_CLIPBOARD_IMAGE_PNG_BYTES {
        anyhow::bail!("invalid PNG payload size ({} bytes)", png_bytes.len());
    }
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(png_bytes),
        png::Limits {
            bytes: (MAX_CLIPBOARD_IMAGE_PIXELS as usize) * 4,
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info()?;
    let (width, height) = reader.info().size();
    let pixels = u64::from(width) * u64::from(height);
    if width == 0 || height == 0 || pixels > MAX_CLIPBOARD_IMAGE_PIXELS {
        anyhow::bail!("PNG dimensions ({width}x{height}) out of allowed bounds");
    }
    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG output buffer size overflow"))?;
    let mut raw = vec![0u8; buf_size];
    let info = reader.next_frame(&mut raw)?;
    let slice = &raw[..info.buffer_size()];
    let pixel_count = (width as usize) * (height as usize);
    let rgba = match info.color_type {
        png::ColorType::Rgba => {
            if slice.len() < pixel_count * 4 {
                anyhow::bail!("truncated RGBA PNG frame");
            }
            slice[..pixel_count * 4].to_vec()
        }
        png::ColorType::Rgb => {
            if slice.len() < pixel_count * 3 {
                anyhow::bail!("truncated RGB PNG frame");
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in slice[..pixel_count * 3].chunks_exact(3) {
                out.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            if slice.len() < pixel_count * 2 {
                anyhow::bail!("truncated GrayscaleAlpha PNG frame");
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in slice[..pixel_count * 2].chunks_exact(2) {
                out.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            if slice.len() < pixel_count {
                anyhow::bail!("truncated Grayscale PNG frame");
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for &g in &slice[..pixel_count] {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => anyhow::bail!("unsupported PNG color type after expansion: {other:?}"),
    };
    Ok((width, height, rgba))
}

pub(crate) fn is_under_staging_root(
    path: &Path,
    staging_root: &Path,
    canon_root: Option<&Path>,
) -> bool {
    if path.starts_with(staging_root) {
        return true;
    }
    if let (Some(c_root), Ok(c_path)) = (canon_root, std::fs::canonicalize(path)) {
        if c_path.starts_with(c_root) {
            return true;
        }
    }
    // Fallback component check in case `\\?\` prefix differs on Windows
    path.components()
        .any(|c| c.as_os_str() == "ClipboardCache" || c.as_os_str() == "DropCache")
        && path.components().any(|c| c.as_os_str() == "AetherDesk")
}

/// Fast pre-flight walk checking whether a copied `CF_HDROP` selection fits within automatic
/// clipboard sync limits (`<= 128` entries and `<= 512 MiB`). Skips symlinks to prevent cycles.
pub(crate) fn preflight_file_selection(roots: &[PathBuf]) -> Result<(usize, u64), String> {
    let mut items = 0usize;
    let mut bytes = 0u64;
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().cloned().map(|p| (p, 0)).collect();

    while let Some((cur, depth)) = stack.pop() {
        if depth > 16 {
            return Err("剪贴板文件夹层级超过 16 层，请压缩后复制或用[文件]传输".to_string());
        }
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        items += 1;
        if items > MAX_CLIPBOARD_FILE_BATCH_ITEMS {
            return Err(format!(
                "剪贴板所选文件超过 {} 项自动同步上限，请打包或用[文件]菜单传输",
                MAX_CLIPBOARD_FILE_BATCH_ITEMS
            ));
        }
        if ft.is_file() {
            bytes = bytes.saturating_add(meta.len());
            if bytes > MAX_CLIPBOARD_FILE_BATCH_BYTES {
                return Err(format!(
                    "剪贴板文件总大小超过 {}MB 自动同步上限，请直接拖入窗口或用[文件]传输(支持8GB)",
                    MAX_CLIPBOARD_FILE_BATCH_BYTES >> 20
                ));
            }
        } else if ft.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&cur) {
                for child in rd.flatten() {
                    stack.push((child.path(), depth + 1));
                }
            }
        }
    }
    Ok((items, bytes))
}

#[cfg(not(target_os = "windows"))]
fn snapshot_clipboard_state_non_win(
    cb: &mut arboard::Clipboard,
    allow_files: bool,
    staging_root: &Path,
    canon_staging_root: Option<&Path>,
) -> Option<(ClipboardFingerprint, Option<ClipboardItem>)> {
    if allow_files {
        if let Ok(raw_files) = cb.get().file_list() {
            let existing: Vec<PathBuf> = raw_files
                .into_iter()
                .filter(|p| {
                    std::fs::symlink_metadata(p)
                        .is_ok_and(|m| !m.file_type().is_symlink() && (m.is_file() || m.is_dir()))
                })
                .collect();
            if !existing.is_empty() {
                let fp = ClipboardFingerprint::Files(files_fingerprint(&existing));
                if existing
                    .iter()
                    .any(|p| is_under_staging_root(p, staging_root, canon_staging_root))
                {
                    return Some((fp, None));
                }
                let item = match preflight_file_selection(&existing) {
                    Ok((0, _)) => None,
                    Ok(_) => Some(ClipboardItem::Files(existing)),
                    Err(notice) => Some(ClipboardItem::OversizedNotice(notice)),
                };
                return Some((fp, item));
            }
        }
    }

    if let Ok(text) = cb.get_text() {
        if !text.is_empty() {
            let fp = ClipboardFingerprint::Text(*blake3::hash(text.as_bytes()).as_bytes());
            if text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
                return Some((fp, Some(ClipboardItem::Text(text))));
            }
            return Some((fp, None));
        }
    }

    if let Ok(img) = cb.get_image() {
        if img.width > 0 && img.height > 0 {
            let w = img.width as u32;
            let h = img.height as u32;
            let fp = ClipboardFingerprint::Image(rgba_fingerprint(w, h, &img.bytes));
            match encode_rgba_to_png(w, h, &img.bytes) {
                Ok(png_bytes) => {
                    return Some((
                        fp,
                        Some(ClipboardItem::ImagePng {
                            width: w,
                            height: h,
                            png_bytes,
                        }),
                    ));
                }
                Err(err) => {
                    tracing::debug!("skipping oversized/invalid clipboard image: {err}");
                    return Some((fp, None));
                }
            }
        }
    }

    None
}

fn filter_initial_connect_item(item: ClipboardItem) -> Option<ClipboardItem> {
    // Only auto-push lightweight text on initial session connect; pre-existing files/images from
    // before the session started are baseline-indexed in `last_fp`/`shield` without unsolicited
    // multi-MB uploads or surprise progress toasts on connect/reconnect.
    match item {
        ClipboardItem::Text(_) => Some(item),
        ClipboardItem::ImagePng { .. }
        | ClipboardItem::Files(_)
        | ClipboardItem::OversizedNotice(_) => None,
    }
}

/// Returns `true` when a re-read producing the same content fingerprint as `last_fp` should still
/// be forwarded to the peer (e.g. re-copying pre-session baseline text, copying after a remote item
/// cleared `last_local_emit_at`, or explicit user `Ctrl+C` >= 450 ms after the previous local emit).
fn should_allow_same_fp_recopy(
    seq_or_recheck: bool,
    unsent_baseline: bool,
    last_local_emit_at: Option<Instant>,
    now: Instant,
) -> bool {
    seq_or_recheck
        && (unsent_baseline
            || last_local_emit_at
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(450)))
}

/// Returns `true` only when an asynchronous remote clipboard write should defer to an in-progress
/// local copy. When the user is actively focused inside the remote Viewer window (`viewer_focused`),
/// incoming Host copies MUST NEVER be dropped even if a local translation/clipboard helper bumped
/// the OS clipboard sequence number while the user pressed `Ctrl+C`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn should_skip_remote_apply_for_local_copy(
    has_sync_ack: bool,
    viewer_focused: bool,
    local_copy_active: bool,
) -> bool {
    !has_sync_ack && !viewer_focused && local_copy_active
}

/// Owns a dedicated OS clipboard worker thread supporting text, images, and files.
///
/// Cloning [`ClipboardBridge`] shares the sender channel to the same worker thread; dropping all
/// clones stops the worker thread cleanly.
#[derive(Clone)]
pub struct ClipboardBridge {
    cmd_tx: mpsc::Sender<ClipboardWorkerCmd>,
    remote_window_focused: Option<Arc<AtomicBool>>,
}

impl ClipboardBridge {
    /// Legacy text-only constructor preserved for callers that only handle `String`.
    pub fn spawn(
        mut on_local_text: impl FnMut(String) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        Self::spawn_rich_with_options(clipboard_staging_root(), false, false, move |item| {
            match item {
                ClipboardItem::Text(t) => on_local_text(t),
                _ => true,
            }
        })
    }

    /// Starts the rich clipboard synchronization worker (`Text` + `ImagePng` + optional `Files`)
    /// without pushing pre-existing clipboard contents at session start (used on Host).
    pub fn spawn_rich(
        staging_root: PathBuf,
        allow_files: bool,
        on_local_change: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        Self::spawn_rich_with_options(staging_root, allow_files, false, on_local_change)
    }

    /// Starts the rich clipboard synchronization worker. When `push_initial_clipboard` is `true`
    /// (Viewer side), any text, screenshot/image, or `<= 64 MiB` file selection already copied on
    /// the Viewer right before connecting is automatically synchronized to the Host so the user can
    /// connect and immediately press `Ctrl+V`.
    pub fn spawn_rich_with_options(
        staging_root: PathBuf,
        allow_files: bool,
        push_initial_clipboard: bool,
        on_local_change: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        Self::spawn_rich_with_focus(
            staging_root,
            allow_files,
            push_initial_clipboard,
            None,
            on_local_change,
        )
    }

    /// Starts the rich clipboard synchronization worker with optional Viewer window focus state.
    /// When `remote_window_focused` is `Some(flag)` and `flag` is `true`, incoming remote copies
    /// from the Host are applied unconditionally without being suppressed by local copy hooks.
    pub fn spawn_rich_with_focus(
        staging_root: PathBuf,
        allow_files: bool,
        push_initial_clipboard: bool,
        remote_window_focused: Option<Arc<AtomicBool>>,
        on_local_change: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        let _ = std::fs::create_dir_all(&staging_root);
        cleanup_stale_clipboard_batches(&staging_root, STALE_BATCH_TTL);
        let canon_staging_root = std::fs::canonicalize(&staging_root).ok();

        let (cmd_tx, cmd_rx) = mpsc::channel::<ClipboardWorkerCmd>();
        let (ready_tx, ready_rx) = mpsc::channel::<anyhow::Result<()>>();

        let focus_flag_handle = remote_window_focused.clone();
        #[cfg(target_os = "windows")]
        {
            Self::spawn_windows_worker(
                staging_root,
                canon_staging_root,
                allow_files,
                push_initial_clipboard,
                remote_window_focused,
                cmd_rx,
                ready_tx,
                on_local_change,
            )?;
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = remote_window_focused;
            Self::spawn_non_windows_worker(
                staging_root,
                canon_staging_root,
                allow_files,
                push_initial_clipboard,
                cmd_rx,
                ready_tx,
                on_local_change,
            )?;
        }

        ready_rx
            .recv()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("clipboard thread exited during startup")))?;
        Ok(Self {
            cmd_tx,
            remote_window_focused: focus_flag_handle,
        })
    }

    #[cfg(target_os = "windows")]
    #[allow(clippy::too_many_arguments)]
    fn spawn_windows_worker(
        staging_root: PathBuf,
        canon_staging_root: Option<PathBuf>,
        allow_files: bool,
        push_initial_clipboard: bool,
        remote_window_focused: Option<Arc<AtomicBool>>,
        cmd_rx: mpsc::Receiver<ClipboardWorkerCmd>,
        ready_tx: mpsc::Sender<anyhow::Result<()>>,
        mut on_local_change: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<()> {
        use crate::win_clipboard::{WinClipboardEngine, WinClipboardRead};

        thread::Builder::new()
            .name("aether-clipboard".into())
            .spawn(move || {
                let mut engine = match WinClipboardEngine::new() {
                    Ok(eng) => {
                        let _ = ready_tx.send(Ok(()));
                        eng
                    }
                    Err(err) => {
                        let _ =
                            ready_tx.send(Err(anyhow::anyhow!("win32 clipboard init failed: {err}")));
                        return;
                    }
                };

                let mut last_fp: Option<ClipboardFingerprint> = None;
                let mut last_seq: Option<u32> = None;
                let mut unsent_baseline = false;
                let mut last_local_emit_at: Option<Instant> = None;
                let mut remote_shield = RecentClipboardShield::default();

                match engine.snapshot(
                    allow_files,
                    &staging_root,
                    canon_staging_root.as_deref(),
                    true,
                ) {
                    WinClipboardRead::Captured(fp, maybe_item) => {
                        last_fp = Some(fp);
                        last_seq = clipboard_sequence_number();
                        if push_initial_clipboard {
                            if let Some(item) = maybe_item.and_then(filter_initial_connect_item) {
                                last_local_emit_at = Some(Instant::now());
                                if !on_local_change(item) {
                                    return;
                                }
                            } else {
                                unsent_baseline = true;
                            }
                        } else {
                            unsent_baseline = true;
                        }
                    }
                    WinClipboardRead::Empty => {
                        last_fp = None;
                        last_seq = clipboard_sequence_number();
                    }
                    WinClipboardRead::OwnedBySelf => {
                        last_seq = clipboard_sequence_number();
                    }
                    WinClipboardRead::Busy => {
                        // Leave `last_seq = None` so the very first 80ms tick retries cleanly!
                    }
                }

                let mut last_snapshot_at = Instant::now();
                let mut pending_seq_settle: Option<(u32, Instant)> = None;
                let mut last_external_change_at: Option<Instant> = None;
                const CLIPBOARD_SETTLE_DELAY: Duration = Duration::from_millis(40);
                const LOCAL_COPY_PROTECT_WINDOW: Duration = Duration::from_millis(450);

                loop {
                    engine.pump_events();
                    let wait_timeout = if pending_seq_settle.is_some() {
                        Duration::from_millis(25)
                    } else {
                        POLL_INTERVAL
                    };
                    let viewer_focused = remote_window_focused
                        .as_ref()
                        .is_some_and(|f| f.load(Ordering::Relaxed));
                    let force_recheck = match cmd_rx.recv_timeout(wait_timeout) {
                        Ok(ClipboardWorkerCmd::ApplyText(remote_text, done)) => {
                            let live_seq = clipboard_sequence_number();
                            if live_seq.is_some() && last_seq.is_some() && live_seq != last_seq {
                                last_external_change_at = Some(Instant::now());
                                last_seq = live_seq;
                            }
                            let local_copy_active = pending_seq_settle.is_some()
                                || last_external_change_at
                                    .is_some_and(|t| t.elapsed() < LOCAL_COPY_PROTECT_WINDOW);
                            if should_skip_remote_apply_for_local_copy(
                                done.is_some(),
                                viewer_focused,
                                local_copy_active,
                            ) {
                                tracing::debug!(
                                    "skipping remote clipboard text overwrite during local copy window"
                                );
                                continue;
                            }
                            let fp = ClipboardFingerprint::Text(
                                *blake3::hash(remote_text.as_bytes()).as_bytes(),
                            );
                            match engine.set_text(&remote_text) {
                                Ok(()) => {
                                    remote_shield.record(fp.clone());
                                    last_fp = Some(fp);
                                    unsent_baseline = false;
                                    pending_seq_settle = None;
                                    last_seq = clipboard_sequence_number();
                                    let _ = engine.take_clipboard_update_event();
                                    last_snapshot_at = Instant::now();
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        "failed to apply remote clipboard text: {err:#}"
                                    );
                                }
                            }
                            if let Some(ack) = done {
                                let _ = ack.send(());
                            }
                            continue;
                        }
                        Ok(ClipboardWorkerCmd::ApplyImagePng(png_bytes, done)) => {
                            let live_seq = clipboard_sequence_number();
                            if live_seq.is_some() && last_seq.is_some() && live_seq != last_seq {
                                last_external_change_at = Some(Instant::now());
                                last_seq = live_seq;
                            }
                            let local_copy_active = pending_seq_settle.is_some()
                                || last_external_change_at
                                    .is_some_and(|t| t.elapsed() < LOCAL_COPY_PROTECT_WINDOW);
                            if should_skip_remote_apply_for_local_copy(
                                done.is_some(),
                                viewer_focused,
                                local_copy_active,
                            ) {
                                tracing::debug!(
                                    "skipping remote clipboard image overwrite during local copy window"
                                );
                                continue;
                            }
                            match decode_png_to_rgba(&png_bytes) {
                                Ok((w, h, rgba)) => {
                                    let fp =
                                        ClipboardFingerprint::Image(rgba_fingerprint(w, h, &rgba));
                                    match engine.set_image_png_and_rgba(w, h, &rgba, &png_bytes) {
                                        Ok(()) => {
                                            tracing::info!(
                                                "applied remote clipboard image ({w}x{h}, PNG+CF_DIBV5+CF_DIB)"
                                            );
                                            remote_shield.record(fp.clone());
                                            last_fp = Some(fp);
                                            unsent_baseline = false;
                                            pending_seq_settle = None;
                                            last_seq = clipboard_sequence_number();
                                            let _ = engine.take_clipboard_update_event();
                                            last_snapshot_at = Instant::now();
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                "failed to apply remote clipboard image: {err:#}"
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        "failed to decode remote clipboard PNG: {err:#}"
                                    );
                                }
                            }
                            if let Some(ack) = done {
                                let _ = ack.send(());
                            }
                            continue;
                        }
                        Ok(ClipboardWorkerCmd::ApplyFiles(paths, done)) => {
                            let live_seq = clipboard_sequence_number();
                            if live_seq.is_some() && last_seq.is_some() && live_seq != last_seq {
                                last_external_change_at = Some(Instant::now());
                                last_seq = live_seq;
                            }
                            let local_copy_active = pending_seq_settle.is_some()
                                || last_external_change_at
                                    .is_some_and(|t| t.elapsed() < LOCAL_COPY_PROTECT_WINDOW);
                            if should_skip_remote_apply_for_local_copy(
                                done.is_some(),
                                viewer_focused,
                                local_copy_active,
                            ) {
                                tracing::debug!(
                                    "skipping remote clipboard files overwrite during local copy window"
                                );
                                continue;
                            }
                            let valid: Vec<PathBuf> =
                                paths.into_iter().filter(|p| p.exists()).collect();
                            if !valid.is_empty() {
                                let fp = ClipboardFingerprint::Files(files_fingerprint(&valid));
                                match engine.set_file_list(&valid) {
                                    Ok(()) => {
                                        tracing::info!(
                                            "applied remote clipboard CF_HDROP ({} item(s))",
                                            valid.len()
                                        );
                                        remote_shield.record(fp.clone());
                                        last_fp = Some(fp);
                                        unsent_baseline = false;
                                        pending_seq_settle = None;
                                        last_seq = clipboard_sequence_number();
                                        let _ = engine.take_clipboard_update_event();
                                        last_snapshot_at = Instant::now();
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            "failed to apply remote clipboard CF_HDROP: {err:#}"
                                        );
                                    }
                                }
                            }
                            if let Some(ack) = done {
                                let _ = ack.send(());
                            }
                            continue;
                        }
                        Ok(ClipboardWorkerCmd::RecheckNow) => true,
                        Err(mpsc::RecvTimeoutError::Timeout) => false,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };

                    let desktop_rebound = engine.ensure_on_active_input_desktop();
                    let wm_updated = engine.take_clipboard_update_event();
                    let seq = clipboard_sequence_number();
                    let seq_advanced = (seq.is_some() && seq != last_seq) || wm_updated;
                    // Zero background `OpenClipboard` polling when OS sequence numbers exist.
                    let periodic_due =
                        seq.is_none() && last_snapshot_at.elapsed() >= Duration::from_millis(750);

                    if seq_advanced && !desktop_rebound {
                        let now = Instant::now();
                        let cur_seq = seq.unwrap_or(0);
                        let is_new_seq = pending_seq_settle.is_none_or(|(s, _)| s != cur_seq);
                        if is_new_seq {
                            pending_seq_settle = Some((cur_seq, now));
                            last_external_change_at = Some(now);
                            continue;
                        }
                        if let Some((_, changed_at)) = pending_seq_settle {
                            if now.duration_since(changed_at) < CLIPBOARD_SETTLE_DELAY {
                                continue;
                            }
                        }
                    }

                    let settle_ready = pending_seq_settle
                        .is_some_and(|(_, changed_at)| changed_at.elapsed() >= CLIPBOARD_SETTLE_DELAY);

                    if !force_recheck
                        && !desktop_rebound
                        && !seq_advanced
                        && !settle_ready
                        && !periodic_due
                    {
                        continue;
                    }
                    last_snapshot_at = Instant::now();

                    match engine.snapshot(
                        allow_files,
                        &staging_root,
                        canon_staging_root.as_deref(),
                        false,
                    ) {
                        WinClipboardRead::Busy => {
                            // Source app (e.g. Snipping Tool / Explorer / WeChat) still holds
                            // `OpenClipboard` — keep `last_seq` untouched and retry gently.
                            pending_seq_settle = Some((seq.unwrap_or(0), Instant::now()));
                            continue;
                        }
                        WinClipboardRead::OwnedBySelf => {
                            pending_seq_settle = None;
                            last_seq = seq;
                        }
                        WinClipboardRead::Empty => {
                            pending_seq_settle = None;
                            last_seq = seq;
                            last_fp = None;
                            unsent_baseline = false;
                        }
                        WinClipboardRead::Captured(fp, maybe_item) => {
                            pending_seq_settle = None;
                            last_seq = seq;
                            if remote_shield.contains(&fp) {
                                last_fp = Some(fp);
                                unsent_baseline = false;
                                continue;
                            }
                            if last_fp.as_ref() == Some(&fp) {
                                // Allow explicit user re-copies (`seq_advanced` / `settle_ready` /
                                // `force_recheck`) of pre-session baseline items or items copied
                                // when `last_local_emit_at` is `None` or >= 450 ms old while
                                // deduplicating multi-format double-commits from Chrome/Explorer/WeChat.
                                let allow_recopy = should_allow_same_fp_recopy(
                                    seq_advanced || settle_ready || force_recheck,
                                    unsent_baseline,
                                    last_local_emit_at,
                                    Instant::now(),
                                );
                                if !allow_recopy {
                                    continue;
                                }
                            }
                            remote_shield.clear();
                            unsent_baseline = false;
                            last_fp = Some(fp);
                            last_local_emit_at = Some(Instant::now());
                            if let Some(item) = maybe_item {
                                if !on_local_change(item) {
                                    break;
                                }
                            }
                        }
                    }
                }
            })?;
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    fn spawn_non_windows_worker(
        staging_root: PathBuf,
        canon_staging_root: Option<PathBuf>,
        allow_files: bool,
        push_initial_clipboard: bool,
        cmd_rx: mpsc::Receiver<ClipboardWorkerCmd>,
        ready_tx: mpsc::Sender<anyhow::Result<()>>,
        mut on_local_change: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<()> {
        use std::borrow::Cow;

        thread::Builder::new()
            .name("aether-clipboard".into())
            .spawn(move || {
                let mut clipboard = match arboard::Clipboard::new() {
                    Ok(cb) => {
                        let _ = ready_tx.send(Ok(()));
                        cb
                    }
                    Err(err) => {
                        let _ =
                            ready_tx.send(Err(anyhow::anyhow!("clipboard unavailable: {err}")));
                        return;
                    }
                };

                let initial = snapshot_clipboard_state_non_win(
                    &mut clipboard,
                    allow_files,
                    &staging_root,
                    canon_staging_root.as_deref(),
                );
                let mut last_fp: Option<ClipboardFingerprint> =
                    initial.as_ref().map(|(fp, _)| fp.clone());
                let mut unsent_baseline = !push_initial_clipboard && last_fp.is_some();
                let mut last_local_emit_at: Option<Instant> = None;
                let mut remote_shield = RecentClipboardShield::default();
                if push_initial_clipboard {
                    if let Some((_, Some(item))) = initial {
                        if let Some(filtered) = filter_initial_connect_item(item) {
                            last_local_emit_at = Some(Instant::now());
                            if !on_local_change(filtered) {
                                return;
                            }
                        } else {
                            unsent_baseline = true;
                        }
                    }
                }

                loop {
                    let recv_res = cmd_rx.recv_timeout(POLL_INTERVAL);
                    match recv_res {
                        Ok(ClipboardWorkerCmd::ApplyText(remote_text, done)) => {
                            let fp = ClipboardFingerprint::Text(
                                *blake3::hash(remote_text.as_bytes()).as_bytes(),
                            );
                            if clipboard.set_text(remote_text).is_ok() {
                                remote_shield.record(fp.clone());
                                last_fp = Some(fp);
                                unsent_baseline = false;
                            }
                            if let Some(ack) = done {
                                let _ = ack.send(());
                            }
                        }
                        Ok(ClipboardWorkerCmd::ApplyImagePng(png_bytes, done)) => {
                            if let Ok((w, h, rgba)) = decode_png_to_rgba(&png_bytes) {
                                let fp = ClipboardFingerprint::Image(rgba_fingerprint(w, h, &rgba));
                                let img = arboard::ImageData {
                                    width: w as usize,
                                    height: h as usize,
                                    bytes: Cow::Owned(rgba),
                                };
                                if clipboard.set_image(img).is_ok() {
                                    remote_shield.record(fp.clone());
                                    last_fp = Some(fp);
                                    unsent_baseline = false;
                                }
                            }
                            if let Some(ack) = done {
                                let _ = ack.send(());
                            }
                        }
                        Ok(ClipboardWorkerCmd::ApplyFiles(paths, done)) => {
                            let valid: Vec<PathBuf> =
                                paths.into_iter().filter(|p| p.exists()).collect();
                            if !valid.is_empty() {
                                let fp = ClipboardFingerprint::Files(files_fingerprint(&valid));
                                if clipboard.set().file_list(&valid).is_ok() {
                                    remote_shield.record(fp.clone());
                                    last_fp = Some(fp);
                                    unsent_baseline = false;
                                }
                            }
                            if let Some(ack) = done {
                                let _ = ack.send(());
                            }
                        }
                        recheck @ (Ok(ClipboardWorkerCmd::RecheckNow)
                        | Err(mpsc::RecvTimeoutError::Timeout)) => {
                            let explicit_recheck = matches!(recheck, Ok(ClipboardWorkerCmd::RecheckNow));
                            let Some((fp, maybe_item)) = snapshot_clipboard_state_non_win(
                                &mut clipboard,
                                allow_files,
                                &staging_root,
                                canon_staging_root.as_deref(),
                            ) else {
                                last_fp = None;
                                unsent_baseline = false;
                                continue;
                            };
                            if remote_shield.contains(&fp) {
                                last_fp = Some(fp);
                                unsent_baseline = false;
                                continue;
                            }
                            if last_fp.as_ref() == Some(&fp)
                                && !should_allow_same_fp_recopy(
                                    explicit_recheck,
                                    unsent_baseline,
                                    last_local_emit_at,
                                    Instant::now(),
                                )
                            {
                                continue;
                            }
                            remote_shield.clear();
                            unsent_baseline = false;
                            last_fp = Some(fp);
                            last_local_emit_at = Some(Instant::now());
                            if let Some(item) = maybe_item {
                                if !on_local_change(item) {
                                    break;
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(())
    }

    /// Updates whether the remote Viewer window is currently focused (when `true`, incoming Host
    /// clipboard items are never skipped due to local translation/clipboard hook sequence bumps).
    pub fn set_remote_window_focused(&self, focused: bool) {
        if let Some(ref flag) = self.remote_window_focused {
            flag.store(focused, Ordering::Relaxed);
        }
    }

    /// Triggers an immediate OS clipboard check (used when the Viewer window regains focus).
    pub fn recheck_now(&self) {
        let _ = self.cmd_tx.send(ClipboardWorkerCmd::RecheckNow);
    }

    /// Writes UTF-8 text received from the peer into the local clipboard.
    pub fn apply_remote(&self, text: String) {
        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
            let _ = self.cmd_tx.send(ClipboardWorkerCmd::ApplyText(text, None));
        }
    }

    /// Synchronously writes UTF-8 text onto the OS clipboard, waiting up to 1.5s for completion
    /// before injecting `Ctrl+V` (used when dropping files onto a remote terminal or file-name edit box).
    pub fn apply_remote_text_sync(&self, text: String) {
        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self
                .cmd_tx
                .send(ClipboardWorkerCmd::ApplyText(text, Some(ack_tx)))
                .is_ok()
            {
                let _ = ack_rx.recv_timeout(APPLY_SYNC_TIMEOUT);
            }
        }
    }

    /// Decodes and writes a PNG image received from the peer into the local clipboard
    /// (`PNG` + `CF_DIBV5` + `CF_DIB`), waiting up to 1.5s for OS `SetClipboardData` completion
    /// so an immediate `Ctrl+V` by the user never races ahead of clipboard injection.
    pub fn apply_remote_image_png(&self, png_bytes: Vec<u8>) {
        if !png_bytes.is_empty() && png_bytes.len() <= MAX_CLIPBOARD_IMAGE_PNG_BYTES {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self
                .cmd_tx
                .send(ClipboardWorkerCmd::ApplyImagePng(png_bytes, Some(ack_tx)))
                .is_ok()
            {
                let _ = ack_rx.recv_timeout(APPLY_SYNC_TIMEOUT);
            }
        }
    }

    /// Places staged local file/folder paths received from the peer onto the OS clipboard
    /// (`CF_HDROP` + `"Preferred DropEffect"`), waiting up to 1.5s for `SetClipboardData` completion.
    pub fn apply_remote_files(&self, staged_paths: Vec<PathBuf>) {
        if !staged_paths.is_empty() {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self
                .cmd_tx
                .send(ClipboardWorkerCmd::ApplyFiles(staged_paths, Some(ack_tx)))
                .is_ok()
            {
                let _ = ack_rx.recv_timeout(APPLY_SYNC_TIMEOUT);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn clipboard_sequence_number() -> Option<u32> {
    std::num::NonZeroU32::new(unsafe {
        windows::Win32::System::DataExchange::GetClipboardSequenceNumber()
    })
    .map(std::num::NonZeroU32::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_png_rgba_lossless_roundtrip_preserves_exact_fingerprint() {
        let (w, h) = (64u32, 32u32);
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                rgba.extend_from_slice(&[
                    (x * 4) as u8,
                    (y * 8) as u8,
                    ((x ^ y) * 3) as u8,
                    if (x + y) % 2 == 0 { 255 } else { 128 },
                ]);
            }
        }
        let fp_before = rgba_fingerprint(w, h, &rgba);
        let png_bytes = encode_rgba_to_png(w, h, &rgba).expect("PNG encode must succeed");
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let (dw, dh, decoded_rgba) =
            decode_png_to_rgba(&png_bytes).expect("PNG decode must succeed");
        assert_eq!((dw, dh), (w, h));
        assert_eq!(decoded_rgba, rgba);
        assert_eq!(rgba_fingerprint(dw, dh, &decoded_rgba), fp_before);
    }

    #[test]
    fn test_rgb_and_indexed_palette_png_expand_cleanly_to_rgba() {
        let mut rgb_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut rgb_png, 2, 1);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&[10, 20, 30, 200, 210, 220]).unwrap();
            w.finish().unwrap();
        }
        let (w, h, rgba) = decode_png_to_rgba(&rgb_png).unwrap();
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgba, vec![10, 20, 30, 255, 200, 210, 220, 255]);

        // Indexed-palette PNG (common in optimized web images copied from browsers!)
        let mut pal_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut pal_png, 2, 1);
            enc.set_color(png::ColorType::Indexed);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_palette(vec![12, 34, 56, 78, 90, 123]);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&[0, 1]).unwrap();
            w.finish().unwrap();
        }
        let (pw, ph, pal_rgba) = decode_png_to_rgba(&pal_png).unwrap();
        assert_eq!((pw, ph), (2, 1));
        assert_eq!(pal_rgba, vec![12, 34, 56, 255, 78, 90, 123, 255]);
    }

    #[test]
    fn test_system_profile_detection_for_unattended_service_staging() {
        assert!(is_windows_system_profile_path(Path::new(
            r"C:\Windows\System32\config\systemprofile\AppData\Local"
        )));
        assert!(is_windows_system_profile_path(Path::new(
            r"c:\windows\syswow64\config\systemprofile\Downloads"
        )));
        assert!(!is_windows_system_profile_path(Path::new(
            r"C:\Users\mingy\AppData\Local"
        )));
        assert!(!is_windows_system_profile_path(Path::new(
            r"C:\Users\Public\AetherDesk\ClipboardCache"
        )));
    }

    #[test]
    fn test_staging_root_echo_shield_and_preflight_limits() {
        let tmp = std::env::temp_dir().join(format!("aether_cb_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let batch = tmp.join("AetherDesk").join("ClipboardCache").join("batch_1");
        std::fs::create_dir_all(&batch).unwrap();
        let staged_file = batch.join("report.pdf");
        std::fs::write(&staged_file, b"hello world").unwrap();

        let root = tmp.join("AetherDesk").join("ClipboardCache");
        let canon = std::fs::canonicalize(&root).ok();
        assert!(is_under_staging_root(&staged_file, &root, canon.as_deref()));

        let user_dir = tmp.join("UserDocs");
        std::fs::create_dir_all(&user_dir).unwrap();
        let user_file = user_dir.join("notes.txt");
        std::fs::write(&user_file, b"12345").unwrap();
        assert!(!is_under_staging_root(&user_file, &root, canon.as_deref()));

        let (count, bytes) = preflight_file_selection(std::slice::from_ref(&user_dir)).unwrap();
        assert_eq!(count, 2); // dir + 1 file
        assert_eq!(bytes, 5);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_content_files_fingerprint_ignores_restaged_directory_and_mtime() {
        let tmp = std::env::temp_dir().join(format!("aether_cb_fp_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let dir_a = tmp.join("AetherDesk").join("ClipboardCache").join("batch_100");
        let dir_b = tmp
            .join("Oink")
            .join("Cache")
            .join("CloudFiles")
            .join("20261211-063547");
        std::fs::create_dir_all(dir_a.join("pkg")).unwrap();
        std::fs::create_dir_all(dir_b.join("pkg")).unwrap();
        std::fs::write(dir_a.join("pkg").join("demo.bin"), b"payload-v1-content").unwrap();
        std::fs::write(dir_b.join("pkg").join("demo.bin"), b"payload-v1-content").unwrap();

        let fp_a = files_fingerprint(&[dir_a.join("pkg")]);
        let fp_b = files_fingerprint(&[dir_b.join("pkg")]);
        assert_eq!(
            fp_a, fp_b,
            "identical files re-staged into another cache path must keep the exact same fingerprint"
        );

        std::fs::write(dir_b.join("pkg").join("demo.bin"), b"payload-v2-changed").unwrap();
        let fp_b_mod = files_fingerprint(&[dir_b.join("pkg")]);
        assert_ne!(fp_a, fp_b_mod, "content change must change fingerprint");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_recent_clipboard_shield_blocks_short_echo_and_clears_on_distinct_copy() {
        let mut shield = RecentClipboardShield::default();
        let fp_a = ClipboardFingerprint::Files([0xAA; 32]);
        let fp_b = ClipboardFingerprint::Files([0xBB; 32]);

        shield.record(fp_a.clone());
        assert!(shield.contains(&fp_a), "freshly applied remote item must suppress immediate echo");
        assert!(!shield.contains(&fp_b));

        // Clearing on a distinct local copy prevents stale entries from blocking round-trip copies.
        shield.clear();
        assert!(!shield.contains(&fp_a));

        // Simulated expired entry older than `RECENT_FINGERPRINT_TTL` is pruned automatically.
        shield.entries.push_back((
            fp_a.clone(),
            Instant::now() - (RECENT_FINGERPRINT_TTL + Duration::from_millis(50)),
        ));
        assert!(!shield.contains(&fp_a));
    }

    #[test]
    fn test_recent_clipboard_shield_covers_text_image_and_files() {
        let mut shield = RecentClipboardShield::default();
        let fp_txt = ClipboardFingerprint::Text([0x11; 32]);
        let fp_img = ClipboardFingerprint::Image([0x22; 32]);
        let fp_file = ClipboardFingerprint::Files([0x33; 32]);

        shield.record(fp_txt.clone());
        shield.record(fp_img.clone());
        shield.record(fp_file.clone());
        assert!(shield.contains(&fp_txt));
        assert!(shield.contains(&fp_img));
        assert!(shield.contains(&fp_file));
    }

    #[test]
    fn test_same_fp_recopy_allows_none_last_emit_and_respects_450ms_window() {
        let now = Instant::now();
        // When `last_local_emit_at` is `None` (e.g., session started empty or after applying a
        // remote item), an explicit sequence change or recheck MUST allow forwarding the item!
        assert!(should_allow_same_fp_recopy(true, false, None, now));
        assert!(!should_allow_same_fp_recopy(false, false, None, now));
        assert!(!should_allow_same_fp_recopy(
            true,
            false,
            Some(now - Duration::from_millis(120)),
            now
        ));
        assert!(should_allow_same_fp_recopy(
            true,
            false,
            Some(now - Duration::from_millis(500)),
            now
        ));
        assert!(should_allow_same_fp_recopy(
            true,
            true,
            Some(now - Duration::from_millis(50)),
            now
        ));
    }

    #[test]
    fn test_focused_viewer_window_never_drops_incoming_host_clipboard() {
        // Focused Viewer window overrides `LOCAL_COPY_PROTECT_WINDOW` so local translation or
        // clipboard tools bumping sequence numbers on Ctrl+C never block Host -> Viewer copies.
        assert!(!should_skip_remote_apply_for_local_copy(false, true, true));
        // Unfocused Viewer still defers async overwrites while user is copying locally outside.
        assert!(should_skip_remote_apply_for_local_copy(false, false, true));
        // Explicit sync applies (images/files) and quiet periods always apply.
        assert!(!should_skip_remote_apply_for_local_copy(true, false, true));
        assert!(!should_skip_remote_apply_for_local_copy(false, false, false));
    }
}
