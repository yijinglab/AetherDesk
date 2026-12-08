//! Bidirectional rich clipboard bridge supporting UTF-8 text, lossless PNG images
//! (screenshots, browser "Copy Image", design tools), and `CF_HDROP` multi-file/directory
//! copy-paste (`Ctrl+C` -> remote `Ctrl+V`).

use aether_proto::{
    MAX_CLIPBOARD_FILE_BATCH_BYTES, MAX_CLIPBOARD_FILE_BATCH_ITEMS,
    MAX_CLIPBOARD_IMAGE_PIXELS, MAX_CLIPBOARD_IMAGE_PNG_BYTES, MAX_CLIPBOARD_TEXT_BYTES,
};
use std::{
    borrow::Cow,
    io::Cursor,
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const STALE_BATCH_TTL: Duration = Duration::from_secs(2 * 3600);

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

#[derive(Debug, Clone)]
enum RemoteClipboardApply {
    Text(String),
    ImagePng(Vec<u8>),
    Files(Vec<PathBuf>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipboardFingerprint {
    Text([u8; 32]),
    Image([u8; 32]),
    Files([u8; 32]),
}

/// Returns the isolated directory used to materialize incoming remote clipboard file batches
/// (`%LOCALAPPDATA%\AetherDesk\ClipboardCache` on Windows) so staged `CF_HDROP` paths are cleanly
/// separated from user downloads and never trigger echo-back loops.
pub fn clipboard_staging_root() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("AetherDesk")
                .join("ClipboardCache");
        }
    }
    std::env::temp_dir()
        .join("AetherDesk")
        .join("ClipboardCache")
}

/// Removes staged `batch_*` directories under `root` older than `max_age` so disk usage stays bounded.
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
        if !s.starts_with("batch_") {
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
/// round-tripped through lossless PNG + `CF_DIBV5` matches identically and never echoes back.
pub fn rgba_fingerprint(width: u32, height: u32, rgba: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&width.to_le_bytes());
    hasher.update(&height.to_le_bytes());
    hasher.update(rgba);
    *hasher.finalize().as_bytes()
}

/// Computes a metadata fingerprint over a `CF_HDROP` path list `(path, is_dir, size, mtime_ns)`.
pub fn files_fingerprint(paths: &[PathBuf]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for p in paths {
        hasher.update(p.to_string_lossy().as_bytes());
        hasher.update(&[0xFF]);
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            hasher.update(&[u8::from(meta.is_dir())]);
            hasher.update(&meta.len().to_le_bytes());
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            hasher.update(&mtime_ns.to_le_bytes());
        }
    }
    *hasher.finalize().as_bytes()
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
    decoder.set_transformations(png::Transformations::ALPHA | png::Transformations::STRIP_16);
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

fn is_under_staging_root(path: &Path, staging_root: &Path, canon_root: Option<&Path>) -> bool {
    if path.starts_with(staging_root) {
        return true;
    }
    if let (Some(c_root), Ok(c_path)) = (canon_root, std::fs::canonicalize(path)) {
        if c_path.starts_with(c_root) {
            return true;
        }
    }
    // Fallback component check in case `\?\` prefix differs on Windows
    path.components().any(|c| c.as_os_str() == "ClipboardCache")
        && path.components().any(|c| c.as_os_str() == "AetherDesk")
}

/// Fast pre-flight walk checking whether a copied `CF_HDROP` selection fits within automatic
/// clipboard sync limits (`<= 128` entries and `<= 512 MiB`). Skips symlinks to prevent cycles.
fn preflight_file_selection(roots: &[PathBuf]) -> Result<(usize, u64), String> {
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

/// Inspects the OS clipboard in `Files (CF_HDROP) -> Non-Empty Text -> Image` priority order.
///
/// Priority rationale:
/// 1. `CF_HDROP` first so copying files/images in Explorer or IM apps preserves file paste (`Ctrl+V`).
/// 2. `CF_UNICODETEXT` before `CF_DIBV5`/`PNG` because spreadsheet/office suites (Excel, WPS, Word)
///    place BOTH text AND a bitmap preview of the copied cells on the clipboard simultaneously;
///    checking text second ensures spreadsheet copies remain editable text rather than turning into bitmaps,
///    while screenshots (`Win+Shift+S`, Snipaste) and browser `"Copy Image"` have no `CF_UNICODETEXT`
///    and fall straight through to lossless PNG image sync!
fn snapshot_clipboard_state(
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
                    // Remotely staged batch in our own ClipboardCache: record fingerprint, never echo!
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

/// Owns a dedicated OS clipboard worker thread supporting text, images, and files.
///
/// Cloning [`ClipboardBridge`] shares the sender channel to the same worker thread; dropping all
/// clones stops the worker thread cleanly.
#[derive(Clone)]
pub struct ClipboardBridge {
    apply_tx: mpsc::Sender<RemoteClipboardApply>,
}

impl ClipboardBridge {
    /// Legacy text-only constructor preserved for callers that only handle `String`.
    pub fn spawn(
        mut on_local_text: impl FnMut(String) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        Self::spawn_rich(clipboard_staging_root(), false, move |item| match item {
            ClipboardItem::Text(t) => on_local_text(t),
            _ => true,
        })
    }

    /// Starts the rich clipboard synchronization worker (`Text` + `ImagePng` + optional `Files`).
    pub fn spawn_rich(
        staging_root: PathBuf,
        allow_files: bool,
        mut on_local_change: impl FnMut(ClipboardItem) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        let _ = std::fs::create_dir_all(&staging_root);
        cleanup_stale_clipboard_batches(&staging_root, STALE_BATCH_TTL);
        let canon_staging_root = std::fs::canonicalize(&staging_root).ok();

        let (apply_tx, apply_rx) = mpsc::channel::<RemoteClipboardApply>();
        let (ready_tx, ready_rx) = mpsc::channel::<anyhow::Result<()>>();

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

                // Seed initial fingerprint so pre-existing clipboard contents at session start
                // are not spuriously pushed before the user actually presses Ctrl+C.
                let mut last_fp: Option<ClipboardFingerprint> = snapshot_clipboard_state(
                    &mut clipboard,
                    allow_files,
                    &staging_root,
                    canon_staging_root.as_deref(),
                )
                .map(|(fp, _)| fp);
                let mut last_seq = clipboard_sequence_number();

                loop {
                    match apply_rx.recv_timeout(POLL_INTERVAL) {
                        Ok(remote_cmd) => {
                            match remote_cmd {
                                RemoteClipboardApply::Text(remote_text) => {
                                    let fp = ClipboardFingerprint::Text(
                                        *blake3::hash(remote_text.as_bytes()).as_bytes(),
                                    );
                                    if last_fp.as_ref() != Some(&fp) {
                                        if let Err(err) = clipboard.set_text(remote_text) {
                                            tracing::debug!(
                                                "failed to apply remote clipboard text: {err}"
                                            );
                                        } else {
                                            last_fp = Some(fp);
                                        }
                                    }
                                }
                                RemoteClipboardApply::ImagePng(png_bytes) => {
                                    match decode_png_to_rgba(&png_bytes) {
                                        Ok((w, h, rgba)) => {
                                            let fp = ClipboardFingerprint::Image(rgba_fingerprint(
                                                w, h, &rgba,
                                            ));
                                            if last_fp.as_ref() != Some(&fp) {
                                                let img = arboard::ImageData {
                                                    width: w as usize,
                                                    height: h as usize,
                                                    bytes: Cow::Owned(rgba),
                                                };
                                                if let Err(err) = clipboard.set_image(img) {
                                                    tracing::debug!(
                                                        "failed to apply remote clipboard image: {err}"
                                                    );
                                                } else {
                                                    last_fp = Some(fp);
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            tracing::debug!(
                                                "failed to decode remote clipboard PNG: {err}"
                                            );
                                        }
                                    }
                                }
                                RemoteClipboardApply::Files(paths) => {
                                    let valid: Vec<PathBuf> =
                                        paths.into_iter().filter(|p| p.exists()).collect();
                                    if !valid.is_empty() {
                                        let fp =
                                            ClipboardFingerprint::Files(files_fingerprint(&valid));
                                        if let Err(err) = clipboard.set().file_list(&valid) {
                                            tracing::debug!(
                                                "failed to apply remote clipboard file_list: {err}"
                                            );
                                        } else {
                                            last_fp = Some(fp);
                                        }
                                    }
                                }
                            }
                            last_seq = clipboard_sequence_number();
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let seq = clipboard_sequence_number();
                            if seq.is_some() && seq == last_seq {
                                continue;
                            }
                            last_seq = seq;
                            let Some((fp, maybe_item)) = snapshot_clipboard_state(
                                &mut clipboard,
                                allow_files,
                                &staging_root,
                                canon_staging_root.as_deref(),
                            ) else {
                                continue;
                            };
                            if last_fp.as_ref() == Some(&fp) {
                                continue;
                            }
                            last_fp = Some(fp);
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

        ready_rx
            .recv()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("clipboard thread exited during startup")))?;
        Ok(Self { apply_tx })
    }

    /// Writes UTF-8 text received from the peer into the local clipboard.
    pub fn apply_remote(&self, text: String) {
        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
            let _ = self.apply_tx.send(RemoteClipboardApply::Text(text));
        }
    }

    /// Decodes and writes a PNG image received from the peer into the local clipboard (`PNG` + `CF_DIBV5`).
    pub fn apply_remote_image_png(&self, png_bytes: Vec<u8>) {
        if !png_bytes.is_empty() && png_bytes.len() <= MAX_CLIPBOARD_IMAGE_PNG_BYTES {
            let _ = self.apply_tx.send(RemoteClipboardApply::ImagePng(png_bytes));
        }
    }

    /// Places staged local file/folder paths received from the peer onto the OS clipboard (`CF_HDROP`).
    pub fn apply_remote_files(&self, staged_paths: Vec<PathBuf>) {
        if !staged_paths.is_empty() {
            let _ = self.apply_tx.send(RemoteClipboardApply::Files(staged_paths));
        }
    }
}

fn clipboard_sequence_number() -> Option<u32> {
    #[cfg(target_os = "windows")]
    {
        Some(unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() })
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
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
    fn test_rgb_without_alpha_png_expands_cleanly_to_opaque_rgba() {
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
}
