//! Lazy / on-demand clipboard offer registry, streaming pull client/server, Windows OLE
//! `IStream` byte-range streamer, and zero-disk Host-to-Host stream relay.
//!
//! Core invariant: copying files or images (`Ctrl+C` / `Cmd+C`) NEVER hashes file contents,
//! NEVER transmits payload bytes, and NEVER writes temporary staging files on the peer until
//! an explicit paste (`Ctrl+V` / `Cmd+V` / OLE `IStream::Read` / toolbar pull) occurs.

use crate::{
    build_file_batch_manifest_blocking, open_clipboard_source_file, prune_old_clipboard_batches,
    read_file_frame, write_file_frame, CLIPBOARD_BATCH_COUNTER,
};
use aether_proto::{
    sanitize_filename, sanitize_relative_clipboard_path, ClipboardFileEntry, ClipboardOfferMeta,
    FileTransferFrame, LazyClipboardFileMeta, FILE_CHUNK_BYTES, MAX_CLIPBOARD_FILE_BATCH_BYTES,
    MAX_CLIPBOARD_FILE_BATCH_ITEMS, MAX_CLIPBOARD_FILE_RANGE_BYTES, MAX_CLIPBOARD_IMAGE_PIXELS,
    MAX_CLIPBOARD_IMAGE_PNG_BYTES, MAX_CLIPBOARD_LAZY_FILE_BATCH_BYTES,
    MAX_CLIPBOARD_LAZY_FILE_BATCH_ITEMS,
};
use anyhow::Context;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use parking_lot::Mutex;
use std::{
    collections::{HashSet, VecDeque},
    io::SeekFrom,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const MAX_STORED_OFFERS: usize = 6;
const LAZY_FILE_MAX_DEPTH: usize = 24;
const LAZY_IO_STEP_TIMEOUT: Duration = Duration::from_secs(20);

/// Local source entry paired with its sanitized wire metadata.
#[derive(Debug, Clone)]
pub struct LazyFileEntrySource {
    pub meta: LazyClipboardFileMeta,
    pub local_path: Option<PathBuf>,
}

/// Stored local file/folder clipboard offer ready to serve either whole-batch pulls (`CF_HDROP` /
/// `file-url` / Host-to-Host relay) or random-access byte-range streams (`OLE IStream`).
#[derive(Debug, Clone)]
pub struct StoredFileOffer {
    pub roots: Vec<PathBuf>,
    pub entries: Vec<LazyFileEntrySource>,
    pub total_bytes: u64,
    pub top_level_count: u32,
}

#[derive(Debug, Clone)]
enum StoredOfferBody {
    Image {
        width: u32,
        height: u32,
        png_bytes: Arc<Vec<u8>>,
    },
    Files(Arc<StoredFileOffer>),
}

#[derive(Debug, Clone)]
struct StoredOfferSlot {
    offer_id: u64,
    body: StoredOfferBody,
}

/// Thread-safe bounded store of recently copied local lazy clipboard offers (up to 6 offers)
/// used by both Host and Viewer to serve incoming `ClipboardPull*` requests on demand.
#[derive(Debug, Clone, Default)]
pub struct LocalClipboardOfferStore {
    next_id: Arc<AtomicU64>,
    slots: Arc<Mutex<VecDeque<StoredOfferSlot>>>,
}

impl LocalClipboardOfferStore {
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            slots: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STORED_OFFERS))),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn push_slot(&self, offer_id: u64, body: StoredOfferBody) {
        let mut g = self.slots.lock();
        while g.len() >= MAX_STORED_OFFERS {
            g.pop_front();
        }
        g.push_back(StoredOfferSlot { offer_id, body });
    }

    /// Registers a locally captured PNG image without transmitting it over the network yet.
    pub fn register_image(
        &self,
        width: u32,
        height: u32,
        png_bytes: Vec<u8>,
    ) -> (u64, ClipboardOfferMeta) {
        let est_bytes = png_bytes.len() as u64;
        let offer_id = self.alloc_id();
        self.push_slot(
            offer_id,
            StoredOfferBody::Image {
                width,
                height,
                png_bytes: Arc::new(png_bytes),
            },
        );
        (
            offer_id,
            ClipboardOfferMeta::Image {
                width,
                height,
                est_bytes,
            },
        )
    }

    /// Walks `roots` using **stat-only** metadata (`symlink_metadata` + `read_dir`, ZERO file
    /// content reads / ZERO hashing) and registers a lazy file batch up to 8 GiB / 4096 entries.
    pub fn register_files_from_roots(
        &self,
        roots: &[PathBuf],
    ) -> anyhow::Result<Option<(u64, ClipboardOfferMeta)>> {
        let Some((meta, stored)) = build_lazy_file_offer_meta(roots)? else {
            return Ok(None);
        };
        let offer_id = self.alloc_id();
        self.push_slot(offer_id, StoredOfferBody::Files(Arc::new(stored)));
        Ok(Some((offer_id, meta)))
    }

    pub fn get_image(&self, offer_id: u64) -> Option<(u32, u32, Arc<Vec<u8>>)> {
        let g = self.slots.lock();
        g.iter().rev().find_map(|s| {
            if s.offer_id == offer_id {
                if let StoredOfferBody::Image {
                    width,
                    height,
                    png_bytes,
                } = &s.body
                {
                    return Some((*width, *height, Arc::clone(png_bytes)));
                }
            }
            None
        })
    }

    pub fn get_files(&self, offer_id: u64) -> Option<Arc<StoredFileOffer>> {
        let g = self.slots.lock();
        g.iter().rev().find_map(|s| {
            if s.offer_id == offer_id {
                if let StoredOfferBody::Files(f) = &s.body {
                    return Some(Arc::clone(f));
                }
            }
            None
        })
    }

    pub fn get_file_entry(
        &self,
        offer_id: u64,
        entry_index: u32,
    ) -> Option<(LazyClipboardFileMeta, PathBuf)> {
        let files = self.get_files(offer_id)?;
        let entry = files.entries.get(entry_index as usize)?;
        let path = entry.local_path.as_ref()?.clone();
        Some((entry.meta.clone(), path))
    }

    pub fn clear(&self) {
        self.slots.lock().clear();
    }
}

/// Stat-only recursive metadata collector for lazy file clipboard offers (`<= 4096` entries and
/// `<= 8 GiB`, depth `<= 24`, skipping symlinks). Performs **zero** file-content reads.
pub fn build_lazy_file_offer_meta(
    roots: &[PathBuf],
) -> anyhow::Result<Option<(ClipboardOfferMeta, StoredFileOffer)>> {
    if roots.is_empty() {
        return Ok(None);
    }

    #[cfg(target_os = "windows")]
    let _imp = crate::win_impersonate::ConsoleUserImpersonationGuard::try_enter();

    let mut used_top_names: HashSet<String> = HashSet::new();
    let mut entries: Vec<LazyFileEntrySource> = Vec::new();
    let mut total_bytes = 0u64;
    let mut top_level_count = 0u32;

    let unique_top_name = |raw_name: &str, used: &mut HashSet<String>| -> Option<String> {
        let base = sanitize_filename(raw_name)?;
        if used.insert(base.clone()) {
            return Some(base);
        }
        let (stem, ext) = match base.rfind('.') {
            Some(idx) if idx > 0 => (&base[..idx], &base[idx + 1..]),
            _ => (base.as_str(), ""),
        };
        for n in 1..1000u32 {
            let cand = if ext.is_empty() {
                format!("{stem} ({n})")
            } else {
                format!("{stem} ({n}).{ext}")
            };
            if used.insert(cand.clone()) {
                return Some(cand);
            }
        }
        None
    };

    for root in roots {
        let Ok(meta) = std::fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(raw_leaf) = root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(top_name) = unique_top_name(raw_leaf, &mut used_top_names) else {
            continue;
        };
        top_level_count = top_level_count.saturating_add(1);

        let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.clone(), top_name, 0)];
        while let Some((cur_path, rel_path, depth)) = stack.pop() {
            if depth > LAZY_FILE_MAX_DEPTH {
                anyhow::bail!("剪贴板文件夹层级超过 {LAZY_FILE_MAX_DEPTH} 层");
            }
            let Ok(cur_meta) = std::fs::symlink_metadata(&cur_path) else {
                continue;
            };
            let ft = cur_meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if entries.len() >= MAX_CLIPBOARD_LAZY_FILE_BATCH_ITEMS {
                anyhow::bail!(
                    "剪贴板所选文件超过 {MAX_CLIPBOARD_LAZY_FILE_BATCH_ITEMS} 项上限，请打包或用[文件]传输"
                );
            }
            let modified_unix = cur_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if ft.is_file() {
                let fsize = cur_meta.len();
                total_bytes = total_bytes
                    .checked_add(fsize)
                    .context("clipboard file batch size overflow")?;
                if total_bytes > MAX_CLIPBOARD_LAZY_FILE_BATCH_BYTES {
                    anyhow::bail!(
                        "剪贴板文件总大小超过 {} GB 上限，请用[文件]传输",
                        MAX_CLIPBOARD_LAZY_FILE_BATCH_BYTES >> 30
                    );
                }
                entries.push(LazyFileEntrySource {
                    meta: LazyClipboardFileMeta {
                        rel_path,
                        is_dir: false,
                        file_size: fsize,
                        modified_unix,
                    },
                    local_path: Some(cur_path),
                });
            } else if ft.is_dir() {
                entries.push(LazyFileEntrySource {
                    meta: LazyClipboardFileMeta {
                        rel_path: rel_path.clone(),
                        is_dir: true,
                        file_size: 0,
                        modified_unix,
                    },
                    local_path: None,
                });
                let Ok(rd) = std::fs::read_dir(&cur_path) else {
                    continue;
                };
                let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                children.sort();
                for child in children.into_iter().rev() {
                    let Some(c_leaf) = child.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let Some(clean_child) = sanitize_filename(c_leaf) else {
                        continue;
                    };
                    let child_rel = format!("{rel_path}/{clean_child}");
                    if sanitize_relative_clipboard_path(&child_rel).is_some() {
                        stack.push((child, child_rel, depth + 1));
                    }
                }
            }
        }
    }

    if entries.is_empty() || top_level_count == 0 {
        return Ok(None);
    }

    let wire_entries: Vec<LazyClipboardFileMeta> = entries.iter().map(|e| e.meta.clone()).collect();
    let offer_meta = ClipboardOfferMeta::Files {
        entries: wire_entries,
        total_bytes,
        top_level_count,
    };
    let stored = StoredFileOffer {
        roots: roots.to_vec(),
        entries,
        total_bytes,
        top_level_count,
    };
    Ok(Some((offer_meta, stored)))
}

async fn write_declined(tx: &mut SendStream, reason: &str) {
    let _ = write_file_frame(
        tx,
        &FileTransferFrame::Accept {
            accepted: false,
            reason: Some(reason.to_string()),
        },
    )
    .await;
    let _ = tx.finish();
}

/// Serves an incoming `FileTransferFrame::ClipboardPullImage { offer_id }` from `store`.
pub async fn serve_clipboard_pull_image(
    mut tx: SendStream,
    mut rx: RecvStream,
    store: &LocalClipboardOfferStore,
    offer_id: u64,
    allowed: bool,
) -> anyhow::Result<()> {
    let _ = tx.set_priority(-8);
    if !allowed {
        write_declined(&mut tx, "clipboard sync disabled").await;
        return Ok(());
    }
    let Some((width, height, png_bytes)) = store.get_image(offer_id) else {
        write_declined(&mut tx, "clipboard image offer expired").await;
        return Ok(());
    };
    let hash = *blake3::hash(&png_bytes).as_bytes();
    write_file_frame(
        &mut tx,
        &FileTransferFrame::ClipboardImageOffer {
            width,
            height,
            png_size: png_bytes.len() as u64,
            blake3_hash: hash,
        },
    )
    .await?;
    match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx)).await?? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        _ => {
            let _ = tx.finish();
            return Ok(());
        }
    }
    for chunk in png_bytes.chunks(FILE_CHUNK_BYTES) {
        tokio::time::timeout(
            LAZY_IO_STEP_TIMEOUT,
            write_file_frame(
                &mut tx,
                &FileTransferFrame::Chunk {
                    data: chunk.to_vec(),
                },
            ),
        )
        .await??;
    }
    let _ = tx.finish();
    let _ = tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx)).await;
    Ok(())
}

/// Serves an incoming `FileTransferFrame::ClipboardPullFiles { offer_id }` for whole-batch
/// `CF_HDROP` / `file-url` staging or cross-device Host-to-Host relay.
pub async fn serve_clipboard_pull_files(
    mut tx: SendStream,
    mut rx: RecvStream,
    store: &LocalClipboardOfferStore,
    offer_id: u64,
    allowed: bool,
) -> anyhow::Result<()> {
    let _ = tx.set_priority(-10);
    if !allowed {
        write_declined(&mut tx, "clipboard file sync disabled").await;
        return Ok(());
    }
    let Some(stored) = store.get_files(offer_id) else {
        write_declined(&mut tx, "clipboard file offer expired").await;
        return Ok(());
    };
    if stored.entries.len() > MAX_CLIPBOARD_FILE_BATCH_ITEMS
        || stored.total_bytes > MAX_CLIPBOARD_FILE_BATCH_BYTES
    {
        write_declined(
            &mut tx,
            &format!(
                "文件超过落盘粘贴上限 ({} 项 / {} MB)，请在资源管理器中直接粘贴或使用[文件]传输",
                MAX_CLIPBOARD_FILE_BATCH_ITEMS,
                MAX_CLIPBOARD_FILE_BATCH_BYTES >> 20
            ),
        )
        .await;
        return Ok(());
    }
    let roots = stored.roots.clone();
    let manifest_res = tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "windows")]
        let _imp = crate::win_impersonate::ConsoleUserImpersonationGuard::try_enter();
        build_file_batch_manifest_blocking(
            roots,
            MAX_CLIPBOARD_FILE_BATCH_ITEMS,
            MAX_CLIPBOARD_FILE_BATCH_BYTES,
            16,
            None,
        )
    })
    .await?;
    let Some(manifest) = (match manifest_res {
        Ok(m) => m,
        Err(err) => {
            write_declined(&mut tx, &err.to_string()).await;
            return Ok(());
        }
    }) else {
        write_declined(&mut tx, "clipboard files no longer exist").await;
        return Ok(());
    };

    let wire_entries: Vec<ClipboardFileEntry> =
        manifest.entries.iter().map(|(e, _)| e.clone()).collect();
    write_file_frame(
        &mut tx,
        &FileTransferFrame::ClipboardFilesOffer {
            entries: wire_entries,
            total_bytes: manifest.total_bytes,
        },
    )
    .await?;

    match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx)).await?? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        _ => {
            let _ = tx.finish();
            return Ok(());
        }
    }

    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    for (entry, maybe_src) in manifest.entries {
        if entry.is_dir || entry.file_size == 0 {
            continue;
        }
        let Some(src_path) = maybe_src else {
            continue;
        };
        let mut file = open_clipboard_source_file(&src_path).await?;
        let mut sent_file = 0u64;
        while sent_file < entry.file_size {
            let want = (entry.file_size - sent_file).min(FILE_CHUNK_BYTES as u64) as usize;
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                let _ = tx.reset(3u32.into());
                anyhow::bail!("clipboard file {} shrank while serving pull", entry.rel_path);
            }
            tokio::time::timeout(
                LAZY_IO_STEP_TIMEOUT,
                write_file_frame(
                    &mut tx,
                    &FileTransferFrame::Chunk {
                        data: buf[..n].to_vec(),
                    },
                ),
            )
            .await??;
            sent_file += n as u64;
        }
    }
    let _ = tx.finish();
    let _ = tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx)).await;
    Ok(())
}

/// Serves a reusable byte-range BiStream initiated by `FileTransferFrame::ClipboardPullFileRange`.
/// Caches the open file handle across consecutive requests on the same stream for full sequential
/// speed during Windows OLE `CFSTR_FILECONTENTS` `IStream::Read` (up to 8 GiB / 4096 items, zero
/// pre-hashing, zero staging copy).
pub async fn serve_clipboard_pull_file_range(
    mut tx: SendStream,
    mut rx: RecvStream,
    store: &LocalClipboardOfferStore,
    initial_offer_id: u64,
    initial_entry_index: u32,
    initial_offset: u64,
    initial_len: u32,
    allowed: bool,
) -> anyhow::Result<()> {
    let _ = tx.set_priority(-10);
    if !allowed {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::ClipboardFileRangeData {
                ok: false,
                data: Vec::new(),
                error: Some("clipboard file sync disabled".into()),
            },
        )
        .await;
        let _ = tx.finish();
        return Ok(());
    }

    let mut open_file: Option<(u64, u32, tokio::fs::File, u64)> = None;
    let mut next_req = Some((
        initial_offer_id,
        initial_entry_index,
        initial_offset,
        initial_len,
    ));

    while let Some((offer_id, entry_index, offset, req_len)) = next_req.take() {
        let clamped_len = req_len.min(MAX_CLIPBOARD_FILE_RANGE_BYTES) as usize;
        let resp = async {
            let need_open = !matches!(
                open_file,
                Some((oid, eidx, _, _)) if oid == offer_id && eidx == entry_index
            );
            if need_open {
                let Some((meta, path)) = store.get_file_entry(offer_id, entry_index) else {
                    return FileTransferFrame::ClipboardFileRangeData {
                        ok: false,
                        data: Vec::new(),
                        error: Some("clipboard file offer expired or invalid index".into()),
                    };
                };
                if meta.is_dir {
                    return FileTransferFrame::ClipboardFileRangeData {
                        ok: true,
                        data: Vec::new(),
                        error: None,
                    };
                }
                match open_clipboard_source_file(&path).await {
                    Ok(f) => open_file = Some((offer_id, entry_index, f, 0)),
                    Err(err) => {
                        return FileTransferFrame::ClipboardFileRangeData {
                            ok: false,
                            data: Vec::new(),
                            error: Some(format!("cannot open source file: {err}")),
                        };
                    }
                }
            }
            let Some((_, _, ref mut file, ref mut cur_pos)) = open_file else {
                return FileTransferFrame::ClipboardFileRangeData {
                    ok: false,
                    data: Vec::new(),
                    error: Some("file handle unavailable".into()),
                };
            };
            if *cur_pos != offset {
                if let Err(err) = file.seek(SeekFrom::Start(offset)).await {
                    return FileTransferFrame::ClipboardFileRangeData {
                        ok: false,
                        data: Vec::new(),
                        error: Some(format!("seek failed: {err}")),
                    };
                }
                *cur_pos = offset;
            }
            let mut out = vec![0u8; clamped_len];
            let mut filled = 0usize;
            while filled < clamped_len {
                match file.read(&mut out[filled..]).await {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) => {
                        return FileTransferFrame::ClipboardFileRangeData {
                            ok: false,
                            data: Vec::new(),
                            error: Some(format!("read failed: {err}")),
                        };
                    }
                }
            }
            out.truncate(filled);
            *cur_pos = cur_pos.saturating_add(filled as u64);
            FileTransferFrame::ClipboardFileRangeData {
                ok: true,
                data: out,
                error: None,
            }
        }
        .await;

        let ok = matches!(resp, FileTransferFrame::ClipboardFileRangeData { ok: true, .. });
        tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, write_file_frame(&mut tx, &resp)).await??;
        if !ok {
            break;
        }

        match tokio::time::timeout(Duration::from_secs(60), read_file_frame(&mut rx)).await {
            Ok(Ok(FileTransferFrame::ClipboardPullFileRange {
                offer_id,
                entry_index,
                offset,
                len,
            })) => {
                next_req = Some((offer_id, entry_index, offset, len));
            }
            _ => break,
        }
    }

    let _ = tx.finish();
    Ok(())
}

/// Pulls a lazily announced clipboard PNG image (`offer_id`) from `conn` and verifies its BLAKE3.
pub async fn pull_clipboard_image(
    conn: &Connection,
    offer_id: u64,
) -> anyhow::Result<(u32, u32, Vec<u8>)> {
    let (mut tx, mut rx) = tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
        .await
        .map_err(|_| anyhow::anyhow!("timed out opening clipboard image pull stream"))?
        .context("failed to open clipboard image pull stream")?;
    let _ = tx.set_priority(-8);

    write_file_frame(&mut tx, &FileTransferFrame::ClipboardPullImage { offer_id }).await?;

    let (width, height, png_size, blake3_hash) =
        match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx)).await?? {
            FileTransferFrame::ClipboardImageOffer {
                width,
                height,
                png_size,
                blake3_hash,
            } => (width, height, png_size, blake3_hash),
            FileTransferFrame::Accept {
                accepted: false,
                reason,
            } => anyhow::bail!(
                "{}",
                reason.unwrap_or_else(|| "peer declined clipboard image pull".into())
            ),
            other => anyhow::bail!("unexpected response to ClipboardPullImage: {other:?}"),
        };

    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > MAX_CLIPBOARD_IMAGE_PIXELS
        || png_size == 0
        || png_size > MAX_CLIPBOARD_IMAGE_PNG_BYTES as u64
    {
        write_declined(&mut tx, "image bounds exceeded").await;
        anyhow::bail!("clipboard image ({width}x{height}, {png_size} bytes) out of bounds");
    }

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    let mut png_bytes = Vec::with_capacity(png_size as usize);
    let mut hasher = blake3::Hasher::new();
    while (png_bytes.len() as u64) < png_size {
        match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx)).await?? {
            FileTransferFrame::Chunk { data } => {
                if data.is_empty() || (png_bytes.len() as u64) + (data.len() as u64) > png_size {
                    anyhow::bail!("clipboard image pull chunk exceeds announced size");
                }
                hasher.update(&data);
                png_bytes.extend_from_slice(&data);
            }
            _ => anyhow::bail!("unexpected frame during clipboard image pull"),
        }
    }
    if *hasher.finalize().as_bytes() != blake3_hash {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::Complete {
                ok: false,
                saved_name: String::new(),
                error: Some("BLAKE3 mismatch".into()),
            },
        )
        .await;
        let _ = tx.finish();
        anyhow::bail!("BLAKE3 hash mismatch on pulled clipboard image");
    }
    let _ = write_file_frame(
        &mut tx,
        &FileTransferFrame::Complete {
            ok: true,
            saved_name: "clipboard.png".into(),
            error: None,
        },
    )
    .await;
    let _ = tx.finish();
    Ok((width, height, png_bytes))
}

/// Pulls a lazily announced file batch (`offer_id`) from `conn` into `clipboard_cache_dir/batch_*`,
/// returning `Ok(Some((top_level_paths, total_bytes)))` or `Ok(None)` if cancelled via `cancel`.
pub async fn pull_clipboard_files_to_cache(
    conn: &Connection,
    offer_id: u64,
    clipboard_cache_dir: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(u64, u64) + Send,
) -> anyhow::Result<Option<(Vec<PathBuf>, u64)>> {
    if cancel.load(Ordering::Acquire) {
        return Ok(None);
    }
    let (mut tx, mut rx) = tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
        .await
        .map_err(|_| anyhow::anyhow!("timed out opening clipboard files pull stream"))?
        .context("failed to open clipboard files pull stream")?;
    let _ = tx.set_priority(-10);

    write_file_frame(&mut tx, &FileTransferFrame::ClipboardPullFiles { offer_id }).await?;

    let (entries, total_bytes) =
        match tokio::time::timeout(Duration::from_secs(30), read_file_frame(&mut rx)).await?? {
            FileTransferFrame::ClipboardFilesOffer {
                entries,
                total_bytes,
            } => (entries, total_bytes),
            FileTransferFrame::Accept {
                accepted: false,
                reason,
            } => anyhow::bail!(
                "{}",
                reason.unwrap_or_else(|| "peer declined clipboard files pull".into())
            ),
            other => anyhow::bail!("unexpected response to ClipboardPullFiles: {other:?}"),
        };

    if entries.is_empty()
        || entries.len() > MAX_CLIPBOARD_FILE_BATCH_ITEMS
        || total_bytes > MAX_CLIPBOARD_FILE_BATCH_BYTES
    {
        write_declined(&mut tx, "clipboard file batch exceeds staging limit").await;
        anyhow::bail!(
            "clipboard file batch ({} items, {total_bytes} bytes) exceeds staging limit",
            entries.len()
        );
    }

    let mut sanitized_entries: Vec<(String, ClipboardFileEntry)> = Vec::with_capacity(entries.len());
    let mut sum_bytes = 0u64;
    for entry in entries {
        let Some(clean_rel) = sanitize_relative_clipboard_path(&entry.rel_path) else {
            write_declined(&mut tx, "unsafe relative path in pulled batch").await;
            anyhow::bail!("rejected unsafe relative path {:?}", entry.rel_path);
        };
        if !entry.is_dir {
            sum_bytes = sum_bytes
                .checked_add(entry.file_size)
                .context("pulled clipboard batch size overflow")?;
        }
        sanitized_entries.push((clean_rel, entry));
    }
    if sum_bytes != total_bytes {
        write_declined(&mut tx, "total_bytes mismatch").await;
        anyhow::bail!("pulled clipboard batch total_bytes mismatch");
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = CLIPBOARD_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let batch_dir = clipboard_cache_dir.join(format!("batch_{now_ms}_{seq}"));
    tokio::fs::create_dir_all(&batch_dir)
        .await
        .context("failed to create clipboard staging directory")?;

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    on_progress(0, total_bytes);
    let mut received_total = 0u64;
    let stage_res: anyhow::Result<Option<Vec<PathBuf>>> = async {
        let mut top_level_names: Vec<String> = Vec::new();
        for (clean_rel, entry) in &sanitized_entries {
            if cancel.load(Ordering::Acquire) {
                return Ok(None);
            }
            if let Some(top_seg) = clean_rel.split('/').next() {
                if !top_level_names.iter().any(|existing| existing == top_seg) {
                    top_level_names.push(top_seg.to_string());
                }
            }
            let mut dest_path = batch_dir.clone();
            for seg in clean_rel.split('/') {
                dest_path.push(seg);
            }
            if entry.is_dir {
                tokio::fs::create_dir_all(&dest_path).await?;
                continue;
            }
            if let Some(parent) = dest_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut out_file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest_path)
                .await?;
            let mut hasher = blake3::Hasher::new();
            let mut received = 0u64;
            while received < entry.file_size {
                if cancel.load(Ordering::Acquire) {
                    return Ok(None);
                }
                match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut rx))
                    .await??
                {
                    FileTransferFrame::Chunk { data } => {
                        let len = data.len() as u64;
                        if len == 0 || received + len > entry.file_size {
                            anyhow::bail!("chunk exceeds file size for {clean_rel}");
                        }
                        hasher.update(&data);
                        out_file.write_all(&data).await?;
                        received += len;
                        received_total += len;
                        on_progress(received_total, total_bytes);
                    }
                    _ => anyhow::bail!("unexpected frame during clipboard file pull"),
                }
            }
            out_file.flush().await?;
            drop(out_file);
            if *hasher.finalize().as_bytes() != entry.blake3_hash {
                anyhow::bail!("BLAKE3 hash mismatch on pulled file {clean_rel}");
            }
        }
        Ok(Some(
            top_level_names
                .into_iter()
                .map(|name| batch_dir.join(name))
                .collect(),
        ))
    }
    .await;

    match stage_res {
        Ok(Some(top_level_paths)) => {
            let cache_root_owned = clipboard_cache_dir.to_path_buf();
            let _ = tokio::task::spawn_blocking(move || {
                prune_old_clipboard_batches(&cache_root_owned, 4);
            })
            .await;
            let _ = write_file_frame(
                &mut tx,
                &FileTransferFrame::Complete {
                    ok: true,
                    saved_name: format!("{} items", top_level_paths.len()),
                    error: None,
                },
            )
            .await;
            let _ = tx.finish();
            Ok(Some((top_level_paths, total_bytes)))
        }
        Ok(None) => {
            let _ = tx.reset(2u32.into());
            let _ = tokio::fs::remove_dir_all(&batch_dir).await;
            Ok(None)
        }
        Err(err) => {
            let _ = tx.reset(3u32.into());
            let _ = tokio::fs::remove_dir_all(&batch_dir).await;
            Err(err)
        }
    }
}

/// Persistent single-BiStream client for sequential/random-access byte-range reads backing
/// Windows OLE `CFSTR_FILECONTENTS` `IStream::Read`. Dropping it immediately cancels the remote
/// read loop so Explorer Cancel stops Host disk & network I/O instantaneously.
pub struct RemoteFileRangeStream {
    tx: SendStream,
    rx: RecvStream,
    offer_id: u64,
    entry_index: u32,
}

impl RemoteFileRangeStream {
    pub async fn open(
        conn: &Connection,
        offer_id: u64,
        entry_index: u32,
    ) -> anyhow::Result<Self> {
        let (mut tx, rx) = tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
            .await
            .map_err(|_| anyhow::anyhow!("timed out opening OLE file range stream"))?
            .context("failed to open OLE file range stream")?;
        let _ = tx.set_priority(-10);
        Ok(Self {
            tx,
            rx,
            offer_id,
            entry_index,
        })
    }

    pub async fn read_range(&mut self, offset: u64, len: u32) -> anyhow::Result<Vec<u8>> {
        let clamped = len.min(MAX_CLIPBOARD_FILE_RANGE_BYTES);
        if clamped == 0 {
            return Ok(Vec::new());
        }
        tokio::time::timeout(
            LAZY_IO_STEP_TIMEOUT,
            write_file_frame(
                &mut self.tx,
                &FileTransferFrame::ClipboardPullFileRange {
                    offer_id: self.offer_id,
                    entry_index: self.entry_index,
                    offset,
                    len: clamped,
                },
            ),
        )
        .await??;

        match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut self.rx)).await?? {
            FileTransferFrame::ClipboardFileRangeData {
                ok: true, data, ..
            } => Ok(data),
            FileTransferFrame::ClipboardFileRangeData {
                ok: false, error, ..
            } => anyhow::bail!(
                "{}",
                error.unwrap_or_else(|| "remote range read failed".into())
            ),
            other => anyhow::bail!("unexpected response to ClipboardPullFileRange: {other:?}"),
        }
    }
}

impl Drop for RemoteFileRangeStream {
    fn drop(&mut self) {
        let _ = self.tx.reset(2u32.into());
    }
}

/// Zero-disk Host A -> ViewerHub -> Host B image relay: pulls PNG bytes from `src_conn` and
/// pushes them straight to `dst_conn` via `ClipboardImageOffer`.
pub async fn relay_clipboard_image_between_peers(
    src_conn: &Connection,
    offer_id: u64,
    dst_conn: &Connection,
) -> anyhow::Result<(u32, u32, usize)> {
    let (width, height, png_bytes) = pull_clipboard_image(src_conn, offer_id).await?;
    let len = png_bytes.len();
    let gen = Arc::new(AtomicU64::new(1));
    crate::send_clipboard_image(dst_conn, width, height, &png_bytes, &gen, 1).await?;
    Ok((width, height, len))
}

/// Zero-disk Host A -> ViewerHub -> Host B file-batch streaming relay: pulls `ClipboardPullFiles`
/// from `src_conn` and pipes the `ClipboardFilesOffer` + every 256 KiB `Chunk` directly into
/// `dst_conn` in memory (zero temp disk writes on Viewer!).
pub async fn relay_clipboard_files_between_peers(
    src_conn: &Connection,
    offer_id: u64,
    dst_conn: &Connection,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(u64, u64) + Send,
) -> anyhow::Result<Option<(usize, u64)>> {
    if cancel.load(Ordering::Acquire) {
        return Ok(None);
    }
    let (mut src_tx, mut src_rx) =
        tokio::time::timeout(Duration::from_secs(10), src_conn.open_bi())
            .await
            .map_err(|_| anyhow::anyhow!("timed out opening source pull stream"))?
            .context("failed to open source clipboard pull stream")?;
    let _ = src_tx.set_priority(-10);

    write_file_frame(
        &mut src_tx,
        &FileTransferFrame::ClipboardPullFiles { offer_id },
    )
    .await?;

    let (entries, total_bytes) =
        match tokio::time::timeout(Duration::from_secs(30), read_file_frame(&mut src_rx)).await?? {
            FileTransferFrame::ClipboardFilesOffer {
                entries,
                total_bytes,
            } => (entries, total_bytes),
            FileTransferFrame::Accept {
                accepted: false,
                reason,
            } => anyhow::bail!(
                "{}",
                reason.unwrap_or_else(|| "source peer declined clipboard pull".into())
            ),
            other => anyhow::bail!("unexpected source reply to ClipboardPullFiles: {other:?}"),
        };

    if entries.is_empty()
        || entries.len() > MAX_CLIPBOARD_FILE_BATCH_ITEMS
        || total_bytes > MAX_CLIPBOARD_FILE_BATCH_BYTES
    {
        write_declined(&mut src_tx, "batch exceeds relay staging cap").await;
        anyhow::bail!("relayed clipboard file batch exceeds cap");
    }

    let mut top_names: HashSet<String> = HashSet::new();
    for e in &entries {
        if let Some(clean) = sanitize_relative_clipboard_path(&e.rel_path) {
            if let Some(top) = clean.split('/').next() {
                top_names.insert(top.to_string());
            }
        }
    }
    let top_level_count = top_names.len().max(1);

    let (mut dst_tx, mut dst_rx) =
        tokio::time::timeout(Duration::from_secs(10), dst_conn.open_bi())
            .await
            .map_err(|_| anyhow::anyhow!("timed out opening destination push stream"))?
            .context("failed to open destination clipboard push stream")?;
    let _ = dst_tx.set_priority(-10);

    write_file_frame(
        &mut dst_tx,
        &FileTransferFrame::ClipboardFilesOffer {
            entries,
            total_bytes,
        },
    )
    .await?;

    match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut dst_rx)).await?? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => {
            write_declined(&mut src_tx, "destination declined").await;
            anyhow::bail!(
                "destination peer declined clipboard files: {}",
                reason.unwrap_or_else(|| "not permitted".into())
            );
        }
        other => {
            let _ = src_tx.reset(2u32.into());
            anyhow::bail!("unexpected destination reply to ClipboardFilesOffer: {other:?}");
        }
    }

    // Tell source to start streaming chunks
    write_file_frame(
        &mut src_tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    on_progress(0, total_bytes);
    let mut relayed = 0u64;
    while relayed < total_bytes {
        if cancel.load(Ordering::Acquire) {
            let _ = src_tx.reset(2u32.into());
            let _ = dst_tx.reset(2u32.into());
            return Ok(None);
        }
        match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut src_rx)).await?? {
            FileTransferFrame::Chunk { data } => {
                let n = data.len() as u64;
                tokio::time::timeout(
                    LAZY_IO_STEP_TIMEOUT,
                    write_file_frame(&mut dst_tx, &FileTransferFrame::Chunk { data }),
                )
                .await??;
                relayed += n;
                on_progress(relayed, total_bytes);
            }
            other => {
                let _ = src_tx.reset(3u32.into());
                let _ = dst_tx.reset(3u32.into());
                anyhow::bail!("unexpected chunk frame during cross-host relay: {other:?}");
            }
        }
    }
    let _ = dst_tx.finish();

    match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut dst_rx)).await?? {
        FileTransferFrame::Complete { ok: true, .. } => {
            let _ = write_file_frame(
                &mut src_tx,
                &FileTransferFrame::Complete {
                    ok: true,
                    saved_name: format!("{top_level_count} items"),
                    error: None,
                },
            )
            .await;
            let _ = src_tx.finish();
            Ok(Some((top_level_count, total_bytes)))
        }
        FileTransferFrame::Complete { error, .. } => {
            let _ = src_tx.reset(3u32.into());
            anyhow::bail!(
                "destination failed to stage relayed files: {}",
                error.unwrap_or_else(|| "unknown error".into())
            );
        }
        other => {
            let _ = src_tx.reset(3u32.into());
            anyhow::bail!("unexpected completion frame from destination: {other:?}");
        }
    }
}

/// Zero-disk Host A -> ViewerHub -> Host B pull-files relay: serves an incoming
/// `ClipboardPullFiles` BiStream from Host B (e.g. Linux Wayland lazy paste) by pulling from
/// Host A and streaming `ClipboardFilesOffer` + 256 KiB `Chunk` frames directly across RAM.
pub async fn relay_clipboard_pull_files_stream(
    src_conn: &Connection,
    src_offer_id: u64,
    mut dst_tx: SendStream,
    mut dst_rx: RecvStream,
    allowed: bool,
) -> anyhow::Result<()> {
    let _ = dst_tx.set_priority(-10);
    if !allowed {
        write_declined(&mut dst_tx, "clipboard file sync disabled").await;
        return Ok(());
    }
    let (mut src_tx, mut src_rx) =
        match tokio::time::timeout(Duration::from_secs(10), src_conn.open_bi()).await {
            Ok(Ok(pair)) => pair,
            _ => {
                write_declined(&mut dst_tx, "source host unavailable").await;
                return Ok(());
            }
        };
    let _ = src_tx.set_priority(-10);
    if write_file_frame(
        &mut src_tx,
        &FileTransferFrame::ClipboardPullFiles {
            offer_id: src_offer_id,
        },
    )
    .await
    .is_err()
    {
        write_declined(&mut dst_tx, "source pull request failed").await;
        return Ok(());
    }

    let (entries, total_bytes) =
        match tokio::time::timeout(Duration::from_secs(30), read_file_frame(&mut src_rx)).await {
            Ok(Ok(FileTransferFrame::ClipboardFilesOffer {
                entries,
                total_bytes,
            })) => (entries, total_bytes),
            Ok(Ok(FileTransferFrame::Accept {
                accepted: false,
                reason,
            })) => {
                write_declined(
                    &mut dst_tx,
                    reason.as_deref().unwrap_or("source declined clipboard pull"),
                )
                .await;
                return Ok(());
            }
            _ => {
                write_declined(&mut dst_tx, "source clipboard offer failed").await;
                return Ok(());
            }
        };

    tokio::time::timeout(
        LAZY_IO_STEP_TIMEOUT,
        write_file_frame(
            &mut dst_tx,
            &FileTransferFrame::ClipboardFilesOffer {
                entries,
                total_bytes,
            },
        ),
    )
    .await??;

    match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut dst_rx)).await?? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        _ => {
            write_declined(&mut src_tx, "destination declined pull").await;
            let _ = dst_tx.finish();
            return Ok(());
        }
    }

    write_file_frame(
        &mut src_tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;

    let mut relayed = 0u64;
    while relayed < total_bytes {
        match tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut src_rx)).await?? {
            FileTransferFrame::Chunk { data } => {
                let n = data.len() as u64;
                tokio::time::timeout(
                    LAZY_IO_STEP_TIMEOUT,
                    write_file_frame(&mut dst_tx, &FileTransferFrame::Chunk { data }),
                )
                .await??;
                relayed += n;
            }
            other => {
                let _ = src_tx.reset(3u32.into());
                let _ = dst_tx.reset(3u32.into());
                anyhow::bail!("unexpected chunk during pull-files relay: {other:?}");
            }
        }
    }
    let _ = dst_tx.finish();

    if let Ok(Ok(done_frame)) =
        tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, read_file_frame(&mut dst_rx)).await
    {
        let _ = write_file_frame(&mut src_tx, &done_frame).await;
    }
    let _ = src_tx.finish();
    Ok(())
}

/// Zero-disk Host A -> ViewerHub -> Host B byte-range relay: forwards `ClipboardPullFileRange`
/// requests from a Windows Host B OLE `IStream` directly to Host A and returns chunks inline.
pub async fn relay_clipboard_file_range_stream(
    src_conn: &Connection,
    src_offer_id: u64,
    mut dst_tx: SendStream,
    mut dst_rx: RecvStream,
    first_entry: u32,
    first_offset: u64,
    first_len: u32,
) -> anyhow::Result<()> {
    let mut range_client = RemoteFileRangeStream::open(src_conn, src_offer_id, first_entry).await?;
    let mut next_req = Some((first_entry, first_offset, first_len));

    while let Some((entry_index, offset, len)) = next_req.take() {
        range_client.entry_index = entry_index;
        let resp = match range_client.read_range(offset, len).await {
            Ok(data) => FileTransferFrame::ClipboardFileRangeData {
                ok: true,
                data,
                error: None,
            },
            Err(err) => FileTransferFrame::ClipboardFileRangeData {
                ok: false,
                data: Vec::new(),
                error: Some(err.to_string()),
            },
        };
        let ok = matches!(resp, FileTransferFrame::ClipboardFileRangeData { ok: true, .. });
        tokio::time::timeout(LAZY_IO_STEP_TIMEOUT, write_file_frame(&mut dst_tx, &resp)).await??;
        if !ok {
            break;
        }
        match tokio::time::timeout(Duration::from_secs(60), read_file_frame(&mut dst_rx)).await {
            Ok(Ok(FileTransferFrame::ClipboardPullFileRange {
                entry_index,
                offset,
                len,
                ..
            })) => {
                next_req = Some((entry_index, offset, len));
            }
            _ => break,
        }
    }
    let _ = dst_tx.finish();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lazy_file_offer_meta_is_stat_only_and_bounded() {
        let tmp = std::env::temp_dir().join(format!(
            "aether_lazy_clip_meta_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let sub = tmp.join("Project").join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        let f1 = tmp.join("report.txt");
        let f2 = sub.join("data.bin");
        std::fs::write(&f1, b"hello lazy clipboard").unwrap();
        std::fs::write(&f2, vec![0xABu8; 4096]).unwrap();

        let store = LocalClipboardOfferStore::new();
        let (oid, meta) = store
            .register_files_from_roots(&[f1.clone(), tmp.join("Project")])
            .unwrap()
            .expect("expected non-empty file offer");
        match meta {
            ClipboardOfferMeta::Files {
                entries,
                total_bytes,
                top_level_count,
            } => {
                assert_eq!(top_level_count, 2);
                assert_eq!(total_bytes, 20 + 4096);
                assert!(entries.iter().any(|e| e.rel_path == "report.txt" && !e.is_dir));
                assert!(entries
                    .iter()
                    .any(|e| e.rel_path == "Project/nested/data.bin" && e.file_size == 4096));
            }
            other => panic!("unexpected meta: {other:?}"),
        }
        let stored = store.get_files(oid).expect("offer must be stored");
        assert_eq!(stored.top_level_count, 2);
        let idx = stored
            .entries
            .iter()
            .position(|e| e.meta.rel_path == "report.txt")
            .unwrap() as u32;
        let (emeta, epath) = store.get_file_entry(oid, idx).unwrap();
        assert_eq!(emeta.file_size, 20);
        assert_eq!(epath, f1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_local_clipboard_offer_store_evicts_oldest_beyond_cap() {
        let store = LocalClipboardOfferStore::new();
        let mut ids = Vec::new();
        for i in 0..(MAX_STORED_OFFERS + 2) {
            let (id, _) = store.register_image(10, 10, vec![i as u8; 16]);
            ids.push(id);
        }
        assert!(store.get_image(ids[0]).is_none());
        assert!(store.get_image(ids[1]).is_none());
        assert!(store.get_image(*ids.last().unwrap()).is_some());
    }
}
