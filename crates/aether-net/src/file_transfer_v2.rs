//! Resumable BLAKE3-verified file transfer (`.aetherpart` prefix-checked resume) and recursive
//! directory pull/upload built atop low-priority QUIC BiStreams.

use super::{create_unique_file, decline_file, read_file_frame, write_file_frame, ReceivedFile};
use aether_proto::{
    sanitize_filename, sanitize_relative_clipboard_path, ClipboardFileEntry, FileTransferFrame,
    FILE_CHUNK_BYTES, MAX_FILE_TRANSFER_BYTES,
};
use anyhow::Context;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use std::path::{Path, PathBuf};

/// Upper bound on files/directories included in one recursive directory download.
pub const MAX_DIR_PULL_ITEMS: usize = 2048;

/// Maximum concurrent orphaned `.aetherpart` staging files kept inside one upload folder.
const MAX_ACTIVE_PART_FILES: usize = 8;
const STALE_PART_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

fn enforce_part_file_quota(dest_dir: &Path, target_part: &Path) -> anyhow::Result<()> {
    let Ok(rd) = std::fs::read_dir(dest_dir) else {
        return Ok(());
    };
    let now = std::time::SystemTime::now();
    let mut active_others = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        if p == target_part {
            continue;
        }
        let is_part = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".aetherpart"));
        if !is_part {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| now.duration_since(mt).ok())
            .is_some_and(|age| age > STALE_PART_TTL);
        if stale {
            let _ = std::fs::remove_file(&p);
        } else {
            active_others += 1;
        }
    }
    if active_others >= MAX_ACTIVE_PART_FILES {
        anyhow::bail!(
            "too many pending partial uploads ({active_others} >= {MAX_ACTIVE_PART_FILES})"
        );
    }
    Ok(())
}

fn allocate_unique_subdir(parent: &Path, preferred_name: &str) -> anyhow::Result<PathBuf> {
    let safe_base = sanitize_filename(preferred_name).unwrap_or_else(|| "remote_folder".into());
    for idx in 0..10_000u32 {
        let cand_name = if idx == 0 {
            safe_base.clone()
        } else {
            format!("{safe_base} ({idx})")
        };
        let cand = parent.join(&cand_name);
        match std::fs::create_dir(&cand) {
            Ok(()) => return Ok(cand),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("unable to allocate unique directory under {}", parent.display())
}

fn ensure_no_symlink_components(root: &Path, target: &Path) -> anyhow::Result<()> {
    let Ok(rel) = target.strip_prefix(root) else {
        anyhow::bail!("target path escaped destination root");
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if cur.exists() && crate::is_symlink_or_reparse_point(&cur) {
            anyhow::bail!("refused write through symlinked path {}", cur.display());
        }
    }
    Ok(())
}

/// Computes the BLAKE3 digest over the first `len` bytes of `path`.
pub fn compute_prefix_blake3(path: &Path, len: u64) -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut limited = file.take(len);
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut limited, &mut hasher)?;
    Ok(*hasher.finalize().as_bytes())
}

/// Computes the deterministic `.aetherpart` staging path for a resumable transfer so an
/// interrupted download or upload can locate and verify its partial file on retry.
pub fn deterministic_part_path(dest_dir: &Path, safe_name: &str, key_seed: &str) -> PathBuf {
    let tag_hash = blake3::hash(key_seed.as_bytes());
    let tag = hex::encode(&tag_hash.as_bytes()[..4]);
    dest_dir.join(format!("{safe_name}.{tag}.aetherpart"))
}

/// Recursively collects regular files and empty subdirectories under `root_dir` using sanitized
/// forward-slash relative paths (`root_name/sub/file.ext`), skipping symlinks to avoid cycles.
pub fn collect_directory_entries(
    root_dir: &Path,
) -> anyhow::Result<(Vec<(ClipboardFileEntry, PathBuf)>, u64)> {
    let root_name = root_dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(sanitize_filename)
        .context("directory has no valid UTF-8 name")?;
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), root_name)];

    while let Some((dir_path, rel_prefix)) = stack.pop() {
        let mut children: Vec<_> = std::fs::read_dir(&dir_path)
            .with_context(|| format!("cannot read directory {}", dir_path.display()))?
            .filter_map(|e| e.ok())
            .collect();
        children.sort_by_key(|e| e.file_name());

        if children.is_empty() {
            if let Some(clean_rel) = sanitize_relative_clipboard_path(&rel_prefix) {
                entries.push((
                    ClipboardFileEntry {
                        rel_path: clean_rel,
                        is_dir: true,
                        file_size: 0,
                        blake3_hash: [0u8; 32],
                    },
                    dir_path,
                ));
            }
            continue;
        }

        for child in children {
            if entries.len() >= MAX_DIR_PULL_ITEMS {
                anyhow::bail!("directory exceeds {MAX_DIR_PULL_ITEMS} item transfer limit");
            }
            let cpath = child.path();
            let Ok(meta) = std::fs::symlink_metadata(&cpath) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name_str) = child.file_name().to_str().and_then(sanitize_filename) else {
                continue;
            };
            let rel = format!("{rel_prefix}/{name_str}");
            let Some(clean_rel) = sanitize_relative_clipboard_path(&rel) else {
                continue;
            };
            if meta.is_dir() {
                stack.push((cpath, clean_rel));
            } else if meta.is_file() {
                let sz = meta.len();
                if total_bytes.saturating_add(sz) > MAX_FILE_TRANSFER_BYTES {
                    anyhow::bail!(
                        "directory exceeds {} GiB transfer limit",
                        MAX_FILE_TRANSFER_BYTES >> 30
                    );
                }
                let mut hasher = blake3::Hasher::new();
                let mut f = std::fs::File::open(&cpath)?;
                std::io::copy(&mut f, &mut hasher)?;
                let hash = *hasher.finalize().as_bytes();
                total_bytes = total_bytes.saturating_add(sz);
                entries.push((
                    ClipboardFileEntry {
                        rel_path: clean_rel,
                        is_dir: false,
                        file_size: sz,
                        blake3_hash: hash,
                    },
                    cpath,
                ));
            }
        }
    }
    Ok((entries, total_bytes))
}

/// Resumable download (`pull`) of a remote file. If an interrupted `.aetherpart` exists in
/// `local_dest_dir`, its byte length + BLAKE3 prefix digest are presented to the Host; if the
/// Host confirms the prefix matches, transfer resumes immediately from that byte offset!
/// On mid-transfer network interruption, `.aetherpart` is preserved on disk for the next retry.
pub async fn pull_remote_file_resumable(
    conn: &Connection,
    remote_path: &str,
    local_dest_dir: &Path,
    mut on_progress: impl FnMut(u64, u64, bool) + Send,
) -> anyhow::Result<ReceivedFile> {
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};

    tokio::fs::create_dir_all(local_dest_dir).await?;
    let raw_name = Path::new(remote_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    let safe_hint = sanitize_filename(raw_name).unwrap_or_else(|| "download.bin".into());
    let part_path = deterministic_part_path(local_dest_dir, &safe_hint, remote_path);

    let (resume_offset, prefix_blake3) = if let Ok(meta) = tokio::fs::metadata(&part_path).await {
        let len = meta.len();
        if len > 0 && len <= MAX_FILE_TRANSFER_BYTES {
            let p_clone = part_path.clone();
            match tokio::task::spawn_blocking(move || compute_prefix_blake3(&p_clone, len)).await? {
                Ok(h) => (len, h),
                Err(_) => (0, [0u8; 32]),
            }
        } else {
            (0, [0u8; 32])
        }
    } else {
        (0, [0u8; 32])
    };

    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open resumable file pull stream")?;
    let _ = tx.set_priority(-10);
    write_file_frame(
        &mut tx,
        &FileTransferFrame::PullRequestResumable {
            remote_path: remote_path.to_string(),
            resume_offset,
            prefix_blake3,
        },
    )
    .await?;

    let (file_name, file_size, blake3_hash, accepted_offset) = match read_file_frame(&mut rx).await?
    {
        FileTransferFrame::OfferResumable {
            file_name,
            file_size,
            blake3_hash,
            accepted_offset,
        } => (file_name, file_size, blake3_hash, accepted_offset),
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => {
            anyhow::bail!(
                "remote host declined resumable pull: {}",
                reason.unwrap_or_else(|| "unavailable".into())
            );
        }
        _ => anyhow::bail!("expected OfferResumable in response to PullRequestResumable"),
    };

    let safe_name = sanitize_filename(&file_name).context("invalid remote file name")?;
    if file_size > MAX_FILE_TRANSFER_BYTES {
        decline_file(&mut tx, "file exceeds transfer limit").await;
        anyhow::bail!("{safe_name} exceeds transfer limit");
    }

    let resumed = accepted_offset > 0 && accepted_offset == resume_offset;
    let mut part_file = if resumed {
        let mut f = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&part_path)
            .await?;
        f.set_len(accepted_offset).await?;
        f.seek(std::io::SeekFrom::Start(accepted_offset)).await?;
        f
    } else {
        tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)
            .await?
    };

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;
    let _ = tx.finish();

    let mut received = if resumed { accepted_offset } else { 0 };
    on_progress(received, file_size, resumed);
    let transfer: anyhow::Result<()> = async {
        while received < file_size {
            match read_file_frame(&mut rx).await? {
                FileTransferFrame::Chunk { data } => {
                    let len = data.len() as u64;
                    if len == 0 || received + len > file_size {
                        anyhow::bail!("chunk exceeds announced file size");
                    }
                    part_file.write_all(&data).await?;
                    received += len;
                    on_progress(received, file_size, resumed);
                }
                _ => anyhow::bail!("unexpected frame during resumable file pull"),
            }
        }
        part_file.flush().await?;
        Ok(())
    }
    .await;
    drop(part_file);

    // Preserve `.aetherpart` on network interruption so the user's next download resumes cleanly!
    transfer?;

    let verify_path = part_path.clone();
    let final_hash = tokio::task::spawn_blocking(move || -> std::io::Result<[u8; 32]> {
        let mut hasher = blake3::Hasher::new();
        let mut f = std::fs::File::open(&verify_path)?;
        std::io::copy(&mut f, &mut hasher)?;
        Ok(*hasher.finalize().as_bytes())
    })
    .await??;

    if final_hash != blake3_hash {
        let _ = tokio::fs::remove_file(&part_path).await;
        anyhow::bail!("BLAKE3 hash mismatch while pulling {safe_name}");
    }

    let (final_path, placeholder) = create_unique_file(local_dest_dir, &safe_name).await?;
    drop(placeholder);
    tokio::fs::rename(&part_path, &final_path).await?;
    Ok(ReceivedFile {
        saved_path: final_path,
        bytes: received,
    })
}

/// Host handler for `FileTransferFrame::PullRequestResumable`.
pub async fn serve_resumable_pull(
    mut tx: SendStream,
    mut rx: RecvStream,
    path: &Path,
    resume_offset: u64,
    prefix_blake3: [u8; 32],
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    if crate::is_unsafe_unc_or_device_path(path) {
        decline_file(&mut tx, "UNC or device paths are not permitted").await;
        return Ok(());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_default();
    if file_name.is_empty() {
        decline_file(&mut tx, "invalid file path").await;
        return Ok(());
    }

    let hash_path = path.to_path_buf();
    let prep = tokio::task::spawn_blocking(
        move || -> anyhow::Result<(u64, [u8; 32], u64)> {
            let _imp = crate::enter_file_access_context()?;
            let meta = std::fs::metadata(&hash_path)?;
            if !meta.is_file() {
                anyhow::bail!("file not found or not a regular file");
            }
            let file_size = meta.len();
            if file_size > MAX_FILE_TRANSFER_BYTES {
                anyhow::bail!("file exceeds transfer size limit");
            }
            let mut full_hasher = blake3::Hasher::new();
            let mut f = std::fs::File::open(&hash_path)?;
            let mut accepted = 0u64;
            if resume_offset > 0 && resume_offset <= file_size {
                use std::io::Read;
                let mut prefix_hasher = blake3::Hasher::new();
                let mut rem = resume_offset;
                let mut buf = vec![0u8; 64 * 1024];
                while rem > 0 {
                    let want = (rem as usize).min(buf.len());
                    let n = f.read(&mut buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    prefix_hasher.update(&buf[..n]);
                    full_hasher.update(&buf[..n]);
                    rem -= n as u64;
                }
                if rem == 0 && *prefix_hasher.finalize().as_bytes() == prefix_blake3 {
                    accepted = resume_offset;
                }
            }
            std::io::copy(&mut f, &mut full_hasher)?;
            Ok((file_size, *full_hasher.finalize().as_bytes(), accepted))
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("resumable pull prep failed: {e}"))?;
    let (file_size, blake3_hash, accepted_offset) = match prep {
        Ok(triple) => triple,
        Err(err) => {
            decline_file(&mut tx, &err.to_string()).await;
            return Ok(());
        }
    };

    write_file_frame(
        &mut tx,
        &FileTransferFrame::OfferResumable {
            file_name,
            file_size,
            blake3_hash,
            accepted_offset,
        },
    )
    .await?;

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        _ => {
            let _ = tx.finish();
            return Ok(());
        }
    }

    let mut file = crate::open_host_file_for_read(path).await?;
    if accepted_offset > 0 {
        file.seek(std::io::SeekFrom::Start(accepted_offset)).await?;
    }
    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    let mut sent = accepted_offset;
    while sent < file_size {
        let want = (file_size - sent).min(FILE_CHUNK_BYTES as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        write_file_frame(
            &mut tx,
            &FileTransferFrame::Chunk {
                data: buf[..n].to_vec(),
            },
        )
        .await?;
        sent += n as u64;
    }
    let _ = tx.finish();
    Ok(())
}

/// Resumable upload of a local file to the peer. Queries the peer via `UploadResumeQuery`,
/// validates any partial file prefix on the peer against the local file, seeks past the verified
/// bytes, and streams only the remainder.
pub async fn send_file_resumable(
    conn: &Connection,
    path: &Path,
    mut on_progress: impl FnMut(u64, u64, bool) + Send,
) -> anyhow::Result<String> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .context("file has no valid UTF-8 name")?;
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("cannot read {file_name}"))?;
    if !meta.is_file() {
        anyhow::bail!("{file_name} is not a regular file");
    }
    let file_size = meta.len();
    if file_size > MAX_FILE_TRANSFER_BYTES {
        anyhow::bail!(
            "{file_name} exceeds the {} GiB transfer limit",
            MAX_FILE_TRANSFER_BYTES >> 30
        );
    }

    let hash_path = path.to_path_buf();
    let blake3_hash = tokio::task::spawn_blocking(move || -> std::io::Result<[u8; 32]> {
        let mut hasher = blake3::Hasher::new();
        let mut f = std::fs::File::open(&hash_path)?;
        std::io::copy(&mut f, &mut hasher)?;
        Ok(*hasher.finalize().as_bytes())
    })
    .await??;

    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open resumable upload stream")?;
    let _ = tx.set_priority(-10);
    write_file_frame(
        &mut tx,
        &FileTransferFrame::UploadResumeQuery {
            file_name: file_name.clone(),
            file_size,
            blake3_hash,
        },
    )
    .await?;

    let (resume_offset, peer_prefix_hash) = match read_file_frame(&mut rx).await? {
        FileTransferFrame::UploadResumeAck {
            accepted: true,
            resume_offset,
            prefix_blake3,
            ..
        } => (resume_offset, prefix_blake3),
        FileTransferFrame::UploadResumeAck {
            accepted: false,
            reason,
            ..
        } => anyhow::bail!(
            "peer declined {file_name}: {}",
            reason.unwrap_or_else(|| "no reason given".into())
        ),
        _ => anyhow::bail!("unexpected reply to UploadResumeQuery"),
    };

    let confirmed_offset = if resume_offset > 0 && resume_offset <= file_size {
        let p = path.to_path_buf();
        let local_prefix =
            tokio::task::spawn_blocking(move || compute_prefix_blake3(&p, resume_offset)).await??;
        if local_prefix == peer_prefix_hash {
            resume_offset
        } else {
            0
        }
    } else {
        0
    };
    let resumed = confirmed_offset > 0;

    write_file_frame(
        &mut tx,
        &FileTransferFrame::OfferResumable {
            file_name: file_name.clone(),
            file_size,
            blake3_hash,
            accepted_offset: confirmed_offset,
        },
    )
    .await?;

    let mut file = tokio::fs::File::open(path).await?;
    if confirmed_offset > 0 {
        file.seek(std::io::SeekFrom::Start(confirmed_offset)).await?;
    }
    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    let mut sent = confirmed_offset;
    on_progress(sent, file_size, resumed);
    while sent < file_size {
        let want = (file_size - sent).min(FILE_CHUNK_BYTES as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            anyhow::bail!("{file_name} shrank while uploading");
        }
        write_file_frame(
            &mut tx,
            &FileTransferFrame::Chunk {
                data: buf[..n].to_vec(),
            },
        )
        .await?;
        sent += n as u64;
        on_progress(sent, file_size, resumed);
    }
    let _ = tx.finish();

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Complete {
            ok: true,
            saved_name,
            ..
        } => Ok(saved_name),
        FileTransferFrame::Complete { error, .. } => anyhow::bail!(
            "peer failed to save {file_name}: {}",
            error.unwrap_or_else(|| "unknown error".into())
        ),
        _ => anyhow::bail!("unexpected reply after resumable upload"),
    }
}

/// Host handler for `FileTransferFrame::UploadResumeQuery`.
pub async fn serve_resumable_upload(
    mut tx: SendStream,
    mut rx: RecvStream,
    dest_dir: &Path,
    allowed: bool,
    file_name: String,
    file_size: u64,
    blake3_hash: [u8; 32],
) -> anyhow::Result<ReceivedFile> {
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};

    if !allowed {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::UploadResumeAck {
                accepted: false,
                resume_offset: 0,
                prefix_blake3: [0u8; 32],
                reason: Some("file transfer not permitted for this session".into()),
            },
        )
        .await;
        let _ = tx.finish();
        anyhow::bail!("declined resumable upload {file_name}: not permitted");
    }
    let Some(safe_name) = sanitize_filename(&file_name) else {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::UploadResumeAck {
                accepted: false,
                resume_offset: 0,
                prefix_blake3: [0u8; 32],
                reason: Some("invalid file name".into()),
            },
        )
        .await;
        let _ = tx.finish();
        anyhow::bail!("invalid upload file name");
    };
    if file_size > MAX_FILE_TRANSFER_BYTES {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::UploadResumeAck {
                accepted: false,
                resume_offset: 0,
                prefix_blake3: [0u8; 32],
                reason: Some("file exceeds transfer limit".into()),
            },
        )
        .await;
        let _ = tx.finish();
        anyhow::bail!("upload exceeds limit");
    }
    tokio::fs::create_dir_all(dest_dir).await?;

    let seed = format!("{}:{file_size}:{}", safe_name, hex::encode(&blake3_hash[..8]));
    let part_path = deterministic_part_path(dest_dir, &safe_name, &seed);
    {
        let dd = dest_dir.to_path_buf();
        let pp = part_path.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || enforce_part_file_quota(&dd, &pp))
            .await
            .map_err(|e| anyhow::anyhow!("quota check failed: {e}"))?
        {
            let _ = write_file_frame(
                &mut tx,
                &FileTransferFrame::UploadResumeAck {
                    accepted: false,
                    resume_offset: 0,
                    prefix_blake3: [0u8; 32],
                    reason: Some(err.to_string()),
                },
            )
            .await;
            let _ = tx.finish();
            return Err(err);
        }
    }
    let (existing_len, existing_prefix) = if let Ok(meta) = tokio::fs::metadata(&part_path).await {
        let len = meta.len();
        if len > 0 && len <= file_size {
            let p = part_path.clone();
            match tokio::task::spawn_blocking(move || compute_prefix_blake3(&p, len)).await? {
                Ok(h) => (len, h),
                Err(_) => (0, [0u8; 32]),
            }
        } else {
            (0, [0u8; 32])
        }
    } else {
        (0, [0u8; 32])
    };

    write_file_frame(
        &mut tx,
        &FileTransferFrame::UploadResumeAck {
            accepted: true,
            resume_offset: existing_len,
            prefix_blake3: existing_prefix,
            reason: None,
        },
    )
    .await?;

    let accepted_offset = match read_file_frame(&mut rx).await? {
        FileTransferFrame::OfferResumable {
            accepted_offset, ..
        } => accepted_offset.min(existing_len),
        _ => anyhow::bail!("expected OfferResumable confirmation from uploader"),
    };

    let mut part_file = if accepted_offset > 0 {
        let mut f = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&part_path)
            .await?;
        f.set_len(accepted_offset).await?;
        f.seek(std::io::SeekFrom::Start(accepted_offset)).await?;
        f
    } else {
        tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)
            .await?
    };

    let mut received = accepted_offset;
    let transfer: anyhow::Result<()> = async {
        while received < file_size {
            match read_file_frame(&mut rx).await? {
                FileTransferFrame::Chunk { data } => {
                    let len = data.len() as u64;
                    if len == 0 || received + len > file_size {
                        anyhow::bail!("chunk exceeds announced file size");
                    }
                    part_file.write_all(&data).await?;
                    received += len;
                }
                _ => anyhow::bail!("unexpected frame during resumable upload"),
            }
        }
        part_file.flush().await?;
        Ok(())
    }
    .await;
    drop(part_file);

    if let Err(err) = transfer {
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::Complete {
                ok: false,
                saved_name: String::new(),
                error: Some(err.to_string()),
            },
        )
        .await;
        let _ = tx.finish();
        return Err(err);
    }

    let verify_path = part_path.clone();
    let final_hash = tokio::task::spawn_blocking(move || -> std::io::Result<[u8; 32]> {
        let mut hasher = blake3::Hasher::new();
        let mut f = std::fs::File::open(&verify_path)?;
        std::io::copy(&mut f, &mut hasher)?;
        Ok(*hasher.finalize().as_bytes())
    })
    .await??;

    if final_hash != blake3_hash {
        let _ = tokio::fs::remove_file(&part_path).await;
        let _ = write_file_frame(
            &mut tx,
            &FileTransferFrame::Complete {
                ok: false,
                saved_name: String::new(),
                error: Some("BLAKE3 hash mismatch".into()),
            },
        )
        .await;
        let _ = tx.finish();
        anyhow::bail!("BLAKE3 hash mismatch on uploaded {safe_name}");
    }

    let (final_path, placeholder) = create_unique_file(dest_dir, &safe_name).await?;
    drop(placeholder);
    tokio::fs::rename(&part_path, &final_path).await?;
    let saved_name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or(safe_name);
    let _ = write_file_frame(
        &mut tx,
        &FileTransferFrame::Complete {
            ok: true,
            saved_name,
            error: None,
        },
    )
    .await;
    let _ = tx.finish();
    Ok(ReceivedFile {
        saved_path: final_path,
        bytes: received,
    })
}

/// Recursively pulls an entire remote directory from the Host into `local_dest_dir`, verifying
/// every file with BLAKE3 and rejecting any path traversal outside `local_dest_dir`.
pub async fn pull_remote_dir(
    conn: &Connection,
    remote_dir: &str,
    local_dest_dir: &Path,
    mut on_progress: impl FnMut(usize, usize, u64, u64) + Send,
) -> anyhow::Result<(PathBuf, usize, u64)> {
    use tokio::io::AsyncWriteExt;

    let (mut tx, mut rx) = conn
        .open_bi()
        .await
        .context("failed to open remote directory pull stream")?;
    let _ = tx.set_priority(-10);
    write_file_frame(
        &mut tx,
        &FileTransferFrame::DirPullRequest {
            remote_path: remote_dir.to_string(),
        },
    )
    .await?;

    let (entries, total_bytes) = match read_file_frame(&mut rx).await? {
        FileTransferFrame::DropFilesOffer {
            entries,
            total_bytes,
            ..
        } => (entries, total_bytes),
        FileTransferFrame::Accept {
            accepted: false,
            reason,
        } => anyhow::bail!(
            "remote host declined directory pull: {}",
            reason.unwrap_or_else(|| "unavailable".into())
        ),
        _ => anyhow::bail!("expected DropFilesOffer in response to DirPullRequest"),
    };

    if entries.is_empty() {
        decline_file(&mut tx, "remote directory is empty").await;
        anyhow::bail!("远端文件夹为空");
    }
    if entries.len() > MAX_DIR_PULL_ITEMS || total_bytes > MAX_FILE_TRANSFER_BYTES {
        decline_file(&mut tx, "directory exceeds transfer limits").await;
        anyhow::bail!("目录文件数量或总大小超出传输上限");
    }

    // Validate EVERY relative path and sum of file sizes BEFORE accepting or creating any path on disk.
    let mut sanitized_entries: Vec<(String, ClipboardFileEntry)> = Vec::with_capacity(entries.len());
    let mut sum_bytes = 0u64;
    for entry in entries {
        let Some(clean_rel) = sanitize_relative_clipboard_path(&entry.rel_path) else {
            decline_file(&mut tx, "invalid relative path in directory pull").await;
            anyhow::bail!("rejected unsafe relative path {:?}", entry.rel_path);
        };
        if !entry.is_dir {
            let Some(next_sum) = sum_bytes.checked_add(entry.file_size) else {
                decline_file(&mut tx, "directory byte sum overflow").await;
                anyhow::bail!("directory pull byte sum overflow");
            };
            sum_bytes = next_sum;
        }
        sanitized_entries.push((clean_rel, entry));
    }
    if sum_bytes != total_bytes || sum_bytes > MAX_FILE_TRANSFER_BYTES {
        decline_file(&mut tx, "directory total_bytes mismatch").await;
        anyhow::bail!("directory pull total_bytes ({total_bytes}) != entry sum ({sum_bytes})");
    }

    tokio::fs::create_dir_all(local_dest_dir).await?;
    let preferred_root = sanitized_entries
        .first()
        .and_then(|(rel, _)| rel.split('/').next())
        .unwrap_or("remote_folder")
        .to_string();
    let dest_parent = local_dest_dir.to_path_buf();
    let root_out_dir =
        tokio::task::spawn_blocking(move || allocate_unique_subdir(&dest_parent, &preferred_root))
            .await
            .map_err(|e| anyhow::anyhow!("dir allocate failed: {e}"))??;

    write_file_frame(
        &mut tx,
        &FileTransferFrame::Accept {
            accepted: true,
            reason: None,
        },
    )
    .await?;
    let _ = tx.finish();

    let total_files = sanitized_entries.iter().filter(|(_, e)| !e.is_dir).count();
    let mut done_files = 0usize;
    let mut done_bytes = 0u64;

    for (clean_rel, entry) in &sanitized_entries {
        // Strip the sender's top-level folder prefix and anchor strictly inside our fresh unique `root_out_dir`
        // so a malicious Host can never overwrite pre-existing files in `local_dest_dir`!
        let mut target_path = root_out_dir.clone();
        let mut segs = clean_rel.split('/');
        let _first_seg = segs.next();
        let mut pushed_any = false;
        for seg in segs {
            target_path.push(seg);
            pushed_any = true;
        }
        if !pushed_any && !entry.is_dir {
            if let Some(leaf) = clean_rel.split('/').next() {
                target_path.push(leaf);
            }
        }
        if entry.is_dir {
            let root_chk = root_out_dir.clone();
            let tp = target_path.clone();
            tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                ensure_no_symlink_components(&root_chk, &tp)?;
                std::fs::create_dir_all(&tp)?;
                Ok(())
            })
            .await
            .map_err(|e| anyhow::anyhow!("subdir create failed: {e}"))??;
            continue;
        }
        let root_chk = root_out_dir.clone();
        let tp = target_path.clone();
        let std_file = tokio::task::spawn_blocking(move || -> anyhow::Result<std::fs::File> {
            if let Some(parent) = tp.parent() {
                ensure_no_symlink_components(&root_chk, parent)?;
                std::fs::create_dir_all(parent)?;
                ensure_no_symlink_components(&root_chk, parent)?;
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            Ok(opts.open(&tp)?)
        })
        .await
        .map_err(|e| anyhow::anyhow!("file create failed: {e}"))??;
        let mut f = tokio::fs::File::from_std(std_file);
        let mut hasher = blake3::Hasher::new();
        let mut got = 0u64;
        while got < entry.file_size {
            match read_file_frame(&mut rx).await? {
                FileTransferFrame::Chunk { data } => {
                    let len = data.len() as u64;
                    if len == 0 || got + len > entry.file_size {
                        anyhow::bail!("directory pull chunk exceeds file size");
                    }
                    hasher.update(&data);
                    f.write_all(&data).await?;
                    got += len;
                    done_bytes += len;
                    on_progress(done_files, total_files, done_bytes, total_bytes);
                }
                _ => anyhow::bail!("unexpected frame during directory pull"),
            }
        }
        f.flush().await?;
        drop(f);
        if *hasher.finalize().as_bytes() != entry.blake3_hash {
            let _ = tokio::fs::remove_file(&target_path).await;
            anyhow::bail!("BLAKE3 hash mismatch for {}", entry.rel_path);
        }
        done_files += 1;
        on_progress(done_files, total_files, done_bytes, total_bytes);
    }

    Ok((root_out_dir, total_files, done_bytes))
}

/// Host handler for `FileTransferFrame::DirPullRequest`.
pub async fn serve_dir_pull(
    mut tx: SendStream,
    mut rx: RecvStream,
    remote_dir: &Path,
) -> anyhow::Result<()> {
    use tokio::io::AsyncReadExt;

    if crate::is_unsafe_unc_or_device_path(remote_dir) {
        decline_file(&mut tx, "UNC or device paths are not permitted").await;
        return Ok(());
    }

    let dir_owned = remote_dir.to_path_buf();
    let collected = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let _imp = crate::enter_file_access_context()?;
        let meta = std::fs::metadata(&dir_owned)?;
        if !meta.is_dir() {
            anyhow::bail!("directory not found");
        }
        collect_directory_entries(&dir_owned)
    })
    .await
    .map_err(|e| anyhow::anyhow!("dir collect task failed: {e}"))?;
    let (items, total_bytes) = match collected {
        Ok(pair) => pair,
        Err(err) => {
            decline_file(&mut tx, &err.to_string()).await;
            return Ok(());
        }
    };

    let entries: Vec<ClipboardFileEntry> = items.iter().map(|(e, _)| e.clone()).collect();
    write_file_frame(
        &mut tx,
        &FileTransferFrame::DropFilesOffer {
            entries,
            total_bytes,
            remote_norm_pos: None,
            target_dir: None,
        },
    )
    .await?;

    match read_file_frame(&mut rx).await? {
        FileTransferFrame::Accept { accepted: true, .. } => {}
        _ => {
            let _ = tx.finish();
            return Ok(());
        }
    }

    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    for (entry, disk_path) in items {
        if entry.is_dir {
            continue;
        }
        let mut f = crate::open_host_file_for_read(&disk_path).await?;
        let mut sent = 0u64;
        while sent < entry.file_size {
            let want = (entry.file_size - sent).min(FILE_CHUNK_BYTES as u64) as usize;
            let n = f.read(&mut buf[..want]).await?;
            if n == 0 {
                break;
            }
            write_file_frame(
                &mut tx,
                &FileTransferFrame::Chunk {
                    data: buf[..n].to_vec(),
                },
            )
            .await?;
            sent += n as u64;
        }
    }
    let _ = tx.finish();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_blake3_and_directory_collection_verify_cleanly() {
        let tmp = std::env::temp_dir().join(format!(
            "aether_ft_v2_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let root = tmp.join("ProjectA");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("empty_sub")).unwrap();
        let data = b"0123456789abcdef_resumable_payload_test";
        std::fs::write(root.join("src/main.rs"), data).unwrap();

        let p_hash = compute_prefix_blake3(&root.join("src/main.rs"), 16).unwrap();
        assert_eq!(p_hash, *blake3::hash(&data[..16]).as_bytes());

        let part1 = deterministic_part_path(&tmp, "main.rs", "C:\\ProjectA\\src\\main.rs");
        let part2 = deterministic_part_path(&tmp, "main.rs", "C:\\ProjectA\\src\\main.rs");
        assert_eq!(part1, part2);
        assert!(part1.file_name().unwrap().to_string_lossy().ends_with(".aetherpart"));

        let (items, total) = collect_directory_entries(&root).unwrap();
        assert_eq!(total, data.len() as u64);
        assert!(items.iter().any(|(e, _)| e.rel_path == "ProjectA/src/main.rs" && !e.is_dir));
        assert!(items.iter().any(|(e, _)| e.rel_path == "ProjectA/empty_sub" && e.is_dir));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
