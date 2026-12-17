//! Remote filesystem directory listing & computer-root enumeration (`This PC` / drives / mounts).
//!
//! Extracted from `aether-net/src/lib.rs` so remote file-browser traversal and sorting rules are
//! isolated, platform-audited, and independently unit-tested.

use aether_proto::{FileTransferFrame, RemoteDirEntry};
use std::{
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

/// Enumerates either all local drives / filesystem roots (when `requested` is `None` or blank)
/// or the sorted directory entries of `requested`, bounded cleanly for QUIC framing.
pub(crate) async fn build_dir_listing_response(requested: Option<&str>) -> FileTransferFrame {
    let req_owned = requested.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        let _imp = match crate::enter_file_access_context() {
            Ok(guard) => guard,
            Err(err) => {
                return FileTransferFrame::ListDirResponse {
                    ok: false,
                    resolved_path: String::new(),
                    parent_path: None,
                    entries: Vec::new(),
                    error: Some(err.to_string()),
                };
            }
        };
        let default_home = || -> PathBuf {
            #[cfg(target_os = "windows")]
            let fallback = PathBuf::from("C:\\");
            #[cfg(not(target_os = "windows"))]
            let fallback = PathBuf::from("/");
            std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
                .unwrap_or(fallback)
        };

        // Default (`None` or empty `Some("")`) ALWAYS lists all drives / computer roots (`This PC`)
        // instead of opening a single user folder (especially important when running as `SYSTEM`).
        let show_roots = req_owned
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
        if show_roots {
            let mut entries = Vec::new();
            #[cfg(target_os = "windows")]
            {
                #[link(name = "kernel32")]
                extern "system" {
                    fn GetLogicalDrives() -> u32;
                    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
                    fn GetVolumeInformationW(
                        lp_root_path_name: *const u16,
                        lp_volume_name_buffer: *mut u16,
                        n_volume_name_size: u32,
                        lp_volume_serial_number: *mut u32,
                        lp_maximum_component_length: *mut u32,
                        lp_file_system_flags: *mut u32,
                        lp_file_system_name_buffer: *mut u16,
                        n_file_system_name_size: u32,
                    ) -> i32;
                }
                const DRIVE_REMOVABLE: u32 = 2;
                const DRIVE_FIXED: u32 = 3;
                const DRIVE_REMOTE: u32 = 4;
                const DRIVE_CDROM: u32 = 5;
                const DRIVE_RAMDISK: u32 = 6;

                let mask = unsafe { GetLogicalDrives() };
                for bit in 0u32..26u32 {
                    if (mask & (1u32 << bit)) == 0 {
                        continue;
                    }
                    let letter = (b'A' + bit as u8) as char;
                    let root = format!("{letter}:\\");
                    let root_w: Vec<u16> =
                        root.encode_utf16().chain(std::iter::once(0)).collect();
                    let dtype = unsafe { GetDriveTypeW(root_w.as_ptr()) };
                    if dtype <= 1 {
                        continue;
                    }
                    let vol_label = if dtype == DRIVE_FIXED
                        || dtype == DRIVE_RAMDISK
                        || (dtype == DRIVE_REMOVABLE && letter != 'A' && letter != 'B')
                    {
                        let mut vbuf = [0u16; 128];
                        let ok = unsafe {
                            GetVolumeInformationW(
                                root_w.as_ptr(),
                                vbuf.as_mut_ptr(),
                                vbuf.len() as u32,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                0,
                            )
                        };
                        if ok != 0 {
                            let end = vbuf.iter().position(|&c| c == 0).unwrap_or(vbuf.len());
                            let s = String::from_utf16_lossy(&vbuf[..end]).trim().to_string();
                            if s.is_empty() { None } else { Some(s) }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let fallback_kind = match dtype {
                        DRIVE_FIXED => "本地磁盘",
                        DRIVE_REMOVABLE => "可移动磁盘",
                        DRIVE_REMOTE => "网络驱动器",
                        DRIVE_CDROM => "光驱",
                        DRIVE_RAMDISK => "内存盘",
                        _ => "磁盘",
                    };
                    let name = match vol_label {
                        Some(lbl) => format!("{root} ({lbl})"),
                        None => format!("{root} ({fallback_kind})"),
                    };
                    entries.push(RemoteDirEntry {
                        name,
                        path: root,
                        is_dir: true,
                        size: 0,
                        modified_unix: 0,
                    });
                }
                if entries.is_empty() {
                    for letter in b'A'..=b'Z' {
                        let root = format!("{}:\\", letter as char);
                        if Path::new(&root).exists() {
                            entries.push(RemoteDirEntry {
                                name: root.clone(),
                                path: root,
                                is_dir: true,
                                size: 0,
                                modified_unix: 0,
                            });
                        }
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                entries.push(RemoteDirEntry {
                    name: "/ (根目录)".into(),
                    path: "/".into(),
                    is_dir: true,
                    size: 0,
                    modified_unix: 0,
                });
                #[cfg(target_os = "macos")]
                if Path::new("/Volumes").exists() {
                    entries.push(RemoteDirEntry {
                        name: "/Volumes (全部磁盘与外接卷)".into(),
                        path: "/Volumes".into(),
                        is_dir: true,
                        size: 0,
                        modified_unix: 0,
                    });
                }
                #[cfg(target_os = "linux")]
                {
                    for (mount_path, label) in
                        [("/mnt", "/mnt (挂载点)"), ("/media", "/media (媒体卷)")]
                    {
                        if Path::new(mount_path).exists() {
                            entries.push(RemoteDirEntry {
                                name: label.into(),
                                path: mount_path.into(),
                                is_dir: true,
                                size: 0,
                                modified_unix: 0,
                            });
                        }
                    }
                    if let Ok(user) = std::env::var("USER") {
                        let run_media = format!("/run/media/{user}");
                        if Path::new(&run_media).exists() {
                            entries.push(RemoteDirEntry {
                                name: format!("{run_media} (移动存储)"),
                                path: run_media,
                                is_dir: true,
                                size: 0,
                                modified_unix: 0,
                            });
                        }
                    }
                }
                let home = default_home();
                if home != Path::new("/") && home.exists() {
                    let home_str = home.display().to_string();
                    entries.push(RemoteDirEntry {
                        name: format!("主目录 ({home_str})"),
                        path: home_str,
                        is_dir: true,
                        size: 0,
                        modified_unix: 0,
                    });
                }
            }
            return FileTransferFrame::ListDirResponse {
                ok: true,
                resolved_path: "This PC".into(),
                parent_path: None,
                entries,
                error: None,
            };
        }

        let target = match req_owned.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => PathBuf::from(p),
            None => default_home(),
        };
        if crate::is_unsafe_unc_or_device_path(&target) {
            return FileTransferFrame::ListDirResponse {
                ok: false,
                resolved_path: String::new(),
                parent_path: None,
                entries: Vec::new(),
                error: Some("UNC or device paths are not permitted".into()),
            };
        }

        let read_dir = match std::fs::read_dir(&target) {
            Ok(rd) => rd,
            Err(err) => {
                return FileTransferFrame::ListDirResponse {
                    ok: false,
                    resolved_path: target.display().to_string(),
                    parent_path: target.parent().map(|p| p.display().to_string()),
                    entries: Vec::new(),
                    error: Some(format!("{err}")),
                };
            }
        };

        // Collect up to 10,000 entries and sort BEFORE truncating so alphabetical directories and
        // files are never dropped arbitrarily on large folders; fall back to `symlink_metadata` so
        // symlinks/junctions still appear cleanly instead of vanishing silently.
        const MAX_SCAN_ENTRIES: usize = 10_000;
        const MAX_WIRE_ENTRIES: usize = 2_000;
        const MAX_WIRE_EST_BYTES: usize = 768 * 1024;
        let mut entries = Vec::new();
        for item in read_dir.flatten().take(MAX_SCAN_ENTRIES) {
            let path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            let meta = match std::fs::metadata(&path).or_else(|_| std::fs::symlink_metadata(&path))
            {
                Ok(m) => m,
                Err(_) => continue,
            };
            let modified_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            entries.push(RemoteDirEntry {
                name,
                path: path.display().to_string(),
                is_dir: meta.is_dir(),
                size: if meta.is_file() { meta.len() } else { 0 },
                modified_unix,
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        let mut approx_bytes = 1024usize + target.as_os_str().len() * 2;
        let mut keep = 0usize;
        for entry in &entries {
            let entry_bytes = 40 + entry.name.len() + entry.path.len();
            if keep >= MAX_WIRE_ENTRIES || approx_bytes + entry_bytes > MAX_WIRE_EST_BYTES {
                break;
            }
            approx_bytes += entry_bytes;
            keep += 1;
        }
        entries.truncate(keep);
        let parent_path = target
            .parent()
            .map(|p| p.display().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(String::new()));
        FileTransferFrame::ListDirResponse {
            ok: true,
            resolved_path: target.display().to_string(),
            parent_path,
            entries,
            error: None,
        }
    })
    .await
    .unwrap_or_else(|e| FileTransferFrame::ListDirResponse {
        ok: false,
        resolved_path: String::new(),
        parent_path: None,
        entries: Vec::new(),
        error: Some(format!("browse task failed: {e}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dir_listing_sorts_directories_before_files_and_handles_missing_dir() {
        let base = std::env::temp_dir().join(format!(
            "aether_dir_browse_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("beta_dir")).unwrap();
        std::fs::create_dir_all(base.join("Alpha_dir")).unwrap();
        std::fs::write(base.join("zeta.txt"), b"12345").unwrap();
        std::fs::write(base.join("aardvark.txt"), b"ab").unwrap();

        let resp = build_dir_listing_response(Some(&base.display().to_string())).await;
        match resp {
            FileTransferFrame::ListDirResponse {
                ok,
                entries,
                parent_path,
                error,
                ..
            } => {
                assert!(ok, "expected ok listing, got {error:?}");
                assert!(parent_path.is_some());
                let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
                assert_eq!(names, vec!["Alpha_dir", "beta_dir", "aardvark.txt", "zeta.txt"]);
                assert!(entries[0].is_dir && entries[1].is_dir);
                assert!(!entries[2].is_dir && entries[2].size == 2);
                assert!(!entries[3].is_dir && entries[3].size == 5);
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let missing = base.join("definitely_missing_subdir");
        let err_resp = build_dir_listing_response(Some(&missing.display().to_string())).await;
        match err_resp {
            FileTransferFrame::ListDirResponse { ok, error, .. } => {
                assert!(!ok);
                assert!(error.is_some());
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
