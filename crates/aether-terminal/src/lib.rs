//! Cross-platform native PTY backend (`ConPTY` on Windows 10/11, POSIX `posix_openpt` on
//! macOS & Linux) with automatic native shell detection and Windows `SYSTEM -> User` token
//! delegation for unattended `AetherDeskSvc` hosts.

use std::fs::File;

#[cfg(target_os = "windows")]
mod win_conpty;
#[cfg(not(target_os = "windows"))]
mod unix_pty;

/// Metadata & active I/O handles returned by [`NativePty::spawn`].
pub struct SpawnedPty {
    pub pty: NativePty,
    /// Blocking OS pipe/PTY reader handle emitting raw VT100/ANSI stdout+stderr bytes.
    pub reader: File,
    /// Human-readable active shell name (e.g. `"PowerShell 7"`, `"zsh"`, `"bash"`).
    pub active_shell: String,
    /// Detected selectable shells on this Host as `(shell_id, display_label)`.
    pub available_shells: Vec<(String, String)>,
    /// Target OS display name (`"Windows"`, `"macOS"`, `"Linux"`).
    pub os_name: String,
    /// Optional privilege indicator (`"SYSTEM"`, `"Admin"`, or `"root"`).
    pub elevated_tag: Option<String>,
}

/// Owned cross-platform pseudo-terminal controller (stdin writer + dynamic resize + cleanup).
pub struct NativePty {
    #[cfg(target_os = "windows")]
    inner: win_conpty::WinConPty,
    #[cfg(not(target_os = "windows"))]
    inner: unix_pty::UnixPty,
}

impl NativePty {
    /// Spawns an interactive login shell inside an OS-native pseudo-terminal sized to `cols x rows`.
    /// When `shell` is `None`, automatically selects the target OS's best native shell.
    pub fn spawn(shell: Option<&str>, cols: u16, rows: u16) -> anyhow::Result<SpawnedPty> {
        let cols = cols.clamp(20, 400);
        let rows = rows.clamp(5, 200);
        #[cfg(target_os = "windows")]
        {
            let (inner, reader, active_shell, available_shells, elevated_tag) =
                win_conpty::WinConPty::spawn(shell, cols, rows)?;
            Ok(SpawnedPty {
                pty: Self { inner },
                reader,
                active_shell,
                available_shells,
                os_name: "Windows".into(),
                elevated_tag,
            })
        }
        #[cfg(not(target_os = "windows"))]
        {
            let (inner, reader, active_shell, available_shells, elevated_tag) =
                unix_pty::UnixPty::spawn(shell, cols, rows)?;
            #[cfg(target_os = "macos")]
            let os_name = "macOS".to_string();
            #[cfg(not(target_os = "macos"))]
            let os_name = "Linux".to_string();
            Ok(SpawnedPty {
                pty: Self { inner },
                reader,
                active_shell,
                available_shells,
                os_name,
                elevated_tag,
            })
        }
    }

    /// Writes raw keyboard/paste bytes into the pseudo-terminal stdin.
    pub fn write_all(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.inner.write_all(bytes)
    }

    /// Propagates a window resize (`cols x rows`) to the underlying ConPTY / `TIOCSWINSZ`.
    pub fn resize(&self, cols: u16, rows: u16) -> anyhow::Result<()> {
        let cols = cols.clamp(20, 400);
        let rows = rows.clamp(5, 200);
        self.inner.resize(cols, rows)
    }

    /// Returns the child shell exit code if the process has exited, or `0` on graceful teardown.
    pub fn wait_exit_code(&self) -> i32 {
        self.inner.wait_exit_code()
    }
}

/// Detects available native shells on the current OS as `(shell_id, display_label)`.
pub fn detect_available_shells() -> Vec<(String, String)> {
    #[cfg(target_os = "windows")]
    {
        win_conpty::detect_windows_shells()
            .into_iter()
            .map(|s| (s.id, s.label))
            .collect()
    }
    #[cfg(not(target_os = "windows"))]
    {
        unix_pty::detect_unix_shells()
            .into_iter()
            .map(|s| (s.id, s.label))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_at_least_one_native_shell() {
        let shells = detect_available_shells();
        assert!(
            !shells.is_empty(),
            "target OS must always expose at least one native shell"
        );
        for (id, label) in &shells {
            assert!(!id.is_empty());
            assert!(!label.is_empty());
        }
    }
}
