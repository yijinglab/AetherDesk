//! Pure-POSIX PTY backend (`posix_openpt` + `grantpt` + `unlockpt` + `ptsname` + `TIOCSWINSZ`)
//! for macOS (Intel & Apple Silicon) and Linux (Arch Wayland+Niri / Ubuntu) with zero `-lutil`
//! linker dependency.

use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Write,
    os::unix::io::FromRawFd,
    path::Path,
    sync::{
        atomic::{AtomicI32, Ordering},
        Mutex,
    },
};

static PTY_OPEN_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct DetectedUnixShell {
    pub id: String,
    pub label: String,
    pub path: String,
    pub args: Vec<&'static str>,
    pub clean_ps1: Option<&'static str>,
}

fn passwd_user_shell_and_home() -> (Option<String>, Option<String>) {
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() {
            return (None, None);
        }
        let shell = if !(*pw).pw_shell.is_null() {
            CStr::from_ptr((*pw).pw_shell)
                .to_str()
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let home = if !(*pw).pw_dir.is_null() {
            CStr::from_ptr((*pw).pw_dir)
                .to_str()
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        (shell, home)
    }
}

fn shell_meta_from_path(path: &str) -> (String, String, Vec<&'static str>, Option<&'static str>) {
    let base = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sh");
    // Launch shells in clean, zero-theme-overhead interactive mode (skipping heavy host prompt
    // frameworks like `oh-my-posh`, `Powerlevel10k`, `oh-my-zsh`, `starship`) while keeping a
    // fast, clean prompt + enriched standard `PATH`. Users can still `source ~/.zshrc` anytime.
    match base {
        "zsh" => (
            "zsh".into(),
            "zsh".into(),
            vec!["-f", "-i"],
            Some("%n@%m %~ %# "),
        ),
        "fish" => (
            "fish".into(),
            "fish".into(),
            vec![
                "--no-config",
                "--init-command",
                "function fish_prompt; printf '%s@%s %s> ' $USER (prompt_hostname) (prompt_pwd); end",
            ],
            None,
        ),
        "bash" => (
            "bash".into(),
            "bash".into(),
            vec!["--noprofile", "--norc", "-i"],
            Some(r"\u@\h \w \$ "),
        ),
        "nu" => ("nu".into(), "nushell".into(), vec!["--no-config-file"], None),
        "sh" => ("sh".into(), "sh".into(), vec!["-i"], Some("$ ")),
        other => (other.to_string(), other.to_string(), vec!["-i"], None),
    }
}

/// Preserves the existing `PATH` and appends standard Homebrew/user tool directories so clean
/// (`--no-rcs`/`--norc`) remote shells still find `brew`, `cargo`, `go`, `pip`, etc. immediately.
fn build_enriched_unix_path(home_dir: &str) -> String {
    let cur = std::env::var("PATH").unwrap_or_default();
    let mut parts: Vec<String> = cur
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let extras = [
        "/opt/homebrew/bin".to_string(),
        "/opt/homebrew/sbin".to_string(),
        "/usr/local/bin".to_string(),
        "/usr/local/sbin".to_string(),
        format!("{home_dir}/.local/bin"),
        format!("{home_dir}/.cargo/bin"),
        format!("{home_dir}/go/bin"),
        "/usr/bin".to_string(),
        "/bin".to_string(),
        "/usr/sbin".to_string(),
        "/sbin".to_string(),
    ];
    for dir in extras {
        if Path::new(&dir).is_dir() && !parts.iter().any(|p| p == &dir) {
            parts.push(dir);
        }
    }
    parts.join(":")
}

pub(crate) fn detect_unix_shells() -> Vec<DetectedUnixShell> {
    let mut out: Vec<DetectedUnixShell> = Vec::new();
    let mut push_if_valid = |path: &str| {
        if !Path::new(path).is_file() {
            return;
        }
        let (id, label, args, clean_ps1) = shell_meta_from_path(path);
        if out.iter().any(|s| s.id == id) {
            return;
        }
        out.push(DetectedUnixShell {
            id,
            label,
            path: path.to_string(),
            args,
            clean_ps1,
        });
    };

    // Prefer user's real configured login shell (`$SHELL` -> `/etc/passwd` `pw_shell`).
    let (pw_shell, _) = passwd_user_shell_and_home();
    if let Ok(env_shell) = std::env::var("SHELL") {
        let trimmed = env_shell.trim();
        if !trimmed.is_empty() && !trimmed.ends_with("nologin") && !trimmed.ends_with("false") {
            push_if_valid(trimmed);
        }
    }
    if let Some(ref s) = pw_shell {
        if !s.ends_with("nologin") && !s.ends_with("false") {
            push_if_valid(s);
        }
    }

    #[cfg(target_os = "macos")]
    let candidates: &[&str] = &[
        "/bin/zsh",
        "/opt/homebrew/bin/zsh",
        "/opt/homebrew/bin/fish",
        "/usr/local/bin/fish",
        "/bin/bash",
        "/opt/homebrew/bin/bash",
        "/bin/sh",
    ];
    #[cfg(not(target_os = "macos"))]
    let candidates: &[&str] = &[
        "/usr/bin/zsh",
        "/bin/zsh",
        "/usr/bin/fish",
        "/usr/bin/bash",
        "/bin/bash",
        "/bin/sh",
    ];

    for cand in candidates {
        push_if_valid(cand);
    }

    if out.is_empty() {
        out.push(DetectedUnixShell {
            id: "sh".into(),
            label: "sh".into(),
            path: "/bin/sh".into(),
            args: vec!["-i"],
            clean_ps1: Some("$ "),
        });
    }
    out
}

pub(crate) struct UnixPty {
    master_fd: libc::c_int,
    child_pid: AtomicI32,
    writer: File,
}

impl UnixPty {
    pub fn spawn(
        requested_shell: Option<&str>,
        cols: u16,
        rows: u16,
    ) -> anyhow::Result<(Self, File, String, Vec<(String, String)>, Option<String>)> {
        let shells = detect_unix_shells();
        let chosen = requested_shell
            .and_then(|req| {
                let r = req.trim();
                shells
                    .iter()
                    .find(|s| s.id.eq_ignore_ascii_case(r) || s.label.eq_ignore_ascii_case(r))
            })
            .or_else(|| shells.first())
            .ok_or_else(|| anyhow::anyhow!("未检测到可用的系统 Shell"))?;

        let active_shell = chosen.label.clone();
        let shell_path = chosen.path.clone();
        let shell_args = chosen.args.clone();
        let clean_ps1 = chosen.clean_ps1;
        let available_shells: Vec<(String, String)> =
            shells.iter().map(|s| (s.id.clone(), s.label.clone())).collect();

        let (_, pw_home) = passwd_user_shell_and_home();
        let home_dir = std::env::var("HOME")
            .ok()
            .filter(|h| !h.is_empty() && Path::new(h).is_dir())
            .or_else(|| pw_home.filter(|h| Path::new(h).is_dir()))
            .unwrap_or_else(|| "/".to_string());

        // Pre-allocate all CStrings and argv BEFORE `fork()` for strict async-signal safety.
        let c_shell = CString::new(shell_path.as_str())?;
        let c_args: Vec<CString> = shell_args
            .iter()
            .map(|a| CString::new(*a))
            .collect::<Result<Vec<_>, _>>()?;
        let mut argv_ptrs: Vec<*const libc::c_char> = Vec::with_capacity(c_args.len() + 2);
        argv_ptrs.push(c_shell.as_ptr());
        for a in &c_args {
            argv_ptrs.push(a.as_ptr());
        }
        argv_ptrs.push(std::ptr::null());

        let c_home = CString::new(home_dir.as_str())?;
        let enriched_path = build_enriched_unix_path(&home_dir);
        let c_path_k = CString::new("PATH").unwrap();
        let c_path_v = CString::new(enriched_path.as_str())?;
        let c_ps1_k = CString::new("PS1").unwrap();
        let c_ps1_v = clean_ps1.and_then(|p| CString::new(p).ok());
        let c_aether_k = CString::new("AETHER_REMOTE_TERMINAL").unwrap();
        let c_aether_v = CString::new("1").unwrap();
        let c_clicolor_k = CString::new("CLICOLOR").unwrap();
        let c_clicolor_v = CString::new("1").unwrap();
        let c_term_k = CString::new("TERM").unwrap();
        let c_term_v = CString::new("xterm-256color").unwrap();
        let c_color_k = CString::new("COLORTERM").unwrap();
        let c_color_v = CString::new("truecolor").unwrap();
        let c_shell_k = CString::new("SHELL").unwrap();
        let c_lang_k = CString::new("LANG").unwrap();
        let c_lang_v = CString::new("en_US.UTF-8").unwrap();
        let need_lang = std::env::var("LANG")
            .map(|v| v.trim().is_empty() || v.eq_ignore_ascii_case("C") || v.eq_ignore_ascii_case("POSIX"))
            .unwrap_or(true);

        unsafe {
            let (master_fd, slave_name) = {
                let _open_guard = PTY_OPEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let master_fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                if master_fd < 0 {
                    anyhow::bail!("posix_openpt failed: {}", std::io::Error::last_os_error());
                }
                if libc::grantpt(master_fd) != 0 || libc::unlockpt(master_fd) != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(master_fd);
                    anyhow::bail!("grantpt/unlockpt failed: {err}");
                }
                let slave_name_ptr = libc::ptsname(master_fd);
                if slave_name_ptr.is_null() {
                    let err = std::io::Error::last_os_error();
                    libc::close(master_fd);
                    anyhow::bail!("ptsname failed: {err}");
                }
                (master_fd, CStr::from_ptr(slave_name_ptr).to_owned())
            };

            // Prevent leaked FDs in unrelated child processes while still allowing explicit dup2
            // inside our forked shell child.
            let _ = libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);

            let ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ as _, &ws);

            let slave_fd = libc::open(slave_name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            if slave_fd < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(master_fd);
                anyhow::bail!("open(pty slave) failed: {err}");
            }
            let _ = libc::ioctl(slave_fd, libc::TIOCSWINSZ as _, &ws);

            let max_fd = {
                let lim = libc::sysconf(libc::_SC_OPEN_MAX);
                if lim > 0 {
                    (lim as libc::c_int).clamp(1024, 65_536)
                } else {
                    4096
                }
            };

            let pid = libc::fork();
            if pid < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(slave_fd);
                libc::close(master_fd);
                anyhow::bail!("fork() failed: {err}");
            }

            if pid == 0 {
                // Child process: detach into new session, bind controlling TTY, exec shell!
                libc::close(master_fd);
                let _ = libc::setsid();
                let _ = libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0 as libc::c_int);
                let _ = libc::dup2(slave_fd, libc::STDIN_FILENO);
                let _ = libc::dup2(slave_fd, libc::STDOUT_FILENO);
                let _ = libc::dup2(slave_fd, libc::STDERR_FILENO);
                if slave_fd > 2 {
                    libc::close(slave_fd);
                }
                // Close ALL inherited non-stdio file descriptors (including high-numbered sockets,
                // pipes, GPU / PipeWire / QUIC FDs above 1024).
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                let closed_via_range = libc::syscall(436 as libc::c_long, 3u32, u32::MAX, 0u32) == 0;
                #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
                let closed_via_range = false;
                if !closed_via_range {
                    for fd in 3..max_fd {
                        libc::close(fd);
                    }
                }
                let _ = libc::chdir(c_home.as_ptr());
                libc::setenv(c_path_k.as_ptr(), c_path_v.as_ptr(), 1);
                libc::setenv(c_term_k.as_ptr(), c_term_v.as_ptr(), 1);
                libc::setenv(c_color_k.as_ptr(), c_color_v.as_ptr(), 1);
                libc::setenv(c_shell_k.as_ptr(), c_shell.as_ptr(), 1);
                libc::setenv(c_aether_k.as_ptr(), c_aether_v.as_ptr(), 1);
                libc::setenv(c_clicolor_k.as_ptr(), c_clicolor_v.as_ptr(), 1);
                if let Some(ref ps1) = c_ps1_v {
                    libc::setenv(c_ps1_k.as_ptr(), ps1.as_ptr(), 1);
                }
                if need_lang {
                    libc::setenv(c_lang_k.as_ptr(), c_lang_v.as_ptr(), 1);
                }
                // Restore default SIGPIPE/SIGINT/SIGHUP handlers in the child shell.
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);

                libc::execvp(c_shell.as_ptr(), argv_ptrs.as_ptr());
                libc::_exit(127);
            }

            // Parent process: close slave side so child exit delivers EOF cleanly.
            libc::close(slave_fd);

            let read_fd = libc::dup(master_fd);
            if read_fd < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(master_fd);
                let _ = libc::kill(-pid, libc::SIGHUP);
                anyhow::bail!("dup(master_fd) failed: {err}");
            }
            let _ = libc::fcntl(read_fd, libc::F_SETFD, libc::FD_CLOEXEC);

            let writer = File::from_raw_fd(master_fd);
            let reader = File::from_raw_fd(read_fd);
            let elevated_tag = if libc::geteuid() == 0 {
                Some("root".into())
            } else {
                None
            };

            Ok((
                Self {
                    master_fd,
                    child_pid: AtomicI32::new(pid),
                    writer,
                },
                reader,
                active_shell,
                available_shells,
                elevated_tag,
            ))
        }
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.writer.write_all(bytes)?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> anyhow::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(self.master_fd, libc::TIOCSWINSZ as _, &ws) };
        if rc != 0 {
            anyhow::bail!("ioctl(TIOCSWINSZ) failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn wait_exit_code(&self) -> i32 {
        let pid = self.child_pid.load(Ordering::Acquire);
        if pid <= 0 {
            return 0;
        }
        for attempt in 0..15 {
            let mut status: libc::c_int = 0;
            let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if rc == pid {
                self.child_pid.store(0, Ordering::Release);
                if libc::WIFEXITED(status) {
                    return libc::WEXITSTATUS(status);
                }
                if libc::WIFSIGNALED(status) {
                    return 128 + libc::WTERMSIG(status);
                }
                return 0;
            }
            if rc < 0 {
                self.child_pid.store(0, Ordering::Release);
                return 0;
            }
            if attempt < 14 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        0
    }
}

impl Drop for UnixPty {
    fn drop(&mut self) {
        let pid = self.child_pid.swap(0, Ordering::AcqRel);
        if pid > 0 {
            unsafe {
                let _ = libc::kill(-pid, libc::SIGHUP);
                let mut status: libc::c_int = 0;
                if libc::waitpid(pid, &mut status, libc::WNOHANG) == 0 {
                    // Brief background reaper so closing a terminal window never blocks UI/QUIC
                    // and never leaves a zombie child process behind.
                    let _ = std::thread::Builder::new()
                        .name("aether-pty-reap".into())
                        .spawn(move || {
                            for _ in 0..10 {
                                std::thread::sleep(std::time::Duration::from_millis(50));
                                let mut st: libc::c_int = 0;
                                if libc::waitpid(pid, &mut st, libc::WNOHANG) != 0 {
                                    return;
                                }
                            }
                            let _ = libc::kill(-pid, libc::SIGKILL);
                            let mut st: libc::c_int = 0;
                            let _ = libc::waitpid(pid, &mut st, 0);
                        });
                }
            }
        }
    }
}
