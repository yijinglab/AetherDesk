//! Modular remote-terminal productivity features extracted out of `terminal_win.rs`:
//! - **OSC 52 clipboard sync parser** (`ESC ] 52 ; <targets> ; <base64> BEL/ST`) with zero-dep
//!   pure-Rust Base64 decoding (so remote `vim`/`tmux`/`osc52` writes directly to local clipboard
//!   whenever `shared_clipboard` is enabled).
//! - **History & visible-grid case-insensitive search** (`Ctrl+Shift+F` / `Cmd+F`).
//! - **Persisted Command Snippets** (`terminal_snippets.json`) with built-in DevOps defaults.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Maximum decoded UTF-8 clipboard payload accepted from one OSC 52 sequence (256 KiB).
const MAX_OSC52_ENCODED_BYTES: usize = 350 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Osc52Phase {
    Idle,
    SawEsc,
    InOscHead,
    InOsc52Payload,
    InOsc52EscEnd,
}

/// Stateful byte-stream scanner extracting OSC 52 clipboard write payloads across arbitrary PTY
/// chunk boundaries (`\x1b]52;c;<base64>\x07` or `\x1b]52;c;<base64>\x1b\\`).
#[derive(Debug, Clone)]
pub struct Osc52Scanner {
    phase: Osc52Phase,
    head: Vec<u8>,
    payload: Vec<u8>,
}

impl Default for Osc52Scanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc52Scanner {
    pub fn new() -> Self {
        Self {
            phase: Osc52Phase::Idle,
            head: Vec::with_capacity(16),
            payload: Vec::new(),
        }
    }

    /// Feeds raw PTY output bytes and returns the newest valid UTF-8 OSC 52 clipboard text found.
    pub fn feed(&mut self, bytes: &[u8]) -> Option<String> {
        let mut latest: Option<String> = None;
        for &b in bytes {
            match self.phase {
                Osc52Phase::Idle => {
                    if b == 0x1B {
                        self.phase = Osc52Phase::SawEsc;
                    }
                }
                Osc52Phase::SawEsc => {
                    if b == b']' {
                        self.head.clear();
                        self.phase = Osc52Phase::InOscHead;
                    } else if b != 0x1B {
                        self.phase = Osc52Phase::Idle;
                    }
                }
                Osc52Phase::InOscHead => {
                    if b == 0x07 || b == 0x1B {
                        self.phase = Osc52Phase::Idle;
                    } else {
                        self.head.push(b);
                        if self.head == b"52;" {
                            self.payload.clear();
                            self.phase = Osc52Phase::InOsc52Payload;
                        } else if self.head.len() >= 3 && !b"52;".starts_with(&self.head) {
                            self.phase = Osc52Phase::Idle;
                        }
                    }
                }
                Osc52Phase::InOsc52Payload => {
                    if b == 0x07 {
                        if let Some(decoded) = Self::decode_osc52_body(&self.payload) {
                            latest = Some(decoded);
                        }
                        self.payload.clear();
                        self.phase = Osc52Phase::Idle;
                    } else if b == 0x1B {
                        self.phase = Osc52Phase::InOsc52EscEnd;
                    } else if self.payload.len() < MAX_OSC52_ENCODED_BYTES {
                        self.payload.push(b);
                    } else {
                        self.payload.clear();
                        self.phase = Osc52Phase::Idle;
                    }
                }
                Osc52Phase::InOsc52EscEnd => {
                    if b == b'\\' {
                        if let Some(decoded) = Self::decode_osc52_body(&self.payload) {
                            latest = Some(decoded);
                        }
                    }
                    self.payload.clear();
                    self.phase = Osc52Phase::Idle;
                }
            }
        }
        latest
    }

    fn decode_osc52_body(body: &[u8]) -> Option<String> {
        let sep = body.iter().position(|&b| b == b';')?;
        let b64 = &body[sep + 1..];
        // Ignore OSC 52 query requests (`?`) and empty clears.
        if b64.is_empty() || b64 == b"?" {
            return None;
        }
        let raw = decode_base64_standard(b64)?;
        String::from_utf8(raw).ok()
    }
}

/// Pure-Rust RFC 4648 standard Base64 decoder (ignores ASCII whitespace).
pub fn decode_base64_standard(input: &[u8]) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

/// One matched span in the terminal grid at a given `scrollback_offset` and visible `row`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    /// Scrollback offset (`0` = live viewport bottom) where this line appears at `row`.
    pub scrollback_offset: usize,
    pub row: u16,
    pub start_col: u16,
    pub end_col: u16, // inclusive
}

/// Finds all case-insensitive substring occurrences of `needle` inside one terminal row string
/// mapped onto column positions `(col_start, col_end_inclusive)`.
pub fn find_matches_in_row(row_text: &str, needle_lower: &str) -> Vec<(u16, u16)> {
    if needle_lower.is_empty() || row_text.is_empty() {
        return Vec::new();
    }
    let needle_chars: Vec<char> = needle_lower.chars().collect();
    let row_chars: Vec<char> = row_text.to_lowercase().chars().collect();
    if needle_chars.len() > row_chars.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + needle_chars.len() <= row_chars.len() {
        if row_chars[i..i + needle_chars.len()] == needle_chars[..] {
            let s = i as u16;
            let e = (i + needle_chars.len() - 1) as u16;
            out.push((s, e));
            i += needle_chars.len();
        } else {
            i += 1;
        }
    }
    out
}

/// One user-configurable or built-in terminal command snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSnippet {
    pub label: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnippetsFile {
    snippets: Vec<TerminalSnippet>,
}

/// Persisted terminal command snippet store (`terminal_snippets.json`).
#[derive(Debug, Clone)]
pub struct TerminalSnippetStore {
    pub snippets: Vec<TerminalSnippet>,
}

impl Default for TerminalSnippetStore {
    fn default() -> Self {
        Self {
            snippets: default_terminal_snippets(),
        }
    }
}

pub fn default_terminal_snippets() -> Vec<TerminalSnippet> {
    vec![
        TerminalSnippet {
            label: "列出文件 (ls -la)".into(),
            command: "ls -la".into(),
        },
        TerminalSnippet {
            label: "磁盘空间 (df -h)".into(),
            command: "df -h".into(),
        },
        TerminalSnippet {
            label: "Git 状态".into(),
            command: "git status -sb".into(),
        },
        TerminalSnippet {
            label: "Docker 容器".into(),
            command: "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'".into(),
        },
        TerminalSnippet {
            label: "GPU 状态 (nvidia-smi)".into(),
            command: "nvidia-smi".into(),
        },
        TerminalSnippet {
            label: "监听端口 (ss/netstat)".into(),
            command: "ss -tulpn 2>/dev/null || netstat -ano".into(),
        },
        TerminalSnippet {
            label: "系统负载 (uptime)".into(),
            command: "uptime".into(),
        },
    ]
}

fn snippets_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("AetherDesk")
            .join("terminal_snippets.json")
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|s| !s.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join("aetherdesk")
            .join("terminal_snippets.json")
    }
}

impl TerminalSnippetStore {
    pub fn load_or_default() -> Self {
        let p = snippets_path();
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(parsed) = serde_json::from_str::<SnippetsFile>(&raw) {
                if !parsed.snippets.is_empty() {
                    return Self {
                        snippets: parsed.snippets,
                    };
                }
            }
        }
        let store = Self::default();
        let _ = store.save_to(&p);
        store
    }

    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(&SnippetsFile {
            snippets: self.snippets.clone(),
        })
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        std::fs::write(path, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc52_scanner_handles_bel_st_and_split_chunks() {
        let mut sc = Osc52Scanner::new();
        // "hello" -> aGVsbG8=
        assert_eq!(sc.feed(b"normal output \x1b]52;c;aGVs"), None);
        assert_eq!(sc.feed(b"bG8=\x07 trailing"), Some("hello".into()));
        // ST terminator (ESC \) with UTF-8 Chinese text "你好" -> 5L2g5aW9
        assert_eq!(
            sc.feed(b"\x1b]52;c;5L2g5aW9\x1b\\"),
            Some("你好".into())
        );
        // Query `?` must be ignored cleanly
        assert_eq!(sc.feed(b"\x1b]52;c;?\x07"), None);
    }

    #[test]
    fn row_search_matches_case_insensitively() {
        let m = find_matches_in_row("ERROR: Failed to open error.log", "error");
        assert_eq!(m, vec![(0, 4), (22, 26)]);
        assert!(find_matches_in_row("clean line", "warn").is_empty());
    }

    #[test]
    fn snippet_store_roundtrips_json() {
        let p = std::env::temp_dir().join(format!(
            "aether_snippets_test_{}.json",
            std::process::id()
        ));
        let store = TerminalSnippetStore::default();
        store.save_to(&p).unwrap();
        let raw = std::fs::read_to_string(&p).unwrap();
        let parsed: SnippetsFile = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.snippets.len(), store.snippets.len());
        assert_eq!(parsed.snippets[0].command, "ls -la");
        let _ = std::fs::remove_file(&p);
    }
}
