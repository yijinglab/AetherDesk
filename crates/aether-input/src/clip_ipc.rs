//! Length-prefixed binary IPC framing between a `NT AUTHORITY\SYSTEM` Windows service host
//! (`--headless-host`) and its interactive user-session clipboard helper (`--clipboard-helper`),
//! modeled on RustDesk's `_cm` user-session clipboard architecture.
//!
//! Compiled on all platforms so protocol round-trip unit tests run across Linux, macOS, and Windows CI.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::io::{self, Read, Write};

const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;

const TAG_CMD_CONFIGURE: u8 = 0x01;
const TAG_CMD_APPLY_TEXT: u8 = 0x02;
const TAG_CMD_APPLY_IMAGE_PNG: u8 = 0x03;
const TAG_CMD_APPLY_FILES: u8 = 0x04;
const TAG_CMD_RECHECK_NOW: u8 = 0x05;
const TAG_CMD_SHUTDOWN: u8 = 0xFF;

const TAG_EVT_READY: u8 = 0x10;
const TAG_EVT_APPLY_ACK: u8 = 0x11;
const TAG_EVT_LOCAL_TEXT: u8 = 0x21;
const TAG_EVT_LOCAL_IMAGE_PNG: u8 = 0x22;
const TAG_EVT_LOCAL_FILES: u8 = 0x23;
const TAG_EVT_OVERSIZED_NOTICE: u8 = 0x24;
const TAG_EVT_LOG: u8 = 0x30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HelperCmd {
    Configure {
        allow_files: bool,
        staging_root: String,
    },
    ApplyText {
        sync_ack: bool,
        text: String,
    },
    ApplyImagePng {
        sync_ack: bool,
        png_bytes: Vec<u8>,
    },
    ApplyFiles {
        sync_ack: bool,
        paths: Vec<String>,
    },
    RecheckNow,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HelperEvent {
    Ready {
        pid: u32,
    },
    ApplyAck {
        ok: bool,
        error: String,
    },
    LocalText(String),
    LocalImagePng {
        width: u32,
        height: u32,
        png_bytes: Vec<u8>,
    },
    LocalFiles(Vec<String>),
    OversizedNotice(String),
    Log {
        is_warn: bool,
        message: String,
    },
}

fn write_frame(w: &mut impl Write, tag: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "clipboard IPC frame exceeds 32 MiB limit",
        ));
    }
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    w.flush()
}

fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    let mut off = 0usize;
    while off < hdr.len() {
        match r.read(&mut hdr[off..]) {
            Ok(0) => {
                if off == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated clipboard IPC header",
                ));
            }
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let tag = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("clipboard IPC frame too large ({len} bytes)"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok(Some((tag, payload)))
}

fn push_len_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn read_len_str(src: &[u8], pos: &mut usize) -> io::Result<String> {
    if src.len().saturating_sub(*pos) < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated string length in clipboard IPC",
        ));
    }
    let len = u32::from_le_bytes([src[*pos], src[*pos + 1], src[*pos + 2], src[*pos + 3]]) as usize;
    *pos += 4;
    if src.len().saturating_sub(*pos) < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated string payload in clipboard IPC",
        ));
    }
    let s = String::from_utf8_lossy(&src[*pos..*pos + len]).into_owned();
    *pos += len;
    Ok(s)
}

fn read_u32(src: &[u8], pos: &mut usize) -> io::Result<u32> {
    if src.len().saturating_sub(*pos) < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u32 in clipboard IPC",
        ));
    }
    let v = u32::from_le_bytes([src[*pos], src[*pos + 1], src[*pos + 2], src[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

pub(crate) fn write_cmd(w: &mut impl Write, cmd: &HelperCmd) -> io::Result<()> {
    match cmd {
        HelperCmd::Configure {
            allow_files,
            staging_root,
        } => {
            let mut buf = Vec::with_capacity(5 + staging_root.len());
            buf.push(u8::from(*allow_files));
            push_len_str(&mut buf, staging_root);
            write_frame(w, TAG_CMD_CONFIGURE, &buf)
        }
        HelperCmd::ApplyText { sync_ack, text } => {
            let mut buf = Vec::with_capacity(1 + text.len());
            buf.push(u8::from(*sync_ack));
            buf.extend_from_slice(text.as_bytes());
            write_frame(w, TAG_CMD_APPLY_TEXT, &buf)
        }
        HelperCmd::ApplyImagePng {
            sync_ack,
            png_bytes,
        } => {
            let mut buf = Vec::with_capacity(1 + png_bytes.len());
            buf.push(u8::from(*sync_ack));
            buf.extend_from_slice(png_bytes);
            write_frame(w, TAG_CMD_APPLY_IMAGE_PNG, &buf)
        }
        HelperCmd::ApplyFiles { sync_ack, paths } => {
            let mut buf = Vec::with_capacity(5 + paths.len() * 64);
            buf.push(u8::from(*sync_ack));
            buf.extend_from_slice(&(paths.len() as u32).to_le_bytes());
            for p in paths {
                push_len_str(&mut buf, p);
            }
            write_frame(w, TAG_CMD_APPLY_FILES, &buf)
        }
        HelperCmd::RecheckNow => write_frame(w, TAG_CMD_RECHECK_NOW, &[]),
        HelperCmd::Shutdown => write_frame(w, TAG_CMD_SHUTDOWN, &[]),
    }
}

pub(crate) fn read_cmd(r: &mut impl Read) -> io::Result<Option<HelperCmd>> {
    let Some((tag, payload)) = read_frame(r)? else {
        return Ok(None);
    };
    let mut pos = 0usize;
    let cmd = match tag {
        TAG_CMD_CONFIGURE => {
            if payload.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty Configure"));
            }
            let allow_files = payload[0] != 0;
            pos = 1;
            let staging_root = read_len_str(&payload, &mut pos)?;
            HelperCmd::Configure {
                allow_files,
                staging_root,
            }
        }
        TAG_CMD_APPLY_TEXT => {
            if payload.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty ApplyText"));
            }
            let sync_ack = payload[0] != 0;
            let text = String::from_utf8_lossy(&payload[1..]).into_owned();
            HelperCmd::ApplyText { sync_ack, text }
        }
        TAG_CMD_APPLY_IMAGE_PNG => {
            if payload.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty ApplyImagePng"));
            }
            let sync_ack = payload[0] != 0;
            let png_bytes = payload[1..].to_vec();
            HelperCmd::ApplyImagePng {
                sync_ack,
                png_bytes,
            }
        }
        TAG_CMD_APPLY_FILES => {
            if payload.len() < 5 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short ApplyFiles"));
            }
            let sync_ack = payload[0] != 0;
            pos = 1;
            let count = read_u32(&payload, &mut pos)?.min(4096) as usize;
            let mut paths = Vec::with_capacity(count);
            for _ in 0..count {
                paths.push(read_len_str(&payload, &mut pos)?);
            }
            HelperCmd::ApplyFiles { sync_ack, paths }
        }
        TAG_CMD_RECHECK_NOW => HelperCmd::RecheckNow,
        TAG_CMD_SHUTDOWN => HelperCmd::Shutdown,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown clipboard IPC cmd tag 0x{other:02X}"),
            ));
        }
    };
    Ok(Some(cmd))
}

pub(crate) fn write_event(w: &mut impl Write, evt: &HelperEvent) -> io::Result<()> {
    match evt {
        HelperEvent::Ready { pid } => write_frame(w, TAG_EVT_READY, &pid.to_le_bytes()),
        HelperEvent::ApplyAck { ok, error } => {
            let mut buf = Vec::with_capacity(1 + error.len());
            buf.push(u8::from(*ok));
            buf.extend_from_slice(error.as_bytes());
            write_frame(w, TAG_EVT_APPLY_ACK, &buf)
        }
        HelperEvent::LocalText(text) => write_frame(w, TAG_EVT_LOCAL_TEXT, text.as_bytes()),
        HelperEvent::LocalImagePng {
            width,
            height,
            png_bytes,
        } => {
            let mut buf = Vec::with_capacity(8 + png_bytes.len());
            buf.extend_from_slice(&width.to_le_bytes());
            buf.extend_from_slice(&height.to_le_bytes());
            buf.extend_from_slice(png_bytes);
            write_frame(w, TAG_EVT_LOCAL_IMAGE_PNG, &buf)
        }
        HelperEvent::LocalFiles(paths) => {
            let mut buf = Vec::with_capacity(4 + paths.len() * 64);
            buf.extend_from_slice(&(paths.len() as u32).to_le_bytes());
            for p in paths {
                push_len_str(&mut buf, p);
            }
            write_frame(w, TAG_EVT_LOCAL_FILES, &buf)
        }
        HelperEvent::OversizedNotice(msg) => {
            write_frame(w, TAG_EVT_OVERSIZED_NOTICE, msg.as_bytes())
        }
        HelperEvent::Log { is_warn, message } => {
            let mut buf = Vec::with_capacity(1 + message.len());
            buf.push(u8::from(*is_warn));
            buf.extend_from_slice(message.as_bytes());
            write_frame(w, TAG_EVT_LOG, &buf)
        }
    }
}

pub(crate) fn read_event(r: &mut impl Read) -> io::Result<Option<HelperEvent>> {
    let Some((tag, payload)) = read_frame(r)? else {
        return Ok(None);
    };
    let mut pos = 0usize;
    let evt = match tag {
        TAG_EVT_READY => {
            let pid = read_u32(&payload, &mut pos)?;
            HelperEvent::Ready { pid }
        }
        TAG_EVT_APPLY_ACK => {
            if payload.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty ApplyAck"));
            }
            let ok = payload[0] != 0;
            let error = String::from_utf8_lossy(&payload[1..]).into_owned();
            HelperEvent::ApplyAck { ok, error }
        }
        TAG_EVT_LOCAL_TEXT => {
            HelperEvent::LocalText(String::from_utf8_lossy(&payload).into_owned())
        }
        TAG_EVT_LOCAL_IMAGE_PNG => {
            let width = read_u32(&payload, &mut pos)?;
            let height = read_u32(&payload, &mut pos)?;
            let png_bytes = payload[pos..].to_vec();
            HelperEvent::LocalImagePng {
                width,
                height,
                png_bytes,
            }
        }
        TAG_EVT_LOCAL_FILES => {
            let count = read_u32(&payload, &mut pos)?.min(4096) as usize;
            let mut paths = Vec::with_capacity(count);
            for _ in 0..count {
                paths.push(read_len_str(&payload, &mut pos)?);
            }
            HelperEvent::LocalFiles(paths)
        }
        TAG_EVT_OVERSIZED_NOTICE => {
            HelperEvent::OversizedNotice(String::from_utf8_lossy(&payload).into_owned())
        }
        TAG_EVT_LOG => {
            if payload.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty Log"));
            }
            let is_warn = payload[0] != 0;
            let message = String::from_utf8_lossy(&payload[1..]).into_owned();
            HelperEvent::Log { is_warn, message }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown clipboard IPC evt tag 0x{other:02X}"),
            ));
        }
    };
    Ok(Some(evt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_clipboard_ipc_cmd_roundtrip() {
        let cmds = vec![
            HelperCmd::Configure {
                allow_files: true,
                staging_root: r"C:\Users\Public\AetherDesk\ClipboardCache".to_string(),
            },
            HelperCmd::ApplyText {
                sync_ack: false,
                text: "你好 AetherDesk 双向剪贴板".to_string(),
            },
            HelperCmd::ApplyImagePng {
                sync_ack: true,
                png_bytes: vec![0x89, 0x50, 0x4E, 0x47, 1, 2, 3],
            },
            HelperCmd::ApplyFiles {
                sync_ack: true,
                paths: vec![r"C:\Temp\a.txt".into(), r"C:\Temp\中文目录\b.png".into()],
            },
            HelperCmd::RecheckNow,
            HelperCmd::Shutdown,
        ];
        let mut wire = Vec::new();
        for c in &cmds {
            write_cmd(&mut wire, c).expect("write_cmd");
        }
        let mut cur = Cursor::new(wire);
        for expected in &cmds {
            let got = read_cmd(&mut cur).expect("read_cmd").expect("some");
            assert_eq!(&got, expected);
        }
        assert_eq!(read_cmd(&mut cur).expect("eof"), None);
    }

    #[test]
    fn test_clipboard_ipc_event_roundtrip() {
        let evts = vec![
            HelperEvent::Ready { pid: 4242 },
            HelperEvent::ApplyAck {
                ok: true,
                error: String::new(),
            },
            HelperEvent::LocalText("host -> viewer 文本".to_string()),
            HelperEvent::LocalImagePng {
                width: 1920,
                height: 1080,
                png_bytes: vec![10, 20, 30, 40],
            },
            HelperEvent::LocalFiles(vec![r"D:\report.pdf".into()]),
            HelperEvent::OversizedNotice("too big".into()),
            HelperEvent::Log {
                is_warn: true,
                message: "retry ok".into(),
            },
        ];
        let mut wire = Vec::new();
        for e in &evts {
            write_event(&mut wire, e).expect("write_event");
        }
        let mut cur = Cursor::new(wire);
        for expected in &evts {
            let got = read_event(&mut cur).expect("read_event").expect("some");
            assert_eq!(&got, expected);
        }
        assert_eq!(read_event(&mut cur).expect("eof"), None);
    }
}
