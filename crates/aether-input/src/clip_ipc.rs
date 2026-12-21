//! Length-prefixed binary IPC framing between a `NT AUTHORITY\SYSTEM` Windows service host
//! (`--headless-host`) and its interactive user-session clipboard helper (`--clipboard-helper`),
//! modeled on RustDesk's `_cm` user-session clipboard architecture.
//!
//! Compiled on all platforms so protocol round-trip unit tests run across Linux, macOS, and Windows CI.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use aether_proto::LazyClipboardFileMeta;
use std::io::{self, Read, Write};

const MAX_IPC_FRAME_BYTES: usize = 36 * 1024 * 1024;

const TAG_CMD_CONFIGURE: u8 = 0x01;
const TAG_CMD_APPLY_TEXT: u8 = 0x02;
const TAG_CMD_APPLY_IMAGE_PNG: u8 = 0x03;
const TAG_CMD_APPLY_FILES: u8 = 0x04;
const TAG_CMD_RECHECK_NOW: u8 = 0x05;
const TAG_CMD_REGISTER_LAZY_IMAGE: u8 = 0x06;
const TAG_CMD_REGISTER_LAZY_FILES: u8 = 0x07;
const TAG_CMD_CLEAR_LAZY: u8 = 0x08;
const TAG_CMD_PULL_IMAGE_REPLY: u8 = 0x09;
const TAG_CMD_PULL_FILE_RANGE_REPLY: u8 = 0x0A;
const TAG_CMD_PULL_FILES_REPLY: u8 = 0x0B;
const TAG_CMD_SHUTDOWN: u8 = 0xFF;

const TAG_EVT_READY: u8 = 0x10;
const TAG_EVT_APPLY_ACK: u8 = 0x11;
const TAG_EVT_LOCAL_TEXT: u8 = 0x21;
const TAG_EVT_LOCAL_IMAGE_PNG: u8 = 0x22;
const TAG_EVT_LOCAL_FILES: u8 = 0x23;
const TAG_EVT_OVERSIZED_NOTICE: u8 = 0x24;
const TAG_EVT_PULL_IMAGE_REQ: u8 = 0x25;
const TAG_EVT_PULL_FILE_RANGE_REQ: u8 = 0x26;
const TAG_EVT_CLOSE_FILE_RANGE: u8 = 0x27;
const TAG_EVT_PULL_FILES_REQ: u8 = 0x28;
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
    RegisterLazyImage {
        offer_id: u64,
    },
    RegisterLazyFiles {
        offer_id: u64,
        entries: Vec<LazyClipboardFileMeta>,
    },
    ClearLazyClipboard,
    PullImageReply {
        req_id: u64,
        ok: bool,
        width: u32,
        height: u32,
        png_bytes: Vec<u8>,
        error: String,
    },
    PullFileRangeReply {
        req_id: u64,
        ok: bool,
        data: Vec<u8>,
        error: String,
    },
    PullFilesReply {
        req_id: u64,
        ok: bool,
        paths: Vec<String>,
        error: String,
    },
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
    PullImageReq {
        req_id: u64,
        offer_id: u64,
    },
    PullFileRangeReq {
        req_id: u64,
        stream_id: u64,
        offer_id: u64,
        entry_index: u32,
        file_size: u64,
        offset: u64,
        len: u32,
    },
    CloseFileRange {
        stream_id: u64,
    },
    PullFilesReq {
        req_id: u64,
        offer_id: u64,
    },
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

fn read_u64(src: &[u8], pos: &mut usize) -> io::Result<u64> {
    if src.len().saturating_sub(*pos) < 8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u64 in clipboard IPC",
        ));
    }
    let v = u64::from_le_bytes([
        src[*pos],
        src[*pos + 1],
        src[*pos + 2],
        src[*pos + 3],
        src[*pos + 4],
        src[*pos + 5],
        src[*pos + 6],
        src[*pos + 7],
    ]);
    *pos += 8;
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
        HelperCmd::RegisterLazyImage { offer_id } => {
            write_frame(w, TAG_CMD_REGISTER_LAZY_IMAGE, &offer_id.to_le_bytes())
        }
        HelperCmd::RegisterLazyFiles { offer_id, entries } => {
            let mut buf = Vec::with_capacity(12 + entries.len() * 48);
            buf.extend_from_slice(&offer_id.to_le_bytes());
            buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for e in entries {
                push_len_str(&mut buf, &e.rel_path);
                buf.push(u8::from(e.is_dir));
                buf.extend_from_slice(&e.file_size.to_le_bytes());
                buf.extend_from_slice(&e.modified_unix.to_le_bytes());
            }
            write_frame(w, TAG_CMD_REGISTER_LAZY_FILES, &buf)
        }
        HelperCmd::ClearLazyClipboard => write_frame(w, TAG_CMD_CLEAR_LAZY, &[]),
        HelperCmd::PullImageReply {
            req_id,
            ok,
            width,
            height,
            png_bytes,
            error,
        } => {
            let mut buf = Vec::with_capacity(21 + png_bytes.len() + error.len());
            buf.extend_from_slice(&req_id.to_le_bytes());
            buf.push(u8::from(*ok));
            buf.extend_from_slice(&width.to_le_bytes());
            buf.extend_from_slice(&height.to_le_bytes());
            push_len_str(&mut buf, error);
            buf.extend_from_slice(png_bytes);
            write_frame(w, TAG_CMD_PULL_IMAGE_REPLY, &buf)
        }
        HelperCmd::PullFileRangeReply {
            req_id,
            ok,
            data,
            error,
        } => {
            let mut buf = Vec::with_capacity(13 + data.len() + error.len());
            buf.extend_from_slice(&req_id.to_le_bytes());
            buf.push(u8::from(*ok));
            push_len_str(&mut buf, error);
            buf.extend_from_slice(data);
            write_frame(w, TAG_CMD_PULL_FILE_RANGE_REPLY, &buf)
        }
        HelperCmd::PullFilesReply {
            req_id,
            ok,
            paths,
            error,
        } => {
            let mut buf = Vec::with_capacity(17 + error.len() + paths.len() * 48);
            buf.extend_from_slice(&req_id.to_le_bytes());
            buf.push(u8::from(*ok));
            push_len_str(&mut buf, error);
            buf.extend_from_slice(&(paths.len() as u32).to_le_bytes());
            for p in paths {
                push_len_str(&mut buf, p);
            }
            write_frame(w, TAG_CMD_PULL_FILES_REPLY, &buf)
        }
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
        TAG_CMD_REGISTER_LAZY_IMAGE => {
            let offer_id = read_u64(&payload, &mut pos)?;
            HelperCmd::RegisterLazyImage { offer_id }
        }
        TAG_CMD_REGISTER_LAZY_FILES => {
            let offer_id = read_u64(&payload, &mut pos)?;
            let count = read_u32(&payload, &mut pos)?.min(4096) as usize;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let rel_path = read_len_str(&payload, &mut pos)?;
                if pos >= payload.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short entry"));
                }
                let is_dir = payload[pos] != 0;
                pos += 1;
                let file_size = read_u64(&payload, &mut pos)?;
                let modified_unix = read_u64(&payload, &mut pos)?;
                entries.push(LazyClipboardFileMeta {
                    rel_path,
                    is_dir,
                    file_size,
                    modified_unix,
                });
            }
            HelperCmd::RegisterLazyFiles { offer_id, entries }
        }
        TAG_CMD_CLEAR_LAZY => HelperCmd::ClearLazyClipboard,
        TAG_CMD_PULL_IMAGE_REPLY => {
            let req_id = read_u64(&payload, &mut pos)?;
            if pos >= payload.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short PullImageReply"));
            }
            let ok = payload[pos] != 0;
            pos += 1;
            let width = read_u32(&payload, &mut pos)?;
            let height = read_u32(&payload, &mut pos)?;
            let error = read_len_str(&payload, &mut pos)?;
            let png_bytes = payload[pos..].to_vec();
            HelperCmd::PullImageReply {
                req_id,
                ok,
                width,
                height,
                png_bytes,
                error,
            }
        }
        TAG_CMD_PULL_FILE_RANGE_REPLY => {
            let req_id = read_u64(&payload, &mut pos)?;
            if pos >= payload.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short PullFileRangeReply"));
            }
            let ok = payload[pos] != 0;
            pos += 1;
            let error = read_len_str(&payload, &mut pos)?;
            let data = payload[pos..].to_vec();
            HelperCmd::PullFileRangeReply {
                req_id,
                ok,
                data,
                error,
            }
        }
        TAG_CMD_PULL_FILES_REPLY => {
            let req_id = read_u64(&payload, &mut pos)?;
            if pos >= payload.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short PullFilesReply"));
            }
            let ok = payload[pos] != 0;
            pos += 1;
            let error = read_len_str(&payload, &mut pos)?;
            let count = read_u32(&payload, &mut pos)?.min(4096) as usize;
            let mut paths = Vec::with_capacity(count);
            for _ in 0..count {
                paths.push(read_len_str(&payload, &mut pos)?);
            }
            HelperCmd::PullFilesReply {
                req_id,
                ok,
                paths,
                error,
            }
        }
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
        HelperEvent::PullImageReq { req_id, offer_id } => {
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&req_id.to_le_bytes());
            buf[8..16].copy_from_slice(&offer_id.to_le_bytes());
            write_frame(w, TAG_EVT_PULL_IMAGE_REQ, &buf)
        }
        HelperEvent::PullFileRangeReq {
            req_id,
            stream_id,
            offer_id,
            entry_index,
            file_size,
            offset,
            len,
        } => {
            let mut buf = [0u8; 48];
            buf[0..8].copy_from_slice(&req_id.to_le_bytes());
            buf[8..16].copy_from_slice(&stream_id.to_le_bytes());
            buf[16..24].copy_from_slice(&offer_id.to_le_bytes());
            buf[24..28].copy_from_slice(&entry_index.to_le_bytes());
            buf[28..36].copy_from_slice(&file_size.to_le_bytes());
            buf[36..44].copy_from_slice(&offset.to_le_bytes());
            buf[44..48].copy_from_slice(&len.to_le_bytes());
            write_frame(w, TAG_EVT_PULL_FILE_RANGE_REQ, &buf)
        }
        HelperEvent::CloseFileRange { stream_id } => {
            write_frame(w, TAG_EVT_CLOSE_FILE_RANGE, &stream_id.to_le_bytes())
        }
        HelperEvent::PullFilesReq { req_id, offer_id } => {
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&req_id.to_le_bytes());
            buf[8..16].copy_from_slice(&offer_id.to_le_bytes());
            write_frame(w, TAG_EVT_PULL_FILES_REQ, &buf)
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
        TAG_EVT_PULL_IMAGE_REQ => {
            let req_id = read_u64(&payload, &mut pos)?;
            let offer_id = read_u64(&payload, &mut pos)?;
            HelperEvent::PullImageReq { req_id, offer_id }
        }
        TAG_EVT_PULL_FILE_RANGE_REQ => {
            let req_id = read_u64(&payload, &mut pos)?;
            let stream_id = read_u64(&payload, &mut pos)?;
            let offer_id = read_u64(&payload, &mut pos)?;
            let entry_index = read_u32(&payload, &mut pos)?;
            let file_size = read_u64(&payload, &mut pos)?;
            let offset = read_u64(&payload, &mut pos)?;
            let len = read_u32(&payload, &mut pos)?;
            HelperEvent::PullFileRangeReq {
                req_id,
                stream_id,
                offer_id,
                entry_index,
                file_size,
                offset,
                len,
            }
        }
        TAG_EVT_CLOSE_FILE_RANGE => {
            let stream_id = read_u64(&payload, &mut pos)?;
            HelperEvent::CloseFileRange { stream_id }
        }
        TAG_EVT_PULL_FILES_REQ => {
            let req_id = read_u64(&payload, &mut pos)?;
            let offer_id = read_u64(&payload, &mut pos)?;
            HelperEvent::PullFilesReq { req_id, offer_id }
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
            HelperCmd::RegisterLazyImage { offer_id: 77 },
            HelperCmd::RegisterLazyFiles {
                offer_id: 88,
                entries: vec![LazyClipboardFileMeta {
                    rel_path: "Docs/readme.pdf".into(),
                    is_dir: false,
                    file_size: 123456,
                    modified_unix: 1_700_000_000,
                }],
            },
            HelperCmd::ClearLazyClipboard,
            HelperCmd::PullImageReply {
                req_id: 1,
                ok: true,
                width: 800,
                height: 600,
                png_bytes: vec![1, 2, 3],
                error: String::new(),
            },
            HelperCmd::PullFileRangeReply {
                req_id: 2,
                ok: true,
                data: vec![9, 8, 7, 6],
                error: String::new(),
            },
            HelperCmd::PullFilesReply {
                req_id: 3,
                ok: true,
                paths: vec![r"C:\Users\Public\a.bin".into()],
                error: String::new(),
            },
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
