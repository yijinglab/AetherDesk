use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_WS_FRAME_SIZE: usize = 1024 * 1024;

pub const WS_OP_CONTINUATION: u8 = 0x0;
pub const WS_OP_TEXT: u8 = 0x1;
pub const WS_OP_BINARY: u8 = 0x2;
pub const WS_OP_CLOSE: u8 = 0x8;
pub const WS_OP_PING: u8 = 0x9;
pub const WS_OP_PONG: u8 = 0xA;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsFrameHeader {
    pub fin: bool,
    pub opcode: u8,
    pub mask: [u8; 4],
    pub hdr_len: usize,
    pub payload_len: usize,
}

#[derive(Debug)]
pub struct HttpRequestHead {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
}

impl HttpRequestHead {
    pub fn header(&self, name_lower: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_values<'a>(&'a self, name_lower: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k == name_lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn wants_connection_close(&self) -> bool {
        self.header_values("connection")
            .any(|v| v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("close")))
    }

    pub fn has_upgrade_websocket(&self) -> bool {
        let has_conn_upgrade = self.header_values("connection").any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
        let has_ws_upgrade = self
            .header("upgrade")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
        has_conn_upgrade && has_ws_upgrade
    }
}

/// Computes `Sec-WebSocket-Accept` per RFC 6455 using embedded SHA-1 and Base64.
pub fn ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1_digest(&input);
    base64_encode(&digest)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, val) in h.into_iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as usize;
        let b1 = input.get(i + 1).copied().unwrap_or(0) as usize;
        let b2 = input.get(i + 2).copied().unwrap_or(0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        out.push(if i + 1 < input.len() {
            TABLE[(n >> 6) & 63] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            TABLE[n & 63] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

/// Reads and parses a single HTTP/1.1 request head, leaving any pipelined trailing bytes in `buf`.
pub async fn read_http_head(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> anyhow::Result<Option<HttpRequestHead>> {
    let header_end = loop {
        if let Some(pos) = find_double_crlf(buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            anyhow::bail!("HTTP request header exceeded {MAX_HTTP_HEAD_BYTES} bytes");
        }
        if buf.capacity() - buf.len() < 4096 {
            buf.reserve(4096);
        }
        let n = stream.read_buf(buf).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            anyhow::bail!("unexpected EOF while reading HTTP request");
        }
    };

    let raw_head = buf.split_to(header_end + 4);
    let text = std::str::from_utf8(&raw_head[..header_end])
        .map_err(|_| anyhow::anyhow!("HTTP headers are not valid UTF-8"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP path"))?;
    let version = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        anyhow::bail!("unsupported HTTP version {version}");
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            anyhow::bail!("malformed HTTP header line");
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }

    Ok(Some(HttpRequestHead {
        method,
        path,
        query,
        headers,
    }))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    send_body: bool,
) -> anyhow::Result<()> {
    let mut resp = BytesMut::with_capacity(256 + body.len());
    resp.put_slice(b"HTTP/1.1 ");
    resp.put_slice(status_line.as_bytes());
    resp.put_slice(b"\r\n");
    for (k, v) in headers {
        resp.put_slice(k.as_bytes());
        resp.put_slice(b": ");
        resp.put_slice(v.as_bytes());
        resp.put_slice(b"\r\n");
    }
    resp.put_slice(b"\r\n");
    if send_body && !body.is_empty() {
        resp.put_slice(body);
    }
    stream.write_all(&resp).await?;
    Ok(())
}

/// Parses an RFC 6455 client WebSocket frame header without copying payload bytes.
/// Returns `Ok(None)` when more bytes are needed from the socket.
#[inline]
pub fn parse_ws_header(buf: &[u8]) -> anyhow::Result<Option<WsFrameHeader>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 {
        anyhow::bail!("unsupported WebSocket RSV bits set");
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    if !masked {
        anyhow::bail!("RFC 6455 violation: unmasked client WebSocket frame");
    }
    let len7 = b1 & 0x7F;
    let len_bytes = match len7 {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let hdr_len = 2 + len_bytes + 4;
    if buf.len() < hdr_len {
        return Ok(None);
    }

    let payload_len = match len7 {
        126 => usize::from(u16::from_be_bytes([buf[2], buf[3]])),
        127 => {
            let v = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if (v >> 63) != 0 {
                anyhow::bail!("RFC 6455 64-bit length has MSB set");
            }
            usize::try_from(v).map_err(|_| anyhow::anyhow!("WebSocket length overflows usize"))?
        }
        n => usize::from(n),
    };
    if payload_len > MAX_WS_FRAME_SIZE {
        anyhow::bail!("WebSocket frame payload {payload_len} exceeds max {MAX_WS_FRAME_SIZE}");
    }
    // RFC 6455 §5.5: control frames (opcode >= 0x8) MUST NOT be fragmented and MUST carry <= 125 bytes.
    if (opcode & 0x08) != 0 {
        if !fin {
            anyhow::bail!("RFC 6455 violation: fragmented control frame (opcode 0x{opcode:x})");
        }
        if payload_len > 125 {
            anyhow::bail!(
                "RFC 6455 violation: control frame payload {payload_len} exceeds 125 bytes"
            );
        }
    }

    let mask_off = 2 + len_bytes;
    let mask = [
        buf[mask_off],
        buf[mask_off + 1],
        buf[mask_off + 2],
        buf[mask_off + 3],
    ];
    Ok(Some(WsFrameHeader {
        fin,
        opcode,
        mask,
        hdr_len,
        payload_len,
    }))
}

/// Unmasks an RFC 6455 payload in place using 8-byte word XOR operations.
#[inline]
pub fn unmask_in_place(buf: &mut [u8], mask: [u8; 4]) {
    let mask8 = [
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ];
    let mask64 = u64::from_ne_bytes(mask8);

    let mut chunks = buf.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let val = u64::from_ne_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        chunk.copy_from_slice(&(val ^ mask64).to_ne_bytes());
    }
    let rem = chunks.into_remainder();
    for (i, b) in rem.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

/// Returns the encoded server-to-client (unmasked) WebSocket header size for `payload_len`.
#[inline]
pub const fn ws_server_header_len(payload_len: usize) -> usize {
    if payload_len <= 125 {
        2
    } else if payload_len <= 65535 {
        4
    } else {
        10
    }
}

/// Writes an unmasked server-to-client WebSocket frame header into `dst`.
/// `dst.len()` MUST equal `ws_server_header_len(payload_len)`.
#[inline]
pub fn write_ws_server_header(dst: &mut [u8], first_byte: u8, payload_len: usize) {
    dst[0] = first_byte;
    if payload_len <= 125 {
        dst[1] = payload_len as u8;
    } else if payload_len <= 65535 {
        dst[1] = 126;
        let len_be = (payload_len as u16).to_be_bytes();
        dst[2] = len_be[0];
        dst[3] = len_be[1];
    } else {
        dst[1] = 127;
        let len_be = (payload_len as u64).to_be_bytes();
        dst[2..10].copy_from_slice(&len_be);
    }
}

/// Builds a standalone unmasked server WebSocket frame (for infrequent control/handshake frames).
pub fn build_server_ws_frame(first_byte: u8, payload: &[u8]) -> Bytes {
    let hdr_len = ws_server_header_len(payload.len());
    let mut out = BytesMut::with_capacity(hdr_len + payload.len());
    out.resize(hdr_len, 0);
    write_ws_server_header(&mut out[..hdr_len], first_byte, payload.len());
    out.extend_from_slice(payload);
    out.freeze()
}
