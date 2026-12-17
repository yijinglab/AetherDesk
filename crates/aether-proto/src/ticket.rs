//! Compact encrypted/obfuscated `aether://` direct-connect tickets and pure LAN IP target parsing.
//!
//! Replaces verbose 300+ char plaintext `aether://<64-hex>?code=...&relay=...&addr=...` URIs with
//! a deterministic ~75–95 char URL-safe Base64 token sealed with a keyed BLAKE3 XOF stream cipher
//! and 4-byte integrity tag (`0xA1` format), while keeping 100% backward compatibility with legacy
//! hex query URIs.

use crate::{derive_short_code_from_pubkey, normalize_short_code, ProtoError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const TICKET_MAGIC_V1: u8 = 0xA1;
const FLAG_RELAY_MASK: u8 = 0b0000_0011;
const FLAG_RELAY_NONE: u8 = 0;
const FLAG_RELAY_IPV4: u8 = 1;
const FLAG_RELAY_SUFFIX: u8 = 2;
const FLAG_RELAY_RAW: u8 = 3;
const FLAG_CUSTOM_CODE: u8 = 0b0000_0100;
const FLAG_SHARED_PORT: u8 = 0b0000_1000;

/// Known relay host suffixes encoded as a 1-byte index to shrink cloud relay tickets dramatically.
const RELAY_SUFFIX_TABLE: &[&str] = &[
    ".relay.n0.iroh-canary.iroh.link.",
    ".relay.iroh.network.",
    ".iroh.link.",
];

/// Domain-separated 32-byte keys derived via BLAKE3 for deterministic salt, stream obfuscation,
/// and 4-byte integrity verification (prevents plaintext IP/relay leakage in chat logs and catches
/// truncated/corrupted copy-pastes immediately).
fn ticket_keys() -> ([u8; 32], [u8; 32], [u8; 32]) {
    (
        blake3::derive_key("aetherdesk-ticket-v1-salt-key", b"aetherdesk"),
        blake3::derive_key("aetherdesk-ticket-v1-stream-key", b"aetherdesk"),
        blake3::derive_key("aetherdesk-ticket-v1-mac-key", b"aetherdesk"),
    )
}

/// Decoded contents of either a compact encrypted `aether://` ticket or a legacy hex query ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactTicket {
    pub pubkey: [u8; 32],
    pub short_code: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<SocketAddr>,
}

/// Selects the highest-value direct addresses (up to 4) so multi-NIC / Docker / WSL hosts still
/// produce ultra-short tickets without dropping LAN, WAN, loopback, or IPv6 reachability.
fn select_compact_addrs(addrs: &[SocketAddr]) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let mut v4_lan = Vec::new();
    let mut v4_wan = Vec::new();
    let mut v4_loop = Vec::new();
    let mut v6_list = Vec::new();

    for &sock in addrs {
        match sock.ip() {
            IpAddr::V4(ip) => {
                if ip.is_loopback() {
                    if !v4_loop.contains(&sock) {
                        v4_loop.push(sock);
                    }
                } else if ip.is_private() {
                    if !v4_lan.contains(&sock) {
                        v4_lan.push(sock);
                    }
                } else if !ip.is_unspecified() && !ip.is_link_local() && !v4_wan.contains(&sock) {
                    v4_wan.push(sock);
                }
            }
            IpAddr::V6(ip) => {
                if !ip.is_unspecified() && !v6_list.contains(&sock) {
                    v6_list.push(sock);
                }
            }
        }
    }

    // Prefer 192.168.* / 10.* over virtual adapter subnets first.
    v4_lan.sort_by_key(|s| match s.ip() {
        IpAddr::V4(ip) => match ip.octets()[0] {
            192 => 0u8,
            10 => 1,
            172 => 2,
            _ => 3,
        },
        _ => 4,
    });

    let mut chosen_v4 = Vec::new();
    if let Some(wan) = v4_wan.first().copied() {
        chosen_v4.push(wan);
    }
    for lan in v4_lan {
        if chosen_v4.len() >= 2 {
            break;
        }
        chosen_v4.push(lan);
    }
    if chosen_v4.is_empty() {
        if let Some(lo) = v4_loop.first().copied() {
            chosen_v4.push(lo);
        }
    }
    chosen_v4.truncate(3);

    // Keep at most 1 global IPv6 (or loopback IPv6 if no IPv4 was present) to keep URI compact.
    let mut chosen_v6 = Vec::new();
    if let Some(g6) = v6_list
        .iter()
        .copied()
        .find(|s| matches!(s.ip(), IpAddr::V6(v6) if (v6.segments()[0] & 0xe000) == 0x2000))
    {
        chosen_v6.push(g6);
    } else if chosen_v4.is_empty() {
        if let Some(any6) = v6_list.first().copied() {
            chosen_v6.push(any6);
        }
    }
    (chosen_v4, chosen_v6)
}

fn parse_compact_ipv4_relay(url: &str) -> Option<(bool, Ipv4Addr, u16)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let trimmed = rest.trim_end_matches('/');
    if trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('@') {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddrV4>() {
        return Some((is_https, *sock.ip(), sock.port()));
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        let port = if is_https { 443 } else { 80 };
        return Some((is_https, ip, port));
    }
    None
}

fn parse_compact_suffix_relay(url: &str) -> Option<(bool, u8, &str)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let trimmed = rest.trim_end_matches('/');
    if trimmed.contains('/') || trimmed.contains('?') || trimmed.contains(':') {
        return None;
    }
    for (idx, suffix) in RELAY_SUFFIX_TABLE.iter().enumerate() {
        if let Some(prefix) = trimmed.strip_suffix(suffix) {
            if !prefix.is_empty() && prefix.len() <= 63 && prefix.is_ascii() {
                return Some((is_https, idx as u8, prefix));
            }
        }
    }
    None
}

/// Encodes `ticket` into a compact encrypted URL-safe Base64 `aether://...` URI (~75–95 chars).
pub fn encode_compact_ticket(ticket: &CompactTicket) -> String {
    let derived_code = derive_short_code_from_pubkey(&ticket.pubkey, 0);
    let normalized_code = normalize_short_code(&ticket.short_code)
        .unwrap_or_else(|_| derived_code.clone());
    let custom_code_num: Option<u32> = if normalized_code != derived_code {
        normalized_code.parse::<u32>().ok()
    } else {
        None
    };

    let (v4_addrs, v6_addrs) = select_compact_addrs(&ticket.direct_addrs);
    let total_addrs = v4_addrs.len() + v6_addrs.len();
    let shared_port: Option<u16> = if total_addrs >= 1 {
        let first_port = v4_addrs
            .first()
            .or_else(|| v6_addrs.first())
            .map(SocketAddr::port)
            .unwrap_or(0);
        let all_same = v4_addrs
            .iter()
            .chain(v6_addrs.iter())
            .all(|s| s.port() == first_port);
        if all_same {
            Some(first_port)
        } else {
            None
        }
    } else {
        None
    };

    let mut flags: u8 = 0;
    if custom_code_num.is_some() {
        flags |= FLAG_CUSTOM_CODE;
    }
    if shared_port.is_some() {
        flags |= FLAG_SHARED_PORT;
    }

    let relay_trimmed = ticket
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut relay_buf = Vec::new();
    if let Some(rurl) = relay_trimmed {
        if let Some((is_https, ip4, port)) = parse_compact_ipv4_relay(rurl) {
            flags |= FLAG_RELAY_IPV4;
            relay_buf.push(u8::from(is_https));
            relay_buf.extend_from_slice(&ip4.octets());
            relay_buf.extend_from_slice(&port.to_be_bytes());
        } else if let Some((is_https, suf_idx, prefix)) = parse_compact_suffix_relay(rurl) {
            flags |= FLAG_RELAY_SUFFIX;
            relay_buf.push((u8::from(is_https) << 7) | (suf_idx & 0x7F));
            relay_buf.push(prefix.len() as u8);
            relay_buf.extend_from_slice(prefix.as_bytes());
        } else {
            let (is_https, stripped) = if let Some(r) = rurl.strip_prefix("https://") {
                (true, r.trim_end_matches('/'))
            } else if let Some(r) = rurl.strip_prefix("http://") {
                (false, r.trim_end_matches('/'))
            } else {
                (false, rurl.trim_end_matches('/'))
            };
            let bytes = stripped.as_bytes();
            if bytes.len() <= 127 {
                flags |= FLAG_RELAY_RAW;
                relay_buf.push((u8::from(is_https) << 7) | (bytes.len() as u8));
                relay_buf.extend_from_slice(bytes);
            } else {
                flags |= FLAG_RELAY_NONE;
            }
        }
    }

    let mut plain = Vec::with_capacity(64);
    plain.push(1u8); // inner schema version 1
    plain.push(flags);
    plain.extend_from_slice(&ticket.pubkey);
    if let Some(code_u32) = custom_code_num {
        plain.extend_from_slice(&code_u32.to_be_bytes());
    }
    plain.extend_from_slice(&relay_buf);

    let counts = (((v6_addrs.len() as u8) & 0x0F) << 4) | ((v4_addrs.len() as u8) & 0x0F);
    plain.push(counts);
    if let Some(p) = shared_port {
        plain.extend_from_slice(&p.to_be_bytes());
        for s in &v4_addrs {
            if let IpAddr::V4(ip) = s.ip() {
                plain.extend_from_slice(&ip.octets());
            }
        }
        for s in &v6_addrs {
            if let IpAddr::V6(ip) = s.ip() {
                plain.extend_from_slice(&ip.octets());
            }
        }
    } else {
        for s in &v4_addrs {
            if let IpAddr::V4(ip) = s.ip() {
                plain.extend_from_slice(&ip.octets());
                plain.extend_from_slice(&s.port().to_be_bytes());
            }
        }
        for s in &v6_addrs {
            if let IpAddr::V6(ip) = s.ip() {
                plain.extend_from_slice(&ip.octets());
                plain.extend_from_slice(&s.port().to_be_bytes());
            }
        }
    }

    // Deterministic salt from payload hash -> stable URI string (no UI flicker) + full ciphertext diffusion.
    let (salt_key, enc_key, mac_key) = ticket_keys();
    let salt_hash = blake3::keyed_hash(&salt_key, &plain);
    let salt: [u8; 3] = salt_hash.as_bytes()[0..3].try_into().unwrap();

    let mut ct = vec![0u8; plain.len()];
    let mut xof = blake3::Hasher::new_keyed(&enc_key);
    xof.update(&salt);
    xof.finalize_xof().fill(&mut ct);
    for (c, &p) in ct.iter_mut().zip(&plain) {
        *c ^= p;
    }

    let mut mac_hasher = blake3::Hasher::new_keyed(&mac_key);
    mac_hasher.update(&[TICKET_MAGIC_V1]);
    mac_hasher.update(&salt);
    mac_hasher.update(&ct);
    let mac = mac_hasher.finalize();
    let tag = &mac.as_bytes()[0..4];

    let mut sealed = Vec::with_capacity(1 + 3 + ct.len() + 4);
    sealed.push(TICKET_MAGIC_V1);
    sealed.extend_from_slice(&salt);
    sealed.extend_from_slice(&ct);
    sealed.extend_from_slice(tag);

    format!("aether://{}", base64url_encode(&sealed))
}

/// Decodes either a compact encrypted `aether://<base64url>` ticket OR a legacy plaintext
/// `aether://<64-hex-pubkey>?code=...&relay=...&addr=...` ticket.
pub fn decode_compact_ticket(raw: &str) -> Result<CompactTicket, ProtoError> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("aether://")
        .ok_or(ProtoError::InvalidPayload)?;

    // Fast check: legacy format has a 64-char hex host followed by `?` or end-of-string.
    if !rest.contains('?') && !rest.contains('/') {
        if let Some(decoded) = try_decode_v1_compact(rest) {
            return Ok(decoded);
        }
    }

    decode_legacy_hex_ticket(rest)
}

fn try_decode_v1_compact(token: &str) -> Option<CompactTicket> {
    let sealed = base64url_decode(token)?;
    // Minimum size: 1 (magic) + 3 (salt) + 1 (ver) + 1 (flags) + 32 (pk) + 1 (counts) + 4 (tag) = 43 bytes
    if sealed.len() < 43 || sealed[0] != TICKET_MAGIC_V1 {
        return None;
    }
    let salt = &sealed[1..4];
    let ct = &sealed[4..sealed.len() - 4];
    let wire_tag = &sealed[sealed.len() - 4..];

    let (_salt_key, enc_key, mac_key) = ticket_keys();
    let mut mac_hasher = blake3::Hasher::new_keyed(&mac_key);
    mac_hasher.update(&[TICKET_MAGIC_V1]);
    mac_hasher.update(salt);
    mac_hasher.update(ct);
    let expected_mac = mac_hasher.finalize();
    let expected_tag = &expected_mac.as_bytes()[0..4];
    if wire_tag != expected_tag {
        return None;
    }

    let mut plain = vec![0u8; ct.len()];
    let mut xof = blake3::Hasher::new_keyed(&enc_key);
    xof.update(salt);
    xof.finalize_xof().fill(&mut plain);
    for (p, &c) in plain.iter_mut().zip(ct) {
        *p ^= c;
    }

    let mut pos = 0usize;
    fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
        let end = pos.checked_add(n)?;
        if end > buf.len() {
            return None;
        }
        let slice = &buf[*pos..end];
        *pos = end;
        Some(slice)
    }

    let ver = take(&plain, &mut pos, 1)?[0];
    if ver != 1 {
        return None;
    }
    let flags = take(&plain, &mut pos, 1)?[0];
    let pk_slice = take(&plain, &mut pos, 32)?;
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(pk_slice);

    let short_code = if (flags & FLAG_CUSTOM_CODE) != 0 {
        let b = take(&plain, &mut pos, 4)?;
        let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        format!("{n:09}")
    } else {
        derive_short_code_from_pubkey(&pubkey, 0)
    };

    let relay_url = match flags & FLAG_RELAY_MASK {
        FLAG_RELAY_NONE => None,
        FLAG_RELAY_IPV4 => {
            let b = take(&plain, &mut pos, 7)?;
            let scheme = if b[0] != 0 { "https" } else { "http" };
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            let port = u16::from_be_bytes([b[5], b[6]]);
            Some(format!("{scheme}://{ip}:{port}/"))
        }
        FLAG_RELAY_SUFFIX => {
            let hdr = take(&plain, &mut pos, 2)?;
            let is_https = (hdr[0] & 0x80) != 0;
            let suf_idx = (hdr[0] & 0x7F) as usize;
            let suffix = *RELAY_SUFFIX_TABLE.get(suf_idx)?;
            let plen = hdr[1] as usize;
            let pbytes = take(&plain, &mut pos, plen)?;
            let prefix = std::str::from_utf8(pbytes).ok()?;
            let scheme = if is_https { "https" } else { "http" };
            Some(format!("{scheme}://{prefix}{suffix}/"))
        }
        FLAG_RELAY_RAW => {
            let hdr = take(&plain, &mut pos, 1)?[0];
            let is_https = (hdr & 0x80) != 0;
            let rlen = (hdr & 0x7F) as usize;
            let rbytes = take(&plain, &mut pos, rlen)?;
            let host = std::str::from_utf8(rbytes).ok()?;
            let scheme = if is_https { "https" } else { "http" };
            Some(format!("{scheme}://{host}/"))
        }
        _ => return None,
    };

    let counts = take(&plain, &mut pos, 1)?[0];
    let v4_count = (counts & 0x0F) as usize;
    let v6_count = ((counts >> 4) & 0x0F) as usize;
    let mut direct_addrs = Vec::with_capacity(v4_count + v6_count);

    if (flags & FLAG_SHARED_PORT) != 0 {
        let pb = take(&plain, &mut pos, 2)?;
        let port = u16::from_be_bytes([pb[0], pb[1]]);
        for _ in 0..v4_count {
            let b = take(&plain, &mut pos, 4)?;
            direct_addrs.push(SocketAddr::from((Ipv4Addr::new(b[0], b[1], b[2], b[3]), port)));
        }
        for _ in 0..v6_count {
            let b = take(&plain, &mut pos, 16)?;
            let octets: [u8; 16] = b.try_into().ok()?;
            direct_addrs.push(SocketAddr::from((Ipv6Addr::from(octets), port)));
        }
    } else {
        for _ in 0..v4_count {
            let b = take(&plain, &mut pos, 6)?;
            let port = u16::from_be_bytes([b[4], b[5]]);
            direct_addrs.push(SocketAddr::from((Ipv4Addr::new(b[0], b[1], b[2], b[3]), port)));
        }
        for _ in 0..v6_count {
            let b = take(&plain, &mut pos, 18)?;
            let octets: [u8; 16] = b[0..16].try_into().ok()?;
            let port = u16::from_be_bytes([b[16], b[17]]);
            direct_addrs.push(SocketAddr::from((Ipv6Addr::from(octets), port)));
        }
    }

    if pos != plain.len() {
        return None;
    }

    Some(CompactTicket {
        pubkey,
        short_code,
        relay_url,
        direct_addrs,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_legacy_hex_ticket(rest: &str) -> Result<CompactTicket, ProtoError> {
    let (host_part, query_opt) = match rest.split_once('?') {
        Some((h, q)) => (h.trim_end_matches('/'), Some(q)),
        None => (rest.trim_end_matches('/'), None),
    };
    let raw = hex::decode(host_part).map_err(|_| ProtoError::InvalidPayload)?;
    let pubkey: [u8; 32] = raw.try_into().map_err(|_| ProtoError::InvalidPayload)?;
    let mut short_code: Option<String> = None;
    let mut relay_url: Option<String> = None;
    let mut direct_addrs = Vec::new();

    if let Some(q) = query_opt {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let dec = percent_decode(v);
                match k {
                    "code" => {
                        if !dec.trim().is_empty() {
                            short_code = Some(dec.trim().to_string());
                        }
                    }
                    "relay" => {
                        if !dec.trim().is_empty() {
                            relay_url = Some(dec.trim().to_string());
                        }
                    }
                    "addr" => {
                        if let Ok(sock) = dec.trim().parse::<SocketAddr>() {
                            direct_addrs.push(sock);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let resolved_code = short_code.unwrap_or_else(|| derive_short_code_from_pubkey(&pubkey, 0));
    Ok(CompactTicket {
        pubkey,
        short_code: resolved_code,
        relay_url,
        direct_addrs,
    })
}

/// Parses a pure LAN/direct IP target string (`192.168.1.50`, `192.168.1.50:3479`, `fd00::5`,
/// `[fd00::5]:3479`, or `aether-ip://192.168.1.50`) into `(IpAddr, Option<port>)`.
///
/// Returns `None` for 9-digit short codes, `aether://` tickets, and federated `code@host` targets.
pub fn parse_direct_ip_target(raw: &str) -> Option<(IpAddr, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("aether://") || trimmed.contains('@') {
        return None;
    }
    let body = trimmed
        .strip_prefix("aether-ip://")
        .unwrap_or(trimmed)
        .trim_end_matches('/');

    if let Ok(sock) = body.parse::<SocketAddr>() {
        return Some((sock.ip(), Some(sock.port())));
    }
    if let Ok(ip) = body.parse::<IpAddr>() {
        return Some((ip, None));
    }
    if let Some(inner) = body.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(v6) = inner.parse::<Ipv6Addr>() {
            return Some((IpAddr::V6(v6), None));
        }
    }
    None
}

const B64URL_ALPHA: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL_ALPHA[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHA[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHA[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHA[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.trim_end_matches('=').as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let v0 = b64url_val(chunk[0])?;
        let v1 = b64url_val(chunk[1])?;
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        if chunk.len() > 2 {
            let v2 = b64url_val(chunk[2])?;
            out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as u8);
            if chunk.len() > 3 {
                let v3 = b64url_val(chunk[3])?;
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_ticket_is_short_encrypted_deterministic_and_tamper_evident() {
        let pubkey = [0x3Au8; 32];
        let short_code = derive_short_code_from_pubkey(&pubkey, 0);
        let orig = CompactTicket {
            pubkey,
            short_code: short_code.clone(),
            relay_url: Some("http://47.107.85.52:3340/".into()),
            direct_addrs: vec![
                "192.168.1.42:54321".parse().unwrap(),
                "36.157.231.112:54321".parse().unwrap(),
            ],
        };

        let uri = encode_compact_ticket(&orig);
        let uri2 = encode_compact_ticket(&orig);
        assert_eq!(uri, uri2, "ticket encoding must be deterministic");
        assert!(uri.starts_with("aether://"));
        assert!(
            uri.len() <= 96,
            "compact ticket should be <=96 chars, got {} ({uri})",
            uri.len()
        );
        // Must NOT leak plaintext IP or relay address
        assert!(!uri.contains("47.107.85.52"));
        assert!(!uri.contains("192.168.1.42"));

        let dec = decode_compact_ticket(&uri).expect("decode compact ticket");
        assert_eq!(dec.pubkey, pubkey);
        assert_eq!(dec.short_code, short_code);
        assert_eq!(dec.relay_url.as_deref(), Some("http://47.107.85.52:3340/"));
        assert_eq!(dec.direct_addrs.len(), 2);
        assert!(dec.direct_addrs.contains(&"192.168.1.42:54321".parse().unwrap()));
        assert!(dec.direct_addrs.contains(&"36.157.231.112:54321".parse().unwrap()));

        // Flip 1 char -> integrity tag must reject!
        let mut tampered = uri.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(decode_compact_ticket(&tampered).is_err());
    }

    #[test]
    fn compact_ticket_handles_cloud_relay_suffix_and_legacy_fallback() {
        let pubkey = [0x7Bu8; 32];
        let short_code = derive_short_code_from_pubkey(&pubkey, 0);
        let cloud = CompactTicket {
            pubkey,
            short_code: short_code.clone(),
            relay_url: Some("https://aps1-1.relay.n0.iroh-canary.iroh.link./".into()),
            direct_addrs: vec![
                "10.0.0.15:51000".parse().unwrap(),
                "[240e:390:1::1]:51000".parse().unwrap(),
            ],
        };
        let uri = encode_compact_ticket(&cloud);
        assert!(uri.len() <= 116, "cloud+ipv6 ticket len={}", uri.len());
        let dec = decode_compact_ticket(&uri).unwrap();
        assert_eq!(dec.relay_url, cloud.relay_url);
        assert_eq!(dec.direct_addrs, cloud.direct_addrs);

        // Legacy plaintext hex URI still decodes cleanly!
        let legacy = format!(
            "aether://{}?code={}&relay=http%3A%2F%2F47.107.85.52%3A3340%2F&addr=192.168.1.9%3A5555",
            hex::encode(pubkey),
            short_code
        );
        let dec_legacy = decode_compact_ticket(&legacy).unwrap();
        assert_eq!(dec_legacy.pubkey, pubkey);
        assert_eq!(dec_legacy.short_code, short_code);
        assert_eq!(
            dec_legacy.relay_url.as_deref(),
            Some("http://47.107.85.52:3340/")
        );
        assert_eq!(
            dec_legacy.direct_addrs,
            vec!["192.168.1.9:5555".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn parse_direct_ip_target_supports_v4_v6_and_rejects_short_codes() {
        assert_eq!(
            parse_direct_ip_target("192.168.1.50"),
            Some((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), None))
        );
        assert_eq!(
            parse_direct_ip_target("192.168.1.50:3479"),
            Some((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), Some(3479)))
        );
        assert_eq!(
            parse_direct_ip_target("aether-ip://10.0.0.8"),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)), None))
        );
        assert_eq!(
            parse_direct_ip_target("fd00::5"),
            Some((IpAddr::V6("fd00::5".parse().unwrap()), None))
        );
        assert_eq!(
            parse_direct_ip_target("[fd00::5]"),
            Some((IpAddr::V6("fd00::5".parse().unwrap()), None))
        );
        assert_eq!(
            parse_direct_ip_target("[fd00::5]:3479"),
            Some((IpAddr::V6("fd00::5".parse().unwrap()), Some(3479)))
        );
        assert_eq!(parse_direct_ip_target("712-904-331"), None);
        assert_eq!(parse_direct_ip_target("712904331"), None);
        assert_eq!(parse_direct_ip_target("aether://abc"), None);
        assert_eq!(parse_direct_ip_target("712904331@192.168.1.1"), None);
    }
}
