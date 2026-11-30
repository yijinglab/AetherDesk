use bytes::{Buf, BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use thiserror::Error;

/// QUIC ALPN identifier for AetherDesk v1 sessions.
pub const AETHER_ALPN: &[u8] = b"aetherdesk/v1";
pub const PROTOCOL_VERSION: u16 = 1;

/// Datagram type tags multiplexed over QUIC unreliable datagrams.
pub const PACKET_TYPE_VIDEO: u8 = 0x01;
pub const PACKET_TYPE_CURSOR_POS: u8 = 0x02;
pub const PACKET_TYPE_AUDIO: u8 = 0x03;
pub const PACKET_TYPE_URGENT_INPUT: u8 = 0x04;

/// Video shard header bitflags.
pub const FLAG_KEYFRAME: u8 = 0b0000_0001;
pub const FLAG_PARITY: u8 = 0b0000_0010;
pub const FLAG_YUV444: u8 = 0b0000_0100;
pub const VIDEO_HEADER_LEN: usize = 20;
pub const CURSOR_POS_DATAGRAM_LEN: usize = 14;

/// Fine-grained session capability bitmasks.
pub const CAP_VIEW_SCREEN: u32 = 1 << 0;
pub const CAP_INPUT_CONTROL: u32 = 1 << 1;
pub const CAP_CLIPBOARD_SYNC: u32 = 1 << 2;
pub const CAP_FILE_TRANSFER: u32 = 1 << 3;
pub const CAP_AUDIO_STREAM: u32 = 1 << 4;
pub const CAP_PRIVACY_SCREEN: u32 = 1 << 5;
pub const CAP_DEFAULT_INTERACTIVE: u32 =
    CAP_VIEW_SCREEN | CAP_INPUT_CONTROL | CAP_CLIPBOARD_SYNC | CAP_AUDIO_STREAM;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("packet buffer truncated: need {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
    #[error("unexpected packet type tag: 0x{0:02x}")]
    UnexpectedPacketType(u8),
    #[error("control frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("serialization failure: {0}")]
    Codec(#[from] bincode::Error),
    #[error("invalid short code format")]
    InvalidShortCode,
}

/// Fixed 20-byte big-endian header for video bitstream & Reed-Solomon FEC shards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoShardHeader {
    pub flags: u8,
    pub stream_id: u16,
    pub frame_seq: u32,
    pub data_shards: u16,
    pub total_shards: u16,
    pub shard_index: u16,
    pub payload_len: u16,
    pub capture_ts_us: u32,
}

impl VideoShardHeader {
    pub fn encode(&self, dst: &mut BytesMut) {
        dst.put_u8(PACKET_TYPE_VIDEO);
        dst.put_u8(self.flags);
        dst.put_u16(self.stream_id);
        dst.put_u32(self.frame_seq);
        dst.put_u16(self.data_shards);
        dst.put_u16(self.total_shards);
        dst.put_u16(self.shard_index);
        dst.put_u16(self.payload_len);
        dst.put_u32(self.capture_ts_us);
    }

    pub fn decode(mut src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < VIDEO_HEADER_LEN {
            return Err(ProtoError::Truncated {
                expected: VIDEO_HEADER_LEN,
                actual: src.len(),
            });
        }
        let pkt_type = src.get_u8();
        if pkt_type != PACKET_TYPE_VIDEO {
            return Err(ProtoError::UnexpectedPacketType(pkt_type));
        }
        Ok(Self {
            flags: src.get_u8(),
            stream_id: src.get_u16(),
            frame_seq: src.get_u32(),
            data_shards: src.get_u16(),
            total_shards: src.get_u16(),
            shard_index: src.get_u16(),
            payload_len: src.get_u16(),
            capture_ts_us: src.get_u32(),
        })
    }
}

/// High-frequency 14-byte hardware cursor coordinate update sent over QUIC datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorPosDatagram {
    pub seq: u32,
    pub x: i32,
    pub y: i32,
    pub visible: bool,
}

impl CursorPosDatagram {
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(CURSOR_POS_DATAGRAM_LEN);
        buf.put_u8(PACKET_TYPE_CURSOR_POS);
        buf.put_u8(u8::from(self.visible));
        buf.put_u32(self.seq);
        buf.put_i32(self.x);
        buf.put_i32(self.y);
        buf.freeze()
    }

    pub fn from_bytes(mut src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < CURSOR_POS_DATAGRAM_LEN {
            return Err(ProtoError::Truncated {
                expected: CURSOR_POS_DATAGRAM_LEN,
                actual: src.len(),
            });
        }
        let tag = src.get_u8();
        if tag != PACKET_TYPE_CURSOR_POS {
            return Err(ProtoError::UnexpectedPacketType(tag));
        }
        let visible = src.get_u8() != 0;
        Ok(Self {
            seq: src.get_u32(),
            x: src.get_i32(),
            y: src.get_i32(),
            visible,
        })
    }
}

/// Session control messages exchanged on QUIC BiStream #0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    Hello {
        protocol_version: u16,
        viewer_endpoint_id: [u8; 32],
        short_code: String,
        requested_caps: u32,
    },
    Spake2Challenge {
        host_endpoint_id: [u8; 32],
        pake_msg_b: Vec<u8>,
    },
    Spake2Response {
        pake_msg_a: Vec<u8>,
        client_confirm_mac: [u8; 32],
    },
    AuthResult {
        accepted: bool,
        server_confirm_mac: [u8; 32],
        granted_caps: u32,
        desktop_width: u32,
        desktop_height: u32,
        monitor_count: u8,
        reason: Option<String>,
    },
    ReceiverFeedback {
        highest_frame_seq: u32,
        loss_rate_permille: u16,
        queuing_delay_us: u32,
        request_keyframe: bool,
    },
    ConfigureStream {
        max_fps: u8,
        target_bitrate_kbps: u32,
        yuv444: bool,
    },
    SwitchMonitor {
        monitor_index: u8,
    },
    CursorShape {
        shape_hash: [u8; 32],
        hotspot_x: u16,
        hotspot_y: u16,
        width: u16,
        height: u16,
        rgba_pixels: Vec<u8>,
    },
    /// Flow-controlled reliable delivery for initial IDR keyframes and large full-screen transitions
    /// so initial high-DPI 2K/4K frames never drop due to cold QUIC UDP datagram congestion windows.
    VideoFrameReliable {
        frame_seq: u32,
        capture_ts_us: u32,
        payload: Vec<u8>,
    },
    ClipboardText {
        text: String,
    },
    Ping {
        sent_ts_us: u64,
    },
    Pong {
        echo_ts_us: u64,
    },
    Disconnect {
        reason: String,
    },
}

impl ControlMessage {
    pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

    pub fn encode_framed(&self) -> Result<Bytes, ProtoError> {
        let payload = bincode::serialize(self)?;
        if payload.len() > Self::MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge(payload.len()));
        }
        let mut out = BytesMut::with_capacity(4 + payload.len());
        out.put_u32(payload.len() as u32);
        out.extend_from_slice(&payload);
        Ok(out.freeze())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, ProtoError> {
        if payload.len() > Self::MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge(payload.len()));
        }
        Ok(bincode::deserialize(payload)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButtonKind {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// Low-latency peripheral input event sent from Viewer to Host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InputEvent {
    MouseMove {
        /// Normalized 0..=65535 absolute coordinates mapped to virtual desktop.
        norm_x: u16,
        norm_y: u16,
    },
    MouseButton {
        button: MouseButtonKind,
        pressed: bool,
        norm_x: u16,
        norm_y: u16,
    },
    MouseWheel {
        delta_x: i16,
        delta_y: i16,
    },
    KeyScanCode {
        scan_code: u16,
        extended: bool,
        pressed: bool,
    },
}

impl InputEvent {
    pub fn encode_framed(&self) -> Result<Bytes, ProtoError> {
        let payload = bincode::serialize(self)?;
        let mut out = BytesMut::with_capacity(2 + payload.len());
        out.put_u16(payload.len() as u16);
        out.extend_from_slice(&payload);
        Ok(out.freeze())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, ProtoError> {
        Ok(bincode::deserialize(payload)?)
    }
}

/// Cryptographically signed lease binding a 9-digit Luhn short code to an Ed25519 EndpointId.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedNodeLease {
    pub short_code: String,
    pub node_id_hex: String,
    pub home_relay_url: Option<String>,
    pub direct_addrs: Vec<SocketAddr>,
    pub issued_at_unix: u64,
    pub signature_hex: String,
}

impl SignedNodeLease {
    pub fn sign_new(
        signing_key: &SigningKey,
        short_code: String,
        home_relay_url: Option<String>,
        direct_addrs: Vec<SocketAddr>,
        issued_at_unix: u64,
    ) -> Result<Self, ProtoError> {
        let normalized = normalize_short_code(&short_code)?;
        let node_id_hex = hex::encode(signing_key.verifying_key().as_bytes());
        let mut unsigned = Self {
            short_code: normalized,
            node_id_hex,
            home_relay_url,
            direct_addrs,
            issued_at_unix,
            signature_hex: String::new(),
        };
        let msg = unsigned.canonical_signing_bytes();
        let sig: Signature = signing_key.sign(&msg);
        unsigned.signature_hex = hex::encode(sig.to_bytes());
        Ok(unsigned)
    }

    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"aetherdesk-signal-lease-v1:");
        buf.extend_from_slice(self.short_code.as_bytes());
        buf.push(b'|');
        buf.extend_from_slice(self.node_id_hex.as_bytes());
        buf.push(b'|');
        if let Some(relay) = &self.home_relay_url {
            buf.extend_from_slice(relay.as_bytes());
        }
        buf.push(b'|');
        for addr in &self.direct_addrs {
            buf.extend_from_slice(addr.to_string().as_bytes());
            buf.push(b',');
        }
        buf.push(b'|');
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf
    }

    pub fn verify(&self, now_unix: u64, max_skew_secs: u64) -> bool {
        if !validate_luhn_9digit(&self.short_code) {
            return false;
        }
        if now_unix.abs_diff(self.issued_at_unix) > max_skew_secs {
            return false;
        }
        let Ok(pk_vec) = hex::decode(&self.node_id_hex) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
            return false;
        };
        let Ok(sig_vec) = hex::decode(&self.signature_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(&self.canonical_signing_bytes(), &sig).is_ok()
    }
}

/// Computes the Luhn mod-10 check digit for an 8-digit prefix.
pub fn compute_luhn_check_digit(eight_digits: &[u8; 8]) -> u8 {
    let mut sum: u32 = 0;
    // In a 9-digit Luhn number, positions from right (0-indexed) have index 0 as check digit,
    // so the rightmost digit of the 8-digit prefix is at index 1 (doubled).
    for (i, &digit_ascii) in eight_digits.iter().rev().enumerate() {
        let mut d = u32::from(digit_ascii - b'0');
        if i % 2 == 0 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    ((10 - (sum % 10)) % 10) as u8
}

/// Deterministically derives a Luhn-valid 9-digit short code from a 32-byte public key and collision nonce.
pub fn derive_short_code_from_pubkey(pubkey: &[u8; 32], collision_nonce: u32) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aetherdesk-shortcode-v1:");
    hasher.update(pubkey);
    hasher.update(&collision_nonce.to_le_bytes());
    let digest = hasher.finalize();
    let num = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap_or([0u8; 8]));
    // Restrict 8-digit prefix to 10_000_000 ..= 99_999_999 so leading digit is never zero
    let prefix_val = 10_000_000u64 + (num % 90_000_000u64);
    let prefix_str = format!("{prefix_val:08}");
    let prefix_bytes: [u8; 8] = prefix_str.as_bytes().try_into().unwrap();
    let check = compute_luhn_check_digit(&prefix_bytes);
    format!("{prefix_str}{check}")
}

/// Formats `382910447` as `382-910-447` for human-readable UI display.
pub fn format_short_code_pretty(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 9 {
        format!("{}-{}-{}", &digits[0..3], &digits[3..6], &digits[6..9])
    } else {
        code.to_string()
    }
}

/// Converts a raw target string (either a 9-digit code, federated `code@host`, or a long `aether://` URI)
/// into a concise, UI-safe display label (max ~28 chars) so long tickets never overflow window layouts.
pub fn summarize_target_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("aether://") {
        if let Some((_, query)) = rest.split_once('?') {
            for pair in query.split('&') {
                if let Some(("code", code_val)) = pair.split_once('=') {
                    let pretty = format_short_code_pretty(code_val);
                    return format!("{pretty} (P2P)");
                }
            }
        }
        let host_part = rest.split('?').next().unwrap_or(rest);
        let short_id: String = host_part.chars().take(10).collect();
        return format!("Peer {short_id}...");
    }
    let code_only = trimmed.split('@').next().unwrap_or(trimmed);
    let pretty = format_short_code_pretty(code_only);
    if pretty.len() > 28 {
        let truncated: String = pretty.chars().take(25).collect();
        format!("{truncated}...")
    } else {
        pretty
    }
}

/// Strips hyphens/spaces and validates Luhn-9 checksum.
pub fn normalize_short_code(raw: &str) -> Result<String, ProtoError> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if validate_luhn_9digit(&digits) {
        Ok(digits)
    } else {
        Err(ProtoError::InvalidShortCode)
    }
}

/// Validates a 9-digit numeric string against Luhn mod-10 checksum.
pub fn validate_luhn_9digit(code: &str) -> bool {
    if code.len() != 9 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let sum: u32 = code
        .bytes()
        .rev()
        .enumerate()
        .map(|(idx, b)| {
            let mut d = u32::from(b - b'0');
            if idx % 2 == 1 {
                d *= 2;
                if d > 9 {
                    d -= 9;
                }
            }
            d
        })
        .sum();
    sum % 10 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_luhn_derivation_and_validation() {
        let pk = [0x42u8; 32];
        for nonce in 0..32 {
            let code = derive_short_code_from_pubkey(&pk, nonce);
            assert_eq!(code.len(), 9);
            assert!(validate_luhn_9digit(&code));
            let pretty = format_short_code_pretty(&code);
            assert_eq!(normalize_short_code(&pretty).unwrap(), code);

            // Flipping one digit must invalidate Luhn check
            let mut corrupted = code.into_bytes();
            corrupted[4] = if corrupted[4] == b'9' { b'0' } else { corrupted[4] + 1 };
            let corrupted_str = String::from_utf8(corrupted).unwrap();
            assert!(!validate_luhn_9digit(&corrupted_str));
        }
    }

    #[test]
    fn test_video_shard_header_roundtrip() {
        let hdr = VideoShardHeader {
            flags: FLAG_KEYFRAME | FLAG_YUV444,
            stream_id: 1,
            frame_seq: 98_765,
            data_shards: 12,
            total_shards: 15,
            shard_index: 7,
            payload_len: 1160,
            capture_ts_us: 123_456_789,
        };
        let mut buf = BytesMut::with_capacity(VIDEO_HEADER_LEN);
        hdr.encode(&mut buf);
        assert_eq!(buf.len(), VIDEO_HEADER_LEN);
        let decoded = VideoShardHeader::decode(&buf).unwrap();
        assert_eq!(hdr, decoded);
    }

    #[test]
    fn test_signed_node_lease_verification() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let code = derive_short_code_from_pubkey(sk.verifying_key().as_bytes(), 0);
        let lease = SignedNodeLease::sign_new(
            &sk,
            code,
            Some("https://relay.example.com".to_string()),
            vec!["192.168.1.50:7842".parse().unwrap()],
            1_700_000_000,
        )
        .unwrap();
        assert!(lease.verify(1_700_000_030, 120));
        assert!(!lease.verify(1_700_000_500, 120));
    }
}
