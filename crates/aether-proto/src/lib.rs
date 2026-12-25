pub mod ticket;
pub use ticket::{
    decode_compact_ticket, encode_compact_ticket, parse_direct_ip_target, CompactTicket,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    time::{Duration, Instant},
};
use thiserror::Error;

/// QUIC ALPN identifier for AetherDesk v1 sessions.
pub const AETHER_ALPN: &[u8] = b"aetherdesk/v1";
/// Bumped whenever a `ControlMessage` layout changes, so mismatched builds are rejected at the
/// handshake with a clear "protocol version mismatch" instead of failing mid-session.
/// v2 (0.2.15): `HostTelemetry` gained `host_pipeline_us` and `encoder_label`.
pub const PROTOCOL_VERSION: u16 = 2;

/// Datagram type tags multiplexed over QUIC unreliable datagrams.
pub const PACKET_TYPE_VIDEO: u8 = 0x01;
pub const PACKET_TYPE_CURSOR_POS: u8 = 0x02;
pub const PACKET_TYPE_AUDIO: u8 = 0x03;
pub const PACKET_TYPE_URGENT_INPUT: u8 = 0x04;
pub const PACKET_TYPE_VIDEO_NACK: u8 = 0x05;
pub const PACKET_TYPE_RECEIVER_FEEDBACK: u8 = 0x06;
pub const MAX_VIDEO_NACK_SHARDS: usize = 64;
pub const RECEIVER_FEEDBACK_DATAGRAM_LEN: usize = 12;

/// Video shard header bitflags.
pub const FLAG_KEYFRAME: u8 = 0b0000_0001;
pub const FLAG_PARITY: u8 = 0b0000_0010;
pub const FLAG_YUV444: u8 = 0b0000_0100;
/// Frame was re-encoded from a cached surface (idle tail flush / PLI re-encode), not a fresh
/// DXGI capture. Its capture timestamp is stale, so receivers must not feed it into the
/// queuing-delay estimator that drives ABR.
pub const FLAG_SYNTHETIC: u8 = 0b0000_1000;
/// Shard carries an AV1 OBU video access unit (negotiated when both peers expose `CAP_AV1_CODEC`).
pub const FLAG_CODEC_AV1: u8 = 0b0001_0000;
pub const VIDEO_HEADER_LEN: usize = 20;
pub const CURSOR_POS_DATAGRAM_LEN: usize = 14;
pub const AUDIO_HEADER_LEN: usize = 11;

/// Audio codec identifiers inside [`AudioDatagram`].
pub const AUDIO_CODEC_OPUS: u8 = 0x01;
/// Audio datagram flags.
pub const AUDIO_FLAG_STEREO: u8 = 0b0000_0001;
pub const AUDIO_FLAG_SILENCE: u8 = 0b0000_0010;

/// Fine-grained session capability bitmasks.
pub const CAP_VIEW_SCREEN: u32 = 1 << 0;
pub const CAP_INPUT_CONTROL: u32 = 1 << 1;
pub const CAP_CLIPBOARD_SYNC: u32 = 1 << 2;
pub const CAP_FILE_TRANSFER: u32 = 1 << 3;
pub const CAP_AUDIO_STREAM: u32 = 1 << 4;
pub const CAP_PRIVACY_SCREEN: u32 = 1 << 5;
pub const CAP_RELATIVE_MOUSE: u32 = 1 << 6;
/// Indicates M2+ peer support for Trusted Ed25519 zero-passcode auth, dual-PAKE (one-time +
/// unattended password), SendCtrlAltDel, and bidirectional file browsing/pull.
pub const CAP_TRUSTED_AUTH: u32 = 1 << 7;
/// Indicates Host support for Virtual-Display-Driver headless creation and dynamic resolution changes.
pub const CAP_VIRTUAL_DISPLAY: u32 = 1 << 8;
/// Indicates peer support for closed-loop 3-tier codec probing & automatic degradation
/// (`HEVC HW -> AVC HW -> OpenH264 1080p SW`) via `RequestCodecTier` / `ReportActiveCodecTier`.
pub const CAP_CODEC_NEGOTIATION: u32 = 1 << 9;
/// Indicates peer support for bidirectional rich clipboard synchronization (lossless PNG images
/// and `CF_HDROP` multi-file/folder batches) over low-priority dynamic QUIC BiStreams.
pub const CAP_CLIPBOARD_MEDIA: u32 = 1 << 10;
/// Indicates Host support for `ControlMessage::RequestCursorShape` cache-miss resync.
pub const CAP_CURSOR_SHAPE_RESYNC: u32 = 1 << 11;
/// Indicates peer support for `ControlMessage::ReportYuv444Support` dynamic hardware 4:4:4 negotiation.
pub const CAP_YUV444_NEGOTIATION: u32 = 1 << 12;
/// Advertised by Viewer in `Hello.requested_caps` ONLY when the Viewer's local GPU hardware
/// decoder natively supports real-time HEVC 4:4:4 hardware decoding (`NVDEC` `CUDA_VIDEO_CHROMA_444`).
pub const CAP_VIEWER_HW_YUV444_DEC: u32 = 1 << 13;
/// Indicates peer support for `ControlMessage::P2pUdpCandidates` synchronized multi-strategy
/// direct P2P UDP hole punching on `UdpFastPath` (STUN NAT classify, UPnP/PCP/NAT-PMP,
/// simultaneous IPv6/Cone open, delta-port prediction & PBA Birthday multi-socket pool).
pub const CAP_P2P_UDP_PUNCH: u32 = 1 << 14;
/// Indicates peer support for `ControlMessage::SetAudioMuted` dynamic audio stream pause/resume.
pub const CAP_AUDIO_CONTROL: u32 = 1 << 15;
/// Indicates peer support for `FileTransferFrame::DropFilesOffer` recursive drag-and-drop
/// file/folder transfer with direct target-window copy/paste on the remote Host.
pub const CAP_DRAG_DROP_FILES: u32 = 1 << 16;
/// Indicates Viewer support for receiving pre-`AuthResult` `ControlMessage::HostNotice` frames
/// (such as `"waiting_host_manual_approval"`) while the Host prompts for secondary confirmation.
pub const CAP_MANUAL_APPROVAL_NOTICE: u32 = 1 << 17;
/// Indicates Host & Viewer support for native interactive remote PTY terminal sessions over
/// dedicated QUIC BiStreams (`FileTransferFrame::TerminalOpen` -> `TerminalStreamMsg`).
pub const CAP_REMOTE_TERMINAL: u32 = 1 << 18;
/// Indicates bidirectional enforcement of View-Only mode (`ControlMessage::SetViewOnlyMode`).
pub const CAP_VIEW_ONLY_CONTROL: u32 = 1 << 19;
/// Reserved capability bit for gradual Intra-Refresh weak-network recovery negotiation.
pub const CAP_INTRA_REFRESH: u32 = 1 << 20;
/// Reserved capability bit for bilateral hardware AV1 codec negotiation.
pub const CAP_AV1_CODEC: u32 = 1 << 21;
/// Reserved capability bit for resumable chunked & directory file transfers.
pub const CAP_FILE_RESUME: u32 = 1 << 22;
/// Indicates peer support for `ControlMessage::SetVideoPaused` dynamic video pause/resume
/// while the Viewer is minimized, on an inactive background tab, or occluded by a full-window terminal.
pub const CAP_VIDEO_PAUSE: u32 = 1 << 23;
/// Indicates peer support for lazy/on-demand clipboard synchronization (`SetClipboardPolicy`,
/// `ClipboardOfferAnnounce`, `ClipboardPullImage`, `ClipboardPullFiles`, `ClipboardPullFileRange`)
/// so copying files or images never transfers payload bytes until pasted or explicitly pulled.
pub const CAP_CLIPBOARD_LAZY: u32 = 1 << 24;
/// Superseded by [`CAP_VIDEO_PIPELINE_WATCHDOG_V2`] and never requested by current Viewers: a
/// v0.2.167 Host answers the request on a healthy static desktop by disconnecting. Hosts still
/// grant it so that v0.2.167 Viewers keep their watchdog against a fixed Host.
///
/// Indicates peer support for `ControlMessage::RequestVideoPipelineRestart`: the Viewer may ask
/// the Host to fully re-acquire its desktop capturer and soft-reset its encoder (not just request
/// a keyframe) after seeing zero decoded video frames for an extended period while connected.
/// Modeled on RustDesk's `ClientFirstFrameWatchdog` -> `refresh_video_display` ->
/// `video_service::refresh()` recovery path and Sunshine's capture `reinit` handling, both of
/// which exist because a stuck/wedged hardware capture or encoder session cannot be unstuck by a
/// keyframe request alone (nothing is flowing through the pipeline to re-key).
pub const CAP_VIDEO_PIPELINE_WATCHDOG: u32 = 1 << 25;
/// Phase 3 A3 (05-phase3-design-network-path-unification.md §2.7/§3.3): indicates the Viewer
/// will stop independently tearing down the UDP fast path whenever it judges QUIC direct "clean
/// enough" on its own (`emit_hud`'s historical teardown, since removed behind this capability --
/// see `aether_viewer::lib`). A Host only grants this when `AETHER_PATH_ARBITER=1` is active for
/// this session (`aether_net::path_policy::path_arbiter_enabled`): granting it is the promise
/// that this specific session's negotiator is itself using the new unconditional-establish /
/// lazy-teardown logic and will not depend on the Viewer's own independent judgment anymore. A
/// Viewer that never requests it (older binaries) or whose Host never grants it (flag off, or an
/// older Host that predates this bit) keeps doing its own teardown exactly as before -- the two
/// sides disagreeing about who owns this decision is exactly the oscillation (05 doc §1.3
/// "机制3") this capability exists to prevent.
pub const CAP_MEDIA_PATH_V2: u32 = 1 << 26;
/// Same message and purpose as [`CAP_VIDEO_PIPELINE_WATCHDOG`]; granting it additionally promises
/// that the Host tells an idle static desktop apart from a hung pipeline. A Viewer sends
/// `RequestVideoPipelineRestart` only when this bit is granted, so it stays quiet towards v0.2.167
/// Hosts.
pub const CAP_VIDEO_PIPELINE_WATCHDOG_V2: u32 = 1 << 27;
pub const CAP_DEFAULT_INTERACTIVE: u32 = CAP_VIEW_SCREEN
    | CAP_INPUT_CONTROL
    | CAP_CLIPBOARD_SYNC
    | CAP_FILE_TRANSFER
    | CAP_AUDIO_STREAM;

/// Wire-stable `ControlMessage::AuthResult { accepted: false, reason }` strings shared between
/// Host authentication and Viewer localized error classification.
pub const AUTH_REJECT_INVALID_PASSCODE: &str = "invalid 6-digit verification code";
pub const AUTH_REJECT_INVALID_DUAL_PASSCODE: &str =
    "invalid verification code or unattended password";
pub const AUTH_REJECT_MANUAL_DECLINED: &str = "host_manual_approval_declined";
pub const AUTH_REJECT_MANUAL_TIMEOUT: &str = "host_manual_approval_timeout";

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
    #[error("invalid payload format")]
    InvalidPayload,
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

/// Zero-HoL-blocking selective video shard NACK datagram (`PACKET_TYPE_VIDEO_NACK = 0x05`).
///
/// Requests at most [`MAX_VIDEO_NACK_SHARDS`] missing shard indices for an in-flight video frame
/// so Reed-Solomon + Selective NACK recovers 1-RTT burst packet losses without triggering a
/// 300 KB 4K IDR keyframe storm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoNackDatagram {
    pub frame_seq: u32,
    pub missing_shards: Vec<u16>,
}

impl VideoNackDatagram {
    pub fn encode(&self) -> Bytes {
        let count = self.missing_shards.len().min(MAX_VIDEO_NACK_SHARDS);
        let mut buf = BytesMut::with_capacity(6 + count * 2);
        buf.put_u8(PACKET_TYPE_VIDEO_NACK);
        buf.put_u8(count as u8);
        buf.put_u32(self.frame_seq);
        for &idx in self.missing_shards.iter().take(count) {
            buf.put_u16(idx);
        }
        buf.freeze()
    }

    pub fn decode(mut src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < 6 {
            return Err(ProtoError::Truncated {
                expected: 6,
                actual: src.len(),
            });
        }
        let tag = src.get_u8();
        if tag != PACKET_TYPE_VIDEO_NACK {
            return Err(ProtoError::UnexpectedPacketType(tag));
        }
        let count = (src.get_u8() as usize).min(MAX_VIDEO_NACK_SHARDS);
        let frame_seq = src.get_u32();
        if src.len() < count * 2 {
            return Err(ProtoError::Truncated {
                expected: 6 + count * 2,
                actual: 6 + src.len(),
            });
        }
        let mut missing_shards = Vec::with_capacity(count);
        for _ in 0..count {
            missing_shards.push(src.get_u16());
        }
        Ok(Self {
            frame_seq,
            missing_shards,
        })
    }
}

/// Out-of-band 12-byte credit-window & ABR receiver feedback datagram (`PACKET_TYPE_RECEIVER_FEEDBACK`),
/// routed over `3478/udp` XDP fast-path or QUIC UDP datagrams so per-frame credit ACKs never suffer
/// head-of-line blocking behind TCP `:3340` WebSocket relay traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverFeedbackDatagram {
    pub highest_frame_seq: u32,
    pub loss_rate_permille: u16,
    pub queuing_delay_us: u32,
    pub request_keyframe: bool,
}

impl ReceiverFeedbackDatagram {
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(RECEIVER_FEEDBACK_DATAGRAM_LEN);
        buf.put_u8(PACKET_TYPE_RECEIVER_FEEDBACK);
        buf.put_u8(u8::from(self.request_keyframe));
        buf.put_u16(self.loss_rate_permille);
        buf.put_u32(self.highest_frame_seq);
        buf.put_u32(self.queuing_delay_us);
        buf.freeze()
    }

    pub fn from_bytes(mut src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < RECEIVER_FEEDBACK_DATAGRAM_LEN {
            return Err(ProtoError::Truncated {
                expected: RECEIVER_FEEDBACK_DATAGRAM_LEN,
                actual: src.len(),
            });
        }
        let tag = src.get_u8();
        if tag != PACKET_TYPE_RECEIVER_FEEDBACK {
            return Err(ProtoError::UnexpectedPacketType(tag));
        }
        let request_keyframe = src.get_u8() != 0;
        let loss_rate_permille = src.get_u16();
        let highest_frame_seq = src.get_u32();
        let queuing_delay_us = src.get_u32();
        Ok(Self {
            highest_frame_seq,
            loss_rate_permille,
            queuing_delay_us,
            request_keyframe,
        })
    }
}

/// Magic 8-byte prefix placed into `ControlMessage::CursorShape.shape_hash[0..8]` when the Host's
/// live OS pointer matches one of the standard shared system cursor roles (`IDC_*`). Byte `8`
/// carries [`SystemCursorKind`] as `u8`, while bytes `9..32` retain 184 bits of the BLAKE3 bitmap
/// digest so distinct remote bitmaps never collide in `LruCursorShapeCache` and wire compatibility
/// with `PROTOCOL_VERSION = 2` is 100% preserved.
pub const SYSTEM_CURSOR_HASH_MAGIC: [u8; 8] = *b"AESYSCUR";

/// Standard OS semantic cursor roles transmitted wire-compatibly inside `shape_hash: [u8; 32]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SystemCursorKind {
    Default = 1,
    Text = 2,
    Pointer = 3,
    Wait = 4,
    Progress = 5,
    Crosshair = 6,
    NsResize = 7,
    EwResize = 8,
    NwseResize = 9,
    NeswResize = 10,
    Move = 11,
    NotAllowed = 12,
    Help = 13,
    UpArrow = 14,
}

impl SystemCursorKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Default),
            2 => Some(Self::Text),
            3 => Some(Self::Pointer),
            4 => Some(Self::Wait),
            5 => Some(Self::Progress),
            6 => Some(Self::Crosshair),
            7 => Some(Self::NsResize),
            8 => Some(Self::EwResize),
            9 => Some(Self::NwseResize),
            10 => Some(Self::NeswResize),
            11 => Some(Self::Move),
            12 => Some(Self::NotAllowed),
            13 => Some(Self::Help),
            14 => Some(Self::UpArrow),
            _ => None,
        }
    }
}

/// Embeds an optional [`SystemCursorKind`] tag into a 32-byte cursor `shape_hash`.
pub fn tag_cursor_shape_hash(mut raw_blake3: [u8; 32], kind: Option<SystemCursorKind>) -> [u8; 32] {
    if let Some(k) = kind {
        raw_blake3[0..8].copy_from_slice(&SYSTEM_CURSOR_HASH_MAGIC);
        raw_blake3[8] = k as u8;
    } else if raw_blake3[0..8] == SYSTEM_CURSOR_HASH_MAGIC {
        raw_blake3[0] ^= 0xFF;
    }
    raw_blake3
}

/// Extracts the semantic [`SystemCursorKind`] from a cursor `shape_hash`, if present.
pub fn decode_system_cursor_kind(shape_hash: &[u8; 32]) -> Option<SystemCursorKind> {
    if shape_hash[0..8] == SYSTEM_CURSOR_HASH_MAGIC {
        SystemCursorKind::from_u8(shape_hash[8])
    } else {
        None
    }
}

/// High-frequency 14-byte hardware cursor coordinate update sent over QUIC datagram.
/// `x` and `y` carry normalized `0..=65535` hotspot coordinates relative to the active monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorPosDatagram {
    pub seq: u32,
    pub x: i32,
    pub y: i32,
    pub visible: bool,
}

/// Maps a monitor-local cursor pixel coordinate `px` into normalized `0..=65535` space.
pub fn normalize_cursor_coord(px: i32, extent: u32) -> u16 {
    if extent <= 1 {
        return 0;
    }
    let max_px = (extent - 1) as i32;
    let clamped = px.clamp(0, max_px) as f64;
    ((clamped / f64::from(max_px)) * 65535.0)
        .round()
        .clamp(0.0, 65535.0) as u16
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

/// Real-time encoded audio frame carried over QUIC unreliable datagrams (`PACKET_TYPE_AUDIO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioDatagram {
    pub flags: u8,
    pub codec: u8,
    pub seq: u32,
    pub timestamp_samples: u32,
    pub payload: Bytes,
}

impl AudioDatagram {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(AUDIO_HEADER_LEN + self.payload.len());
        buf.put_u8(PACKET_TYPE_AUDIO);
        buf.put_u8(self.flags);
        buf.put_u8(self.codec);
        buf.put_u32(self.seq);
        buf.put_u32(self.timestamp_samples);
        buf.extend_from_slice(&self.payload);
        buf.freeze()
    }

    pub fn decode(mut src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < AUDIO_HEADER_LEN {
            return Err(ProtoError::Truncated {
                expected: AUDIO_HEADER_LEN,
                actual: src.len(),
            });
        }
        let tag = src.get_u8();
        if tag != PACKET_TYPE_AUDIO {
            return Err(ProtoError::UnexpectedPacketType(tag));
        }
        let flags = src.get_u8();
        let codec = src.get_u8();
        let seq = src.get_u32();
        let timestamp_samples = src.get_u32();
        Ok(Self {
            flags,
            codec,
            seq,
            timestamp_samples,
            payload: Bytes::copy_from_slice(src),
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
    /// Largest stream size the Viewer wants (physical pixels). The Host downscales its desktop to fit,
    /// keeping the aspect ratio, and never upscales. Appended last to keep earlier variant tags stable.
    StreamViewport {
        max_width: u32,
        max_height: u32,
    },
    /// Configures automatic bandwidth & frame-rate negotiation bounds (appended last for wire compatibility).
    NegotiateStream {
        auto_fps: bool,
        auto_bitrate: bool,
        min_fps: u8,
        max_fps: u8,
        min_bitrate_kbps: u32,
        max_bitrate_kbps: u32,
    },
    /// Transient host-side diagnostic notice surfaced in the Viewer HUD (e.g. Windows UIPI block).
    /// Appended last to preserve bincode variant discriminants.
    HostNotice {
        text: String,
    },
    /// 1 Hz host pipeline telemetry surfaced in the Viewer HUD (encode latency, encoded fps,
    /// local datagram drops). Appended last to preserve bincode variant discriminants.
    HostTelemetry {
        encode_latency_us: u32,
        encoded_fps: u16,
        local_drops: u32,
        /// Capture -> last datagram handed to QUIC, for the newest live frame (EWMA).
        host_pipeline_us: u32,
        /// Encoder backend with driver-confirmed latency flags, e.g. `NVIDIA ... (HEVC B=0 LL=on)`.
        encoder_label: String,
    },
    /// Viewer tells the Host whether it can hardware-decode HEVC. Appended last to preserve
    /// bincode variant discriminants.
    ConfigureCodec {
        hevc: bool,
    },
    /// Selects a previously transmitted cursor shape from the Viewer's shape cache (~36 bytes)
    /// instead of re-sending the full RGBA bitmap on repeated Arrow <-> I-Beam switches.
    CursorShapeSelect {
        shape_hash: [u8; 32],
    },
    /// Host challenges a whitelisted Viewer to prove possession of its Ed25519 identity key.
    TrustedAuthChallenge {
        host_endpoint_id: [u8; 32],
        nonce: [u8; 32],
    },
    /// Viewer signature over `(host_endpoint_id, viewer_endpoint_id, short_code, nonce)`.
    TrustedAuthResponse {
        signature: Vec<u8>,
    },
    /// Host sends challenges for both the dynamic 6-digit code and an optional persistent
    /// unattended password so the Viewer can authenticate with either in a single round-trip.
    DualPakeChallenge {
        host_endpoint_id: [u8; 32],
        temp_msg_b: Vec<u8>,
        unattended_msg_b: Option<Vec<u8>>,
    },
    /// Viewer's SPAKE2+ response to `DualPakeChallenge`.
    DualPakeResponse {
        temp_msg_a: Vec<u8>,
        temp_confirm_mac: [u8; 32],
        unattended_msg_a: Option<Vec<u8>>,
        unattended_confirm_mac: Option<[u8; 32]>,
    },
    /// Viewer requests the Host's SYSTEM service to inject Ctrl+Alt+Del (Secure Attention Sequence).
    SendCtrlAltDel,
    /// Viewer requests the Host's Virtual-Display-Driver monitor to switch to a specific desktop
    /// resolution and refresh rate (dynamic client matching or manual preset). Appended last to
    /// preserve bincode variant discriminants.
    SetVirtualDisplayMode {
        width: u32,
        height: u32,
        refresh_hz: u16,
    },
    /// Viewer requests the Host's virtual display to apply a DPI scale percentage (`100..=400`,
    /// or `0` to auto-compute from host width / client viewport width). Appended last to preserve
    /// bincode variant discriminants.
    SetVirtualDisplayDpi {
        dpi_percent: u16,
    },
    /// Host offers an optional ultra-fast raw UDP passthrough relay channel (`3478/udp`)
    /// with end-to-end BLAKE3-AEAD encryption (`e2ee_key` never leaves Host/Viewer).
    /// Appended last to preserve bincode variant discriminants.
    UdpFastPathOffer {
        relay_udp_addr: String,
        session_id_send: u64,
        session_id_recv: u64,
        relay_secret: [u8; 16],
        e2ee_key: [u8; 32],
    },
    /// Selects weak-network degradation policy:
    /// - `fluid_motion = false` (Default, OfficeSharp): lock native/requested resolution; step down
    ///   bitrate then FPS (`60 -> 30 -> 24 -> 15`) so text never blurs or thrashes encoder sizes.
    /// - `fluid_motion = true` (FluidMotion): keep native resolution and high FPS, lower only bitrate
    ///   downscaling (`4K -> 2K -> 1080p -> 720p`) under congestion to preserve 30-60 FPS fluidity.
    /// Appended last to preserve bincode variant discriminants.
    SetDegradePolicy {
        fluid_motion: bool,
    },
    /// Toggles the on-demand AetherDesk-owned second virtual display (`MttVDD`) so a Host with a
    /// 1080p physical monitor or third-party virtual display (such as NetEase UU Remote) can open
    /// an isolated 4K / 2K / 1080p extended virtual screen on demand. Appended last to preserve
    /// bincode variant discriminants.
    SetVirtualDisplayEnabled {
        enabled: bool,
        width: u32,
        height: u32,
        refresh_hz: u16,
    },
    /// Host notifies Viewer whenever monitor count, active monitor, native dimensions, or owned
    /// virtual-display state changes dynamically mid-session. Appended last to preserve bincode
    /// variant discriminants.
    DisplayTopologyChanged {
        monitor_count: u8,
        active_monitor: u8,
        active_width: u32,
        active_height: u32,
        vdd_enabled: bool,
        active_is_owned_vdd: bool,
    },
    /// Viewer requests the Host to step down monotonically along the 3-tier codec DAG
    /// (`0 = HevcHardware -> 1 = AvcHardware -> 2 = OpenH264Software @ <=1080p`) when local
    /// hardware decoding fails, produces poisoned zero-filled green surfaces, or times out.
    /// Sent only when `CAP_CODEC_NEGOTIATION` is granted; appended last for wire compatibility.
    RequestCodecTier {
        tier: u8,
        reason: String,
    },
    /// Host informs the Viewer that the active encoder stepped down monotonically along the
    /// 3-tier codec DAG (`1 = AvcHardware`, `2 = OpenH264Software @ <=1080p`).
    /// Sent only when `CAP_CODEC_NEGOTIATION` is granted; appended last for wire compatibility.
    ReportActiveCodecTier {
        tier: u8,
        reason: String,
    },
    /// Viewer requests the Host to flush its cached cursor-shape hash set and immediately re-send
    /// the full `ControlMessage::CursorShape` RGBA bitmap (closed-loop self-healing on any cache miss).
    /// Sent only when `CAP_CURSOR_SHAPE_RESYNC` is granted; appended last for wire compatibility.
    RequestCursorShape,
    /// Host reports whether bilateral hardware YUV 4:4:4 encoding + decoding is supported on the
    /// active display adapter (or explains why `4:4:4 原画` was rejected), preventing CPU fallback freezes.
    /// Sent only when `CAP_YUV444_NEGOTIATION` is granted; appended last for wire compatibility.
    ReportYuv444Support {
        supported: bool,
        reason: String,
    },
    /// Bidirectional ICE-style direct UDP candidate & NAT characterization exchange for
    /// synchronized multi-strategy hole punching on `UdpFastPath` (LAN, Global IPv6, UPnP/PCP/NAT-PMP,
    /// STUN EIM Cone, Delta-Port Symmetric Prediction, and PBA Birthday-Paradox Multi-Socket).
    /// Sent only when `CAP_P2P_UDP_PUNCH` is granted; appended last for wire compatibility.
    P2pUdpCandidates {
        round: u16,
        /// `0` = EndpointIndependent (Cone/Open), `1` = SequentialDelta Symmetric,
        /// `2` = RandomSymmetric, `3` = Unknown.
        nat_kind: u8,
        /// Observed port stride between consecutive STUN servers (`0` for Cone, `-64..=64` for Delta).
        port_delta: i16,
        /// Candidate `SocketAddr` strings (`ip:port` / `[v6]:port`), capped to <= 48 items.
        candidates: Vec<String>,
        /// `false` = initial offer ("reply with your candidates and punch"); `true` = synchronized go-signal.
        is_ack_sync: bool,
    },
    /// Viewer tells the Host whether remote audio playback is currently muted so the Host can pause
    /// WASAPI loopback Opus encoding & transmission immediately. Sent only when `CAP_AUDIO_CONTROL`
    /// is granted; appended last to preserve bincode variant discriminants.
    SetAudioMuted {
        muted: bool,
    },
    /// Viewer requests the Host to enable/disable the physical privacy curtain (black screen on
    /// the local monitor excluded from remote capture) and/or lock local physical keyboard & mouse
    /// input (while allowing injected remote input). Sent only when `CAP_PRIVACY_SCREEN` is
    /// granted; appended last to preserve bincode variant discriminants.
    SetPrivacyScreen {
        enabled: bool,
        block_local_input: bool,
    },
    /// Host confirms live privacy curtain & local physical input lock state back to the Viewer
    /// (or explains why the host platform/OS version could not activate it). Sent only when
    /// `CAP_PRIVACY_SCREEN` is granted; appended last to preserve bincode variant discriminants.
    ReportPrivacyState {
        privacy_screen: bool,
        local_input_blocked: bool,
        supported: bool,
        reason: String,
    },
    /// Synchronizes View-Only mode between Viewer and Host so BOTH sides hard-drop all keyboard,
    /// mouse, wheel, and Ctrl+Alt+Del input while active. Sent only when `CAP_VIEW_ONLY_CONTROL`
    /// is granted; appended last to preserve bincode variant discriminants.
    SetViewOnlyMode {
        enabled: bool,
    },
    /// Viewer requests a gradual Intra-Refresh wave spreading intra macroblocks/CTUs across
    /// `wave_frames` consecutive P-frames to heal minor packet loss without a 10x IDR burst.
    /// Sent only when `CAP_INTRA_REFRESH` is granted; appended last to preserve wire tags.
    RequestIntraRefresh {
        wave_frames: u16,
    },
    /// Viewer informs Host whether hardware AV1 decoding is enabled & available locally.
    /// Sent only when `CAP_AV1_CODEC` is granted; appended last to preserve wire tags.
    ConfigureAv1 {
        enabled: bool,
    },
    /// Viewer instructs Host to pause/resume desktop capture & hardware encoding while the Viewer
    /// window is minimized, switched to a background session tab, or covered by a full-window
    /// embedded terminal. Sent only when `CAP_VIDEO_PAUSE` is granted; appended last for wire compat.
    SetVideoPaused {
        paused: bool,
    },
    /// Synchronizes bidirectional clipboard sharing enablement (`"共享剪贴板"`) so the Host genuinely
    /// pauses OS clipboard capture/announcements when disabled. Sent only when `CAP_CLIPBOARD_LAZY`
    /// is granted; appended last to preserve earlier bincode discriminants.
    SetClipboardPolicy {
        enabled: bool,
    },
    /// Announces lightweight metadata for a newly copied image or file/folder batch without reading
    /// file contents or uploading heavy bytes. Receiver pulls bytes lazily on paste (`Ctrl+V` /
    /// `Cmd+V` / Windows OLE `IStream` / explicit pull). Sent only when `CAP_CLIPBOARD_LAZY` is granted.
    ClipboardOfferAnnounce {
        offer_id: u64,
        meta: ClipboardOfferMeta,
    },
    /// Viewer has been connected (unpaused, visible) for an extended period yet decoded ZERO
    /// video frames; asks the Host to fully re-acquire its desktop capturer and soft-reset its
    /// encoder session (bumping `capture_epoch`, forcing a fresh keyframe) instead of the lighter
    /// in-place `ReceiverFeedback { request_keyframe: true }` recovery, which cannot help when the
    /// capture/encode pipeline itself has stopped producing frames. Sent only when
    /// `CAP_VIDEO_PIPELINE_WATCHDOG_V2` is granted (v0.2.167 Viewers: `CAP_VIDEO_PIPELINE_WATCHDOG`);
    /// appended last to preserve bincode discriminants.
    RequestVideoPipelineRestart,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Relative mouse motion for pointer-lock game mode (`Ctrl+Alt+Shift+Z`). Appended last to
    /// preserve bincode variant discriminants.
    MouseMoveRelative {
        dx: i16,
        dy: i16,
    },
}

impl InputEvent {
    pub fn is_urgent_edge(&self) -> bool {
        matches!(
            self,
            InputEvent::MouseButton { .. } | InputEvent::KeyScanCode { .. }
        )
    }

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

/// Magic 2-byte marker distinguishing sequenced UniStream input frames (`0xFFFF`) from legacy `u16` length frames.
pub const SEQUENCED_INPUT_STREAM_MAGIC: u16 = 0xFFFF;

/// `dwExtraInfo` marker stamped on every Win32 `SendInput` event injected by the AetherDesk Host.
/// The Viewer `WH_KEYBOARD_LL` hook skips ONLY events carrying this exact tag (plus local mask
/// taps) so same-PC loopback self-tests never echo infinitely while third-party remappers / Mac
/// keyboard drivers (`LLKHF_INJECTED`) are still cleanly intercepted for the remote Host.
pub const AETHER_INJECTED_EXTRA_INFO: usize = 0xAE74_E105;

/// `dwExtraInfo` marker stamped on silent local mask key taps (`VK_NONAME` / `0xE8`) emitted by
/// the Viewer `WH_KEYBOARD_LL` hook on focus-boundary `Win` releases so Windows Explorer never
/// opens the local Start Menu without echoing back into the remote session.
pub const AETHER_LOCAL_MASK_EXTRA_INFO: usize = 0xAE74_E106;

/// `dwExtraInfo` marker stamped on the one-shot silent `VK_NONAME` (`0xE8`) startup self-probe
/// used to verify live `WH_KEYBOARD_LL` delivery on the UI thread (and auto-fallback to a
/// dedicated hook thread if needed).
pub const AETHER_HOOK_PROBE_EXTRA_INFO: usize = 0xAE74_E107;

/// Custom Win32 message (`WM_APP + 0x51`) posted by the Launcher to `--internal-viewer` windows on
/// user quit so each active remote viewport sends a clean `ControlMessage::Disconnect` to its Host,
/// unhooks `WH_KEYBOARD_LL`, and exits immediately without showing a confirmation modal.
pub const WM_AETHER_FORCE_QUIT: u32 = 0x8051;

/// Merges adjacent mouse-motion and mouse-wheel events while preserving ordering across barriers.
///
/// * consecutive absolute [`InputEvent::MouseMove`]: latest position wins (a position is a state).
/// * consecutive [`InputEvent::MouseMoveRelative`] or [`InputEvent::MouseWheel`]: deltas are
///   **summed** (a delta is an event, so keeping only the last one would silently drop motion or
///   scroll). If the sum would overflow `i16` the event is kept separate instead of being clamped.
/// * motion and wheel events never merge across clicks, keys, or each other.
pub fn coalesce_mouse_motion(events: Vec<InputEvent>) -> Vec<InputEvent> {
    let mut out: Vec<InputEvent> = Vec::with_capacity(events.len());
    for ev in events {
        let merged = match (out.last_mut(), &ev) {
            (
                Some(InputEvent::MouseMove { norm_x, norm_y }),
                InputEvent::MouseMove {
                    norm_x: new_x,
                    norm_y: new_y,
                },
            ) => {
                *norm_x = *new_x;
                *norm_y = *new_y;
                true
            }
            (
                Some(InputEvent::MouseMoveRelative { dx: last_dx, dy: last_dy }),
                InputEvent::MouseMoveRelative { dx, dy },
            ) => match (last_dx.checked_add(*dx), last_dy.checked_add(*dy)) {
                (Some(sum_x), Some(sum_y)) => {
                    *last_dx = sum_x;
                    *last_dy = sum_y;
                    true
                }
                _ => false,
            },
            (
                Some(InputEvent::MouseWheel {
                    delta_x: last_dx,
                    delta_y: last_dy,
                }),
                InputEvent::MouseWheel { delta_x, delta_y },
            ) => match (last_dx.checked_add(*delta_x), last_dy.checked_add(*delta_y)) {
                (Some(sum_x), Some(sum_y)) => {
                    *last_dx = sum_x;
                    *last_dy = sum_y;
                    true
                }
                _ => false,
            },
            _ => false,
        };
        if !merged {
            out.push(ev);
        }
    }
    out
}

/// Monotonically numbered peripheral input event.
///
/// Every event is sent over both an unreliable QUIC datagram (zero head-of-line blocking) and a
/// sequenced reliable UniStream backup; [`InputOrderer`] on the Host deduplicates both paths,
/// preserves edge ordering, and self-heals across lost packets or stream resets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencedInputFrame {
    pub seq: u32,
    /// Sequence number of the previous button/key edge (0 if none). Used by [`InputOrderer`]
    /// to hold an early datagram edge briefly if an earlier edge has not yet arrived.
    pub prev_edge_seq: u32,
    pub event: InputEvent,
}

impl SequencedInputFrame {
    pub fn encode_stream(&self) -> Result<Bytes, ProtoError> {
        let payload = bincode::serialize(&self.event)?;
        let mut out = BytesMut::with_capacity(8 + payload.len());
        out.put_u16(SEQUENCED_INPUT_STREAM_MAGIC);
        out.put_u32(self.seq);
        out.put_u16(payload.len() as u16);
        out.extend_from_slice(&payload);
        Ok(out.freeze())
    }

    pub fn encode_urgent_datagram(&self) -> Result<Bytes, ProtoError> {
        let payload = bincode::serialize(&self.event)?;
        let mut out = BytesMut::with_capacity(9 + payload.len());
        out.put_u8(PACKET_TYPE_URGENT_INPUT);
        out.put_u32(self.seq);
        out.put_u32(self.prev_edge_seq);
        out.extend_from_slice(&payload);
        Ok(out.freeze())
    }

    pub fn decode_urgent_datagram(mut src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < 10 {
            return Err(ProtoError::Truncated {
                expected: 10,
                actual: src.len(),
            });
        }
        let tag = src.get_u8();
        if tag != PACKET_TYPE_URGENT_INPUT {
            return Err(ProtoError::UnexpectedPacketType(tag));
        }
        let seq = src.get_u32();
        let prev_edge_seq = src.get_u32();
        let event = InputEvent::decode_payload(src)?;
        Ok(Self {
            seq,
            prev_edge_seq,
            event,
        })
    }
}

/// Maximum hold duration for an out-of-order datagram button/key edge before [`InputOrderer`]
/// self-heals past a lost edge (e.g. when both datagrams dropped and the old UniStream reset).
pub const EDGE_GAP_RECOVERY_TIMEOUT: Duration = Duration::from_millis(60);
const MAX_DEFERRED_EDGES: usize = 8;

#[derive(Debug, Default, Clone, Copy)]
struct SeenSeqWindow {
    max_seq: u32,
    bits: u128,
}

impl SeenSeqWindow {
    fn contains(&self, seq: u32) -> bool {
        if seq == 0 || self.max_seq == 0 || seq > self.max_seq {
            return false;
        }
        let diff = self.max_seq - seq;
        if diff >= 128 {
            return true;
        }
        ((self.bits >> diff) & 1) != 0
    }

    fn insert(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if self.max_seq == 0 {
            self.max_seq = seq;
            self.bits = 1;
        } else if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bits = if shift >= 128 { 0 } else { self.bits << shift };
            self.bits |= 1;
            self.max_seq = seq;
        } else {
            let diff = self.max_seq - seq;
            if diff < 128 {
                self.bits |= 1u128 << diff;
            }
        }
    }
}

/// Host-side deduplicating orderer for peripheral input arriving over both QUIC datagrams and the
/// reliable UniStream backup.
///
/// Rules:
/// - Every sequenced event (`MouseMove`, `MouseWheel`, `MouseButton`, `KeyScanCode`) is accepted on
///   both datagrams and the reliable stream, and executed at most once via a 128-event sliding bitset.
/// - Button/key edges run in order: if an early datagram edge arrives before `prev_edge_seq`, it is
///   buffered for up to [`EDGE_GAP_RECOVERY_TIMEOUT`] (`60ms`) so the reliable stream or redundant
///   datagram can fill the gap; if the gap still persists (e.g. stream reset + packet loss), the
///   buffered edge flushes automatically so input never deadlocks.
/// - Mouse moves with `seq <= highest_run_seq` are dropped so an older move never drags the cursor
///   backward after a newer move or click has already executed.
#[derive(Debug, Default)]
pub struct InputOrderer {
    last_edge_seq: u32,
    highest_run_seq: u32,
    seen: SeenSeqWindow,
    deferred_edges: BTreeMap<u32, (SequencedInputFrame, Instant)>,
}

impl InputOrderer {
    pub fn new() -> Self {
        Self::default()
    }

    fn commit_edge(&mut self, out: &mut Vec<InputEvent>, frame: SequencedInputFrame) {
        if frame.seq <= self.last_edge_seq || self.seen.contains(frame.seq) {
            return;
        }
        self.seen.insert(frame.seq);
        self.last_edge_seq = frame.seq;
        self.highest_run_seq = self.highest_run_seq.max(frame.seq);
        out.push(frame.event);
    }

    fn drain_ready_deferred(&mut self, out: &mut Vec<InputEvent>) {
        while let Some((&next_seq, _)) = self.deferred_edges.iter().next() {
            if next_seq <= self.last_edge_seq || self.seen.contains(next_seq) {
                self.deferred_edges.remove(&next_seq);
                continue;
            }
            let ready = self
                .deferred_edges
                .get(&next_seq)
                .is_some_and(|(f, _)| f.prev_edge_seq <= self.last_edge_seq);
            if ready {
                if let Some((frame, _)) = self.deferred_edges.remove(&next_seq) {
                    self.commit_edge(out, frame);
                }
            } else {
                break;
            }
        }
    }

    /// Releases any buffered out-of-order datagram edges whose gap wait has exceeded
    /// [`EDGE_GAP_RECOVERY_TIMEOUT`], preventing permanent lockout if an old UniStream died.
    pub fn flush_expired(&mut self, now: Instant) -> Vec<InputEvent> {
        let mut out = Vec::new();
        while let Some((&next_seq, _)) = self.deferred_edges.iter().next() {
            if next_seq <= self.last_edge_seq || self.seen.contains(next_seq) {
                self.deferred_edges.remove(&next_seq);
                continue;
            }
            let release = self.deferred_edges.get(&next_seq).is_some_and(|(f, queued_at)| {
                f.prev_edge_seq <= self.last_edge_seq
                    || now.saturating_duration_since(*queued_at) >= EDGE_GAP_RECOVERY_TIMEOUT
            });
            if release {
                if let Some((frame, _)) = self.deferred_edges.remove(&next_seq) {
                    self.commit_edge(&mut out, frame);
                }
            } else {
                break;
            }
        }
        out
    }

    /// Processes an incoming sequenced frame from either path and returns `0..=N` events ready to
    /// inject immediately in exact causal order.
    pub fn push(
        &mut self,
        frame: SequencedInputFrame,
        via_datagram: bool,
        now: Instant,
    ) -> Vec<InputEvent> {
        let mut out = self.flush_expired(now);
        let seq = frame.seq;
        if seq == 0 {
            out.push(frame.event);
            return out;
        }
        if self.seen.contains(seq) {
            return out;
        }

        if frame.event.is_urgent_edge() {
            if seq <= self.last_edge_seq {
                return out;
            }
            if via_datagram && frame.prev_edge_seq > self.last_edge_seq {
                if !self.deferred_edges.contains_key(&seq) && self.deferred_edges.len() >= MAX_DEFERRED_EDGES {
                    if let Some((&oldest_seq, _)) = self.deferred_edges.iter().next() {
                        if let Some((oldest_frame, _)) = self.deferred_edges.remove(&oldest_seq) {
                            self.commit_edge(&mut out, oldest_frame);
                        }
                        self.drain_ready_deferred(&mut out);
                    }
                }
                if frame.prev_edge_seq > self.last_edge_seq {
                    self.deferred_edges.entry(seq).or_insert((frame, now));
                    return out;
                }
            }

            // Ordered stream (or gap now satisfied): flush any earlier deferred edges < seq first.
            while let Some((&d_seq, _)) = self.deferred_edges.iter().next() {
                if d_seq >= seq {
                    break;
                }
                if let Some((d_frame, _)) = self.deferred_edges.remove(&d_seq) {
                    self.commit_edge(&mut out, d_frame);
                }
            }
            self.deferred_edges.remove(&seq);
            self.commit_edge(&mut out, frame);
            self.drain_ready_deferred(&mut out);
        } else if matches!(
            frame.event,
            InputEvent::MouseMove { .. } | InputEvent::MouseMoveRelative { .. }
        ) {
            if seq <= self.highest_run_seq {
                return out;
            }
            self.seen.insert(seq);
            self.highest_run_seq = seq;
            out.push(frame.event);
        } else {
            // MouseWheel: admit on both datagram and stream, deduplicated via `self.seen`.
            self.seen.insert(seq);
            self.highest_run_seq = self.highest_run_seq.max(seq);
            out.push(frame.event);
        }
        out
    }

    /// Convenience boolean wrapper around [`Self::push`] for single-event admission checks.
    pub fn admit(&mut self, frame: &SequencedInputFrame, via_datagram: bool) -> bool {
        !self.push(frame.clone(), via_datagram, Instant::now()).is_empty()
    }
}

/// Size of each `FileTransferFrame::Chunk` payload (well below `FileTransferFrame::MAX_FRAME_LEN`).
pub const FILE_CHUNK_BYTES: usize = 64 * 1024;
/// Largest single file the Host accepts over a file-transfer BiStream (8 GiB).
pub const MAX_FILE_TRANSFER_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Shared LRU cursor-shape cache capacity on both Host and Viewer (comfortably holds all 36 frames
/// of Windows 11 animated busy rings `aero_busy.ani` + `aero_working.ani` plus standard & custom cursors
/// without ever evicting `IDC_ARROW` / `IDC_IBEAM` / `IDC_HAND`).
pub const CURSOR_SHAPE_CACHE_CAPACITY: usize = 128;
/// Largest clipboard text synchronized in one `ControlMessage::ClipboardText` (1 MiB of UTF-8).
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;
/// Largest compressed PNG clipboard image synchronized automatically (32 MiB).
pub const MAX_CLIPBOARD_IMAGE_PNG_BYTES: usize = 32 * 1024 * 1024;
/// Maximum pixel count (`width * height`) allowed for a clipboard image (64 MP, ~8K UHD+).
pub const MAX_CLIPBOARD_IMAGE_PIXELS: u64 = 64_000_000;
/// Maximum number of files/directories synchronized in a single `CF_HDROP` staged clipboard batch.
pub const MAX_CLIPBOARD_FILE_BATCH_ITEMS: usize = 128;
/// Maximum total bytes synchronized in a single `CF_HDROP` staged clipboard batch (512 MiB).
pub const MAX_CLIPBOARD_FILE_BATCH_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum number of files/directories announced for on-demand streaming (`OLE IStream`) clipboard copy.
pub const MAX_CLIPBOARD_LAZY_FILE_BATCH_ITEMS: usize = 4096;
/// Maximum total bytes announced for on-demand streaming (`OLE IStream`) clipboard copy (8 GiB).
pub const MAX_CLIPBOARD_LAZY_FILE_BATCH_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum bytes requested in a single `FileTransferFrame::ClipboardPullFileRange` chunk (512 KiB).
pub const MAX_CLIPBOARD_FILE_RANGE_BYTES: u32 = 512 * 1024;

/// Stat-only metadata for a single file or directory in a lazily announced clipboard offer
/// (zero file-content reads or hashing on `Ctrl+C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LazyClipboardFileMeta {
    /// Sanitized forward-slash relative path under the offer root
    /// (e.g. `"report.pdf"` or `"ProjectA/src/main.rs"`).
    pub rel_path: String,
    pub is_dir: bool,
    pub file_size: u64,
    pub modified_unix: u64,
}

/// Lightweight control-plane announcement of lazily available clipboard media/files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardOfferMeta {
    /// Lossless clipboard image whose PNG bytes stay on the source peer until pulled.
    Image {
        width: u32,
        height: u32,
        est_bytes: u64,
    },
    /// Stat-only file/folder manifest whose bytes stay on the source peer until pulled or streamed.
    Files {
        entries: Vec<LazyClipboardFileMeta>,
        total_bytes: u64,
        top_level_count: u32,
    },
}

/// Metadata for a single file or empty directory in a synchronized `CF_HDROP` clipboard batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardFileEntry {
    /// Sanitized forward-slash relative path under the batch staging root
    /// (e.g. `"report.pdf"` or `"ProjectA/src/main.rs"`).
    pub rel_path: String,
    pub is_dir: bool,
    pub file_size: u64,
    pub blake3_hash: [u8; 32],
}

/// Metadata for a single file or directory returned by `FileTransferFrame::ListDirResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: u64,
}

/// Framed messages exchanged over dedicated low-priority dynamic QUIC BiStreams for BLAKE3-verified file transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileTransferFrame {
    Offer {
        file_name: String,
        file_size: u64,
        blake3_hash: [u8; 32],
    },
    Accept {
        accepted: bool,
        reason: Option<String>,
    },
    Chunk {
        data: Vec<u8>,
    },
    Complete {
        ok: bool,
        saved_name: String,
        error: Option<String>,
    },
    /// Viewer requests a directory listing (`None` = default home/user folder, `""` = drive roots).
    ListDirRequest {
        path: Option<String>,
    },
    /// Host response with resolved directory entries.
    ListDirResponse {
        ok: bool,
        resolved_path: String,
        parent_path: Option<String>,
        entries: Vec<RemoteDirEntry>,
        error: Option<String>,
    },
    /// Viewer requests to download (`pull`) a file from the Host (`Host` responds with `Offer`).
    PullRequest {
        remote_path: String,
    },
    /// Offers a lossless PNG clipboard image (`width x height`) over a low-priority BiStream,
    /// followed by `Chunk` frames totaling `png_size` bytes verified against `blake3_hash`,
    /// and answered with `Complete`. Sent only when `CAP_CLIPBOARD_MEDIA` is granted; appended
    /// last to preserve earlier bincode variant discriminants.
    ClipboardImageOffer {
        width: u32,
        height: u32,
        png_size: u64,
        blake3_hash: [u8; 32],
    },
    /// Offers a batch of copied files/directories (`CF_HDROP`) over a low-priority BiStream.
    /// Receiver replies with `Accept`, sender streams each non-directory entry's bytes as `Chunk`
    /// frames (verified per-entry against `blake3_hash`), and receiver replies with `Complete` and
    /// injects `CF_HDROP` into the OS clipboard. Sent only when `CAP_CLIPBOARD_MEDIA` and
    /// `CAP_FILE_TRANSFER` are granted; appended last for wire compatibility.
    ClipboardFilesOffer {
        entries: Vec<ClipboardFileEntry>,
        total_bytes: u64,
    },
    /// Offers one or more user-dragged files/directories (`<= MAX_FILE_TRANSFER_BYTES`, 8 GiB)
    /// together with the remote drop point `(norm_x, norm_y)` (or an explicit target directory
    /// when dropped onto the File Transfer Drawer) so the Host materializes and copies/pastes
    /// directly into the remote File Explorer or any file-accepting window. Sent only when
    /// `CAP_DRAG_DROP_FILES` is granted; appended last for wire compatibility.
    DropFilesOffer {
        entries: Vec<ClipboardFileEntry>,
        total_bytes: u64,
        remote_norm_pos: Option<(u16, u16)>,
        target_dir: Option<String>,
    },
    /// Viewer requests an interactive remote PTY terminal on a dedicated QUIC BiStream.
    /// Appended last for wire compatibility; requires `CAP_REMOTE_TERMINAL` + `CAP_INPUT_CONTROL`.
    TerminalOpen {
        /// Optional shell id (`None` = auto-select best native shell on target OS).
        shell: Option<String>,
        cols: u16,
        rows: u16,
    },
    /// Host reply to `TerminalOpen`. When `ok == true`, this BiStream transitions immediately into
    /// raw binary `TerminalStreamMsg` frames until closed or the remote shell exits.
    TerminalOpened {
        ok: bool,
        active_shell: String,
        /// Available shell choices `(id, display_label)` detected on the Host.
        available_shells: Vec<(String, String)>,
        os_name: String,
        /// Optional privilege badge (e.g. `"SYSTEM"` on Windows Lock Screen, `"root"` on Unix).
        elevated_tag: Option<String>,
        error: Option<String>,
    },
    /// Resumable download request presenting an existing `.aetherpart` byte offset and its BLAKE3
    /// prefix hash (`0..resume_offset`). Appended last for wire compatibility; requires `CAP_FILE_RESUME`.
    PullRequestResumable {
        remote_path: String,
        resume_offset: u64,
        prefix_blake3: [u8; 32],
    },
    /// Resumable offer / confirmation carrying the byte offset from which chunks will stream.
    OfferResumable {
        file_name: String,
        file_size: u64,
        blake3_hash: [u8; 32],
        accepted_offset: u64,
    },
    /// Resumable upload probe querying whether the receiver already has a verified `.aetherpart`.
    UploadResumeQuery {
        file_name: String,
        file_size: u64,
        blake3_hash: [u8; 32],
    },
    /// Receiver response to `UploadResumeQuery` with its existing `.aetherpart` offset + prefix hash.
    UploadResumeAck {
        accepted: bool,
        resume_offset: u64,
        prefix_blake3: [u8; 32],
        reason: Option<String>,
    },
    /// Viewer requests recursive download of an entire remote folder (answered with `DropFilesOffer`
    /// + per-file `Chunk` stream). Appended last for wire compatibility; requires `CAP_FILE_RESUME`.
    DirPullRequest {
        remote_path: String,
    },
    /// Viewer queries the Host's detected available native shells without spawning a PTY.
    /// Appended last for wire compatibility; requires `CAP_REMOTE_TERMINAL`.
    TerminalListShells,
    /// Host reply to `TerminalListShells` carrying `(shell_id, display_label)` choices and OS name.
    TerminalShellsResponse {
        ok: bool,
        available_shells: Vec<(String, String)>,
        os_name: String,
        error: Option<String>,
    },
    /// Pulls lossless PNG bytes for a lazily announced clipboard image (`offer_id`).
    /// Source replies with `ClipboardImageOffer` -> `Chunk`s -> puller replies `Complete`.
    /// Appended last for wire compatibility; requires `CAP_CLIPBOARD_LAZY`.
    ClipboardPullImage {
        offer_id: u64,
    },
    /// Pulls an entire lazily announced file batch (`offer_id`) for `CF_HDROP` / `file-url` staging
    /// or cross-device Host-to-Host relay. Source replies with `ClipboardFilesOffer` -> `Chunk`s -> `Complete`.
    /// Appended last for wire compatibility; requires `CAP_CLIPBOARD_LAZY`.
    ClipboardPullFiles {
        offer_id: u64,
    },
    /// Streams a byte range `[offset, offset + len)` of `entry_index` from a lazily announced file
    /// batch (`offer_id`) over a reusable BiStream (powers Windows OLE `CFSTR_FILECONTENTS` `IStream`
    /// zero-staging copy up to 8 GiB / 4096 items). Appended last for wire compatibility.
    ClipboardPullFileRange {
        offer_id: u64,
        entry_index: u32,
        offset: u64,
        len: u32,
    },
    /// Response chunk for `ClipboardPullFileRange` (`data.len() < requested` indicates EOF).
    ClipboardFileRangeData {
        ok: bool,
        data: Vec<u8>,
        error: Option<String>,
    },
}

/// Low-latency binary messages exchanged over a dedicated QUIC BiStream after
/// `FileTransferFrame::TerminalOpened { ok: true, .. }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalStreamMsg {
    /// Raw UTF-8 / ANSI VT100 byte stream (Viewer stdin -> Host PTY, or Host PTY stdout -> Viewer).
    Data(Vec<u8>),
    /// Dynamic terminal grid resize (`cols` x `rows`) propagated to ConPTY / `TIOCSWINSZ`.
    Resize { cols: u16, rows: u16 },
    /// Remote shell process terminated cleanly with exit status `code`.
    Exited { code: i32 },
}

impl TerminalStreamMsg {
    pub const MAX_FRAME_LEN: usize = 256 * 1024 + 1;
    const TAG_DATA: u8 = 0x01;
    const TAG_RESIZE: u8 = 0x02;
    const TAG_EXITED: u8 = 0x03;

    pub fn encode_framed(&self) -> Result<Bytes, ProtoError> {
        match self {
            Self::Data(bytes) => {
                let len = 1usize.saturating_add(bytes.len());
                if len > Self::MAX_FRAME_LEN {
                    return Err(ProtoError::FrameTooLarge(len));
                }
                let mut out = BytesMut::with_capacity(4 + len);
                out.put_u32(len as u32);
                out.put_u8(Self::TAG_DATA);
                out.extend_from_slice(bytes);
                Ok(out.freeze())
            }
            Self::Resize { cols, rows } => {
                let mut out = BytesMut::with_capacity(9);
                out.put_u32(5);
                out.put_u8(Self::TAG_RESIZE);
                out.put_u16(*cols);
                out.put_u16(*rows);
                Ok(out.freeze())
            }
            Self::Exited { code } => {
                let mut out = BytesMut::with_capacity(9);
                out.put_u32(5);
                out.put_u8(Self::TAG_EXITED);
                out.put_i32(*code);
                Ok(out.freeze())
            }
        }
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, ProtoError> {
        if payload.len() > Self::MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge(payload.len()));
        }
        if payload.is_empty() {
            return Err(ProtoError::Truncated {
                expected: 1,
                actual: 0,
            });
        }
        match payload[0] {
            Self::TAG_DATA => Ok(Self::Data(payload[1..].to_vec())),
            Self::TAG_RESIZE => {
                if payload.len() < 5 {
                    return Err(ProtoError::Truncated {
                        expected: 5,
                        actual: payload.len(),
                    });
                }
                let cols = u16::from_be_bytes([payload[1], payload[2]]);
                let rows = u16::from_be_bytes([payload[3], payload[4]]);
                Ok(Self::Resize { cols, rows })
            }
            Self::TAG_EXITED => {
                if payload.len() < 5 {
                    return Err(ProtoError::Truncated {
                        expected: 5,
                        actual: payload.len(),
                    });
                }
                let code = i32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                Ok(Self::Exited { code })
            }
            other => Err(ProtoError::UnexpectedPacketType(other)),
        }
    }
}

/// Maximum number of files & subdirectories allowed in a single drag-and-drop folder batch.
pub const MAX_DROP_FILE_BATCH_ITEMS: usize = 2048;

impl FileTransferFrame {
    pub const MAX_FRAME_LEN: usize = 1024 * 1024;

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

/// Sanitizes an untrusted remote filename to prevent directory traversal (`..`, `/`, `\`, drive letters)
/// and Windows reserved device names (`CON`, `NUL`, `COM1`, etc.).
pub fn sanitize_filename(raw: &str) -> Option<String> {
    let leaf = raw
        .rsplit(['/', '\\', ':'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(['.', ' ']);
    if leaf.is_empty() {
        return None;
    }
    let truncated: String = leaf
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control()
            {
                '_'
            } else {
                c
            }
        })
        .take(180)
        .collect();
    // Re-strip trailing/leading dots & spaces AFTER truncation so Windows never sees a trailing
    // dot/space (which Win32 silently strips, causing collision or reserved-name bypasses).
    let cleaned = truncated.trim_matches(['.', ' ']).to_string();
    if cleaned.is_empty() {
        return None;
    }
    let stem_upper = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let reserved = matches!(
        stem_upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
            | "COM0" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT0" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );
    if reserved {
        Some(format!("file_{cleaned}"))
    } else {
        Some(cleaned)
    }
}

/// Sanitizes a multi-segment relative path inside a clipboard file/folder batch
/// (e.g. `"Docs\\2026/report.pdf"` -> `Some("Docs/2026/report.pdf")`), rejecting empty paths,
/// traversal (`..`, `.`), drive letters (`:`), deep nesting (`> 16`), or Windows reserved names.
pub fn sanitize_relative_clipboard_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(['/', '\\']);
    if trimmed.is_empty() || trimmed.contains(':') {
        return None;
    }
    let mut clean_segments = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.trim_matches(['.', ' ']).is_empty()
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || seg.starts_with(' ')
        {
            return None;
        }
        let clean = sanitize_filename(seg)?;
        if clean != seg.trim_matches('.') {
            return None;
        }
        clean_segments.push(clean);
        if clean_segments.len() > 16 {
            return None;
        }
    }
    if clean_segments.is_empty() {
        None
    } else {
        Some(clean_segments.join("/"))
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
        // Cryptographically bind `short_code` to `node_id_hex` so an attacker can never
        // squat or hijack another device's 9-digit short code even before the victim registers.
        if self.short_code != derive_short_code_from_pubkey(&pk_arr, 0) {
            return false;
        }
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
        vk.verify_strict(&self.canonical_signing_bytes(), &sig)
            .is_ok()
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
    if let Some((ip, port)) = parse_direct_ip_target(trimmed) {
        return match port {
            Some(p) => format!("{ip}:{p}"),
            None => ip.to_string(),
        };
    }
    if let Some(rest) = trimmed.strip_prefix("aether://") {
        if let Ok(ticket) = decode_compact_ticket(trimmed) {
            return format_short_code_pretty(&ticket.short_code);
        }
        if let Some((_, query)) = rest.split_once('?') {
            for pair in query.split('&') {
                if let Some(("code", code_val)) = pair.split_once('=') {
                    return format_short_code_pretty(code_val);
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
/// Rejects IP addresses (`192.168.1.51`), ports, URLs, and federated `@` targets so 9-digit LAN
/// IPv4 addresses can never collide with 9-digit short codes.
pub fn normalize_short_code(raw: &str) -> Result<String, ProtoError> {
    if raw.contains('.') || raw.contains(':') || raw.contains('/') || raw.contains('@') {
        return Err(ProtoError::InvalidShortCode);
    }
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

        // Attacker keypair signing victim's derived short_code must fail verification
        // even with a mathematically valid Ed25519 signature.
        let attacker_sk = SigningKey::from_bytes(&[99u8; 32]);
        let forged_lease = SignedNodeLease::sign_new(
            &attacker_sk,
            lease.short_code.clone(),
            None,
            vec![],
            1_700_000_000,
        )
        .unwrap();
        assert!(!forged_lease.verify(1_700_000_000, 120));
    }

    fn key(seq: u32, prev: u32, pressed: bool) -> SequencedInputFrame {
        SequencedInputFrame {
            seq,
            prev_edge_seq: prev,
            event: InputEvent::KeyScanCode {
                scan_code: 0x1E,
                extended: false,
                pressed,
            },
        }
    }

    fn mv(seq: u32) -> SequencedInputFrame {
        SequencedInputFrame {
            seq,
            prev_edge_seq: 0,
            event: InputEvent::MouseMove {
                norm_x: 1,
                norm_y: 1,
            },
        }
    }

    #[test]
    fn test_urgent_datagram_roundtrip() {
        let frame = SequencedInputFrame {
            seq: 42,
            prev_edge_seq: 40,
            event: InputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: true,
                norm_x: 12000,
                norm_y: 34000,
            },
        };
        let bytes = frame.encode_urgent_datagram().unwrap();
        let decoded = SequencedInputFrame::decode_urgent_datagram(&bytes).unwrap();
        assert_eq!((decoded.seq, decoded.prev_edge_seq), (42, 40));
        assert!(decoded.event.is_urgent_edge());
    }

    #[test]
    fn test_orderer_runs_early_click_once_and_drops_stale_moves() {
        let mut o = InputOrderer::new();
        assert!(o.admit(&mv(1), false));
        // Press (seq 5) overtakes moves 2..4 on the datagram path.
        assert!(o.admit(&key(5, 0, true), true));
        // The stale moves must not run after the press, and the stream copy is a duplicate.
        assert!(!o.admit(&mv(3), false));
        assert!(!o.admit(&mv(4), false));
        assert!(!o.admit(&key(5, 0, true), false));
        // Newer moves and the release run normally.
        assert!(o.admit(&mv(6), false));
        assert!(o.admit(&key(7, 5, false), true));
        assert!(!o.admit(&key(7, 5, false), false));
    }

    #[test]
    fn test_orderer_keeps_edge_order_when_a_datagram_is_lost() {
        let now = Instant::now();
        let mut o = InputOrderer::new();
        // Datagram of edge 3 was lost; datagram of edge 4 arrives first and is buffered cleanly.
        assert!(o.push(key(4, 3, false), true, now).is_empty());
        // Once stream delivers edge 3, BOTH 3 and buffered 4 emit immediately in exact order!
        let emitted = o.push(key(3, 0, true), false, now);
        assert_eq!(emitted, vec![key(3, 0, true).event, key(4, 3, false).event]);
        // Stream copy of 4 and late duplicate datagram of 3 are both deduplicated.
        assert!(o.push(key(4, 3, false), false, now).is_empty());
        assert!(o.push(key(3, 0, true), true, now).is_empty());
        // Legacy unsequenced frames always run; datagram moves & wheels run once and deduplicate.
        assert!(o.admit(&key(0, 0, true), false));
        assert!(o.admit(&mv(9), true));
        assert!(!o.admit(&mv(9), false));
        let wheel = SequencedInputFrame {
            seq: 10,
            prev_edge_seq: 4,
            event: InputEvent::MouseWheel {
                delta_x: 0,
                delta_y: 120,
            },
        };
        assert!(o.admit(&wheel, true));
        assert!(!o.admit(&wheel, false));
    }

    #[test]
    fn test_orderer_self_heals_after_lost_edge_and_stream_reset() {
        let t0 = Instant::now();
        let mut o = InputOrderer::new();
        assert_eq!(o.push(key(1, 0, true), true, t0).len(), 1);
        // Suppose edge 2 (release) was lost on both UDP datagrams AND old UniStream died/reset.
        // User clicks later: edge 5 (press, prev=2) and edge 6 (release, prev=5) arrive on datagrams.
        assert!(o.push(key(5, 2, true), true, t0 + Duration::from_millis(10)).is_empty());
        assert!(o.push(key(6, 5, false), true, t0 + Duration::from_millis(25)).is_empty());

        // After EDGE_GAP_RECOVERY_TIMEOUT (60ms), flush_expired self-heals and emits 5 then 6 in order!
        let recovered = o.flush_expired(t0 + Duration::from_millis(10) + EDGE_GAP_RECOVERY_TIMEOUT);
        assert_eq!(
            recovered,
            vec![key(5, 2, true).event, key(6, 5, false).event]
        );

        // Subsequent edges (seq 7, prev=6) resume at 0ms latency immediately.
        assert_eq!(
            o.push(key(7, 6, true), true, t0 + Duration::from_millis(90)),
            vec![key(7, 6, true).event]
        );
    }
    #[test]
    fn test_sanitize_filename_blocks_traversal_and_reserved_names() {
        assert_eq!(
            sanitize_filename(r"..\..\Windows\System32\cmd.exe").as_deref(),
            Some("cmd.exe")
        );
        assert_eq!(sanitize_filename("CON.txt").as_deref(), Some("file_CON.txt"));
        assert_eq!(sanitize_filename("CON .txt").as_deref(), Some("file_CON .txt"));
        assert_eq!(sanitize_filename("..."), None);
        assert_eq!(sanitize_filename(".. ."), None);
        let long_trailing = format!("{} .ext", "a".repeat(179));
        let cleaned_long = sanitize_filename(&long_trailing).unwrap();
        assert!(!cleaned_long.ends_with(' ') && !cleaned_long.ends_with('.'));
    }

    #[test]
    fn test_audio_datagram_roundtrip() {
        let pkt = AudioDatagram {
            flags: AUDIO_FLAG_STEREO,
            codec: AUDIO_CODEC_OPUS,
            seq: 12_345,
            timestamp_samples: 12_345 * 960,
            payload: Bytes::from_static(b"opus-frame-bytes"),
        };
        let encoded = pkt.encode();
        assert_eq!(encoded.len(), AUDIO_HEADER_LEN + b"opus-frame-bytes".len());
        let decoded = AudioDatagram::decode(&encoded).unwrap();
        assert_eq!(decoded, pkt);

        let silent = AudioDatagram {
            flags: AUDIO_FLAG_STEREO | AUDIO_FLAG_SILENCE,
            codec: AUDIO_CODEC_OPUS,
            seq: 12_346,
            timestamp_samples: 12_346 * 960,
            payload: Bytes::new(),
        };
        let dec_silent = AudioDatagram::decode(&silent.encode()).unwrap();
        assert_eq!(dec_silent, silent);

        assert!(matches!(
            AudioDatagram::decode(&[PACKET_TYPE_AUDIO, 0, 1]),
            Err(ProtoError::Truncated {
                expected: AUDIO_HEADER_LEN,
                actual: 3
            })
        ));
    }

    #[test]
    fn test_cursor_pos_datagram_roundtrip_14_bytes() {
        let pkt = CursorPosDatagram {
            seq: 42_424,
            x: 32_768,
            y: 16_384,
            visible: true,
        };
        let encoded = pkt.to_bytes();
        assert_eq!(encoded.len(), CURSOR_POS_DATAGRAM_LEN);
        assert_eq!(CURSOR_POS_DATAGRAM_LEN, 14);
        assert_eq!(CursorPosDatagram::from_bytes(&encoded).unwrap(), pkt);

        let hidden = CursorPosDatagram {
            seq: 42_425,
            x: 0,
            y: 65_535,
            visible: false,
        };
        assert_eq!(
            CursorPosDatagram::from_bytes(&hidden.to_bytes()).unwrap(),
            hidden
        );
    }

    #[test]
    fn test_receiver_feedback_datagram_roundtrip() {
        let fb = ReceiverFeedbackDatagram {
            highest_frame_seq: 123_456,
            loss_rate_permille: 27,
            queuing_delay_us: 18_450,
            request_keyframe: true,
        };
        let encoded = fb.to_bytes();
        assert_eq!(encoded.len(), RECEIVER_FEEDBACK_DATAGRAM_LEN);
        assert_eq!(RECEIVER_FEEDBACK_DATAGRAM_LEN, 12);
        assert_eq!(ReceiverFeedbackDatagram::from_bytes(&encoded).unwrap(), fb);

        let normal = ReceiverFeedbackDatagram {
            highest_frame_seq: 99,
            loss_rate_permille: 0,
            queuing_delay_us: 1_200,
            request_keyframe: false,
        };
        assert_eq!(
            ReceiverFeedbackDatagram::from_bytes(&normal.to_bytes()).unwrap(),
            normal
        );
    }

    #[test]
    fn test_request_cursor_shape_appended_wire_roundtrip() {
        let raw = ControlMessage::RequestCursorShape.encode_framed().unwrap();
        let decoded = ControlMessage::decode_payload(&raw[4..]).unwrap();
        assert!(matches!(decoded, ControlMessage::RequestCursorShape));
    }

    #[test]
    fn test_request_video_pipeline_restart_appended_wire_roundtrip() {
        let raw = ControlMessage::RequestVideoPipelineRestart
            .encode_framed()
            .unwrap();
        let decoded = ControlMessage::decode_payload(&raw[4..]).unwrap();
        assert!(matches!(
            decoded,
            ControlMessage::RequestVideoPipelineRestart
        ));
    }

    #[test]
    fn test_p2p_udp_candidates_appended_wire_roundtrip() {
        assert_eq!(CAP_P2P_UDP_PUNCH, 1 << 14);
        let msg = ControlMessage::P2pUdpCandidates {
            round: 2,
            nat_kind: 1,
            port_delta: 2,
            candidates: vec![
                "192.168.1.20:54321".into(),
                "[2409:8a50::1]:54322".into(),
                "36.157.231.112:3081".into(),
            ],
            is_ack_sync: true,
        };
        let raw = msg.encode_framed().expect("encode P2pUdpCandidates");
        let decoded = ControlMessage::decode_payload(&raw[4..]).expect("decode P2pUdpCandidates");
        match decoded {
            ControlMessage::P2pUdpCandidates {
                round,
                nat_kind,
                port_delta,
                candidates,
                is_ack_sync,
            } => {
                assert_eq!(round, 2);
                assert_eq!(nat_kind, 1);
                assert_eq!(port_delta, 2);
                assert_eq!(candidates.len(), 3);
                assert!(is_ack_sync);
            }
            other => panic!("unexpected control message: {other:?}"),
        }
    }

    #[test]
    fn test_cursor_shape_select_compact_wire_roundtrip() {
        let msg = ControlMessage::CursorShapeSelect {
            shape_hash: [0xAB; 32],
        };
        let framed = msg.encode_framed().unwrap();
        assert!(framed.len() < 64, "framed length was {}", framed.len());
        let decoded = ControlMessage::decode_payload(&framed[4..]).unwrap();
        match decoded {
            ControlMessage::CursorShapeSelect { shape_hash } => {
                assert_eq!(shape_hash, [0xAB; 32]);
            }
            other => panic!("unexpected control message: {other:?}"),
        }
    }

    #[test]
    fn test_set_degrade_policy_roundtrip_preserves_wire_tag() {
        let msg = ControlMessage::SetDegradePolicy { fluid_motion: true };
        let framed = msg.encode_framed().expect("encode SetDegradePolicy");
        let decoded = ControlMessage::decode_payload(&framed[4..]).expect("decode SetDegradePolicy");
        assert!(matches!(
            decoded,
            ControlMessage::SetDegradePolicy { fluid_motion: true }
        ));
    }

    #[test]
    fn test_set_virtual_display_mode_roundtrip() {
        let msg = ControlMessage::SetVirtualDisplayMode {
            width: 2560,
            height: 1600,
            refresh_hz: 90,
        };
        let framed = msg.encode_framed().unwrap();
        let decoded = ControlMessage::decode_payload(&framed[4..]).unwrap();
        match decoded {
            ControlMessage::SetVirtualDisplayMode {
                width,
                height,
                refresh_hz,
            } => {
                assert_eq!((width, height, refresh_hz), (2560, 1600, 90));
            }
            other => panic!("unexpected control message: {other:?}"),
        }
    }

    #[test]
    fn test_normalize_cursor_coord_bounds() {
        assert_eq!(normalize_cursor_coord(0, 1920), 0);
        assert_eq!(normalize_cursor_coord(-12, 1920), 0);
        assert_eq!(normalize_cursor_coord(1919, 1920), 65_535);
        assert_eq!(normalize_cursor_coord(2500, 1920), 65_535);
        assert_eq!(normalize_cursor_coord(10, 1), 0);
        let mid = normalize_cursor_coord(960, 1921);
        assert!((32_767..=32_768).contains(&mid), "mid={mid}");
    }

    #[test]
    fn test_coalesce_absolute_moves_keep_latest_and_relative_deltas_sum() {
        let abs = |x, y| InputEvent::MouseMove { norm_x: x, norm_y: y };
        let rel = |dx, dy| InputEvent::MouseMoveRelative { dx, dy };

        // Absolute: latest position wins.
        assert_eq!(
            coalesce_mouse_motion(vec![abs(1, 1), abs(2, 2), abs(3, 3)]),
            vec![abs(3, 3)]
        );
        // Relative: deltas are summed, none dropped (the old code kept only the last delta).
        assert_eq!(
            coalesce_mouse_motion(vec![rel(3, -1), rel(4, 2), rel(-2, 5)]),
            vec![rel(5, 6)]
        );
        // Overflow of i16 is kept as a separate event instead of being clamped.
        assert_eq!(
            coalesce_mouse_motion(vec![rel(i16::MAX, 0), rel(1, 0)]),
            vec![rel(i16::MAX, 0), rel(1, 0)]
        );
    }

    #[test]
    fn test_coalesce_never_merges_across_clicks_or_keys() {
        let rel = |dx, dy| InputEvent::MouseMoveRelative { dx, dy };
        let click = InputEvent::MouseButton {
            button: MouseButtonKind::Left,
            pressed: true,
            norm_x: 10,
            norm_y: 10,
        };
        let key = InputEvent::KeyScanCode {
            scan_code: 0x1E,
            extended: false,
            pressed: true,
        };
        let merged = coalesce_mouse_motion(vec![
            rel(1, 1),
            rel(1, 1),
            click.clone(),
            rel(2, 2),
            key.clone(),
            rel(3, 3),
            rel(3, 3),
        ]);
        assert_eq!(merged, vec![rel(2, 2), click, rel(2, 2), key, rel(6, 6)]);
        // Absolute and relative motion are different kinds and must not merge with each other.
        let mixed = coalesce_mouse_motion(vec![
            InputEvent::MouseMove { norm_x: 5, norm_y: 5 },
            rel(1, 1),
        ]);
        assert_eq!(mixed.len(), 2);
        assert!(coalesce_mouse_motion(Vec::new()).is_empty());
    }

    #[test]
    fn test_coalesce_adjacent_mouse_wheels_sum_without_crossing_moves() {
        let wheel = |dx, dy| InputEvent::MouseWheel {
            delta_x: dx,
            delta_y: dy,
        };
        let mv = |x, y| InputEvent::MouseMove {
            norm_x: x,
            norm_y: y,
        };
        assert_eq!(
            coalesce_mouse_motion(vec![
                wheel(0, -30),
                wheel(0, -45),
                mv(100, 200),
                wheel(10, 60),
                wheel(-4, 60),
            ]),
            vec![wheel(0, -75), mv(100, 200), wheel(6, 120)]
        );
        // i16 overflow stays separate instead of wrapping/clamping.
        assert_eq!(
            coalesce_mouse_motion(vec![wheel(0, i16::MAX), wheel(0, 1)]),
            vec![wheel(0, i16::MAX), wheel(0, 1)]
        );
    }

    #[test]
    fn test_vdd_second_screen_and_topology_control_roundtrip() {
        let toggle = ControlMessage::SetVirtualDisplayEnabled {
            enabled: true,
            width: 3840,
            height: 2160,
            refresh_hz: 60,
        };
        let framed = toggle.encode_framed().unwrap();
        match ControlMessage::decode_payload(&framed[4..]).unwrap() {
            ControlMessage::SetVirtualDisplayEnabled {
                enabled,
                width,
                height,
                refresh_hz,
            } => {
                assert_eq!((enabled, width, height, refresh_hz), (true, 3840, 2160, 60));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let topo = ControlMessage::DisplayTopologyChanged {
            monitor_count: 2,
            active_monitor: 1,
            active_width: 3840,
            active_height: 2160,
            vdd_enabled: true,
            active_is_owned_vdd: true,
        };
        let framed_topo = topo.encode_framed().unwrap();
        match ControlMessage::decode_payload(&framed_topo[4..]).unwrap() {
            ControlMessage::DisplayTopologyChanged {
                monitor_count,
                active_monitor,
                active_width,
                active_height,
                vdd_enabled,
                active_is_owned_vdd,
            } => {
                assert_eq!(
                    (
                        monitor_count,
                        active_monitor,
                        active_width,
                        active_height,
                        vdd_enabled,
                        active_is_owned_vdd,
                    ),
                    (2, 1, 3840, 2160, true, true)
                );
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let req_tier = ControlMessage::RequestCodecTier {
            tier: 2,
            reason: "AMD H.264 DXVA zero-surface fallback".into(),
        };
        let framed_req = req_tier.encode_framed().unwrap();
        match ControlMessage::decode_payload(&framed_req[4..]).unwrap() {
            ControlMessage::RequestCodecTier { tier, reason } => {
                assert_eq!(tier, 2);
                assert!(reason.contains("DXVA"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let rep_tier = ControlMessage::ReportActiveCodecTier {
            tier: 1,
            reason: "Host HEVC HW encoder unavailable".into(),
        };
        let framed_rep = rep_tier.encode_framed().unwrap();
        match ControlMessage::decode_payload(&framed_rep[4..]).unwrap() {
            ControlMessage::ReportActiveCodecTier { tier, reason } => {
                assert_eq!(tier, 1);
                assert!(reason.contains("HEVC"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn test_clipboard_lazy_protocol_roundtrip() {
        let pol = ControlMessage::SetClipboardPolicy { enabled: false };
        let pol_framed = pol.encode_framed().unwrap();
        match ControlMessage::decode_payload(&pol_framed[4..]).unwrap() {
            ControlMessage::SetClipboardPolicy { enabled } => assert!(!enabled),
            other => panic!("unexpected variant: {other:?}"),
        }

        let ann = ControlMessage::ClipboardOfferAnnounce {
            offer_id: 42,
            meta: ClipboardOfferMeta::Files {
                entries: vec![
                    LazyClipboardFileMeta {
                        rel_path: "Folder".into(),
                        is_dir: true,
                        file_size: 0,
                        modified_unix: 1_700_000_000,
                    },
                    LazyClipboardFileMeta {
                        rel_path: "Folder/demo.bin".into(),
                        is_dir: false,
                        file_size: 123_456_789,
                        modified_unix: 1_700_000_123,
                    },
                ],
                total_bytes: 123_456_789,
                top_level_count: 1,
            },
        };
        let ann_framed = ann.encode_framed().unwrap();
        match ControlMessage::decode_payload(&ann_framed[4..]).unwrap() {
            ControlMessage::ClipboardOfferAnnounce { offer_id, meta } => {
                assert_eq!(offer_id, 42);
                assert!(matches!(
                    meta,
                    ClipboardOfferMeta::Files {
                        total_bytes: 123_456_789,
                        top_level_count: 1,
                        ..
                    }
                ));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        for frame in [
            FileTransferFrame::ClipboardPullImage { offer_id: 7 },
            FileTransferFrame::ClipboardPullFiles { offer_id: 9 },
            FileTransferFrame::ClipboardPullFileRange {
                offer_id: 9,
                entry_index: 1,
                offset: 65536,
                len: 262144,
            },
            FileTransferFrame::ClipboardFileRangeData {
                ok: true,
                data: vec![1, 2, 3, 4],
                error: None,
            },
        ] {
            let encoded = frame.encode_framed().unwrap();
            let decoded = FileTransferFrame::decode_payload(&encoded[4..]).unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{frame:?}"));
        }
    }

    #[test]
    fn test_clipboard_media_frames_and_relative_path_sanitization() {
        assert_eq!(
            sanitize_relative_clipboard_path("ProjectA\\src/main.rs").as_deref(),
            Some("ProjectA/src/main.rs")
        );
        assert_eq!(
            sanitize_relative_clipboard_path("项目文档/测试 (1).pdf").as_deref(),
            Some("项目文档/测试 (1).pdf")
        );
        assert!(sanitize_relative_clipboard_path("../secret.txt").is_none());
        assert!(sanitize_relative_clipboard_path("Docs/../../etc/passwd").is_none());
        assert!(sanitize_relative_clipboard_path("C:\\Windows\\System32\\cmd.exe").is_none());
        assert!(sanitize_relative_clipboard_path("Docs/CON.txt").is_none());
        assert!(sanitize_relative_clipboard_path("").is_none());

        let img_offer = FileTransferFrame::ClipboardImageOffer {
            width: 1920,
            height: 1080,
            png_size: 245_120,
            blake3_hash: [0x42; 32],
        };
        let framed_img = img_offer.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&framed_img[4..]).unwrap() {
            FileTransferFrame::ClipboardImageOffer {
                width,
                height,
                png_size,
                blake3_hash,
            } => {
                assert_eq!((width, height), (1920, 1080));
                assert_eq!(png_size, 245_120);
                assert_eq!(blake3_hash, [0x42; 32]);
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let files_offer = FileTransferFrame::ClipboardFilesOffer {
            entries: vec![ClipboardFileEntry {
                rel_path: "Notes/todo.md".into(),
                is_dir: false,
                file_size: 128,
                blake3_hash: [0xAB; 32],
            }],
            total_bytes: 128,
        };
        let framed_files = files_offer.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&framed_files[4..]).unwrap() {
            FileTransferFrame::ClipboardFilesOffer {
                entries,
                total_bytes,
            } => {
                assert_eq!(total_bytes, 128);
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].rel_path, "Notes/todo.md");
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn test_video_nack_datagram_roundtrip_and_cap() {
        let orig = VideoNackDatagram {
            frame_seq: 42_007,
            missing_shards: (0..80u16).collect(),
        };
        let raw = orig.encode();
        assert_eq!(raw.len(), 6 + MAX_VIDEO_NACK_SHARDS * 2);
        let decoded = VideoNackDatagram::decode(&raw).unwrap();
        assert_eq!(decoded.frame_seq, 42_007);
        assert_eq!(decoded.missing_shards.len(), MAX_VIDEO_NACK_SHARDS);
        assert_eq!(decoded.missing_shards[0], 0);
        assert_eq!(decoded.missing_shards[MAX_VIDEO_NACK_SHARDS - 1], (MAX_VIDEO_NACK_SHARDS - 1) as u16);
    }

    #[test]
    fn test_set_video_paused_roundtrip_and_cap_bit() {
        assert_eq!(CAP_VIDEO_PAUSE & CAP_FILE_RESUME, 0);
        assert_eq!(CAP_VIDEO_PAUSE & CAP_AV1_CODEC, 0);
        for paused in [true, false] {
            let msg = ControlMessage::SetVideoPaused { paused };
            let framed = msg.encode_framed().unwrap();
            match ControlMessage::decode_payload(&framed[4..]).unwrap() {
                ControlMessage::SetVideoPaused { paused: got } => assert_eq!(got, paused),
                other => panic!("unexpected ControlMessage: {other:?}"),
            }
        }
    }

    #[test]
    fn test_system_cursor_kind_hash_tag_roundtrip() {
        let base = [0x5Au8; 32];
        assert_eq!(decode_system_cursor_kind(&tag_cursor_shape_hash(base, None)), None);

        // Ensure a raw digest that accidentally starts with magic bytes is disambiguated when None.
        let mut fake_magic = [0x11u8; 32];
        fake_magic[0..8].copy_from_slice(&SYSTEM_CURSOR_HASH_MAGIC);
        fake_magic[8] = SystemCursorKind::Default as u8;
        assert_eq!(
            decode_system_cursor_kind(&tag_cursor_shape_hash(fake_magic, None)),
            None
        );

        let all = [
            SystemCursorKind::Default,
            SystemCursorKind::Text,
            SystemCursorKind::Pointer,
            SystemCursorKind::Wait,
            SystemCursorKind::Progress,
            SystemCursorKind::Crosshair,
            SystemCursorKind::NsResize,
            SystemCursorKind::EwResize,
            SystemCursorKind::NwseResize,
            SystemCursorKind::NeswResize,
            SystemCursorKind::Move,
            SystemCursorKind::NotAllowed,
            SystemCursorKind::Help,
            SystemCursorKind::UpArrow,
        ];
        for kind in all {
            let tagged = tag_cursor_shape_hash(base, Some(kind));
            assert_eq!(decode_system_cursor_kind(&tagged), Some(kind));
            assert_eq!(&tagged[9..32], &base[9..32]);
        }
    }

    #[test]
    fn set_audio_muted_roundtrips_and_cap_bit_is_distinct() {
        assert_eq!(CAP_AUDIO_CONTROL, 1 << 15);
        assert_eq!(CAP_AUDIO_CONTROL & CAP_P2P_UDP_PUNCH, 0);
        let framed = ControlMessage::SetAudioMuted { muted: true }
            .encode_framed()
            .unwrap();
        match ControlMessage::decode_payload(&framed[4..]).unwrap() {
            ControlMessage::SetAudioMuted { muted } => assert!(muted),
            other => panic!("unexpected control message: {other:?}"),
        }
    }

    #[test]
    fn drop_files_offer_roundtrips_and_cap_bit_is_distinct() {
        assert_eq!(CAP_DRAG_DROP_FILES, 1 << 16);
        assert_eq!(CAP_DRAG_DROP_FILES & CAP_AUDIO_CONTROL, 0);
        let offer = FileTransferFrame::DropFilesOffer {
            entries: vec![ClipboardFileEntry {
                rel_path: "Report/summary.pdf".into(),
                is_dir: false,
                file_size: 4096,
                blake3_hash: [0x5C; 32],
            }],
            total_bytes: 4096,
            remote_norm_pos: Some((32768, 16384)),
            target_dir: None,
        };
        let framed = offer.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&framed[4..]).unwrap() {
            FileTransferFrame::DropFilesOffer {
                entries,
                total_bytes,
                remote_norm_pos,
                target_dir,
            } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].rel_path, "Report/summary.pdf");
                assert_eq!(total_bytes, 4096);
                assert_eq!(remote_norm_pos, Some((32768, 16384)));
                assert_eq!(target_dir, None);
            }
            other => panic!("unexpected file transfer frame: {other:?}"),
        }
    }

    #[test]
    fn remote_terminal_frames_and_cap_bit_roundtrip() {
        assert_eq!(CAP_REMOTE_TERMINAL, 1 << 18);
        assert_eq!(CAP_REMOTE_TERMINAL & CAP_MANUAL_APPROVAL_NOTICE, 0);

        let open = FileTransferFrame::TerminalOpen {
            shell: Some("pwsh".into()),
            cols: 120,
            rows: 34,
        };
        let framed_open = open.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&framed_open[4..]).unwrap() {
            FileTransferFrame::TerminalOpen { shell, cols, rows } => {
                assert_eq!(shell.as_deref(), Some("pwsh"));
                assert_eq!((cols, rows), (120, 34));
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let opened = FileTransferFrame::TerminalOpened {
            ok: true,
            active_shell: "PowerShell 7".into(),
            available_shells: vec![
                ("pwsh".into(), "PowerShell 7".into()),
                ("cmd".into(), "CMD".into()),
            ],
            os_name: "Windows".into(),
            elevated_tag: None,
            error: None,
        };
        let framed_opened = opened.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&framed_opened[4..]).unwrap() {
            FileTransferFrame::TerminalOpened {
                ok,
                active_shell,
                available_shells,
                os_name,
                elevated_tag,
                error,
            } => {
                assert!(ok);
                assert_eq!(active_shell, "PowerShell 7");
                assert_eq!(available_shells.len(), 2);
                assert_eq!(os_name, "Windows");
                assert!(elevated_tag.is_none());
                assert!(error.is_none());
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        for msg in [
            TerminalStreamMsg::Data(b"\x1b[32mhello\x1b[0m\r\n".to_vec()),
            TerminalStreamMsg::Resize { cols: 132, rows: 40 },
            TerminalStreamMsg::Exited { code: 0 },
        ] {
            let wire = msg.encode_framed().unwrap();
            let decoded = TerminalStreamMsg::decode_payload(&wire[4..]).unwrap();
            assert_eq!(decoded, msg);
        }

        let list_req = FileTransferFrame::TerminalListShells;
        let framed_req = list_req.encode_framed().unwrap();
        assert!(matches!(
            FileTransferFrame::decode_payload(&framed_req[4..]).unwrap(),
            FileTransferFrame::TerminalListShells
        ));

        let list_resp = FileTransferFrame::TerminalShellsResponse {
            ok: true,
            available_shells: vec![
                ("pwsh".into(), "PowerShell 7".into()),
                ("cmd".into(), "CMD".into()),
                ("wsl".into(), "WSL".into()),
            ],
            os_name: "Windows".into(),
            error: None,
        };
        let framed_resp = list_resp.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&framed_resp[4..]).unwrap() {
            FileTransferFrame::TerminalShellsResponse {
                ok,
                available_shells,
                os_name,
                error,
            } => {
                assert!(ok);
                assert_eq!(available_shells.len(), 3);
                assert_eq!(os_name, "Windows");
                assert!(error.is_none());
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn privacy_screen_and_view_only_control_messages_roundtrip() {
        assert_eq!(CAP_PRIVACY_SCREEN, 1 << 5);
        assert_eq!(CAP_VIEW_ONLY_CONTROL, 1 << 19);
        assert_eq!(CAP_PRIVACY_SCREEN & CAP_VIEW_ONLY_CONTROL, 0);

        let req = ControlMessage::SetPrivacyScreen {
            enabled: true,
            block_local_input: true,
        };
        let wire = req.encode_framed().unwrap();
        match ControlMessage::decode_payload(&wire[4..]).unwrap() {
            ControlMessage::SetPrivacyScreen {
                enabled,
                block_local_input,
            } => {
                assert!(enabled);
                assert!(block_local_input);
            }
            other => panic!("unexpected control message: {other:?}"),
        }

        let rep = ControlMessage::ReportPrivacyState {
            privacy_screen: true,
            local_input_blocked: false,
            supported: true,
            reason: String::new(),
        };
        let wire_rep = rep.encode_framed().unwrap();
        match ControlMessage::decode_payload(&wire_rep[4..]).unwrap() {
            ControlMessage::ReportPrivacyState {
                privacy_screen,
                local_input_blocked,
                supported,
                reason,
            } => {
                assert!(privacy_screen);
                assert!(!local_input_blocked);
                assert!(supported);
                assert!(reason.is_empty());
            }
            other => panic!("unexpected control message: {other:?}"),
        }

        let vo = ControlMessage::SetViewOnlyMode { enabled: true };
        let wire_vo = vo.encode_framed().unwrap();
        match ControlMessage::decode_payload(&wire_vo[4..]).unwrap() {
            ControlMessage::SetViewOnlyMode { enabled } => assert!(enabled),
            other => panic!("unexpected control message: {other:?}"),
        }

        let ir = ControlMessage::RequestIntraRefresh { wave_frames: 15 };
        let wire_ir = ir.encode_framed().unwrap();
        match ControlMessage::decode_payload(&wire_ir[4..]).unwrap() {
            ControlMessage::RequestIntraRefresh { wave_frames } => assert_eq!(wave_frames, 15),
            other => panic!("unexpected control message: {other:?}"),
        }

        let av1 = ControlMessage::ConfigureAv1 { enabled: true };
        let wire_av1 = av1.encode_framed().unwrap();
        match ControlMessage::decode_payload(&wire_av1[4..]).unwrap() {
            ControlMessage::ConfigureAv1 { enabled } => assert!(enabled),
            other => panic!("unexpected control message: {other:?}"),
        }
        assert_eq!(FLAG_CODEC_AV1, 0b0001_0000);

        // Resumable file & recursive directory transfer frame roundtrip
        let pr = FileTransferFrame::PullRequestResumable {
            remote_path: "D:\\archive.iso".into(),
            resume_offset: 1_048_576,
            prefix_blake3: [0xAB; 32],
        };
        let wire_pr = pr.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&wire_pr[4..]).unwrap() {
            FileTransferFrame::PullRequestResumable {
                remote_path,
                resume_offset,
                prefix_blake3,
            } => {
                assert_eq!(remote_path, "D:\\archive.iso");
                assert_eq!(resume_offset, 1_048_576);
                assert_eq!(prefix_blake3, [0xAB; 32]);
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let dp = FileTransferFrame::DirPullRequest {
            remote_path: "/home/user/docs".into(),
        };
        let wire_dp = dp.encode_framed().unwrap();
        match FileTransferFrame::decode_payload(&wire_dp[4..]).unwrap() {
            FileTransferFrame::DirPullRequest { remote_path } => {
                assert_eq!(remote_path, "/home/user/docs");
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn semver_comparison_handles_v_prefix_and_multi_digit_patch() {
        assert_eq!(parse_semver_tag("0.2.109"), Some((0, 2, 109)));
        assert_eq!(parse_semver_tag("v0.2.110"), Some((0, 2, 110)));
        assert_eq!(parse_semver_tag(" V1.3.4-rc1 "), Some((1, 3, 4)));
        assert_eq!(parse_semver_tag("m1-latest"), None);
        assert!(is_newer_semver("0.2.108", "v0.2.109"));
        assert!(is_newer_semver("v0.2.99", "v0.2.109"));
        assert!(!is_newer_semver("0.2.109", "v0.2.109"));
        assert!(!is_newer_semver("0.2.109", "v0.2.108"));
        assert!(!is_newer_semver("0.2.109", "m1-latest"));
    }

    #[test]
    fn validate_pe64_rejects_html_truncated_and_accepts_pe32_plus() {
        assert!(validate_pe64_executable(b"<html>404 Not Found</html>", 16, None).is_err());

        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        assert!(validate_pe64_executable(&pe, 256, Some(512)).is_ok());
        assert!(validate_pe64_executable(&pe, 256, Some(1024)).is_err());
        assert!(validate_pe64_executable(&pe, 1024, None).is_err());

        // Reject 32-bit PE32 optional header magic
        pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x010Bu16.to_le_bytes());
        assert!(validate_pe64_executable(&pe, 256, None).is_err());
    }

    #[test]
    fn test_validate_aetherdesk_pe64_update_enforces_identity_version_and_not_dll() {
        let mut pe = vec![0u8; 1024];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        #[cfg(target_arch = "aarch64")]
        let arch_machine = 0xAA64u16;
        #[cfg(not(target_arch = "aarch64"))]
        let arch_machine = 0x8664u16;
        pe[0x84..0x86].copy_from_slice(&arch_machine.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        pe[0x80 + 22..0x80 + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        let opt = 0x80 + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // WINDOWS_GUI
        let sec = opt + 240;
        pe[sec..sec + 6].copy_from_slice(b".rdata");
        pe[sec + 16..sec + 20].copy_from_slice(&128u32.to_le_bytes()); // SizeOfRawData
        pe[sec + 20..sec + 24].copy_from_slice(&512u32.to_le_bytes()); // PointerToRawData
        pe[512..522].copy_from_slice(b"AetherDesk");
        pe[540..548].copy_from_slice(b"v0.2.111");

        assert!(validate_aetherdesk_pe64_update(&pe, 256, 1024, "v0.2.111").is_ok());
        // Replay/downgrade of older binary must fail version watermark check.
        assert!(validate_aetherdesk_pe64_update(&pe, 256, 1024, "v0.2.112").is_err());

        // DLL characteristic must be rejected.
        let mut dll = pe.clone();
        dll[0x80 + 22..0x80 + 24].copy_from_slice(&0x2022u16.to_le_bytes());
        assert!(validate_aetherdesk_pe64_update(&dll, 256, 1024, "v0.2.111").is_err());

        // Unrelated executable missing "AetherDesk" identity must be rejected.
        let mut unrelated = pe.clone();
        unrelated[512..522].copy_from_slice(b"MalwareExe");
        assert!(validate_aetherdesk_pe64_update(&unrelated, 256, 1024, "v0.2.111").is_err());
    }

    #[test]
    fn test_validate_aetherdesk_macho64_and_elf64_updates() {
        // Mach-O 64-bit executable test
        let mut macho = vec![0u8; 512];
        macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        #[cfg(target_arch = "aarch64")]
        let macho_cpu = 0x0100_000Cu32;
        #[cfg(not(target_arch = "aarch64"))]
        let macho_cpu = 0x0100_0007u32;
        macho[4..8].copy_from_slice(&macho_cpu.to_le_bytes());
        macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        macho[16..20].copy_from_slice(&4u32.to_le_bytes()); // ncmds
        macho[20..24].copy_from_slice(&128u32.to_le_bytes()); // sizeofcmds
        macho[256..266].copy_from_slice(b"AetherDesk");
        macho[280..288].copy_from_slice(b"v0.2.115");

        assert!(validate_aetherdesk_macho64_update(&macho, 256, 512, "v0.2.115").is_ok());
        assert!(validate_aetherdesk_macho64_update(&macho, 256, 512, "v0.2.116").is_err());
        let mut dylib = macho.clone();
        dylib[12..16].copy_from_slice(&6u32.to_le_bytes()); // MH_DYLIB
        assert!(validate_aetherdesk_macho64_update(&dylib, 256, 512, "v0.2.115").is_err());

        // ELF64 PIE executable test
        let mut elf = vec![0u8; 512];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        #[cfg(target_arch = "aarch64")]
        let elf_mach = 183u16;
        #[cfg(not(target_arch = "aarch64"))]
        let elf_mach = 62u16;
        elf[18..20].copy_from_slice(&elf_mach.to_le_bytes());
        elf[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
        elf[256..266].copy_from_slice(b"AetherDesk");
        elf[280..288].copy_from_slice(b"v0.2.115");

        assert!(validate_aetherdesk_elf64_update(&elf, 256, 512, "v0.2.115").is_ok());
        assert!(validate_aetherdesk_elf64_update(&elf, 256, 512, "v0.2.116").is_err());
        let mut bad_elf = elf.clone();
        bad_elf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        assert!(validate_aetherdesk_elf64_update(&bad_elf, 256, 512, "v0.2.115").is_err());
    }
}

/// Special `ControlMessage::Disconnect.reason` sent strictly when the Host is restarting into a
/// verified self-update binary so the Viewer keeps its window open and auto-reconnects seamlessly.
pub const DISCONNECT_REASON_HOST_UPDATING: &str = "aether_host_self_updating_reconnect";

/// Sent when the Host's control stream or transport drops unexpectedly (not initiated by user)
/// so the Viewer keeps its remote window open and auto-reconnects immediately.
pub const DISCONNECT_REASON_TRANSPORT_INTERRUPTED: &str = "aether_transport_interrupted_reconnect";

/// Parses a semantic version tag such as `"0.2.109"`, `"v0.2.109"`, or `"v1.0.2-beta"` into `(major, minor, patch)`.
pub fn parse_semver_tag(tag: &str) -> Option<(u32, u32, u32)> {
    let trimmed = tag.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = stripped.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Returns `true` strictly when both versions parse cleanly as `major.minor.patch` and `candidate > current`.
pub fn is_newer_semver(current: &str, candidate: &str) -> bool {
    match (parse_semver_tag(current), parse_semver_tag(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Validates that a downloaded self-update buffer is a complete, non-truncated 64-bit Windows PE32+ executable
/// (`MZ` DOS header + valid `e_lfanew` + `PE\0\0` signature + AMD64/ARM64 machine + PE32+ `0x020B` magic).
pub fn validate_pe64_executable(
    bytes: &[u8],
    min_size: usize,
    expected_size: Option<u64>,
) -> Result<(), String> {
    if bytes.len() < min_size.max(0x44) {
        return Err(format!(
            "downloaded file too small ({} bytes < minimum {} bytes)",
            bytes.len(),
            min_size
        ));
    }
    if let Some(exp) = expected_size.filter(|&n| n > 0) {
        if bytes.len() as u64 != exp {
            return Err(format!(
                "downloaded file size mismatch (got {} bytes, expected {} bytes)",
                bytes.len(),
                exp
            ));
        }
    }
    if &bytes[0..2] != b"MZ" {
        return Err("invalid executable: missing MZ DOS header".to_string());
    }
    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if e_lfanew < 0x40 || e_lfanew.saturating_add(26) > bytes.len() {
        return Err(format!(
            "invalid executable: e_lfanew offset 0x{e_lfanew:x} out of range"
        ));
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("invalid executable: missing PE\\0\\0 signature".to_string());
    }
    let machine = u16::from_le_bytes([bytes[e_lfanew + 4], bytes[e_lfanew + 5]]);
    if machine != 0x8664 && machine != 0xAA64 {
        return Err(format!(
            "unsupported executable architecture machine=0x{machine:04x}"
        ));
    }
    let opt_magic = u16::from_le_bytes([bytes[e_lfanew + 24], bytes[e_lfanew + 25]]);
    if opt_magic != 0x020B {
        return Err(format!(
            "invalid executable: expected PE32+ magic 0x020B, got 0x{opt_magic:04x}"
        ));
    }
    Ok(())
}

/// Strict anti-hijack / anti-downgrade structural validation for downloaded `aether-desktop.exe`
/// updates: verifies exact expected byte length, PE32+ executable (non-DLL), exact host CPU
/// architecture, Windows GUI/CUI subsystem, bounded section table, and embedded `"AetherDesk"` +
/// target `"vX.Y.Z"` version watermark.
pub fn validate_aetherdesk_pe64_update(
    bytes: &[u8],
    min_size: usize,
    expected_size: u64,
    expected_version_tag: &str,
) -> Result<(), String> {
    if expected_size < min_size as u64 {
        return Err(format!(
            "expected update size ({expected_size} bytes) is below minimum {min_size} bytes"
        ));
    }
    validate_pe64_executable(bytes, min_size, Some(expected_size))?;

    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let machine = u16::from_le_bytes([bytes[e_lfanew + 4], bytes[e_lfanew + 5]]);
    #[cfg(target_arch = "x86_64")]
    if machine != 0x8664 {
        return Err(format!(
            "executable architecture mismatch: expected AMD64 (0x8664), got 0x{machine:04x}"
        ));
    }
    #[cfg(target_arch = "aarch64")]
    if machine != 0xAA64 {
        return Err(format!(
            "executable architecture mismatch: expected ARM64 (0xAA64), got 0x{machine:04x}"
        ));
    }

    let num_sections = u16::from_le_bytes([bytes[e_lfanew + 6], bytes[e_lfanew + 7]]) as usize;
    if !(1..=96).contains(&num_sections) {
        return Err(format!("invalid PE section count: {num_sections}"));
    }
    let opt_hdr_size = u16::from_le_bytes([bytes[e_lfanew + 20], bytes[e_lfanew + 21]]) as usize;
    if opt_hdr_size < 112 {
        return Err(format!("PE32+ optional header too short ({opt_hdr_size} bytes)"));
    }
    let characteristics = u16::from_le_bytes([bytes[e_lfanew + 22], bytes[e_lfanew + 23]]);
    if (characteristics & 0x0002) == 0 || (characteristics & 0x2000) != 0 {
        return Err(format!(
            "rejected non-executable or DLL PE image (characteristics=0x{characteristics:04x})"
        ));
    }

    let opt_off = e_lfanew + 24;
    let sec_table = opt_off
        .checked_add(opt_hdr_size)
        .ok_or_else(|| "PE optional header offset overflow".to_string())?;
    let sec_end = sec_table
        .checked_add(num_sections.saturating_mul(40))
        .ok_or_else(|| "PE section table overflow".to_string())?;
    if sec_end > bytes.len() {
        return Err("truncated PE section table".to_string());
    }

    let subsystem = u16::from_le_bytes([bytes[opt_off + 68], bytes[opt_off + 69]]);
    if subsystem != 2 && subsystem != 3 {
        return Err(format!(
            "unsupported Windows PE subsystem={subsystem} (expected GUI=2 or CUI=3)"
        ));
    }

    for i in 0..num_sections {
        let sec = sec_table + i * 40;
        let raw_size = u32::from_le_bytes([
            bytes[sec + 16],
            bytes[sec + 17],
            bytes[sec + 18],
            bytes[sec + 19],
        ]) as usize;
        let raw_ptr = u32::from_le_bytes([
            bytes[sec + 20],
            bytes[sec + 21],
            bytes[sec + 22],
            bytes[sec + 23],
        ]) as usize;
        if raw_size > 0
            && raw_ptr
                .checked_add(raw_size)
                .is_none_or(|end| end > bytes.len())
        {
            return Err(format!(
                "corrupt PE section #{i}: raw range 0x{raw_ptr:x}+0x{raw_size:x} exceeds file size"
            ));
        }
    }

    validate_update_watermarks(bytes, expected_version_tag)
}

fn validate_update_watermarks(bytes: &[u8], expected_version_tag: &str) -> Result<(), String> {
    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    if !contains_subslice(bytes, b"AetherDesk") {
        return Err("binary identity check failed: missing AetherDesk signature marker".to_string());
    }
    let clean_ver = expected_version_tag
        .trim()
        .trim_start_matches(['v', 'V']);
    if clean_ver.is_empty() {
        return Err("expected target version tag is empty".to_string());
    }
    let version_marker = format!("v{clean_ver}");
    if !contains_subslice(bytes, version_marker.as_bytes()) {
        return Err(format!(
            "binary version watermark mismatch: downloaded executable does not contain {version_marker}"
        ));
    }
    Ok(())
}

/// Strict anti-hijack / anti-downgrade structural validation for downloaded macOS Mach-O 64-bit
/// `aether-desktop-macos-*` executables (Intel `x86_64` and Apple Silicon `aarch64`).
pub fn validate_aetherdesk_macho64_update(
    bytes: &[u8],
    min_size: usize,
    expected_size: u64,
    expected_version_tag: &str,
) -> Result<(), String> {
    if expected_size < min_size as u64 {
        return Err(format!(
            "expected update size ({expected_size} bytes) is below minimum {min_size} bytes"
        ));
    }
    if bytes.len() < min_size.max(32) || bytes.len() as u64 != expected_size {
        return Err(format!(
            "unexpected Mach-O byte length: got {}, expected {expected_size}",
            bytes.len()
        ));
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != 0xFEED_FACF {
        return Err(format!(
            "invalid Mach-O 64-bit magic: 0x{magic:08x} (expected 0xFEEDFACF)"
        ));
    }
    let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    #[cfg(target_arch = "x86_64")]
    if cputype != 0x0100_0007 {
        return Err(format!(
            "Mach-O CPU mismatch: expected x86_64 (0x01000007), got 0x{cputype:08x}"
        ));
    }
    #[cfg(target_arch = "aarch64")]
    if cputype != 0x0100_000C {
        return Err(format!(
            "Mach-O CPU mismatch: expected arm64 (0x0100000C), got 0x{cputype:08x}"
        ));
    }
    let filetype = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if filetype != 2 {
        return Err(format!(
            "rejected non-executable Mach-O filetype={filetype} (expected MH_EXECUTE=2)"
        ));
    }
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let sizeofcmds = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
    if !(1..=512).contains(&ncmds) || 32usize.saturating_add(sizeofcmds) > bytes.len() {
        return Err(format!(
            "corrupt Mach-O load commands (ncmds={ncmds}, sizeofcmds={sizeofcmds})"
        ));
    }
    validate_update_watermarks(bytes, expected_version_tag)
}

/// Strict anti-hijack / anti-downgrade structural validation for downloaded Linux ELF64
/// `aether-desktop-linux-*` executables (`ET_EXEC` or PIE `ET_DYN`).
pub fn validate_aetherdesk_elf64_update(
    bytes: &[u8],
    min_size: usize,
    expected_size: u64,
    expected_version_tag: &str,
) -> Result<(), String> {
    if expected_size < min_size as u64 {
        return Err(format!(
            "expected update size ({expected_size} bytes) is below minimum {min_size} bytes"
        ));
    }
    if bytes.len() < min_size.max(64) || bytes.len() as u64 != expected_size {
        return Err(format!(
            "unexpected ELF64 byte length: got {}, expected {expected_size}",
            bytes.len()
        ));
    }
    if &bytes[0..4] != b"\x7FELF" || bytes[4] != 2 || bytes[5] != 1 {
        return Err("invalid ELF64 little-endian header".to_string());
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    if e_type != 2 && e_type != 3 {
        return Err(format!(
            "rejected non-executable ELF e_type={e_type} (expected ET_EXEC=2 or PIE ET_DYN=3)"
        ));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    #[cfg(target_arch = "x86_64")]
    if e_machine != 62 {
        return Err(format!(
            "ELF64 machine mismatch: expected EM_X86_64 (62), got {e_machine}"
        ));
    }
    #[cfg(target_arch = "aarch64")]
    if e_machine != 183 {
        return Err(format!(
            "ELF64 machine mismatch: expected EM_AARCH64 (183), got {e_machine}"
        ));
    }
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]);
    if e_phnum == 0 {
        return Err("ELF64 executable has zero program headers".to_string());
    }
    validate_update_watermarks(bytes, expected_version_tag)
}
