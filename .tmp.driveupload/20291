#![no_std]

/// Fixed signed header length for AetherDesk raw UDP fast-path packets:
/// `session_id (8B BE) || seq (8B BE) || siphash24_trunc (8B BE)`.
pub const UDP_RELAY_HEADER_LEN: usize = 24;

/// Number of leading payload bytes covered by the SipHash-2-4 MAC.
pub const MAC_PAYLOAD_PREFIX_LEN: usize = 16;

/// Maximum number of unidirectional session halves stored in the XDP BPF HashMap.
/// Supports up to 8,192 simultaneous bidirectional relay sessions.
pub const XDP_MAX_SESSIONS: u32 = 16_384;

/// Default sliding session TTL in nanoseconds (60 seconds).
pub const XDP_SESSION_TTL_NS: u64 = 60_000_000_000;

/// Per-direction session state stored in the kernel `SESSION_MAP` (`HashMap<u64, XdpSessionEntry>`).
///
/// Layout is strictly 8-byte aligned with explicit trailing padding so `aya::Pod`
/// has zero uninitialized padding bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct XdpSessionEntry {
    /// Peer direction's `session_id` key in `SESSION_MAP`.
    pub peer_session_id: u64,
    /// SipHash-2-4 key word 0 (`u64::from_le_bytes(secret[0..8])`).
    pub k0: u64,
    /// SipHash-2-4 key word 1 (`u64::from_le_bytes(secret[8..16])`).
    pub k1: u64,
    /// Kernel `CLOCK_MONOTONIC` expiry timestamp in nanoseconds (0 = no expiry).
    pub expires_at_ns: u64,
    /// Highest authenticated packet sequence number observed for this half.
    pub max_seq: u64,
    /// 64-packet sliding anti-replay bitmask relative to `max_seq`.
    pub replay_mask: u64,
    /// Learned sender IPv4 address in network byte order (0 = unknown).
    pub src_ip_be: u32,
    /// Learned sender UDP port in network byte order (0 = unknown).
    pub src_port_be: u16,
    /// Learned sender L2 source MAC (next-hop gateway MAC in cloud VPC).
    pub src_mac: [u8; 6],
    /// Local NIC L2 MAC observed as destination on ingress (used as L2 src on `XDP_TX`).
    pub dst_mac: [u8; 6],
    /// 1 once `src_ip_be`, `src_port_be`, `src_mac`, and `dst_mac` have been learned.
    pub addr_learned: u8,
    /// Explicit zero padding to 72-byte multiple of 8.
    pub _pad: [u8; 5],
}

const _: () = assert!(core::mem::size_of::<XdpSessionEntry>() == 72);

impl XdpSessionEntry {
    #[inline(always)]
    pub const fn new(peer_session_id: u64, secret: &[u8; 16], expires_at_ns: u64) -> Self {
        let k0 = u64::from_le_bytes([
            secret[0], secret[1], secret[2], secret[3], secret[4], secret[5], secret[6], secret[7],
        ]);
        let k1 = u64::from_le_bytes([
            secret[8], secret[9], secret[10], secret[11], secret[12], secret[13], secret[14],
            secret[15],
        ]);
        Self {
            peer_session_id,
            k0,
            k1,
            expires_at_ns,
            max_seq: 0,
            replay_mask: 0,
            src_ip_be: 0,
            src_port_be: 0,
            src_mac: [0; 6],
            dst_mac: [0; 6],
            addr_learned: 0,
            _pad: [0; 5],
        }
    }
}

/// Lock-free per-CPU counters stored in `STATS_MAP` (`PerCpuArray<XdpRelayCounters>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct XdpRelayCounters {
    pub packets_forwarded: u64,
    pub bytes_forwarded: u64,
    pub dropped_auth: u64,
    pub dropped_replay: u64,
    pub dropped_no_peer: u64,
    pub dropped_expired: u64,
}

const _: () = assert!(core::mem::size_of::<XdpRelayCounters>() == 48);

#[cfg(feature = "user")]
unsafe impl aya::Pod for XdpSessionEntry {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for XdpRelayCounters {}

// ---------------------------------------------------------------------------
// Loop-free, eBPF Verifier-safe SipHash-2-4 (bit-for-bit identical to udp_relay)
// ---------------------------------------------------------------------------

#[inline(always)]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

#[inline(always)]
fn sip_compress(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64, m: u64) {
    *v3 ^= m;
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    *v0 ^= m;
}

#[inline(always)]
fn pack_le_tail(bytes: &[u8; 8], len: usize) -> u64 {
    let mut b = 0u64;
    if len > 0 {
        b |= bytes[0] as u64;
    }
    if len > 1 {
        b |= (bytes[1] as u64) << 8;
    }
    if len > 2 {
        b |= (bytes[2] as u64) << 16;
    }
    if len > 3 {
        b |= (bytes[3] as u64) << 24;
    }
    if len > 4 {
        b |= (bytes[4] as u64) << 32;
    }
    if len > 5 {
        b |= (bytes[5] as u64) << 40;
    }
    if len > 6 {
        b |= (bytes[6] as u64) << 48;
    }
    b
}

/// Computes the exact 8-byte truncated SipHash-2-4 MAC over
/// `session_id (8B BE) || seq (8B BE) || prefix[..min(16, prefix_len)]`.
///
/// Fully unrolled with zero dynamic loops so the Linux eBPF Verifier accepts it
/// in bounded instruction count.
#[inline(always)]
pub fn siphash24_header_and_prefix(
    k0: u64,
    k1: u64,
    session_id: u64,
    seq: u64,
    prefix: &[u8; 16],
    prefix_len: usize,
) -> u64 {
    let plen = if prefix_len > MAC_PAYLOAD_PREFIX_LEN {
        MAC_PAYLOAD_PREFIX_LEN
    } else {
        prefix_len
    };
    let total_len = 16usize + plen;

    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    // Word 0: session_id in wire big-endian bytes, interpreted as little-endian u64.
    let m0 = u64::from_le_bytes(session_id.to_be_bytes());
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m0);

    // Word 1: seq in wire big-endian bytes, interpreted as little-endian u64.
    let m1 = u64::from_le_bytes(seq.to_be_bytes());
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m1);

    let lo = [
        prefix[0], prefix[1], prefix[2], prefix[3], prefix[4], prefix[5], prefix[6], prefix[7],
    ];
    let hi = [
        prefix[8], prefix[9], prefix[10], prefix[11], prefix[12], prefix[13], prefix[14],
        prefix[15],
    ];

    let b = if plen == 16 {
        let m2 = u64::from_le_bytes(lo);
        sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m2);
        let m3 = u64::from_le_bytes(hi);
        sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m3);
        ((total_len & 0xff) as u64) << 56
    } else if plen >= 8 {
        let m2 = u64::from_le_bytes(lo);
        sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m2);
        (((total_len & 0xff) as u64) << 56) | pack_le_tail(&hi, plen - 8)
    } else {
        (((total_len & 0xff) as u64) << 56) | pack_le_tail(&lo, plen)
    };

    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, b);

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}
