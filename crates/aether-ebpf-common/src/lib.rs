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

/// Per-direction session state stored in kernel `SESSION_MAP` (`HashMap<u64, XdpSessionEntry>`).
///
/// Caches the peer's forwarding destination (`dst_ipv4_be` / `dst_port_be`) so 99.999% of
/// steady-state packets need only **1 BPF HashMap lookup** instead of 2, and embeds a
/// 512-packet (64-byte) sliding anti-replay window to absorb 4K IDR bursts without false drops.
///
/// Strictly 8-byte aligned (128 bytes = 2 CPU cache lines, zero implicit padding for `aya::Pod`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct XdpSessionEntry {
    pub secret_k0: u64,
    pub secret_k1: u64,
    pub peer_session_id: u64,
    pub expires_at_ns: u64,
    /// Authenticated sender IPv4 (network byte order) for NAT-drift detection.
    pub my_ipv4_be: u32,
    /// Cached peer destination IPv4 (network byte order) — eliminates 2nd BPF map lookup.
    pub dst_ipv4_be: u32,
    pub my_port_be: u16,
    pub dst_port_be: u16,
    pub confirmed: u32,
    /// Highest authenticated packet sequence number observed for this direction.
    pub max_seq: u64,
    /// 512-packet sliding anti-replay bitmask (`8 x u64` = 1 cache line).
    pub replay_words: [u64; 8],
    /// Explicit zero padding to 128-byte boundary (2 cache lines).
    pub _pad: u64,
}

const _: () = assert!(core::mem::size_of::<XdpSessionEntry>() == 128);

impl XdpSessionEntry {
    #[inline(always)]
    pub const fn new(peer_session_id: u64, secret: &[u8; 16], expires_at_ns: u64) -> Self {
        let secret_k0 = u64::from_le_bytes([
            secret[0], secret[1], secret[2], secret[3], secret[4], secret[5], secret[6], secret[7],
        ]);
        let secret_k1 = u64::from_le_bytes([
            secret[8], secret[9], secret[10], secret[11], secret[12], secret[13], secret[14],
            secret[15],
        ]);
        Self {
            secret_k0,
            secret_k1,
            peer_session_id,
            expires_at_ns,
            my_ipv4_be: 0,
            dst_ipv4_be: 0,
            my_port_be: 0,
            dst_port_be: 0,
            confirmed: 0,
            max_seq: 0,
            replay_words: [0u64; 8],
            _pad: 0,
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

/// RFC 1624 incremental IPv4 header checksum update (all `saddr`/`daddr`/`old_check` arguments in
/// network byte order; `old_ver_tos`, `old_ttl_proto`, `new_ver_tos`, `new_ttl_proto` in host
/// byte order via `u16::from_be_bytes`). Returns the updated checksum in network byte order.
#[inline(always)]
pub fn update_ipv4_csum_incremental(
    old_check_be: u16,
    old_saddr_be: u32,
    old_daddr_be: u32,
    old_ttl_proto: u16,
    old_ver_tos: u16,
    new_saddr_be: u32,
    new_daddr_be: u32,
    new_ttl_proto: u16,
    new_ver_tos: u16,
) -> u16 {
    let old_saddr = u32::from_be(old_saddr_be);
    let old_daddr = u32::from_be(old_daddr_be);
    let new_saddr = u32::from_be(new_saddr_be);
    let new_daddr = u32::from_be(new_daddr_be);

    let mut sum = (!u16::from_be(old_check_be)) as u32;

    // Subtract old 16-bit words (add ones' complement)
    sum += (!((old_saddr >> 16) as u16)) as u32;
    sum += (!(old_saddr as u16)) as u32;
    sum += (!((old_daddr >> 16) as u16)) as u32;
    sum += (!(old_daddr as u16)) as u32;
    sum += (!old_ttl_proto) as u32;
    sum += (!old_ver_tos) as u32;

    // Add new 16-bit words
    sum += (new_saddr >> 16) + (new_saddr & 0xFFFF);
    sum += (new_daddr >> 16) + (new_daddr & 0xFFFF);
    sum += new_ttl_proto as u32;
    sum += new_ver_tos as u32;

    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    (!(sum as u16)).to_be()
}

/// Fast RFC 1624 incremental IPv4 checksum for relay forwarding where `old_daddr == new_saddr`
/// (`server_ip_be`). Because IPv4 header checksum addition is commutative, `server_ip_be` is
/// unchanged across the rewrite and cancels out completely; unchanged `ttl_proto` / `ver_tos`
/// words are also skipped.
#[inline(always)]
pub fn update_ipv4_relay_csum(
    old_check_be: u16,
    old_saddr_be: u32,
    new_daddr_be: u32,
    old_ttl_proto: u16,
    new_ttl_proto: u16,
    old_ver_tos: u16,
    new_ver_tos: u16,
) -> u16 {
    let old_saddr = u32::from_be(old_saddr_be);
    let new_daddr = u32::from_be(new_daddr_be);

    let mut sum = (!u16::from_be(old_check_be)) as u32;
    sum += (!((old_saddr >> 16) as u16)) as u32;
    sum += (!(old_saddr as u16)) as u32;
    sum += (new_daddr >> 16) + (new_daddr & 0xFFFF);

    if old_ttl_proto != new_ttl_proto {
        sum += (!old_ttl_proto) as u32 + (new_ttl_proto as u32);
    }
    if old_ver_tos != new_ver_tos {
        sum += (!old_ver_tos) as u32 + (new_ver_tos as u32);
    }

    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    (!(sum as u16)).to_be()
}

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

    let m0 = u64::from_le_bytes(session_id.to_be_bytes());
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m0);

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

/// Zero-copy SipHash-2-4 fast path for packets with `>= 16` payload bytes (100% of encrypted
/// AetherDesk datagrams), consuming the two leading payload words directly as little-endian
/// `u64`s without staging a 16-byte stack copy in eBPF.
#[inline(always)]
pub fn siphash24_16b_fast(
    k0: u64,
    k1: u64,
    session_id: u64,
    seq: u64,
    m2_le: u64,
    m3_le: u64,
) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let m0 = u64::from_le_bytes(session_id.to_be_bytes());
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m0);

    let m1 = u64::from_le_bytes(seq.to_be_bytes());
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m1);

    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m2_le);
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, m3_le);

    let b = ((16usize + MAC_PAYLOAD_PREFIX_LEN) as u64) << 56;
    sip_compress(&mut v0, &mut v1, &mut v2, &mut v3, b);

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_ipv4_checksum(hdr: &[u8; 20]) -> u16 {
        let mut sum: u32 = 0;
        for i in (0..20).step_by(2) {
            if i == 10 {
                continue;
            }
            sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        (!(sum as u16)).to_be()
    }

    #[test]
    fn rfc1624_incremental_checksum_matches_full_recompute() {
        let mut hdr = [
            0x45, 0x00, 0x05, 0xdc, 0x12, 0x34, 0x40, 0x00, 0x39, 17, 0x00, 0x00,
            203, 0, 113, 42, // src
            47, 119, 147, 79, // dst
        ];
        let old_check = full_ipv4_checksum(&hdr);
        hdr[10..12].copy_from_slice(&old_check.to_ne_bytes());

        let old_saddr_be = u32::from_ne_bytes([203, 0, 113, 42]);
        let server_ip_be = u32::from_ne_bytes([47, 119, 147, 79]);
        let dst_ip_be = u32::from_ne_bytes([198, 51, 100, 77]);

        let inc = update_ipv4_csum_incremental(
            old_check,
            old_saddr_be,
            server_ip_be,
            u16::from_be_bytes([hdr[8], hdr[9]]),
            u16::from_be_bytes([hdr[0], hdr[1]]),
            server_ip_be,
            dst_ip_be,
            u16::from_be_bytes([64, 17]),
            u16::from_be_bytes([0x45, 0xB8]),
        );

        hdr[1] = 0xB8;
        hdr[8] = 64;
        hdr[12..16].copy_from_slice(&[47, 119, 147, 79]);
        hdr[16..20].copy_from_slice(&[198, 51, 100, 77]);
        let expected = full_ipv4_checksum(&hdr);
        assert_eq!(inc, expected);
    }

    #[test]
    fn fast_relay_csum_matches_full_recompute_across_tos_ttl_and_zero_cases() {
        let cases: &[(u8, u8, [u8; 4], [u8; 4], [u8; 4])] = &[
            (0x00, 57, [203, 0, 113, 42], [47, 107, 85, 52], [198, 51, 100, 77]),
            (0xB8, 64, [42, 48, 43, 55], [47, 107, 85, 52], [36, 157, 231, 112]),
            (0xB8, 52, [10, 0, 0, 1], [172, 17, 21, 79], [10, 0, 0, 1]),
            (0x00, 64, [255, 255, 255, 254], [47, 107, 85, 52], [0, 0, 0, 1]),
        ];
        for &(tos, ttl, src, srv, dst) in cases {
            let mut hdr = [
                0x45, tos, 0x05, 0xdc, 0x12, 0x34, 0x40, 0x00, ttl, 17, 0x00, 0x00,
                src[0], src[1], src[2], src[3],
                srv[0], srv[1], srv[2], srv[3],
            ];
            let old_check = full_ipv4_checksum(&hdr);
            hdr[10..12].copy_from_slice(&old_check.to_ne_bytes());

            let fast = update_ipv4_relay_csum(
                old_check,
                u32::from_ne_bytes(src),
                u32::from_ne_bytes(dst),
                u16::from_be_bytes([ttl, 17]),
                u16::from_be_bytes([64, 17]),
                u16::from_be_bytes([0x45, tos]),
                u16::from_be_bytes([0x45, 0xB8]),
            );

            hdr[1] = 0xB8;
            hdr[8] = 64;
            hdr[12..16].copy_from_slice(&srv);
            hdr[16..20].copy_from_slice(&dst);
            let expected = full_ipv4_checksum(&hdr);
            assert_eq!(fast, expected);
        }
    }

    #[test]
    fn siphash24_16b_fast_matches_generic_prefix() {
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        let sid = 0x1122_3344_5566_7788u64;
        let seq = 0x99aa_bbcc_ddee_ff01u64;
        let prefix: [u8; 16] = [
            0xde, 0xad, 0xbe, 0xef, 0x10, 0x20, 0x30, 0x40,
            0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
        ];
        let m2_le = u64::from_le_bytes(prefix[0..8].try_into().unwrap());
        let m3_le = u64::from_le_bytes(prefix[8..16].try_into().unwrap());
        let fast = siphash24_16b_fast(k0, k1, sid, seq, m2_le, m3_le);
        let generic = siphash24_header_and_prefix(k0, k1, sid, seq, &prefix, 16);
        assert_eq!(fast, generic);
    }
}
