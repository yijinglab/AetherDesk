#![no_std]
#![no_main]

use aether_ebpf_common::{
    siphash24_header_and_prefix, XdpRelayCounters, XdpSessionEntry, UDP_RELAY_HEADER_LEN,
    XDP_MAX_SESSIONS, XDP_SESSION_TTL_NS,
};
use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{Array, HashMap, PerCpuArray},
    programs::XdpContext,
};

const ETH_HDR_LEN: usize = 14;
const IPV4_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;
const TOTAL_L2_L3_L4_LEN: usize = ETH_HDR_LEN + IPV4_HDR_LEN + UDP_HDR_LEN; // 42
const MIN_RELAY_PKT_LEN: usize = TOTAL_L2_L3_L4_LEN + UDP_RELAY_HEADER_LEN; // 66

const ETH_P_IP_BE: u16 = 0x0800u16.to_be();
const IPPROTO_UDP: u8 = 17;
/// DSCP Expedited Forwarding (EF = 46, shifted << 2 = 0xB8).
const DSCP_EF_TOS: u8 = 0xB8;

/// Active unidirectional session halves keyed by `session_id` (host u64).
#[map(name = "SESSION_MAP")]
static SESSION_MAP: HashMap<u64, XdpSessionEntry> =
    HashMap::<u64, XdpSessionEntry>::with_max_entries(XDP_MAX_SESSIONS, 0);

/// Single-slot config map storing the active UDP relay port (host byte order, e.g. 3478).
#[map(name = "CONFIG_PORT")]
static CONFIG_PORT: Array<u32> = Array::<u32>::with_max_entries(1, 0);

/// Lock-free per-CPU traffic and drop counters exported to `/healthz`.
#[map(name = "STATS_MAP")]
static STATS_MAP: PerCpuArray<XdpRelayCounters> = PerCpuArray::<XdpRelayCounters>::with_max_entries(1, 0);

#[inline(always)]
fn bump_stat<F: FnOnce(&mut XdpRelayCounters)>(f: F) {
    if let Some(ptr) = STATS_MAP.get_ptr_mut(0) {
        unsafe { f(&mut *ptr) };
    }
}

#[inline(always)]
unsafe fn read_u16_unaligned(ptr: *const u8) -> u16 {
    core::ptr::read_unaligned(ptr as *const u16)
}

#[inline(always)]
unsafe fn read_u32_unaligned(ptr: *const u8) -> u32 {
    core::ptr::read_unaligned(ptr as *const u32)
}

#[inline(always)]
unsafe fn read_u64_be(ptr: *const u8) -> u64 {
    let mut b = [0u8; 8];
    b[0] = *ptr;
    b[1] = *ptr.add(1);
    b[2] = *ptr.add(2);
    b[3] = *ptr.add(3);
    b[4] = *ptr.add(4);
    b[5] = *ptr.add(5);
    b[6] = *ptr.add(6);
    b[7] = *ptr.add(7);
    u64::from_be_bytes(b)
}

/// Computes RFC 791 IPv4 20-byte header checksum (with checksum field at bytes 10..12 zeroed).
#[inline(always)]
unsafe fn ipv4_checksum_20(ip: *const u8) -> u16 {
    let mut sum: u32 = 0;
    sum += read_u16_unaligned(ip.add(0)) as u32;
    sum += read_u16_unaligned(ip.add(2)) as u32;
    sum += read_u16_unaligned(ip.add(4)) as u32;
    sum += read_u16_unaligned(ip.add(6)) as u32;
    sum += read_u16_unaligned(ip.add(8)) as u32;
    // bytes 10..12 are the checksum field itself (treated as 0)
    sum += read_u16_unaligned(ip.add(12)) as u32;
    sum += read_u16_unaligned(ip.add(14)) as u32;
    sum += read_u16_unaligned(ip.add(16)) as u32;
    sum += read_u16_unaligned(ip.add(18)) as u32;

    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

/// Unrolled verifier-safe read of up to 16 leading payload bytes for SipHash-2-4 MAC verification.
#[inline(always)]
unsafe fn read_prefix_16(payload: usize, data_end: usize) -> ([u8; 16], usize) {
    let mut buf = [0u8; 16];
    let mut len = 0usize;

    macro_rules! read_byte {
        ($i:expr) => {
            if payload + $i < data_end {
                buf[$i] = *((payload + $i) as *const u8);
                len = $i + 1;
            }
        };
    }

    read_byte!(0);
    read_byte!(1);
    read_byte!(2);
    read_byte!(3);
    read_byte!(4);
    read_byte!(5);
    read_byte!(6);
    read_byte!(7);
    read_byte!(8);
    read_byte!(9);
    read_byte!(10);
    read_byte!(11);
    read_byte!(12);
    read_byte!(13);
    read_byte!(14);
    read_byte!(15);

    (buf, len)
}

#[xdp]
pub fn aether_xdp_relay(ctx: XdpContext) -> u32 {
    match try_aether_xdp_relay(ctx) {
        Ok(action) => action,
        Err(()) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn try_aether_xdp_relay(ctx: XdpContext) -> Result<u32, ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    // Fast pass-through for packets shorter than L2 + IPv4 + UDP (42B).
    if data + TOTAL_L2_L3_L4_LEN > data_end {
        return Ok(xdp_action::XDP_PASS);
    }

    // Read configured relay UDP port (0 = disabled).
    let relay_port_host = match CONFIG_PORT.get(0) {
        Some(&p) if p > 0 && p <= 65535 => p as u16,
        _ => return Ok(xdp_action::XDP_PASS),
    };
    let relay_port_be = relay_port_host.to_be();

    unsafe {
        let eth = data as *mut u8;
        // Only accelerate IPv4; IPv6/ARP/VLAN pass untouched to the Linux stack.
        let eth_type_be = read_u16_unaligned(eth.add(12));
        if eth_type_be != ETH_P_IP_BE {
            return Ok(xdp_action::XDP_PASS);
        }

        let ip = eth.add(ETH_HDR_LEN);
        let ver_ihl = *ip;
        // Standard 20-byte IPv4 header without options.
        if ver_ihl != 0x45 {
            return Ok(xdp_action::XDP_PASS);
        }
        // Pass fragmented IPv4 packets to kernel reassembly + userspace fallback.
        let frag_off_be = read_u16_unaligned(ip.add(6));
        if (u16::from_be(frag_off_be) & 0x3fff) != 0 {
            return Ok(xdp_action::XDP_PASS);
        }
        // Only intercept UDP.
        if *ip.add(9) != IPPROTO_UDP {
            return Ok(xdp_action::XDP_PASS);
        }

        let udp = ip.add(IPV4_HDR_LEN);
        let udp_dst_be = read_u16_unaligned(udp.add(2));
        if udp_dst_be != relay_port_be {
            return Ok(xdp_action::XDP_PASS);
        }

        // Packet is destined to our UDP relay port (e.g., 3478/udp).
        if data + MIN_RELAY_PKT_LEN > data_end {
            bump_stat(|s| s.dropped_auth += 1);
            return Ok(xdp_action::XDP_DROP);
        }

        let hdr = udp.add(UDP_HDR_LEN);
        let session_id = read_u64_be(hdr.add(0));
        let seq = read_u64_be(hdr.add(8));
        let pkt_mac = read_u64_be(hdr.add(16));

        let Some(entry_ptr) = SESSION_MAP.get_ptr_mut(&session_id) else {
            bump_stat(|s| s.dropped_auth += 1);
            return Ok(xdp_action::XDP_DROP);
        };
        let entry = &mut *entry_ptr;

        // 1. Expiry check + automatic sliding 60s TTL renewal on active traffic.
        let now_ns = bpf_ktime_get_ns();
        if entry.expires_at_ns != 0 {
            if now_ns > entry.expires_at_ns {
                bump_stat(|s| s.dropped_expired += 1);
                return Ok(xdp_action::XDP_DROP);
            }
            if entry.expires_at_ns - now_ns < (XDP_SESSION_TTL_NS / 2) {
                entry.expires_at_ns = now_ns + XDP_SESSION_TTL_NS;
            }
        }

        // 2. SipHash-2-4 authentication over session_id || seq || payload[..min(16, len)].
        let (prefix, prefix_len) = read_prefix_16(data + MIN_RELAY_PKT_LEN, data_end);
        let expected_mac =
            siphash24_header_and_prefix(entry.k0, entry.k1, session_id, seq, &prefix, prefix_len);
        if expected_mac != pkt_mac {
            bump_stat(|s| s.dropped_auth += 1);
            return Ok(xdp_action::XDP_DROP);
        }

        // 3. 64-packet sliding anti-replay window.
        if seq == 0 {
            bump_stat(|s| s.dropped_replay += 1);
            return Ok(xdp_action::XDP_DROP);
        }
        if entry.max_seq == 0 {
            entry.max_seq = seq;
            entry.replay_mask = 1;
        } else if seq > entry.max_seq {
            let shift = seq - entry.max_seq;
            if shift >= 64 {
                entry.replay_mask = 1;
            } else {
                entry.replay_mask = (entry.replay_mask << shift) | 1;
            }
            entry.max_seq = seq;
        } else {
            let diff = entry.max_seq - seq;
            if diff >= 64 {
                bump_stat(|s| s.dropped_replay += 1);
                return Ok(xdp_action::XDP_DROP);
            }
            let bit = 1u64 << diff;
            if (entry.replay_mask & bit) != 0 {
                bump_stat(|s| s.dropped_replay += 1);
                return Ok(xdp_action::XDP_DROP);
            }
            entry.replay_mask |= bit;
        }

        // 4. Authenticated NAT return-routability learning (source IP/port + L2 MACs).
        let src_ip_be = read_u32_unaligned(ip.add(12));
        let local_ip_be = read_u32_unaligned(ip.add(16));
        let src_port_be = read_u16_unaligned(udp.add(0));

        entry.src_ip_be = src_ip_be;
        entry.src_port_be = src_port_be;
        entry.dst_mac = [
            *eth.add(0),
            *eth.add(1),
            *eth.add(2),
            *eth.add(3),
            *eth.add(4),
            *eth.add(5),
        ];
        entry.src_mac = [
            *eth.add(6),
            *eth.add(7),
            *eth.add(8),
            *eth.add(9),
            *eth.add(10),
            *eth.add(11),
        ];
        entry.addr_learned = 1;

        let peer_id = entry.peer_session_id;

        // 5. Look up peer direction to obtain its learned IP/port/MAC.
        let Some(peer_ptr) = SESSION_MAP.get_ptr(&peer_id) else {
            bump_stat(|s| s.dropped_no_peer += 1);
            return Ok(xdp_action::XDP_DROP);
        };
        let peer = &*peer_ptr;
        if peer.addr_learned == 0 || peer.src_ip_be == 0 || peer.src_port_be == 0 {
            bump_stat(|s| s.dropped_no_peer += 1);
            return Ok(xdp_action::XDP_DROP);
        }

        let peer_ip_be = peer.src_ip_be;
        let peer_port_be = peer.src_port_be;
        let peer_dst_mac = peer.src_mac;
        let our_src_mac = peer.dst_mac;

        // 6. Zero-copy in-place header rewrite (L2 MAC + L3 IPv4/DSCP/csum + L4 UDP).
        // L2: dst = peer's ingress src_mac (VPC gateway), src = our NIC MAC.
        *eth.add(0) = peer_dst_mac[0];
        *eth.add(1) = peer_dst_mac[1];
        *eth.add(2) = peer_dst_mac[2];
        *eth.add(3) = peer_dst_mac[3];
        *eth.add(4) = peer_dst_mac[4];
        *eth.add(5) = peer_dst_mac[5];
        *eth.add(6) = our_src_mac[0];
        *eth.add(7) = our_src_mac[1];
        *eth.add(8) = our_src_mac[2];
        *eth.add(9) = our_src_mac[3];
        *eth.add(10) = our_src_mac[4];
        *eth.add(11) = our_src_mac[5];

        // L3: DSCP EF, TTL=64, src=local_ip, dst=peer_ip, recompute IPv4 header checksum.
        *ip.add(1) = DSCP_EF_TOS;
        *ip.add(8) = 64;
        core::ptr::write_unaligned(ip.add(12) as *mut u32, local_ip_be);
        core::ptr::write_unaligned(ip.add(16) as *mut u32, peer_ip_be);
        let csum = ipv4_checksum_20(ip);
        core::ptr::write_unaligned(ip.add(10) as *mut u16, csum);

        // L4: src_port = 3478, dst_port = peer_port, checksum = 0 (RFC 768 valid for IPv4 UDP).
        core::ptr::write_unaligned(udp.add(0) as *mut u16, relay_port_be);
        core::ptr::write_unaligned(udp.add(2) as *mut u16, peer_port_be);
        core::ptr::write_unaligned(udp.add(6) as *mut u16, 0u16);

        let wire_payload_bytes = (data_end - (data + TOTAL_L2_L3_L4_LEN)) as u64;
        bump_stat(|s| {
            s.packets_forwarded += 1;
            s.bytes_forwarded += wire_payload_bytes;
        });

        Ok(xdp_action::XDP_TX)
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
