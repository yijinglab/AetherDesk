#![no_std]
#![no_main]

use aether_ebpf_common::{
    siphash24_16b_fast, siphash24_header_and_prefix, update_ipv4_relay_csum, XdpRelayCounters,
    XdpSessionEntry, UDP_RELAY_HEADER_LEN, XDP_MAX_SESSIONS, XDP_SESSION_TTL_NS,
};
use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{HashMap, PerCpuArray},
    programs::XdpContext,
};

const ETH_P_IP_BE: u16 = 0x0800u16.to_be();
const ETH_P_8021Q_BE: u16 = 0x8100u16.to_be();
const ETH_P_8021AD_BE: u16 = 0x88A8u16.to_be();
const IPPROTO_UDP: u8 = 17;
const DSCP_EF_TOS: u8 = 0xB8;
const ETH_HDR_LEN: usize = 14;
const VLAN_HDR_LEN: usize = 4;
const ETH_VLAN_HDR_LEN: usize = ETH_HDR_LEN + VLAN_HDR_LEN; // 18
const IPV4_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;

/// Injected at load time via `EbpfLoader::set_global("RELAY_UDP_PORT_BE", ...)` so the kernel
/// verifier folds the port check into an immediate comparison instruction (zero BPF map lookups).
#[no_mangle]
static RELAY_UDP_PORT_BE: u16 = 3478u16.to_be();

#[map(name = "SESSION_MAP")]
static SESSION_MAP: HashMap<u64, XdpSessionEntry> =
    HashMap::<u64, XdpSessionEntry>::with_max_entries(XDP_MAX_SESSIONS, 0);

#[map(name = "STATS_MAP")]
static STATS_MAP: PerCpuArray<XdpRelayCounters> =
    PerCpuArray::<XdpRelayCounters>::with_max_entries(1, 0);

#[repr(C, packed)]
struct EthHdr {
    _dst: [u8; 6],
    _src: [u8; 6],
    ether_type: u16,
}

#[repr(C, packed)]
struct VlanHdr {
    _tci: u16,
    encap_proto: u16,
}

#[repr(C, packed)]
struct Ipv4Hdr {
    ver_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    proto: u8,
    check: u16,
    saddr: u32,
    daddr: u32,
}

#[repr(C, packed)]
struct UdpHdr {
    source: u16,
    dest: u16,
    len: u16,
    check: u16,
}

#[xdp]
pub fn aether_xdp_relay(ctx: XdpContext) -> u32 {
    let data = ctx.data();
    let data_end = ctx.data_end();

    if data + ETH_HDR_LEN > data_end {
        return xdp_action::XDP_PASS;
    }

    let eth = data as *const EthHdr;
    let ether_type = unsafe { (*eth).ether_type };
    if ether_type == ETH_P_IP_BE {
        return process_ipv4_udp::<ETH_HDR_LEN>(data, data_end);
    }
    if ether_type == ETH_P_8021Q_BE || ether_type == ETH_P_8021AD_BE {
        if data + ETH_VLAN_HDR_LEN > data_end {
            return xdp_action::XDP_PASS;
        }
        let vlan = (data + ETH_HDR_LEN) as *const VlanHdr;
        if unsafe { (*vlan).encap_proto } == ETH_P_IP_BE {
            return process_ipv4_udp::<ETH_VLAN_HDR_LEN>(data, data_end);
        }
    }
    xdp_action::XDP_PASS
}

/// Const-offset IPv4/UDP XDP fast path (`L3_OFF = 14` untagged, `L3_OFF = 18` 802.1Q/802.1AD).
/// Using a const generic keeps every packet offset a compile-time immediate for the eBPF verifier.
#[inline(always)]
fn process_ipv4_udp<const L3_OFF: usize>(data: usize, data_end: usize) -> u32 {
    let payload_off = L3_OFF + IPV4_HDR_LEN + UDP_HDR_LEN;

    // 1. Single merged bounds check for Ethernet(+VLAN) + IPv4(20) + UDP(8) + RelayHeader(24).
    if data + payload_off + UDP_RELAY_HEADER_LEN > data_end {
        return xdp_action::XDP_PASS;
    }

    let ip = (data + L3_OFF) as *mut Ipv4Hdr;
    if unsafe { (*ip).ver_ihl } != 0x45 || unsafe { (*ip).proto } != IPPROTO_UDP {
        return xdp_action::XDP_PASS;
    }
    // Pass fragmented IPv4 packets to Linux stack reassembly + user-space fallback.
    if (u16::from_be(unsafe { (*ip).frag_off }) & 0x3fff) != 0 {
        return xdp_action::XDP_PASS;
    }

    let udp = (data + L3_OFF + IPV4_HDR_LEN) as *mut UdpHdr;
    let target_port_be = unsafe { core::ptr::read_volatile(&RELAY_UDP_PORT_BE) };
    if target_port_be == 0 || unsafe { (*udp).dest } != target_port_be {
        return xdp_action::XDP_PASS;
    }

    let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) else {
        return xdp_action::XDP_PASS;
    };

    // 2. Unaligned 3 x u64 header read (single bswap per word on x86_64/ARM64).
    let hdr_ptr = (data + payload_off) as *const u64;
    let session_id = u64::from_be(unsafe { core::ptr::read_unaligned(hdr_ptr) });
    let seq = u64::from_be(unsafe { core::ptr::read_unaligned(hdr_ptr.add(1)) });
    let wire_mac = u64::from_be(unsafe { core::ptr::read_unaligned(hdr_ptr.add(2)) });

    if seq == 0 {
        unsafe { (*stats_ptr).dropped_auth += 1 };
        return xdp_action::XDP_DROP;
    }

    // 3. Single hot-path BPF HashMap lookup!
    let Some(entry_ptr) = SESSION_MAP.get_ptr_mut(&session_id) else {
        unsafe { (*stats_ptr).dropped_auth += 1 };
        return xdp_action::XDP_DROP;
    };

    let (k0, k1, peer_sid) = unsafe {
        (
            (*entry_ptr).secret_k0,
            (*entry_ptr).secret_k1,
            (*entry_ptr).peer_session_id,
        )
    };

    // 4. Zero-copy direct two-u64 SipHash-2-4 MAC check for >=16B payloads (100% of E2EE packets).
    let inner_ptr = data + payload_off + UDP_RELAY_HEADER_LEN;
    let expected_mac = if inner_ptr + 16 <= data_end {
        let p_u64 = inner_ptr as *const u64;
        let m2_le = u64::from_le(unsafe { core::ptr::read_unaligned(p_u64) });
        let m3_le = u64::from_le(unsafe { core::ptr::read_unaligned(p_u64.add(1)) });
        siphash24_16b_fast(k0, k1, session_id, seq, m2_le, m3_le)
    } else {
        let mut prefix = [0u8; 16];
        let prefix_len = data_end.saturating_sub(inner_ptr);
        let mut i = 0usize;
        while i < 16 {
            if inner_ptr + i + 1 <= data_end {
                prefix[i] = unsafe { *((inner_ptr + i) as *const u8) };
            }
            i += 1;
        }
        siphash24_header_and_prefix(k0, k1, session_id, seq, &prefix, prefix_len)
    };
    if wire_mac != expected_mac {
        unsafe { (*stats_ptr).dropped_auth += 1 };
        return xdp_action::XDP_DROP;
    }

    // 5. 512-packet (8 x u64) sliding anti-replay window.
    unsafe {
        let cur_max = (*entry_ptr).max_seq;
        if seq > cur_max {
            let old_blk = cur_max >> 6;
            let new_blk = seq >> 6;
            let diff_blks = new_blk - old_blk;
            if diff_blks >= 8 {
                (*entry_ptr).replay_words = [0u64; 8];
            } else if diff_blks > 0 {
                let mut step = 1u64;
                while step <= 8 {
                    if step <= diff_blks {
                        let clr_idx = ((old_blk + step) as usize) & 7;
                        (*entry_ptr).replay_words[clr_idx] = 0;
                    }
                    step += 1;
                }
            }
            (*entry_ptr).max_seq = seq;
            let w_idx = ((seq >> 6) as usize) & 7;
            (*entry_ptr).replay_words[w_idx] |= 1u64 << (seq & 63);
        } else {
            if cur_max - seq >= 512 {
                (*stats_ptr).dropped_replay += 1;
                return xdp_action::XDP_DROP;
            }
            let w_idx = ((seq >> 6) as usize) & 7;
            let bit = 1u64 << (seq & 63);
            if ((*entry_ptr).replay_words[w_idx] & bit) != 0 {
                (*stats_ptr).dropped_replay += 1;
                return xdp_action::XDP_DROP;
            }
            (*entry_ptr).replay_words[w_idx] |= bit;
        }
    }

    // 6. Always check expiry on EVERY packet so an attacker sending even `seq` values can never
    //    bypass TTL expiration. Only throttle the sliding TTL *write* to avoid unnecessary dirtying.
    let now_ns = unsafe { bpf_ktime_get_ns() };
    let exp_ns = unsafe { (*entry_ptr).expires_at_ns };
    if exp_ns > 0 && exp_ns <= now_ns {
        unsafe { (*stats_ptr).dropped_expired += 1 };
        return xdp_action::XDP_DROP;
    }
    if (seq & 7) == 1 && exp_ns > 0 && exp_ns.saturating_sub(now_ns) < 45_000_000_000 {
        unsafe { (*entry_ptr).expires_at_ns = now_ns + XDP_SESSION_TTL_NS };
    }

    // 7. Reject bogon / loopback / multicast / self-loop source IPv4 addresses before updating
    //    NAT peer routes or bouncing XDP_TX (prevents packet-reflection / self-loop abuse).
    let pkt_saddr = unsafe { (*ip).saddr };
    let pkt_daddr = unsafe { (*ip).daddr };
    let src_first_octet = (u32::from_be(pkt_saddr) >> 24) as u8;
    if pkt_saddr == 0
        || pkt_saddr == u32::MAX
        || pkt_saddr == pkt_daddr
        || src_first_octet == 0
        || src_first_octet == 127
        || (src_first_octet & 0xF0) == 0xE0
        || (src_first_octet & 0xF0) == 0xF0
    {
        unsafe { (*stats_ptr).dropped_auth += 1 };
        return xdp_action::XDP_DROP;
    }

    // 8. Slow path (first packet or NAT drift only): sync our addr into peer's cached dst slot.
    let pkt_sport = unsafe { (*udp).source };
    let mut dst_ip_be = unsafe { (*entry_ptr).dst_ipv4_be };
    let mut dst_port_be = unsafe { (*entry_ptr).dst_port_be };

    if unsafe { (*entry_ptr).my_ipv4_be != pkt_saddr || (*entry_ptr).my_port_be != pkt_sport }
        || dst_ip_be == 0
    {
        unsafe {
            (*entry_ptr).my_ipv4_be = pkt_saddr;
            (*entry_ptr).my_port_be = pkt_sport;
            (*entry_ptr).confirmed = 1;
        }
        if let Some(peer_ptr) = SESSION_MAP.get_ptr_mut(&peer_sid) {
            unsafe {
                (*peer_ptr).dst_ipv4_be = pkt_saddr;
                (*peer_ptr).dst_port_be = pkt_sport;
                if (*peer_ptr).confirmed != 0 && (*peer_ptr).my_ipv4_be != 0 {
                    dst_ip_be = (*peer_ptr).my_ipv4_be;
                    dst_port_be = (*peer_ptr).my_port_be;
                    (*entry_ptr).dst_ipv4_be = dst_ip_be;
                    (*entry_ptr).dst_port_be = dst_port_be;
                }
            }
        }
    }

    if dst_ip_be == 0 || dst_port_be == 0 {
        unsafe { (*stats_ptr).dropped_no_peer += 1 };
        return xdp_action::XDP_DROP;
    }

    // 8. In-place L2/L3/L4 rewrite + fast 4-word RFC 1624 IPv4 checksum + XDP_TX bounce.
    unsafe {
        let eth_u16 = data as *mut u16;
        let d0 = core::ptr::read_unaligned(eth_u16);
        let d1 = core::ptr::read_unaligned(eth_u16.add(1));
        let d2 = core::ptr::read_unaligned(eth_u16.add(2));
        core::ptr::write_unaligned(eth_u16, core::ptr::read_unaligned(eth_u16.add(3)));
        core::ptr::write_unaligned(eth_u16.add(1), core::ptr::read_unaligned(eth_u16.add(4)));
        core::ptr::write_unaligned(eth_u16.add(2), core::ptr::read_unaligned(eth_u16.add(5)));
        core::ptr::write_unaligned(eth_u16.add(3), d0);
        core::ptr::write_unaligned(eth_u16.add(4), d1);
        core::ptr::write_unaligned(eth_u16.add(5), d2);

        let server_ip_be = (*ip).daddr;
        let server_port_be = (*udp).dest;

        let old_ver_tos = u16::from_be_bytes([(*ip).ver_ihl, (*ip).tos]);
        let old_ttl_proto = u16::from_be_bytes([(*ip).ttl, (*ip).proto]);
        let new_ver_tos = u16::from_be_bytes([0x45, DSCP_EF_TOS]);
        let new_ttl_proto = u16::from_be_bytes([64, IPPROTO_UDP]);

        let new_check = update_ipv4_relay_csum(
            (*ip).check,
            pkt_saddr,
            dst_ip_be,
            old_ttl_proto,
            new_ttl_proto,
            old_ver_tos,
            new_ver_tos,
        );

        (*ip).tos = DSCP_EF_TOS;
        (*ip).ttl = 64;
        (*ip).saddr = server_ip_be;
        (*ip).daddr = dst_ip_be;
        (*ip).check = new_check;

        (*udp).source = server_port_be;
        (*udp).dest = dst_port_be;
        (*udp).check = 0;

        (*stats_ptr).packets_forwarded += 1;
        (*stats_ptr).bytes_forwarded += (data_end - (data + payload_off)) as u64;
    }

    xdp_action::XDP_TX
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
