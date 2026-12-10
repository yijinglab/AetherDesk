#![no_std]
#![no_main]

use aether_ebpf_common::{
    siphash24_header_and_prefix, update_ipv4_csum_incremental, XdpRelayCounters, XdpSessionEntry,
    UDP_RELAY_HEADER_LEN, XDP_MAX_SESSIONS, XDP_SESSION_TTL_NS,
};
use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{HashMap, PerCpuArray},
    programs::XdpContext,
};

const ETH_P_IP_BE: u16 = 0x0800u16.to_be();
const IPPROTO_UDP: u8 = 17;
const DSCP_EF_TOS: u8 = 0xB8;
const ETH_HDR_LEN: usize = 14;
const IPV4_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;
const PAYLOAD_OFFSET: usize = ETH_HDR_LEN + IPV4_HDR_LEN + UDP_HDR_LEN; // 42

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
    dst: [u8; 6],
    src: [u8; 6],
    ether_type: u16,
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

    // 1. Single merged bounds check for Ethernet(14) + IPv4(20) + UDP(8) + RelayHeader(24) = 66B.
    if data + PAYLOAD_OFFSET + UDP_RELAY_HEADER_LEN > data_end {
        return xdp_action::XDP_PASS;
    }

    let eth = data as *mut EthHdr;
    if unsafe { (*eth).ether_type } != ETH_P_IP_BE {
        return xdp_action::XDP_PASS;
    }

    let ip = (data + ETH_HDR_LEN) as *mut Ipv4Hdr;
    if unsafe { (*ip).ver_ihl } != 0x45 || unsafe { (*ip).proto } != IPPROTO_UDP {
        return xdp_action::XDP_PASS;
    }
    // Pass fragmented IPv4 packets to Linux stack reassembly + user-space fallback.
    if (u16::from_be(unsafe { (*ip).frag_off }) & 0x3fff) != 0 {
        return xdp_action::XDP_PASS;
    }

    let udp = (data + ETH_HDR_LEN + IPV4_HDR_LEN) as *mut UdpHdr;
    let target_port_be = unsafe { core::ptr::read_volatile(&RELAY_UDP_PORT_BE) };
    if target_port_be == 0 || unsafe { (*udp).dest } != target_port_be {
        return xdp_action::XDP_PASS;
    }

    let Some(stats_ptr) = STATS_MAP.get_ptr_mut(0) else {
        return xdp_action::XDP_PASS;
    };

    // 2. Unaligned 3 x u64 header read (single bswap per word on x86_64/ARM64).
    let hdr_ptr = (data + PAYLOAD_OFFSET) as *const u64;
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

    // 4. Fast-path 16-byte payload prefix read (bulk copy for >=16B media packets).
    let inner_ptr = data + PAYLOAD_OFFSET + UDP_RELAY_HEADER_LEN;
    let mut prefix = [0u8; 16];
    let prefix_len: usize;
    if inner_ptr + 16 <= data_end {
        prefix_len = 16;
        unsafe {
            core::ptr::copy_nonoverlapping(inner_ptr as *const u8, prefix.as_mut_ptr(), 16);
        }
    } else {
        prefix_len = data_end.saturating_sub(inner_ptr);
        let mut i = 0usize;
        while i < 16 {
            if inner_ptr + i + 1 <= data_end {
                prefix[i] = unsafe { *((inner_ptr + i) as *const u8) };
            }
            i += 1;
        }
    }

    let (k0, k1, peer_sid) = unsafe {
        (
            (*entry_ptr).secret_k0,
            (*entry_ptr).secret_k1,
            (*entry_ptr).peer_session_id,
        )
    };
    let expected_mac = siphash24_header_and_prefix(k0, k1, session_id, seq, &prefix, prefix_len);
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

    // 6. Throttled clock sampling: invoke `bpf_ktime_get_ns()` once every 8 packets (`~3.2s`
    //    even during 0-FPS idle keepalive punches) and slide the 60s TTL whenever <45s remains!
    if (seq & 7) == 1 {
        let now_ns = unsafe { bpf_ktime_get_ns() };
        let exp_ns = unsafe { (*entry_ptr).expires_at_ns };
        if exp_ns > 0 && exp_ns <= now_ns {
            unsafe { (*stats_ptr).dropped_expired += 1 };
            return xdp_action::XDP_DROP;
        }
        if exp_ns > 0 && exp_ns.saturating_sub(now_ns) < 45_000_000_000 {
            unsafe { (*entry_ptr).expires_at_ns = now_ns + XDP_SESSION_TTL_NS };
        }
    }

    // 7. Slow path (first packet or NAT drift only): sync our addr into peer's cached dst slot.
    let pkt_saddr = unsafe { (*ip).saddr };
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

    // 8. In-place L2/L3/L4 rewrite + RFC 1624 incremental IPv4 checksum + XDP_TX bounce.
    unsafe {
        let tmp_mac = (*eth).src;
        (*eth).src = (*eth).dst;
        (*eth).dst = tmp_mac;

        let server_ip_be = (*ip).daddr;
        let server_port_be = (*udp).dest;

        let old_ver_tos = u16::from_be_bytes([(*ip).ver_ihl, (*ip).tos]);
        let old_ttl_proto = u16::from_be_bytes([(*ip).ttl, (*ip).proto]);
        let new_ver_tos = u16::from_be_bytes([0x45, DSCP_EF_TOS]);
        let new_ttl_proto = u16::from_be_bytes([64, IPPROTO_UDP]);

        let new_check = update_ipv4_csum_incremental(
            (*ip).check,
            pkt_saddr,
            server_ip_be,
            old_ttl_proto,
            old_ver_tos,
            server_ip_be,
            dst_ip_be,
            new_ttl_proto,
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
        (*stats_ptr).bytes_forwarded += (data_end - (data + PAYLOAD_OFFSET)) as u64;
    }

    xdp_action::XDP_TX
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
