//! Aya eBPF/XDP kernel-driver accelerator for `aether-relay` (`3478/udp`).
//!
//! Provides a 3-tier automatic attachment strategy:
//! 1. `XdpFlags::DRV_MODE` (native NIC driver zero-copy `XDP_TX`)
//! 2. `XdpFlags::SKB_MODE` (generic kernel SKB fallback for virtio/cloud NICs without native XDP)
//! 3. Caller falls back seamlessly to user-space `SO_REUSEPORT` `recvmmsg`/`sendmmsg` if attach fails.

use crate::udp_relay::UdpSessionPair;
use aether_ebpf_common::XdpRelayCounters;

/// Active XDP attachment mode reported via `/healthz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAttachMode {
    DriverNative,
    GenericSkb,
}

impl XdpAttachMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DriverNative => "drv",
            Self::GenericSkb => "skb",
        }
    }
}

#[cfg(all(target_os = "linux", feature = "xdp"))]
mod imp {
    use super::*;
    use aether_ebpf_common::XdpSessionEntry;
    use anyhow::{anyhow, Context};
    use aya::maps::{HashMap as BpfHashMap, PerCpuArray};
    use aya::programs::{Xdp, XdpFlags};
    use aya::{include_bytes_aligned, Ebpf, EbpfLoader};
    use parking_lot::Mutex;

    fn monotonic_now_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64)
        } else {
            0
        }
    }

    fn raise_memlock_rlimit() {
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
        }
    }

    /// Resolves `"auto"` by reading `/proc/net/route` for the default-gateway interface
    /// (destination `00000000`), falling back to `"eth0"`.
    fn resolve_iface(iface_spec: &str) -> String {
        let trimmed = iface_spec.trim();
        if !trimmed.eq_ignore_ascii_case("auto") {
            return trimmed.to_string();
        }
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            for line in content.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let iface = cols.next();
                let dest = cols.next();
                if let (Some(name), Some("00000000")) = (iface, dest) {
                    return name.to_string();
                }
            }
        }
        "eth0".to_string()
    }

    pub struct XdpAccelerator {
        iface: String,
        mode: XdpAttachMode,
        ebpf: Mutex<Ebpf>,
    }

    impl XdpAccelerator {
        pub fn try_attach(iface_spec: &str, udp_port: u16) -> anyhow::Result<Self> {
            raise_memlock_rlimit();
            let iface = resolve_iface(iface_spec);

            // Inject the listening UDP port directly into `.rodata` global so the kernel verifier
            // folds the port filter into a zero-memory-lookup immediate comparison instruction.
            let port_be = udp_port.to_be();
            let mut ebpf = EbpfLoader::new()
                .set_global("RELAY_UDP_PORT_BE", &port_be, true)
                .load(include_bytes_aligned!(concat!(
                    env!("OUT_DIR"),
                    "/aether-ebpf"
                )))
                .context("failed to load aether-ebpf ELF into kernel")?;

            let program: &mut Xdp = ebpf
                .program_mut("aether_xdp_relay")
                .ok_or_else(|| anyhow!("missing aether_xdp_relay XDP program"))?
                .try_into()?;
            program
                .load()
                .context("kernel verifier rejected aether_xdp_relay")?;

            let mode = match program.attach(&iface, XdpFlags::DRV_MODE) {
                Ok(_) => XdpAttachMode::DriverNative,
                Err(drv_err) => {
                    tracing::warn!(
                        "XDP DRV_MODE attach on '{}' failed ({drv_err}); falling back to SKB_MODE",
                        iface
                    );
                    program
                        .attach(&iface, XdpFlags::SKB_MODE)
                        .with_context(|| {
                            format!(
                                "failed to attach XDP in both DRV_MODE and SKB_MODE on '{iface}'"
                            )
                        })?;
                    XdpAttachMode::GenericSkb
                }
            };

            Ok(Self {
                iface,
                mode,
                ebpf: Mutex::new(ebpf),
            })
        }

        pub fn mode(&self) -> XdpAttachMode {
            self.mode
        }

        pub fn iface(&self) -> &str {
            &self.iface
        }

        pub fn insert_session_pair(&self, pair: &UdpSessionPair) {
            let now_ns = monotonic_now_ns();
            let exp_ns = if now_ns > 0 {
                now_ns.saturating_add(pair.ttl_secs.saturating_mul(1_000_000_000))
            } else {
                0
            };
            let entry_a = XdpSessionEntry::new(pair.session_b_to_a, &pair.secret, exp_ns);
            let entry_b = XdpSessionEntry::new(pair.session_a_to_b, &pair.secret, exp_ns);

            let mut ebpf = self.ebpf.lock();
            let Some(map) = ebpf.map_mut("SESSION_MAP") else {
                return;
            };
            if let Ok(mut sessions) = BpfHashMap::<_, u64, XdpSessionEntry>::try_from(map) {
                if let Err(e) = sessions.insert(pair.session_a_to_b, entry_a, 0) {
                    tracing::warn!("XDP SESSION_MAP insert A failed: {e}");
                }
                if let Err(e) = sessions.insert(pair.session_b_to_a, entry_b, 0) {
                    tracing::warn!("XDP SESSION_MAP insert B failed: {e}");
                }
            }
        }

        pub fn renew_session(&self, session_id: u64, peer_session_id: Option<u64>, ttl_secs: u64) {
            let now_ns = monotonic_now_ns();
            if now_ns == 0 {
                return;
            }
            let new_exp_ns = now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000));
            let mut ebpf = self.ebpf.lock();
            let Some(map) = ebpf.map_mut("SESSION_MAP") else {
                return;
            };
            if let Ok(mut sessions) = BpfHashMap::<_, u64, XdpSessionEntry>::try_from(map) {
                for id in [Some(session_id), peer_session_id].into_iter().flatten() {
                    if let Ok(mut entry) = sessions.get(&id, 0) {
                        // Guard against clobbering active kernel state (max_seq / replay_words /
                        // learned NAT dst): active XDP traffic refreshes `expires_at_ns` whenever
                        // <45s remains (keeping TTL in 45..60s), whereas completely silent UDP
                        // flows reach <=40s at the 20s HTTP renewal tick and get renewed cleanly.
                        if entry.expires_at_ns.saturating_sub(now_ns) > 42_000_000_000 {
                            continue;
                        }
                        entry.expires_at_ns = new_exp_ns;
                        let _ = sessions.insert(id, entry, 0);
                    }
                }
            }
        }

        pub fn remove_session(&self, session_id: u64, peer_session_id: Option<u64>) {
            let mut ebpf = self.ebpf.lock();
            let Some(map) = ebpf.map_mut("SESSION_MAP") else {
                return;
            };
            if let Ok(mut sessions) = BpfHashMap::<_, u64, XdpSessionEntry>::try_from(map) {
                let _ = sessions.remove(&session_id);
                if let Some(peer_id) = peer_session_id {
                    let _ = sessions.remove(&peer_id);
                }
            }
        }

        /// Batch-removes expired session IDs reaped by `UdpRelayTable` so `SESSION_MAP` never
        /// hits its 16,384-entry ceiling over long uptime.
        pub fn remove_sessions(&self, session_ids: &[u64]) {
            if session_ids.is_empty() {
                return;
            }
            let mut ebpf = self.ebpf.lock();
            let Some(map) = ebpf.map_mut("SESSION_MAP") else {
                return;
            };
            if let Ok(mut sessions) = BpfHashMap::<_, u64, XdpSessionEntry>::try_from(map) {
                for id in session_ids {
                    let _ = sessions.remove(id);
                }
            }
        }

        pub fn read_totals(&self) -> XdpRelayCounters {
            let mut total = XdpRelayCounters::default();
            let ebpf = self.ebpf.lock();
            let Some(map) = ebpf.map("STATS_MAP") else {
                return total;
            };
            if let Ok(stats) = PerCpuArray::<_, XdpRelayCounters>::try_from(map) {
                if let Ok(per_cpu) = stats.get(&0, 0) {
                    for c in per_cpu.iter() {
                        total.packets_forwarded =
                            total.packets_forwarded.saturating_add(c.packets_forwarded);
                        total.bytes_forwarded =
                            total.bytes_forwarded.saturating_add(c.bytes_forwarded);
                        total.dropped_auth = total.dropped_auth.saturating_add(c.dropped_auth);
                        total.dropped_replay =
                            total.dropped_replay.saturating_add(c.dropped_replay);
                        total.dropped_no_peer =
                            total.dropped_no_peer.saturating_add(c.dropped_no_peer);
                        total.dropped_expired =
                            total.dropped_expired.saturating_add(c.dropped_expired);
                    }
                }
            }
            total
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "xdp")))]
mod imp {
    use super::*;

    pub struct XdpAccelerator;

    impl XdpAccelerator {
        pub fn try_attach(_iface_spec: &str, _udp_port: u16) -> anyhow::Result<Self> {
            anyhow::bail!(
                "aether-relay was built without the `xdp` Linux feature (rebuild with `--features xdp`)"
            )
        }

        pub fn mode(&self) -> XdpAttachMode {
            XdpAttachMode::GenericSkb
        }

        pub fn iface(&self) -> &str {
            ""
        }

        pub fn insert_session_pair(&self, _pair: &UdpSessionPair) {}

        pub fn renew_session(
            &self,
            _session_id: u64,
            _peer_session_id: Option<u64>,
            _ttl_secs: u64,
        ) {
        }

        pub fn remove_session(&self, _session_id: u64, _peer_session_id: Option<u64>) {}

        pub fn remove_sessions(&self, _session_ids: &[u64]) {}

        pub fn read_totals(&self) -> XdpRelayCounters {
            XdpRelayCounters::default()
        }
    }
}

pub use imp::XdpAccelerator;
