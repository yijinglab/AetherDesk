//! Host display selection ("borrow any active screen, create an MTT display only when nothing is
//! active") and the on-disk ownership marker used to adopt / clean up crash residue.

use crate::display::{DisplayEntry, DisplayOwner};
use std::path::PathBuf;

/// Which display a session streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostDisplayPlan {
    /// Stream an already-active display. Read-only unless it is an MTT display whose ownership
    /// marker proves AetherDesk created it.
    Borrow {
        device_name: String,
        owner: DisplayOwner,
    },
    /// No display is active: bring up one MTT virtual display owned by this session.
    CreateMtt,
}

/// Pure decision over a display snapshot.
///
/// Default: active physical > active primary > any active (MTT preferred) > create MTT.
/// `force_mtt` (`AETHER_VDD_FORCE=1`): active MTT > create MTT, ignoring other displays.
pub fn plan_host_display(displays: &[DisplayEntry], force_mtt: bool) -> HostDisplayPlan {
    let active: Vec<&DisplayEntry> = displays
        .iter()
        .filter(|d| d.attached && d.width > 0 && d.height > 0)
        .collect();
    let find = |pred: &dyn Fn(&DisplayEntry) -> bool| {
        let mut it = active.iter().copied().filter(|d| pred(d));
        let first = it.next()?;
        Some(std::iter::once(first).chain(it).find(|d| d.is_primary).unwrap_or(first))
    };
    let is_mtt = |d: &DisplayEntry| d.owner == DisplayOwner::Mtt;
    let chosen = if force_mtt {
        find(&is_mtt)
    } else {
        find(&|d| d.owner == DisplayOwner::Physical)
            .or_else(|| find(&|d| d.is_primary))
            .or_else(|| find(&is_mtt))
            .or_else(|| find(&|_| true))
    };
    match chosen {
        Some(d) => HostDisplayPlan::Borrow {
            device_name: d.device_name.clone(),
            owner: d.owner,
        },
        None => HostDisplayPlan::CreateMtt,
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// `AETHER_VDD_FORCE=1`: always stream an MTT virtual display.
pub fn force_mtt_from_env() -> bool {
    env_flag("AETHER_VDD_FORCE")
}

/// `AETHER_VDD_KEEP_RESIDENT=1`: keep the AetherDesk-created MTT display after the session ends
/// (pure headless servers whose GUI workloads need a permanent desktop).
pub fn keep_resident_from_env() -> bool {
    env_flag("AETHER_VDD_KEEP_RESIDENT")
}

/// `%ProgramData%\AetherDesk\vdd_owner.txt` (overridable via `AETHER_VDD_OWNER_MARKER`).
pub fn owner_marker_path() -> PathBuf {
    if let Some(p) = std::env::var_os("AETHER_VDD_OWNER_MARKER").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    std::env::var_os("ProgramData")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("AetherDesk")
        .join("vdd_owner.txt")
}

pub fn write_owner_marker() -> std::io::Result<()> {
    let path = owner_marker_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, format!("owner=AetherDesk\npid={}\n", std::process::id()))
}

pub fn owner_marker_present() -> bool {
    owner_marker_path().exists()
}

pub fn clear_owner_marker() {
    let _ = std::fs::remove_file(owner_marker_path());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::ThirdPartyVdd;

    fn e(name: &str, owner: DisplayOwner, attached: bool, primary: bool) -> DisplayEntry {
        DisplayEntry {
            device_name: name.into(),
            device_string: String::new(),
            adapter_device_id: String::new(),
            owner,
            attached,
            is_primary: primary,
            has_monitor: attached,
            width: if attached { 1920 } else { 0 },
            height: if attached { 1080 } else { 0 },
            refresh_hz: 60,
        }
    }
    const GV: DisplayOwner = DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer);
    const PHY: DisplayOwner = DisplayOwner::Physical;
    const MTT: DisplayOwner = DisplayOwner::Mtt;
    fn borrow(name: &str, owner: DisplayOwner) -> HostDisplayPlan {
        HostDisplayPlan::Borrow {
            device_name: name.into(),
            owner,
        }
    }

    #[test]
    fn dev_host_topology_borrows_uu_display() {
        // Observed: RX 480 outputs detached, UU DISPLAY35 primary, MTT DISPLAY51 detached.
        let snap = [
            e(r"\\.\DISPLAY1", PHY, false, false),
            e(r"\\.\DISPLAY35", GV, true, true),
            e(r"\\.\DISPLAY36", GV, false, false),
            e(r"\\.\DISPLAY51", MTT, false, false),
        ];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\DISPLAY35", GV));
        assert_eq!(plan_host_display(&snap, true), HostDisplayPlan::CreateMtt);
    }

    #[test]
    fn physical_first_then_primary_then_mtt() {
        let snap = [e(r"\\.\D35", GV, true, true), e(r"\\.\D1", PHY, true, false)];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\D1", PHY));

        let snap = [e(r"\\.\D35", GV, true, false), e(r"\\.\D51", MTT, true, false)];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\D51", MTT));
        assert_eq!(plan_host_display(&snap, true), borrow(r"\\.\D51", MTT));

        let snap = [e(r"\\.\D51", MTT, true, false), e(r"\\.\D35", GV, true, true)];
        assert_eq!(plan_host_display(&snap, false), borrow(r"\\.\D35", GV));
    }

    #[test]
    fn creates_only_when_nothing_is_active() {
        let snap = [e(r"\\.\D1", PHY, false, false), e(r"\\.\D51", MTT, false, false)];
        assert_eq!(plan_host_display(&snap, false), HostDisplayPlan::CreateMtt);
        assert_eq!(plan_host_display(&[], false), HostDisplayPlan::CreateMtt);
    }
}
