//! Host display selection policy: "borrow an existing screen, create a virtual one only when
//! nothing else is active", plus the on-disk ownership marker used for crash-residue cleanup.

use crate::display::{DisplayEntry, DisplayOwner, ThirdPartyVdd};
use std::path::PathBuf;

/// How the host chooses the display to stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VddPolicy {
    /// Physical screen > already-active virtual screen (MTT or third-party, borrowed read-only)
    /// > create an MTT virtual display only when no screen is active at all.
    Auto,
    /// Always stream an MTT virtual display (reuse an active one or create it).
    Own,
    /// Never touch Virtual-Display-Driver; capture whatever is active.
    Off,
}

impl VddPolicy {
    /// Reads `AETHER_VDD_POLICY=auto|own|off` (legacy `AETHER_VDD_FORCE=1` maps to `Own`).
    pub fn from_env() -> Self {
        Self::from_values(
            std::env::var("AETHER_VDD_POLICY").ok().as_deref(),
            std::env::var("AETHER_VDD_FORCE").ok().as_deref(),
        )
    }

    pub fn from_values(policy: Option<&str>, legacy_force: Option<&str>) -> Self {
        match policy.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("own") | Some("force") => return Self::Own,
            Some("off") | Some("none") | Some("disabled") => return Self::Off,
            Some("auto") => return Self::Auto,
            _ => {}
        }
        if legacy_force.is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")) {
            Self::Own
        } else {
            Self::Auto
        }
    }
}

/// Decision for which display a session streams and whether AetherDesk may modify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostDisplayPlan {
    /// Stream an active physical monitor; never resize it.
    UsePhysical { device_name: String },
    /// Stream another vendor's active virtual screen read-only (no resize / DPI / teardown).
    BorrowThirdParty {
        device_name: String,
        vendor: ThirdPartyVdd,
    },
    /// Stream an already-active MTT virtual display. Read-only unless the ownership marker proves
    /// AetherDesk created it.
    ReuseMtt { device_name: String },
    /// No usable screen is active: bring up one MTT virtual display owned by this session.
    CreateMtt,
    /// Policy forbids creating a display and nothing is active; fall back to DXGI output 0.
    NoDisplay,
}

impl HostDisplayPlan {
    pub fn device_name(&self) -> Option<&str> {
        match self {
            Self::UsePhysical { device_name }
            | Self::BorrowThirdParty { device_name, .. }
            | Self::ReuseMtt { device_name } => Some(device_name),
            Self::CreateMtt | Self::NoDisplay => None,
        }
    }
}

fn usable(d: &DisplayEntry) -> bool {
    d.attached && d.width > 0 && d.height > 0
}

fn pick<'a>(
    displays: &'a [DisplayEntry],
    pred: impl Fn(&DisplayEntry) -> bool,
) -> Option<&'a DisplayEntry> {
    let mut candidates = displays.iter().filter(|d| usable(d) && pred(d));
    let first = candidates.next()?;
    Some(
        std::iter::once(first)
            .chain(candidates)
            .find(|d| d.is_primary)
            .unwrap_or(first),
    )
}

fn plan_for(d: &DisplayEntry) -> HostDisplayPlan {
    let device_name = d.device_name.clone();
    match d.owner {
        DisplayOwner::Physical => HostDisplayPlan::UsePhysical { device_name },
        DisplayOwner::Mtt => HostDisplayPlan::ReuseMtt { device_name },
        DisplayOwner::ThirdPartyVirtual(vendor) => {
            HostDisplayPlan::BorrowThirdParty { device_name, vendor }
        }
    }
}

/// Pure decision function over a display snapshot (see [`crate::display::list_displays`]).
pub fn plan_host_display(displays: &[DisplayEntry], policy: VddPolicy) -> HostDisplayPlan {
    match policy {
        VddPolicy::Own => match pick(displays, |d| d.owner == DisplayOwner::Mtt) {
            Some(d) => plan_for(d),
            None => HostDisplayPlan::CreateMtt,
        },
        VddPolicy::Auto | VddPolicy::Off => {
            if let Some(d) = pick(displays, |d| d.owner == DisplayOwner::Physical) {
                return plan_for(d);
            }
            // Any active virtual screen (primary first, then MTT, then third-party) is borrowed
            // instead of adding yet another display to the desktop.
            if let Some(d) = pick(displays, |d| d.is_primary) {
                return plan_for(d);
            }
            if let Some(d) = pick(displays, |d| d.owner == DisplayOwner::Mtt) {
                return plan_for(d);
            }
            if let Some(d) = pick(displays, |_| true) {
                return plan_for(d);
            }
            if policy == VddPolicy::Off {
                HostDisplayPlan::NoDisplay
            } else {
                HostDisplayPlan::CreateMtt
            }
        }
    }
}

/// `AETHER_VDD_KEEP_RESIDENT=1`: keep an AetherDesk-created MTT display after the session ends
/// (useful on pure headless servers whose GUI workloads need a permanent desktop).
pub fn keep_resident_from_env() -> bool {
    std::env::var("AETHER_VDD_KEEP_RESIDENT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Path of the marker proving the active MTT display was created by AetherDesk
/// (`%ProgramData%\AetherDesk\vdd_owner.txt`, overridable via `AETHER_VDD_OWNER_MARKER`).
pub fn owner_marker_path() -> PathBuf {
    if let Some(custom) = std::env::var_os("AETHER_VDD_OWNER_MARKER") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    let base = std::env::var_os("ProgramData")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("AetherDesk").join("vdd_owner.txt")
}

pub fn write_owner_marker(device_name: &str) -> std::io::Result<()> {
    let path = owner_marker_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    std::fs::write(
        path,
        format!(
            "owner=AetherDesk\npid={}\ncreated_unix={created}\ndevice={device_name}\n",
            std::process::id()
        ),
    )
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

    fn entry(name: &str, owner: DisplayOwner, attached: bool, primary: bool) -> DisplayEntry {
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
            refresh_hz: if attached { 60 } else { 0 },
        }
    }

    const GV: DisplayOwner = DisplayOwner::ThirdPartyVirtual(ThirdPartyVdd::GameViewer);

    #[test]
    fn dev_host_topology_borrows_uu_display() {
        // RX 480 outputs detached, UU GameViewer DISPLAY35 primary, MTT DISPLAY51 detached.
        let snap = vec![
            entry(r"\\.\DISPLAY1", DisplayOwner::Physical, false, false),
            entry(r"\\.\DISPLAY35", GV, true, true),
            entry(r"\\.\DISPLAY36", GV, false, false),
            entry(r"\\.\DISPLAY51", DisplayOwner::Mtt, false, false),
        ];
        assert_eq!(
            plan_host_display(&snap, VddPolicy::Auto),
            HostDisplayPlan::BorrowThirdParty {
                device_name: r"\\.\DISPLAY35".into(),
                vendor: ThirdPartyVdd::GameViewer
            }
        );
        assert_eq!(plan_host_display(&snap, VddPolicy::Own), HostDisplayPlan::CreateMtt);
    }

    #[test]
    fn physical_beats_virtual_and_mtt_is_reused() {
        let snap = vec![
            entry(r"\\.\DISPLAY35", GV, true, true),
            entry(r"\\.\DISPLAY1", DisplayOwner::Physical, true, false),
        ];
        assert_eq!(
            plan_host_display(&snap, VddPolicy::Auto),
            HostDisplayPlan::UsePhysical {
                device_name: r"\\.\DISPLAY1".into()
            }
        );

        let snap = vec![
            entry(r"\\.\DISPLAY35", GV, true, false),
            entry(r"\\.\DISPLAY51", DisplayOwner::Mtt, true, false),
        ];
        assert_eq!(
            plan_host_display(&snap, VddPolicy::Auto),
            HostDisplayPlan::ReuseMtt {
                device_name: r"\\.\DISPLAY51".into()
            }
        );
        assert_eq!(
            plan_host_display(&snap, VddPolicy::Own),
            HostDisplayPlan::ReuseMtt {
                device_name: r"\\.\DISPLAY51".into()
            }
        );
    }

    #[test]
    fn creates_only_when_nothing_is_active() {
        let snap = vec![
            entry(r"\\.\DISPLAY1", DisplayOwner::Physical, false, false),
            entry(r"\\.\DISPLAY51", DisplayOwner::Mtt, false, false),
        ];
        assert_eq!(plan_host_display(&snap, VddPolicy::Auto), HostDisplayPlan::CreateMtt);
        assert_eq!(plan_host_display(&snap, VddPolicy::Off), HostDisplayPlan::NoDisplay);
        assert_eq!(plan_host_display(&[], VddPolicy::Auto), HostDisplayPlan::CreateMtt);
    }

    #[test]
    fn policy_parsing_keeps_legacy_force() {
        assert_eq!(VddPolicy::from_values(None, None), VddPolicy::Auto);
        assert_eq!(VddPolicy::from_values(None, Some("1")), VddPolicy::Own);
        assert_eq!(VddPolicy::from_values(Some("OFF"), Some("1")), VddPolicy::Off);
        assert_eq!(VddPolicy::from_values(Some("own"), None), VddPolicy::Own);
        assert_eq!(VddPolicy::from_values(Some("bogus"), None), VddPolicy::Auto);
    }
}
