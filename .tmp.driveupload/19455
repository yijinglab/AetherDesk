//! DXGI physical GPU enumeration to bind Virtual-Display-Driver to a real hardware GPU
//! (filtering out Microsoft Basic Render Driver, GameViewer, and other virtual display adapters).

/// Hardware GPU PCI Vendor IDs.
pub const VENDOR_AMD: u32 = 0x1002;
pub const VENDOR_NVIDIA: u32 = 0x10DE;
pub const VENDOR_INTEL: u32 = 0x8086;

/// Metadata for a candidate hardware GPU adapter discovered via DXGI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalGpuInfo {
    pub friendly_name: String,
    pub vendor_id: u32,
    pub dedicated_vram_bytes: u64,
}

/// Returns `true` if a DXGI adapter looks like a real AMD/Intel/NVIDIA hardware GPU
/// rather than a software or virtual display adapter (such as GameViewer or MttVDD).
pub fn is_real_hardware_gpu(description: &str, vendor_id: u32, is_software: bool) -> bool {
    if is_software {
        return false;
    }
    if !matches!(vendor_id, VENDOR_AMD | VENDOR_NVIDIA | VENDOR_INTEL) {
        return false;
    }
    let lower = description.to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains("virtual")
        || lower.contains("gameviewer")
        || lower.contains("mttvdd")
        || lower.contains("vdd by mtt")
        || lower.contains("iddcx")
        || lower.contains("microsoft basic")
        || lower.contains("parsec")
        || lower.contains("sudovda")
    {
        return false;
    }
    true
}

/// Selects the best physical GPU from a list (preferring largest dedicated VRAM).
pub fn pick_best_physical_gpu(mut gpus: Vec<PhysicalGpuInfo>) -> Option<PhysicalGpuInfo> {
    gpus.sort_by(|a, b| b.dedicated_vram_bytes.cmp(&a.dedicated_vram_bytes));
    gpus.into_iter().next()
}

/// Enumerates real physical GPUs via DXGI (`IDXGIFactory1::EnumAdapters1`).
#[cfg(target_os = "windows")]
pub fn list_physical_gpus() -> Vec<PhysicalGpuInfo> {
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_ERROR_NOT_FOUND,
    };

    let mut out = Vec::new();
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else {
            return out;
        };
        let mut idx = 0u32;
        loop {
            let adapter = match factory.EnumAdapters1(idx) {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(_) => break,
            };
            idx += 1;

            let Ok(desc) = adapter.GetDesc1() else {
                continue;
            };
            let len = desc
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(desc.Description.len());
            let name = String::from_utf16_lossy(&desc.Description[..len]).trim().to_string();
            let is_sw = (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0;

            if is_real_hardware_gpu(&name, desc.VendorId, is_sw) {
                out.push(PhysicalGpuInfo {
                    friendly_name: name,
                    vendor_id: desc.VendorId,
                    dedicated_vram_bytes: desc.DedicatedVideoMemory as u64,
                });
            }
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn list_physical_gpus() -> Vec<PhysicalGpuInfo> {
    Vec::new()
}

/// Returns the best detected physical hardware GPU (largest dedicated VRAM), if any.
pub fn best_physical_gpu() -> Option<PhysicalGpuInfo> {
    pick_best_physical_gpu(list_physical_gpus())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_and_picks_discrete_gpu() {
        assert!(!is_real_hardware_gpu(
            "GameViewer Virtual Display Adapter",
            VENDOR_AMD,
            false
        ));
        assert!(!is_real_hardware_gpu(
            "Virtual Display Driver",
            VENDOR_INTEL,
            false
        ));
        assert!(!is_real_hardware_gpu(
            "Microsoft Basic Render Driver",
            0x1414,
            true
        ));
        assert!(is_real_hardware_gpu(
            "Radeon (TM) RX 480 Graphics",
            VENDOR_AMD,
            false
        ));

        let best = pick_best_physical_gpu(vec![
            PhysicalGpuInfo {
                friendly_name: "Intel(R) UHD Graphics 630".into(),
                vendor_id: VENDOR_INTEL,
                dedicated_vram_bytes: 128 * 1024 * 1024,
            },
            PhysicalGpuInfo {
                friendly_name: "Radeon (TM) RX 480 Graphics".into(),
                vendor_id: VENDOR_AMD,
                dedicated_vram_bytes: 8 * 1024 * 1024 * 1024,
            },
        ])
        .unwrap();
        assert_eq!(best.friendly_name, "Radeon (TM) RX 480 Graphics");
    }
}
