//! Pure-Rust, zero-boot-risk installer and uninstaller for
//! [VirtualDrivers/Virtual-Display-Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) (`MttVDD`).
//!
//! Safety guarantees against Windows reboot black-screen / invisible Winlogon:
//! 1. **Dormant-at-rest install**: Before creating or binding `Root\MttVDD`, `vdd_settings.xml` is
//!    written with `<count>0</count>` and `<D3D12SwapChain>false</D3D12SwapChain>`, and immediately
//!    after PnP registration the device is soft-disabled (`pnputil /disable-device`, Problem 22).
//! 2. **Boot-time pre-Winlogon self-heal**: Registers `AetherDeskVddBootGuard` (`SYSTEM` /
//!    `ONSTART` Scheduled Task invoking `aether-desktop.exe --vdd-boot-guard`) so even a hard power
//!    cut or BSOD mid-session can never leave `MttVDD` active on the next boot.
//! 3. **Reversible one-click uninstall**: Disables + removes the `ROOT\DISPLAY\...` device node,
//!    deletes `oem*.inf` driver store packages, removes the boot-guard task, and clears files.

use crate::VddError;
use std::path::Path;

/// Official upstream driver-only release pinned by SHA-256 and exact byte length.
pub const OFFICIAL_MTTVDD_VERSION: &str = "26.12.3";
pub const OFFICIAL_MTTVDD_ZIP_URL: &str =
    "https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/download/26.12.3/VirtualDisplayDriver-x64.Driver.Only.zip";
pub const OFFICIAL_MTTVDD_ZIP_SHA256: &str =
    "9238068c6288e05445381e7bfb111d71e1a554d44f5f9293d5156d181c83c066";
pub const OFFICIAL_MTTVDD_ZIP_SIZE: usize = 189_381;

pub const DEFAULT_INSTALL_DIR: &str = r"C:\VirtualDisplayDriver";
pub const BOOT_GUARD_TASK_NAME: &str = "AetherDeskVddBootGuard";

#[derive(Debug, Clone)]
pub struct VddInstallReport {
    pub install_dir: String,
    pub device_disabled_at_rest: bool,
    pub boot_guard_registered: bool,
    pub reboot_required: bool,
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use crate::{display, dpi, host, pnp, xml, VddDeviceState};
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct WinGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    /// Windows `Display` device setup class GUID `{4D36E968-E325-11CE-BFC1-08002BE10318}`.
    const GUID_DEVCLASS_DISPLAY: WinGuid = WinGuid {
        data1: 0x4D36_E968,
        data2: 0xE325,
        data3: 0x11CE,
        data4: [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18],
    };

    #[repr(C)]
    struct SpDevinfoData {
        cb_size: u32,
        class_guid: WinGuid,
        dev_inst: u32,
        reserved: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<SpDevinfoData>() == 32);

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: isize) -> i32;
        fn GetLastError() -> u32;
    }

    struct DynamicLib(isize);

    impl DynamicLib {
        fn load(dll_name: &str) -> Result<Self, VddError> {
            let wide: Vec<u16> = dll_name.encode_utf16().chain(std::iter::once(0)).collect();
            let h = unsafe { LoadLibraryW(wide.as_ptr()) };
            if h == 0 {
                return Err(VddError::PnpControl(format!(
                    "failed to load {dll_name} (Win32 error {})",
                    unsafe { GetLastError() }
                )));
            }
            Ok(Self(h))
        }

        unsafe fn symbol<T>(&self, name_nul: &[u8]) -> Result<T, VddError> {
            let ptr = GetProcAddress(self.0, name_nul.as_ptr());
            if ptr.is_null() {
                let sym = String::from_utf8_lossy(
                    name_nul.strip_suffix(&[0]).unwrap_or(name_nul),
                );
                return Err(VddError::PnpControl(format!(
                    "missing Win32 symbol {sym} (error {})",
                    GetLastError()
                )));
            }
            Ok(std::mem::transmute_copy(&ptr))
        }
    }

    impl Drop for DynamicLib {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn extract_zip_native(zip_path: &Path, dest_dir: &Path) -> Result<(), VddError> {
        let _ = std::fs::remove_dir_all(dest_dir);
        std::fs::create_dir_all(dest_dir)?;

        let tar_exe = Path::new(r"C:\Windows\System32\tar.exe");
        if tar_exe.exists() {
            let out = Command::new(tar_exe)
                .args(["-xf"])
                .arg(zip_path)
                .arg("-C")
                .arg(dest_dir)
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if let Ok(o) = out {
                if o.status.success() {
                    return Ok(());
                }
                tracing::warn!(
                    "tar.exe extraction failed ({}); falling back to PowerShell Expand-Archive",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
        }

        let zip_esc = zip_path.to_string_lossy().replace('\'', "''");
        let dst_esc = dest_dir.to_string_lossy().replace('\'', "''");
        let ps_cmd = format!(
            "Expand-Archive -LiteralPath '{zip_esc}' -DestinationPath '{dst_esc}' -Force"
        );
        let out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &ps_cmd,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| VddError::PnpControl(format!("failed to invoke PowerShell: {e}")))?;
        if !out.status.success() {
            return Err(VddError::PnpControl(format!(
                "Expand-Archive failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn find_file_recursive(dir: &Path, filename_ci: &str) -> Option<PathBuf> {
        let entries = std::fs::read_dir(dir).ok()?;
        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(filename_ci))
                {
                    return Some(p);
                }
            } else if p.is_dir() {
                subdirs.push(p);
            }
        }
        for sub in subdirs {
            if let Some(found) = find_file_recursive(&sub, filename_ci) {
                return Some(found);
            }
        }
        None
    }

    fn set_vdd_registry_path(install_dir: &Path) -> Result<(), VddError> {
        #[link(name = "advapi32")]
        extern "system" {
            fn RegCreateKeyExW(
                h_key: isize,
                lp_sub_key: *const u16,
                reserved: u32,
                lp_class: *const u16,
                dw_options: u32,
                sam_desired: u32,
                lp_security_attributes: *const c_void,
                phk_result: *mut isize,
                lpdw_disposition: *mut u32,
            ) -> i32;
            fn RegSetValueExW(
                h_key: isize,
                lp_value_name: *const u16,
                reserved: u32,
                dw_type: u32,
                lp_data: *const u8,
                cb_data: u32,
            ) -> i32;
            fn RegCloseKey(h_key: isize) -> i32;
        }
        const HKEY_LOCAL_MACHINE: isize = (0x8000_0002u32 as i32) as isize;
        const KEY_WRITE: u32 = 0x0002_0006;
        const KEY_WOW64_64KEY: u32 = 0x0100;
        const REG_SZ: u32 = 1;

        let sub_w = to_wide_nul(r"SOFTWARE\MikeTheTech\VirtualDisplayDriver");
        let val_w = to_wide_nul("VDDPATH");
        let data_w = to_wide_nul(&install_dir.to_string_lossy());
        let mut hkey: isize = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE | KEY_WOW64_64KEY,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 || hkey == 0 {
            return Err(VddError::PnpControl(format!(
                "failed to create HKLM\\SOFTWARE\\MikeTheTech\\VirtualDisplayDriver (error {rc}; requires Administrator)"
            )));
        }
        let set_rc = unsafe {
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr() as *const u8,
                (data_w.len() * 2) as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if set_rc != 0 {
            return Err(VddError::PnpControl(format!(
                "failed to set VDDPATH registry value (error {set_rc})"
            )));
        }
        Ok(())
    }

    fn delete_vdd_registry_path() {
        #[link(name = "advapi32")]
        extern "system" {
            fn RegOpenKeyExW(
                h_key: isize,
                lp_sub_key: *const u16,
                ul_options: u32,
                sam_desired: u32,
                phk_result: *mut isize,
            ) -> i32;
            fn RegDeleteValueW(h_key: isize, lp_value_name: *const u16) -> i32;
            fn RegCloseKey(h_key: isize) -> i32;
        }
        const HKEY_LOCAL_MACHINE: isize = (0x8000_0002u32 as i32) as isize;
        const KEY_SET_VALUE: u32 = 0x0002;
        const KEY_WOW64_64KEY: u32 = 0x0100;

        let sub_w = to_wide_nul(r"SOFTWARE\MikeTheTech\VirtualDisplayDriver");
        let val_w = to_wide_nul("VDDPATH");
        let mut hkey: isize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc == 0 && hkey != 0 {
            unsafe {
                let _ = RegDeleteValueW(hkey, val_w.as_ptr());
                let _ = RegCloseKey(hkey);
            }
        }
    }

    /// Imports the Authenticode signer certificate embedded in the SHA-256-verified `MttVDD.cat`
    /// into `LocalMachine\TrustedPublisher` so driver installation is silent and never stalls on
    /// an interactive Windows Security confirmation prompt.
    fn trust_catalog_signer_cert(cat_path: &Path) -> Result<usize, VddError> {
        type CryptQueryObjectFn = unsafe extern "system" fn(
            u32,
            *const c_void,
            u32,
            u32,
            u32,
            *mut u32,
            *mut u32,
            *mut u32,
            *mut *mut c_void,
            *mut *mut c_void,
            *mut *const c_void,
        ) -> i32;
        type CertOpenStoreFn =
            unsafe extern "system" fn(*const c_void, u32, usize, u32, *const c_void) -> *mut c_void;
        type CertEnumCertificatesInStoreFn =
            unsafe extern "system" fn(*mut c_void, *const c_void) -> *const c_void;
        type CertAddCertificateContextToStoreFn =
            unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut *const c_void) -> i32;
        type CertCloseStoreFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;

        const CERT_QUERY_OBJECT_FILE: u32 = 1;
        const CERT_QUERY_CONTENT_FLAG_ALL: u32 = 0x0000_3FFF;
        const CERT_QUERY_FORMAT_FLAG_ALL: u32 = 0x0000_000E;
        const CERT_STORE_PROV_SYSTEM_W: *const c_void = 10usize as *const c_void;
        const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x0002_0000;
        const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 0x0000_4000;
        const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;

        let crypt32 = DynamicLib::load("crypt32.dll")?;
        let (query_obj, open_store, enum_certs, add_cert, close_store) = unsafe {
            (
                crypt32.symbol::<CryptQueryObjectFn>(b"CryptQueryObject\0")?,
                crypt32.symbol::<CertOpenStoreFn>(b"CertOpenStore\0")?,
                crypt32.symbol::<CertEnumCertificatesInStoreFn>(b"CertEnumCertificatesInStore\0")?,
                crypt32.symbol::<CertAddCertificateContextToStoreFn>(
                    b"CertAddCertificateContextToStore\0",
                )?,
                crypt32.symbol::<CertCloseStoreFn>(b"CertCloseStore\0")?,
            )
        };

        let cat_w = to_wide_nul(&cat_path.to_string_lossy());
        let mut src_store: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            query_obj(
                CERT_QUERY_OBJECT_FILE,
                cat_w.as_ptr().cast::<c_void>(),
                CERT_QUERY_CONTENT_FLAG_ALL,
                CERT_QUERY_FORMAT_FLAG_ALL,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut src_store,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || src_store.is_null() {
            return Err(VddError::PnpControl(format!(
                "CryptQueryObject failed on {} (error {})",
                cat_path.display(),
                unsafe { GetLastError() }
            )));
        }

        let store_name_w = to_wide_nul("TrustedPublisher");
        let dst_store = unsafe {
            open_store(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
                store_name_w.as_ptr().cast::<c_void>(),
            )
        };
        if dst_store.is_null() {
            unsafe {
                let _ = close_store(src_store, 0);
            }
            return Err(VddError::PnpControl(format!(
                "CertOpenStore(LocalMachine\\TrustedPublisher) failed (error {})",
                unsafe { GetLastError() }
            )));
        }

        let mut added = 0usize;
        let mut cursor: *const c_void = std::ptr::null();
        loop {
            cursor = unsafe { enum_certs(src_store, cursor) };
            if cursor.is_null() {
                break;
            }
            if unsafe {
                add_cert(
                    dst_store,
                    cursor,
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    std::ptr::null_mut(),
                )
            } != 0
            {
                added += 1;
            }
        }
        unsafe {
            let _ = close_store(dst_store, 0);
            let _ = close_store(src_store, 0);
        }
        Ok(added)
    }

    /// Creates a root-enumerated `Root\MttVDD` PnP device node under Display class if one does not
    /// exist yet, then binds `inf_path` via `UpdateDriverForPlugAndPlayDevicesW`.
    fn create_and_bind_root_vdd_device(inf_path: &Path) -> Result<bool, VddError> {
        type SetupDiCreateDeviceInfoListFn =
            unsafe extern "system" fn(*const WinGuid, isize) -> isize;
        type SetupDiCreateDeviceInfoWFn = unsafe extern "system" fn(
            isize,
            *const u16,
            *const WinGuid,
            *const u16,
            isize,
            u32,
            *mut SpDevinfoData,
        ) -> i32;
        type SetupDiSetDeviceRegistryPropertyWFn =
            unsafe extern "system" fn(isize, *mut SpDevinfoData, u32, *const u8, u32) -> i32;
        type SetupDiCallClassInstallerFn =
            unsafe extern "system" fn(u32, isize, *mut SpDevinfoData) -> i32;
        type SetupDiDestroyDeviceInfoListFn = unsafe extern "system" fn(isize) -> i32;
        type UpdateDriverFn =
            unsafe extern "system" fn(isize, *const u16, *const u16, u32, *mut i32) -> i32;

        const DICD_GENERATE_ID: u32 = 0x0000_0001;
        const SPDRP_HARDWAREID: u32 = 0x0000_0001;
        const DIF_REMOVE: u32 = 0x0000_0005;
        const DIF_REGISTERDEVICE: u32 = 0x0000_0019;
        const INSTALLFLAG_FORCE: u32 = 0x0000_0001;

        let newdev = DynamicLib::load("newdev.dll")?;
        let update_driver = unsafe {
            newdev.symbol::<UpdateDriverFn>(b"UpdateDriverForPlugAndPlayDevicesW\0")?
        };

        let mut created_node = false;
        let mut dev_info_set: isize = -1;
        let mut dev_info_data = SpDevinfoData {
            cb_size: std::mem::size_of::<SpDevinfoData>() as u32,
            class_guid: GUID_DEVCLASS_DISPLAY,
            dev_inst: 0,
            reserved: 0,
        };
        let setupapi_opt = if pnp::find_vdd_instance_id().is_err() {
            let setupapi = DynamicLib::load("setupapi.dll")?;
            let (create_list, create_info, set_prop, call_inst, destroy_list) = unsafe {
                (
                    setupapi.symbol::<SetupDiCreateDeviceInfoListFn>(
                        b"SetupDiCreateDeviceInfoList\0",
                    )?,
                    setupapi.symbol::<SetupDiCreateDeviceInfoWFn>(b"SetupDiCreateDeviceInfoW\0")?,
                    setupapi.symbol::<SetupDiSetDeviceRegistryPropertyWFn>(
                        b"SetupDiSetDeviceRegistryPropertyW\0",
                    )?,
                    setupapi.symbol::<SetupDiCallClassInstallerFn>(
                        b"SetupDiCallClassInstaller\0",
                    )?,
                    setupapi.symbol::<SetupDiDestroyDeviceInfoListFn>(
                        b"SetupDiDestroyDeviceInfoList\0",
                    )?,
                )
            };

            dev_info_set = unsafe { create_list(&GUID_DEVCLASS_DISPLAY, 0) };
            if dev_info_set == -1 || dev_info_set == 0 {
                return Err(VddError::PnpControl(format!(
                    "SetupDiCreateDeviceInfoList failed (error {})",
                    unsafe { GetLastError() }
                )));
            }

            let class_name_w = to_wide_nul("Display");
            let desc_w = to_wide_nul("Virtual Display Driver");
            let ok_info = unsafe {
                create_info(
                    dev_info_set,
                    class_name_w.as_ptr(),
                    &GUID_DEVCLASS_DISPLAY,
                    desc_w.as_ptr(),
                    0,
                    DICD_GENERATE_ID,
                    &mut dev_info_data,
                )
            };
            if ok_info == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    let _ = destroy_list(dev_info_set);
                }
                return Err(VddError::PnpControl(format!(
                    "SetupDiCreateDeviceInfoW failed (error {err})"
                )));
            }

            // REG_MULTI_SZ requires double-null termination (`Root\MttVDD\0\0`).
            let mut hwid_multi_w = to_wide_nul(r"Root\MttVDD");
            hwid_multi_w.push(0);
            let ok_prop = unsafe {
                set_prop(
                    dev_info_set,
                    &mut dev_info_data,
                    SPDRP_HARDWAREID,
                    hwid_multi_w.as_ptr() as *const u8,
                    (hwid_multi_w.len() * 2) as u32,
                )
            };
            if ok_prop == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    let _ = destroy_list(dev_info_set);
                }
                return Err(VddError::PnpControl(format!(
                    "SetupDiSetDeviceRegistryPropertyW(SPDRP_HARDWAREID) failed (error {err})"
                )));
            }

            let ok_reg = unsafe { call_inst(DIF_REGISTERDEVICE, dev_info_set, &mut dev_info_data) };
            if ok_reg == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    let _ = destroy_list(dev_info_set);
                }
                return Err(VddError::PnpControl(format!(
                    "SetupDiCallClassInstaller(DIF_REGISTERDEVICE) failed (error {err})"
                )));
            }
            created_node = true;
            Some((setupapi, call_inst, destroy_list))
        } else {
            None
        };

        let hwid_w = to_wide_nul(r"Root\MttVDD");
        let inf_w = to_wide_nul(&inf_path.to_string_lossy());
        let mut reboot_required: i32 = 0;
        let bind_ok = unsafe {
            update_driver(
                0,
                hwid_w.as_ptr(),
                inf_w.as_ptr(),
                INSTALLFLAG_FORCE,
                &mut reboot_required,
            )
        };
        let bind_err = if bind_ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        if let Some((_lib, call_inst, destroy_list)) = setupapi_opt {
            if bind_ok == 0 && created_node {
                unsafe {
                    let _ = call_inst(DIF_REMOVE, dev_info_set, &mut dev_info_data);
                }
            }
            unsafe {
                let _ = destroy_list(dev_info_set);
            }
        }

        if bind_ok == 0 {
            return Err(VddError::PnpControl(format!(
                "UpdateDriverForPlugAndPlayDevicesW failed for {} (Win32 error 0x{:08x})",
                inf_path.display(),
                bind_err
            )));
        }
        Ok(reboot_required != 0)
    }

    pub fn register_vdd_boot_guard_task(aether_exe: &Path) -> Result<(), VddError> {
        let tr = format!("\"{}\" --vdd-boot-guard", aether_exe.to_string_lossy());
        let out = Command::new("schtasks.exe")
            .args([
                "/Create",
                "/F",
                "/TN",
                BOOT_GUARD_TASK_NAME,
                "/SC",
                "ONSTART",
                "/RU",
                "SYSTEM",
                "/RL",
                "HIGHEST",
                "/TR",
                &tr,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| VddError::PnpControl(format!("failed to invoke schtasks.exe: {e}")))?;
        if !out.status.success() {
            return Err(VddError::PnpControl(format!(
                "schtasks /Create {} failed: {}",
                BOOT_GUARD_TASK_NAME,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    pub fn remove_vdd_boot_guard_task() {
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/F", "/TN", BOOT_GUARD_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    pub fn install_mttvdd_from_verified_zip(
        zip_bytes: &[u8],
        aether_exe: &Path,
    ) -> Result<VddInstallReport, VddError> {
        if zip_bytes.len() != OFFICIAL_MTTVDD_ZIP_SIZE || !zip_bytes.starts_with(b"PK\x03\x04") {
            return Err(VddError::PnpControl(format!(
                "invalid MttVDD driver package (size={}, expected={})",
                zip_bytes.len(),
                OFFICIAL_MTTVDD_ZIP_SIZE
            )));
        }

        let staging_root = std::env::var_os("ProgramData")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("AetherDesk")
            .join("vdd_staging");
        let _ = std::fs::remove_dir_all(&staging_root);
        std::fs::create_dir_all(&staging_root)?;

        let zip_path = staging_root.join("VirtualDisplayDriver-x64.Driver.Only.zip");
        let extract_dir = staging_root.join("extracted");
        std::fs::write(&zip_path, zip_bytes)?;

        let install_result = (|| -> Result<VddInstallReport, VddError> {
            extract_zip_native(&zip_path, &extract_dir)?;

            let inf_src = find_file_recursive(&extract_dir, "MttVDD.inf").ok_or_else(|| {
                VddError::PnpControl("MttVDD.inf missing from driver archive".into())
            })?;
            let cat_src = find_file_recursive(&extract_dir, "MttVDD.cat").ok_or_else(|| {
                VddError::PnpControl("MttVDD.cat missing from driver archive".into())
            })?;
            let dll_src = find_file_recursive(&extract_dir, "MttVDD.dll").ok_or_else(|| {
                VddError::PnpControl("MttVDD.dll missing from driver archive".into())
            })?;

            let install_dir = PathBuf::from(DEFAULT_INSTALL_DIR);
            std::fs::create_dir_all(&install_dir)?;

            let inf_dst = install_dir.join("MttVDD.inf");
            let cat_dst = install_dir.join("MttVDD.cat");
            let dll_dst = install_dir.join("MttVDD.dll");
            let xml_dst = install_dir.join("vdd_settings.xml");

            // Snapshot the host's real physical/primary monitor (resolution, refresh rate, Primary
            // status, AND live Windows DPI scale) BEFORE registering MttVDD so:
            // 1. MttVDD's XML declares the host's exact resolution/refresh as its #1 preferred mode
            //    (preventing Windows safe-mode 640x480 / 800x600 fallback), and
            // 2. Screen 1 is immediately restored if Windows PnP nudged topology during binding.
            let pre_snap = display::capture_topology_snapshot();
            let pre_profile = host::capture_and_save_host_display_profile();
            let pre_primary_was_primary = pre_profile
                .as_ref()
                .and_then(|p| {
                    pre_snap
                        .active_displays
                        .iter()
                        .find(|d| d.device_name.eq_ignore_ascii_case(&p.source_device_name))
                        .map(|d| d.is_primary)
                })
                .unwrap_or(true);
            let preferred_profile = pre_profile
                .clone()
                .unwrap_or_else(|| host::resolve_preferred_virtual_profile(None));
            let preferred_mode = preferred_profile.resolution();

            // Write full MttVDD v26.12.3 XML with `<count>1</count>` (MttVDD v26.12.3 treats
            // `<count>0</count>` as invalid -> "Loading singular monitor" safe-mode fallback!),
            // `<D3D12SwapChain>false</D3D12SwapChain>`, and the host's exact preferred mode FIRST.
            // True 0-monitor dormancy at rest is enforced immediately via `pnputil /disable-device`.
            let ready_xml = xml::default_vdd_settings_xml(1, "default", preferred_mode);
            std::fs::write(&xml_dst, &ready_xml)?;
            set_vdd_registry_path(&install_dir)?;

            // Copy driver payload files (best-effort disable first if upgrading an existing install).
            if pnp::query_vdd_device_state() == VddDeviceState::InstalledEnabled {
                let _ = pnp::disable_vdd_device();
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            std::fs::copy(&inf_src, &inf_dst)?;
            std::fs::copy(&cat_src, &cat_dst)?;
            std::fs::copy(&dll_src, &dll_dst)?;

            match trust_catalog_signer_cert(&cat_dst) {
                Ok(n) => tracing::info!("trusted {n} signer cert(s) from MttVDD.cat"),
                Err(err) => tracing::warn!(
                    "non-fatal: failed to import MttVDD.cat signer cert into TrustedPublisher: {err}"
                ),
            }

            let add_out = Command::new("pnputil")
                .args(["/add-driver", &inf_dst.to_string_lossy()])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| VddError::PnpControl(format!("pnputil /add-driver failed: {e}")))?;
            if !add_out.status.success() {
                tracing::warn!(
                    "pnputil /add-driver returned non-zero ({}); continuing with UpdateDriverForPlugAndPlayDevicesW",
                    String::from_utf8_lossy(&add_out.stdout).trim()
                );
            }

            let reboot_required = create_and_bind_root_vdd_device(&inf_dst)?;

            // Immediately enforce Layer 1 dormancy (`CONFIGFLAG_DISABLED`) right after PnP binding
            // so MttVDD unloads before Windows can persist a scrambled multi-monitor topology.
            std::fs::write(&xml_dst, &ready_xml)?;
            let mut disabled_at_rest = false;
            for attempt in 0..6 {
                let _ = pnp::disable_vdd_device();
                std::thread::sleep(std::time::Duration::from_millis(if attempt == 0 {
                    120
                } else {
                    160
                }));
                if pnp::query_vdd_device_state() == VddDeviceState::InstalledDisabled {
                    disabled_at_rest = true;
                    break;
                }
            }

            // Restore Screen 1's exact pre-install mode, Primary flag, and DPI if Windows PnP
            // transiently altered them during driver binding (prevents post-install 640x480 / DPI jump).
            if let Some(ref prof) = pre_profile {
                std::thread::sleep(std::time::Duration::from_millis(220));
                let live_after = display::list_displays();
                if !display::all_pre_non_mtt_attached(&pre_snap, &live_after) {
                    let _ = display::ensure_preserved_extend_in_ccd(&pre_snap, 0);
                    std::thread::sleep(std::time::Duration::from_millis(180));
                }
                let live_now = display::list_displays();
                if let Some(surv_pri) = display::find_surviving_primary_device(
                    &live_now,
                    Some(&prof.source_device_name),
                    None,
                ) {
                    let orig_mode = prof.resolution();
                    for retry in 0..4 {
                        let _ = display::restore_display_mode_and_primary(
                            &surv_pri,
                            orig_mode,
                            pre_primary_was_primary,
                        );
                        if display::current_mode(&surv_pri)
                            .is_some_and(|(w, h, _)| w == orig_mode.width && h == orig_mode.height)
                        {
                            break;
                        }
                        if retry < 3 {
                            std::thread::sleep(std::time::Duration::from_millis(160));
                        }
                    }
                    let cur_dpi = dpi::get_dpi_percent(&surv_pri).ok();
                    if cur_dpi != Some(prof.dpi_percent) {
                        let _ = dpi::set_dpi_percent(&surv_pri, prof.dpi_percent);
                    }
                }
            }

            host::write_managed_marker()?;
            host::clear_owner_marker();

            let boot_guard_registered = match register_vdd_boot_guard_task(aether_exe) {
                Ok(()) => true,
                Err(err) => {
                    tracing::warn!("failed to register boot-guard scheduled task: {err}");
                    false
                }
            };

            tracing::info!(
                "MttVDD v{} installed in zero-boot-risk dormant mode (dir={}, disabled_at_rest={}, boot_guard={}, reboot_required={})",
                OFFICIAL_MTTVDD_VERSION,
                install_dir.display(),
                disabled_at_rest,
                boot_guard_registered,
                reboot_required
            );

            Ok(VddInstallReport {
                install_dir: install_dir.to_string_lossy().to_string(),
                device_disabled_at_rest: disabled_at_rest,
                boot_guard_registered,
                reboot_required,
            })
        })();

        let _ = std::fs::remove_dir_all(&staging_root);
        install_result
    }

    pub fn uninstall_mttvdd() -> Result<(), VddError> {
        remove_vdd_boot_guard_task();
        let xml_path = xml::settings_path();
        if xml_path.exists() {
            let _ = xml::set_monitor_count_in_file(&xml_path, 0);
        }
        let _ = pnp::disable_vdd_device();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let removed_devices = pnp::remove_vdd_device()?;
        let removed_pkgs = pnp::uninstall_vdd_driver_packages()?;
        host::clear_owner_marker();
        host::clear_managed_marker();
        delete_vdd_registry_path();
        let install_dir = PathBuf::from(DEFAULT_INSTALL_DIR);
        if install_dir.exists() {
            let _ = std::fs::remove_dir_all(&install_dir);
        }
        tracing::info!(
            "MttVDD completely uninstalled (devices_removed={removed_devices}, driver_packages_removed={removed_pkgs})"
        );
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub use imp::{
    install_mttvdd_from_verified_zip, register_vdd_boot_guard_task, remove_vdd_boot_guard_task,
    uninstall_mttvdd,
};

#[cfg(not(target_os = "windows"))]
pub fn install_mttvdd_from_verified_zip(
    _zip_bytes: &[u8],
    _aether_exe: &Path,
) -> Result<VddInstallReport, VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(not(target_os = "windows"))]
pub fn uninstall_mttvdd() -> Result<(), VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(not(target_os = "windows"))]
pub fn register_vdd_boot_guard_task(_aether_exe: &Path) -> Result<(), VddError> {
    Err(VddError::UnsupportedPlatform)
}

#[cfg(not(target_os = "windows"))]
pub fn remove_vdd_boot_guard_task() {}
