use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-changed=ui/launcher.slint");
    println!("cargo:rerun-if-changed=assets/aetherdesk-256.png");
    println!("cargo:rerun-if-changed=assets/aetherdesk.ico");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    println!("cargo:rerun-if-env-changed=GITHUB_REF_NAME");

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.3.0-alpha.1".to_string());
    let app_ver = env::var("GITHUB_REF_NAME")
        .ok()
        .filter(|r| {
            let bytes = r.as_bytes();
            bytes.len() >= 2 && bytes[0] == b'v' && bytes[1].is_ascii_digit()
        })
        .unwrap_or_else(|| format!("v{pkg_ver}"));
    println!("cargo:rustc-env=AETHER_APP_VERSION={app_ver}");

    slint_build::compile("ui/launcher.slint").expect("failed to compile Slint launcher UI");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_resources(&pkg_ver);
    }
}

/// Compiles `assets/aetherdesk.ico` (RT_ICON + RT_GROUP_ICON), standard `VS_VERSION_INFO`
/// (`RT_VERSION`), and Windows 10/11 `RT_MANIFEST` (`asInvoker`, `PerMonitorV2`, `longPathAware`)
/// into a standard Win32 binary `.res` file in pure Rust and links it into `aether-desktop.exe`.
/// Works identically with both Windows `link.exe` and Linux `cargo-xwin` (`lld-link`)
/// without requiring `rc.exe`, `windres`, or extra build-dependency crates.
fn embed_windows_resources(pkg_ver: &str) {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("assets").join("aetherdesk.ico");
    let ico = fs::read(&ico_path).expect("failed to read assets/aetherdesk.ico");
    assert!(ico.len() >= 6, "invalid ICO file: header too short");

    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(reserved == 0 && ico_type == 1 && count > 0, "invalid ICO header");
    assert!(ico.len() >= 6 + count * 16, "invalid ICO directory");

    let mut res = Vec::with_capacity(ico.len() + 4096);

    // 32-byte empty Win32 .res file signature header
    write_res_entry(&mut res, 0, 0, &[], 0, 0);

    // 1. RT_ICON (type = 3) + RT_GROUP_ICON (type = 14, id = 1)
    let mut grp = Vec::with_capacity(6 + count * 14);
    grp.extend_from_slice(&ico[0..6]);

    for i in 0..count {
        let entry_off = 6 + i * 16;
        let entry = &ico[entry_off..entry_off + 16];
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let image_offset = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        let image_end = image_offset
            .checked_add(bytes_in_res)
            .expect("ICO entry overflow");
        assert!(image_end <= ico.len(), "ICO image slice out of bounds");

        let icon_id = (i + 1) as u16;
        write_res_entry(&mut res, 3, icon_id, &ico[image_offset..image_end], 0x0030, 0x0409);

        // GRPICONDIRENTRY: first 12 bytes identical to ICONDIRENTRY, followed by u16 resource ID
        grp.extend_from_slice(&entry[0..12]);
        grp.extend_from_slice(&icon_id.to_le_bytes());
    }

    write_res_entry(&mut res, 14, 1, &grp, 0x0030, 0x0409);

    // 2. RT_VERSION (type = 16, id = 1) — standard Windows PE VS_VERSION_INFO metadata
    let version_info = build_version_info_resource(pkg_ver);
    write_res_entry(&mut res, 16, 1, &version_info, 0x0030, 0x0409);

    // 3. RT_MANIFEST (type = 24, id = 1) — standard Windows 10/11 application manifest
    let (maj, min, pat) = parse_ver_triplet(pkg_ver);
    let manifest_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{maj}.{min}.{pat}.0" processorArchitecture="*" name="YijingLab.AetherDesk" type="win32"/>
  <description>AetherDesk Remote Desktop</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#
    );
    write_res_entry(&mut res, 24, 1, manifest_xml.as_bytes(), 0x0030, 0x0409);

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("aetherdesk.res");
    fs::write(&res_path, &res).expect("failed to write aetherdesk.res");
    println!("cargo:rustc-link-arg-bin=aether-desktop={}", res_path.display());
}

fn parse_ver_triplet(ver: &str) -> (u16, u16, u16) {
    let trimmed = ver.trim().trim_start_matches('v');
    let numeric = trimmed.split('-').next().unwrap_or(trimmed);
    let mut parts = numeric.split('.').map(|s| s.parse::<u16>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn push_utf16_nul(buf: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
}

/// Builds one Win32 `VS_VERSIONINFO` hierarchy node with exact 4-byte DWORD alignment.
fn build_ver_node(
    key: &str,
    w_type: u16,
    w_value_len: u16,
    value_bytes: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // wLength (patched at end)
    out.extend_from_slice(&w_value_len.to_le_bytes());
    out.extend_from_slice(&w_type.to_le_bytes());
    push_utf16_nul(&mut out, key);
    if !value_bytes.is_empty() {
        pad4(&mut out);
        out.extend_from_slice(value_bytes);
    }
    for child in children {
        pad4(&mut out);
        out.extend_from_slice(child);
    }
    let total_len = u16::try_from(out.len()).expect("VS_VERSIONINFO node exceeds u16::MAX");
    out[0..2].copy_from_slice(&total_len.to_le_bytes());
    out
}

fn build_ver_string_entry(key: &str, val: &str) -> Vec<u8> {
    let utf16: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
    let mut val_bytes = Vec::with_capacity(utf16.len() * 2);
    for u in &utf16 {
        val_bytes.extend_from_slice(&u.to_le_bytes());
    }
    // Per Microsoft `String` structure spec, `wValueLength` is in WCHARs (including NUL).
    build_ver_node(key, 1, utf16.len() as u16, &val_bytes, &[])
}

fn build_version_info_resource(pkg_ver: &str) -> Vec<u8> {
    let (maj, min, pat) = parse_ver_triplet(pkg_ver);
    let ver_str = format!("{maj}.{min}.{pat}.0");
    let ver_ms: u32 = ((u32::from(maj)) << 16) | u32::from(min);
    let ver_ls: u32 = (u32::from(pat)) << 16;

    // 52-byte VS_FIXEDFILEINFO
    let mut fixed = Vec::with_capacity(52);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
    fixed.extend_from_slice(&0x0000_003Fu32.to_le_bytes()); // dwFileFlagsMask
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS (VOS_NT_WINDOWS32)
    fixed.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // dwFileType (VFT_APP)
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS

    let strings = vec![
        build_ver_string_entry("CompanyName", "YijingLab"),
        build_ver_string_entry("FileDescription", "AetherDesk Remote Desktop"),
        build_ver_string_entry("FileVersion", &ver_str),
        build_ver_string_entry("InternalName", "aether-desktop"),
        build_ver_string_entry("LegalCopyright", "Copyright (c) 2026 YijingLab (MIT License)"),
        build_ver_string_entry("OriginalFilename", "aether-desktop.exe"),
        build_ver_string_entry("ProductName", "AetherDesk"),
        build_ver_string_entry("ProductVersion", &ver_str),
    ];
    let string_table = build_ver_node("040904b0", 1, 0, &[], &strings);
    let string_file_info = build_ver_node("StringFileInfo", 1, 0, &[], &[string_table]);

    let translation_val = [0x09u8, 0x04, 0xB0, 0x04]; // Lang 0x0409 (en-US), Codepage 0x04B0 (UTF-16)
    let var_entry = build_ver_node("Translation", 0, 4, &translation_val, &[]);
    let var_file_info = build_ver_node("VarFileInfo", 1, 0, &[], &[var_entry]);

    build_ver_node(
        "VS_VERSION_INFO",
        0,
        fixed.len() as u16,
        &fixed,
        &[string_file_info, var_file_info],
    )
}

fn write_res_entry(
    out: &mut Vec<u8>,
    res_type: u16,
    res_id: u16,
    data: &[u8],
    memory_flags: u16,
    lang_id: u16,
) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes());               // HeaderSize
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());           // TYPE ordinal prefix
    out.extend_from_slice(&res_type.to_le_bytes());            // TYPE ID
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());           // NAME ordinal prefix
    out.extend_from_slice(&res_id.to_le_bytes());              // NAME ID
    out.extend_from_slice(&0u32.to_le_bytes());                // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes());        // MemoryFlags
    out.extend_from_slice(&lang_id.to_le_bytes());             // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes());                // Version
    out.extend_from_slice(&0u32.to_le_bytes());                // Characteristics
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}
