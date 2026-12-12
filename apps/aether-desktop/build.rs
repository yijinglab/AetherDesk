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

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.2.123".to_string());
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
        embed_windows_icon();
    }
}

/// Compiles `assets/aetherdesk.ico` into a standard Win32 binary `.res` file (RT_ICON +
/// RT_GROUP_ICON ID 1) in pure Rust and links it into `aether-desktop.exe`.
/// Works identically with both Windows `link.exe` and Linux `cargo-xwin` (`lld-link`)
/// without requiring `rc.exe`, `windres`, or extra build-dependency crates.
fn embed_windows_icon() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("assets").join("aetherdesk.ico");
    let ico = fs::read(&ico_path).expect("failed to read assets/aetherdesk.ico");
    assert!(ico.len() >= 6, "invalid ICO file: header too short");

    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(reserved == 0 && ico_type == 1 && count > 0, "invalid ICO header");
    assert!(ico.len() >= 6 + count * 16, "invalid ICO directory");

    let mut res = Vec::with_capacity(ico.len() + 512);

    // 32-byte empty Win32 .res file signature header
    write_res_entry(&mut res, 0, 0, &[], 0, 0);

    // Build RT_GROUP_ICON (type = 14, id = 1) payload while emitting each RT_ICON (type = 3)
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

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("aetherdesk.res");
    fs::write(&res_path, &res).expect("failed to write aetherdesk.res");
    println!("cargo:rustc-link-arg-bin=aether-desktop={}", res_path.display());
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
