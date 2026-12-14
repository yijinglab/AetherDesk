//! Pure-Rust parser and minimal-diff editor for `Virtual-Display-Driver`'s `vdd_settings.xml`.
//!
//! Default path on Windows: `C:\VirtualDisplayDriver\vdd_settings.xml`
//! (overridable via the `AETHER_VDD_SETTINGS_PATH` environment variable).

use crate::{VddError, VddResolution};
use std::path::{Path, PathBuf};

/// Default location of Virtual-Display-Driver's XML configuration file on Windows.
pub const DEFAULT_VDD_SETTINGS_PATH: &str = r"C:\VirtualDisplayDriver\vdd_settings.xml";

/// Alternative locations used by modern `Virtual-Display-Driver` (`MttVDD`) and `IddSampleDriver`
/// installers on Windows when `C:\VirtualDisplayDriver\vdd_settings.xml` does not exist yet.
const ALT_VDD_SETTINGS_PATHS: &[&str] = &[
    r"C:\Program Files\Virtual Display Driver\vdd_settings.xml",
    r"C:\VirtualDisplayDriver\vdd_settings.xml",
    r"C:\IddSampleDriver\vdd_settings.xml",
];

const VDD_BINARY_MARKERS: &[&str] = &[
    "MttVDD.dll",
    "IddSampleDriver.dll",
    "MttVDD.inf",
    "VirtualDisplayDriver.inf",
    "IddSampleDriver.inf",
];

/// Escapes XML special characters for text elements such as `<friendlyname>`.
pub fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn registry_vdd_settings_paths() -> Vec<PathBuf> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: isize) -> i32;
    }

    const HKEY_LOCAL_MACHINE: isize = (0x8000_0002u32 as i32) as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;

    let subkeys = [
        r"SOFTWARE\MikeTheTech\VirtualDisplayDriver",
        r"SOFTWARE\VirtualDisplayDriver",
    ];
    let value_names = ["VDDPATH", "vddpath", "SettingsPath", "InstallPath"];
    let mut out = Vec::new();

    for sub in subkeys {
        let sub_w: Vec<u16> = sub.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: isize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                sub_w.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc != 0 || hkey == 0 {
            continue;
        }
        for val_name in value_names {
            let val_w: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut reg_type: u32 = 0;
            let mut buf = [0u16; 520];
            let mut cb_data = (buf.len() * 2) as u32;
            let qrc = unsafe {
                RegQueryValueExW(
                    hkey,
                    val_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut reg_type,
                    buf.as_mut_ptr() as *mut u8,
                    &mut cb_data,
                )
            };
            if qrc == 0 && (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ) && cb_data >= 2 {
                let u16_len = (cb_data as usize / 2).min(buf.len());
                let end = buf[..u16_len]
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(u16_len);
                let raw = String::from_utf16_lossy(&buf[..end]).trim().trim_matches('"').to_string();
                if !raw.is_empty() {
                    let candidate = if raw.to_ascii_lowercase().ends_with(".xml") {
                        PathBuf::from(raw)
                    } else {
                        PathBuf::from(raw).join("vdd_settings.xml")
                    };
                    if !out.iter().any(|p: &PathBuf| paths_equal_ci(p, &candidate)) {
                        out.push(candidate);
                    }
                }
            }
        }
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
fn registry_vdd_settings_paths() -> Vec<PathBuf> {
    Vec::new()
}

fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

fn dir_has_vdd_binaries(xml_path: &Path) -> bool {
    let Some(dir) = xml_path.parent() else {
        return false;
    };
    VDD_BINARY_MARKERS.iter().any(|name| dir.join(name).exists())
}

/// Ordered candidate `vdd_settings.xml` paths combining Windows Registry (`VDDPATH` /
/// `SettingsPath`) and standard `Virtual-Display-Driver` install folders.
pub fn candidate_settings_paths() -> Vec<PathBuf> {
    let mut out = registry_vdd_settings_paths();
    for raw in ALT_VDD_SETTINGS_PATHS {
        let p = PathBuf::from(raw);
        if !out.iter().any(|existing| paths_equal_ci(existing, &p)) {
            out.push(p);
        }
    }
    out
}

/// Resolves the active `vdd_settings.xml` path (honoring `AETHER_VDD_SETTINGS_PATH` if set, then
/// `HKLM\SOFTWARE\MikeTheTech\VirtualDisplayDriver` `VDDPATH`, then directories containing the
/// installed driver binaries, then existing `Program Files\Virtual Display Driver` / default paths).
pub fn settings_path() -> PathBuf {
    if let Some(custom) = std::env::var_os("AETHER_VDD_SETTINGS_PATH") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    let reg_paths = registry_vdd_settings_paths();
    for p in &reg_paths {
        if p.exists() || p.parent().is_some_and(Path::exists) {
            return p.clone();
        }
    }
    let candidates = candidate_settings_paths();
    if let Some(with_bin) = candidates.iter().find(|p| dir_has_vdd_binaries(p)) {
        return with_bin.clone();
    }
    if let Some(existing) = candidates.iter().find(|p| p.exists()) {
        return existing.clone();
    }
    PathBuf::from(DEFAULT_VDD_SETTINGS_PATH)
}

/// Keeps any pre-existing secondary `vdd_settings.xml` (e.g. a legacy shadow file left under
/// `C:\VirtualDisplayDriver\vdd_settings.xml` while the driver lives in `Program Files`) in sync
/// with the primary XML so `MttVDD` never reads a stale `<count>0</count>` copy.
fn sync_secondary_settings_files(primary: &Path, content: &str) {
    if std::env::var_os("AETHER_VDD_SETTINGS_PATH").is_some_and(|v| !v.is_empty()) {
        return;
    }
    let candidates = candidate_settings_paths();
    if !candidates.iter().any(|c| paths_equal_ci(c, primary)) {
        return;
    }
    for cand in candidates {
        if !paths_equal_ci(&cand, primary) && cand.exists() {
            if let Err(err) = std::fs::write(&cand, content) {
                tracing::debug!(
                    "failed to mirror vdd_settings.xml to secondary {}: {err}",
                    cand.display()
                );
            }
        }
    }
}

/// Parses `<monitors>...<count>N</count>...</monitors>` from `vdd_settings.xml`.
pub fn parse_monitor_count(xml: &str) -> Option<u32> {
    let monitors_start = xml.find("<monitors>")?;
    let monitors_end = xml[monitors_start..].find("</monitors>")? + monitors_start;
    let block = &xml[monitors_start..monitors_end];
    extract_tag_u32(block, "count")
}

/// Updates `<count>N</count>` inside `<monitors>...</monitors>`.
pub fn set_monitor_count(xml: &str, count: u32) -> Result<String, VddError> {
    let monitors_start = xml
        .find("<monitors>")
        .ok_or_else(|| VddError::XmlFormat("missing <monitors> section".into()))?;
    let monitors_end = xml[monitors_start..]
        .find("</monitors>")
        .map(|off| monitors_start + off)
        .ok_or_else(|| VddError::XmlFormat("missing </monitors> closing tag".into()))?;

    let block = &xml[monitors_start..monitors_end];
    let open_rel = block
        .find("<count>")
        .ok_or_else(|| VddError::XmlFormat("missing <count> inside <monitors>".into()))?;
    let close_rel = block[open_rel..]
        .find("</count>")
        .map(|off| open_rel + off)
        .ok_or_else(|| VddError::XmlFormat("missing </count> inside <monitors>".into()))?;

    let value_start = monitors_start + open_rel + "<count>".len();
    let value_end = monitors_start + close_rel;

    let mut out = String::with_capacity(xml.len() + 8);
    out.push_str(&xml[..value_start]);
    out.push_str(&count.to_string());
    out.push_str(&xml[value_end..]);
    Ok(out)
}

/// Returns `true` if `mode` is already declared in `<resolutions>...</resolutions>`
/// (either with an exact `<refresh_rate>` or covered by a `<g_refresh_rate>` in `<global>`).
pub fn has_resolution(xml: &str, mode: VddResolution) -> bool {
    let global_has_hz = parse_global_refresh_rates(xml).contains(&mode.refresh_hz);

    let Some(res_start) = xml.find("<resolutions>") else {
        return false;
    };
    let Some(res_end_rel) = xml[res_start..].find("</resolutions>") else {
        return false;
    };
    let mut cursor = &xml[res_start..res_start + res_end_rel];

    while let Some(item_start) = cursor.find("<resolution>") {
        let rest = &cursor[item_start + "<resolution>".len()..];
        let Some(item_end) = rest.find("</resolution>") else {
            break;
        };
        let item = &rest[..item_end];
        let w = extract_tag_u32(item, "width");
        let h = extract_tag_u32(item, "height");
        let hz = extract_tag_u32(item, "refresh_rate");
        if w == Some(mode.width) && h == Some(mode.height) {
            if hz == Some(mode.refresh_hz) || global_has_hz {
                return true;
            }
        }
        cursor = &rest[item_end + "</resolution>".len()..];
    }
    false
}

/// Ensures `mode` is present in `<resolutions>...</resolutions>` (minimal-diff insertion before
/// `</resolutions>`). Returns `(updated_xml, changed)`.
pub fn ensure_resolution(xml: &str, mode: VddResolution) -> Result<(String, bool), VddError> {
    if has_resolution(xml, mode) {
        return Ok((xml.to_string(), false));
    }

    let close_pos = xml
        .find("</resolutions>")
        .ok_or_else(|| VddError::XmlFormat("missing </resolutions> section".into()))?;

    let entry = format!(
        "        <resolution>\n            <width>{}</width>\n            <height>{}</height>\n            <refresh_rate>{}</refresh_rate>\n        </resolution>\n    ",
        mode.width, mode.height, mode.refresh_hz
    );

    let mut out = String::with_capacity(xml.len() + entry.len());
    out.push_str(&xml[..close_pos]);
    out.push_str(&entry);
    out.push_str(&xml[close_pos..]);
    Ok((out, true))
}

/// Standard mode pool provisioned once when AetherDesk creates its virtual display, so runtime
/// resizes only snap between advertised modes (`ChangeDisplaySettingsExW`) and never need a
/// driver reload. 16:9, 16:10, ultrawide and Surface 3:2 families.
pub const STANDARD_RESOLUTION_POOL: &[(u32, u32)] = &[
    (1920, 1080),
    (2560, 1440),
    (3840, 2160),
    (1600, 900),
    (1280, 720),
    (1440, 900),
    (1920, 1200),
    (2560, 1600),
    (3840, 2400),
    (2560, 1080),
    (3440, 1440),
    (2736, 1824),
];

/// Merges [`STANDARD_RESOLUTION_POOL`] (at 60 Hz) plus `extra` into `xml`, inserting only
/// missing entries so user-tuned HDR / refresh / custom modes are preserved.
pub fn ensure_resolution_pool(xml: &str, extra: VddResolution) -> Result<(String, bool), VddError> {
    let mut out = xml.to_string();
    let mut changed = false;
    let pool = STANDARD_RESOLUTION_POOL
        .iter()
        .map(|&(w, h)| VddResolution::clamped(w, h, 60))
        .chain(std::iter::once(extra));
    for mode in pool {
        let (next, c) = ensure_resolution(&out, mode)?;
        out = next;
        changed |= c;
    }
    Ok((out, changed))
}

/// File variant of [`ensure_resolution_pool`]; creates a default file when missing.
pub fn ensure_resolution_pool_in_file(path: &Path, extra: VddResolution) -> Result<bool, VddError> {
    let existing = if path.exists() {
        std::fs::read_to_string(path)?
    } else {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        default_vdd_settings_xml(1, "default", extra)
    };
    let (updated, changed) = ensure_resolution_pool(&existing, extra)?;
    if changed || !path.exists() {
        std::fs::write(path, &updated)?;
        sync_secondary_settings_files(path, &updated);
    }
    Ok(changed)
}

/// Generates a complete `MttVDD v26.12.3`-compatible `vdd_settings.xml` with `initial` placed
/// FIRST as the #1 preferred resolution and `<preferred_mode>` fallback (so Windows never defaults
/// a fresh virtual display to 640x480 / 800x600 safe mode) and `<D3D12SwapChain>false</D3D12SwapChain>`.
pub fn default_vdd_settings_xml(count: u32, gpu_name: &str, initial: VddResolution) -> String {
    let escaped_gpu = escape_xml_text(gpu_name);
    let mut global_rates: Vec<u32> = vec![60, 90, 120, 144, 165, 240];
    if initial.refresh_hz >= VddResolution::MIN_HZ && !global_rates.contains(&initial.refresh_hz) {
        global_rates.push(initial.refresh_hz);
        global_rates.sort_unstable();
    }
    let global_rates_xml: String = global_rates
        .iter()
        .map(|hz| format!("        <g_refresh_rate>{hz}</g_refresh_rate>\n"))
        .collect();

    let mut ordered_modes: Vec<VddResolution> = Vec::with_capacity(14);
    ordered_modes.push(initial);
    for &(w, h) in &[
        (3840, 2160),
        (2560, 1440),
        (1920, 1080),
        (2560, 1600),
        (1920, 1200),
        (3440, 1440),
        (2880, 1800),
        (2736, 1824),
        (1600, 900),
        (1366, 768),
        (1280, 720),
    ] {
        if !ordered_modes.iter().any(|m| m.width == w && m.height == h) {
            ordered_modes.push(VddResolution::clamped(w, h, 60));
        }
    }
    let resolutions_xml: String = ordered_modes
        .iter()
        .map(|m| {
            format!(
                "        <resolution>\n            <width>{}</width>\n            <height>{}</height>\n            <refresh_rate>{}</refresh_rate>\n        </resolution>\n",
                m.width, m.height, m.refresh_hz
            )
        })
        .collect();

    format!(
        r#"<?xml version='1.0' encoding='utf-8'?>
<vdd_settings>
    <monitors>
        <count>{count}</count>
    </monitors>
    <gpu>
        <friendlyname>{escaped_gpu}</friendlyname>
    </gpu>
    <global>
{global_rates_xml}    </global>
    <resolutions>
{resolutions_xml}    </resolutions>
    <logging>
        <SendLogsThroughPipe>true</SendLogsThroughPipe>
        <logging>false</logging>
        <debuglogging>false</debuglogging>
    </logging>
    <colour>
        <SDR10bit>false</SDR10bit>
        <HDRPlus>false</HDRPlus>
        <ColourFormat>RGB</ColourFormat>
    </colour>
    <cursor>
        <HardwareCursor>true</HardwareCursor>
        <CursorMaxX>128</CursorMaxX>
        <CursorMaxY>128</CursorMaxY>
        <AlphaCursorSupport>true</AlphaCursorSupport>
        <XorCursorSupportLevel>2</XorCursorSupportLevel>
    </cursor>
    <edid>
        <CustomEdid>false</CustomEdid>
        <CustomDisplayId>false</CustomDisplayId>
        <PreventSpoof>false</PreventSpoof>
        <EdidCeaOverride>false</EdidCeaOverride>
    </edid>
    <iddcx>
        <D3D12SwapChain>false</D3D12SwapChain>
        <VirtualI2c>false</VirtualI2c>
        <StaticDesktopReencodeFrameCount>0</StaticDesktopReencodeFrameCount>
    </iddcx>
    <edid_integration>
        <enabled>false</enabled>
        <auto_configure_from_edid>false</auto_configure_from_edid>
        <edid_profile_path>EDID/monitor_profile.xml</edid_profile_path>
        <override_manual_settings>false</override_manual_settings>
        <fallback_on_error>true</fallback_on_error>
    </edid_integration>
    <auto_resolutions>
        <enabled>false</enabled>
        <source_priority>manual</source_priority>
        <edid_mode_filtering>
            <min_refresh_rate>24</min_refresh_rate>
            <max_refresh_rate>240</max_refresh_rate>
            <exclude_fractional_rates>false</exclude_fractional_rates>
            <min_resolution_width>640</min_resolution_width>
            <min_resolution_height>480</min_resolution_height>
            <max_resolution_width>7680</max_resolution_width>
            <max_resolution_height>4320</max_resolution_height>
        </edid_mode_filtering>
        <preferred_mode>
            <use_edid_preferred>false</use_edid_preferred>
            <fallback_width>{pref_w}</fallback_width>
            <fallback_height>{pref_h}</fallback_height>
            <fallback_refresh>{pref_hz}</fallback_refresh>
        </preferred_mode>
    </auto_resolutions>
    <color_advanced>
        <bit_depth_management>
            <auto_select_from_color_space>false</auto_select_from_color_space>
            <force_bit_depth>8</force_bit_depth>
            <fp16_surface_support>true</fp16_surface_support>
        </bit_depth_management>
        <color_format_extended>
            <sdr_white_level>80.0</sdr_white_level>
        </color_format_extended>
    </color_advanced>
</vdd_settings>
"#,
        pref_w = initial.width,
        pref_h = initial.height,
        pref_hz = initial.refresh_hz,
    )
}

/// Ensures `preferred` is listed FIRST inside `<resolutions>`, ensures its refresh rate is in
/// `<global>`, updates `<preferred_mode>` fallback fields if present, and keeps
/// `<D3D12SwapChain>false</D3D12SwapChain>`.
pub fn ensure_preferred_mode_first(
    xml: &str,
    preferred: VddResolution,
) -> Result<(String, bool), VddError> {
    let mut out = xml.to_string();
    let mut changed = false;

    // 1. Ensure preferred refresh rate + high refresh rates exist in <global>.
    if let Some(glob_start) = out.find("<global>") {
        if let Some(glob_end_rel) = out[glob_start..].find("</global>") {
            let existing_rates = parse_global_refresh_rates(&out);
            let mut missing = Vec::new();
            for hz in [60u32, 90, 120, 144, 165, 240, preferred.refresh_hz] {
                if hz >= VddResolution::MIN_HZ
                    && !existing_rates.contains(&hz)
                    && !missing.contains(&hz)
                {
                    missing.push(hz);
                }
            }
            if !missing.is_empty() {
                let insert_pos = glob_start + glob_end_rel;
                let extra: String = missing
                    .iter()
                    .map(|hz| format!("        <g_refresh_rate>{hz}</g_refresh_rate>\n    "))
                    .collect();
                let mut next = String::with_capacity(out.len() + extra.len());
                next.push_str(&out[..insert_pos]);
                next.push_str(&extra);
                next.push_str(&out[insert_pos..]);
                out = next;
                changed = true;
            }
        }
    }

    // 2. Check whether the very first <resolution> block already matches `preferred`.
    let res_open = out
        .find("<resolutions>")
        .ok_or_else(|| VddError::XmlFormat("missing <resolutions> section".into()))?;
    let res_body_start = res_open + "<resolutions>".len();
    let res_close = out[res_body_start..]
        .find("</resolutions>")
        .map(|off| res_body_start + off)
        .ok_or_else(|| VddError::XmlFormat("missing </resolutions> section".into()))?;
    let body = &out[res_body_start..res_close];
    let first_matches = body
        .find("<resolution>")
        .and_then(|s| {
            let rest = &body[s + "<resolution>".len()..];
            let e = rest.find("</resolution>")?;
            let item = &rest[..e];
            Some(
                extract_tag_u32(item, "width") == Some(preferred.width)
                    && extract_tag_u32(item, "height") == Some(preferred.height)
                    && extract_tag_u32(item, "refresh_rate") == Some(preferred.refresh_hz),
            )
        })
        .unwrap_or(false);

    if !first_matches {
        // Remove any existing duplicate of (preferred.width, preferred.height) before prepending.
        let mut kept = String::with_capacity(body.len());
        let mut cursor = body;
        while let Some(s) = cursor.find("<resolution>") {
            let after_open = &cursor[s + "<resolution>".len()..];
            let Some(e) = after_open.find("</resolution>") else {
                kept.push_str(cursor);
                cursor = "";
                break;
            };
            let item = &after_open[..e];
            let is_dup = extract_tag_u32(item, "width") == Some(preferred.width)
                && extract_tag_u32(item, "height") == Some(preferred.height);
            let block_end = s + "<resolution>".len() + e + "</resolution>".len();
            if is_dup {
                let prefix = &cursor[..s];
                if let Some(nl) = prefix.rfind('\n') {
                    kept.push_str(&prefix[..nl]);
                }
            } else {
                kept.push_str(&cursor[..block_end]);
            }
            cursor = &cursor[block_end..];
        }
        kept.push_str(cursor);

        let entry = format!(
            "\n        <resolution>\n            <width>{}</width>\n            <height>{}</height>\n            <refresh_rate>{}</refresh_rate>\n        </resolution>",
            preferred.width, preferred.height, preferred.refresh_hz
        );
        let mut next = String::with_capacity(out.len() + entry.len());
        next.push_str(&out[..res_body_start]);
        next.push_str(&entry);
        next.push_str(&kept);
        next.push_str(&out[res_close..]);
        out = next;
        changed = true;
    }

    // 3. Keep <preferred_mode> fallback aligned when present in v26+ XML.
    for (tag, val) in [
        ("fallback_width", preferred.width.to_string()),
        ("fallback_height", preferred.height.to_string()),
        ("fallback_refresh", preferred.refresh_hz.to_string()),
    ] {
        if let Some((next, c)) = upsert_tag_in_section(&out, "preferred_mode", tag, &val, false) {
            out = next;
            changed |= c;
        }
    }

    let (safe_xml, d3d_changed) = disable_d3d12_swapchain(&out);
    out = safe_xml;
    changed |= d3d_changed;

    Ok((out, changed))
}

/// File variant of [`ensure_preferred_mode_first`].
pub fn ensure_preferred_mode_first_in_file(
    path: &Path,
    preferred: VddResolution,
) -> Result<bool, VddError> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let xml = default_vdd_settings_xml(1, "default", preferred);
        std::fs::write(path, &xml)?;
        sync_secondary_settings_files(path, &xml);
        return Ok(true);
    }
    let existing = std::fs::read_to_string(path)?;
    let (updated, changed) = ensure_preferred_mode_first(&existing, preferred)?;
    if changed {
        std::fs::write(path, &updated)?;
        sync_secondary_settings_files(path, &updated);
    }
    Ok(changed)
}

/// Ensures `mode` is saved in `path` on disk, creating the parent directory and a default file
/// if necessary. Returns `true` if the file was modified.
pub fn ensure_resolution_in_file(path: &Path, mode: VddResolution) -> Result<bool, VddError> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let xml = default_vdd_settings_xml(1, "default", mode);
        std::fs::write(path, &xml)?;
        sync_secondary_settings_files(path, &xml);
        return Ok(true);
    }

    let existing = std::fs::read_to_string(path)?;
    let (updated, changed) = ensure_resolution(&existing, mode)?;
    if changed {
        std::fs::write(path, &updated)?;
        sync_secondary_settings_files(path, &updated);
    }
    Ok(changed)
}


/// Parses `<gpu>...<friendlyname>...</friendlyname>...</gpu>` from `vdd_settings.xml`.
pub fn parse_gpu_friendly_name(xml: &str) -> Option<String> {
    let gpu_start = xml.find("<gpu>")?;
    let gpu_end = xml[gpu_start..].find("</gpu>")? + gpu_start;
    let block = &xml[gpu_start..gpu_end];
    let open = block.find("<friendlyname>")? + "<friendlyname>".len();
    let close = block[open..].find("</friendlyname>")? + open;
    Some(block[open..close].trim().to_string())
}

/// Updates `<friendlyname>...</friendlyname>` inside `<gpu>...</gpu>`.
pub fn set_gpu_friendly_name(xml: &str, friendly_name: &str) -> Result<String, VddError> {
    let escaped = escape_xml_text(friendly_name);
    let gpu_start = xml
        .find("<gpu>")
        .ok_or_else(|| VddError::XmlFormat("missing <gpu> section".into()))?;
    let gpu_end = xml[gpu_start..]
        .find("</gpu>")
        .map(|off| gpu_start + off)
        .ok_or_else(|| VddError::XmlFormat("missing </gpu> closing tag".into()))?;
    let block = &xml[gpu_start..gpu_end];
    let open_rel = block
        .find("<friendlyname>")
        .ok_or_else(|| VddError::XmlFormat("missing <friendlyname> inside <gpu>".into()))?;
    let close_rel = block[open_rel..]
        .find("</friendlyname>")
        .map(|off| open_rel + off)
        .ok_or_else(|| VddError::XmlFormat("missing </friendlyname> inside <gpu>".into()))?;

    let val_start = gpu_start + open_rel + "<friendlyname>".len();
    let val_end = gpu_start + close_rel;
    let mut out = String::with_capacity(xml.len() + escaped.len());
    out.push_str(&xml[..val_start]);
    out.push_str(&escaped);
    out.push_str(&xml[val_end..]);
    Ok(out)
}

/// Upgrades an existing `vdd_settings.xml` (both legacy `<options>` and modern v25+ `<cursor>`
/// schemas) so AetherDesk-owned `MttVDD` 4K virtual displays always advertise an `IddCx` hardware
/// cursor plane (`<HardwareCursor>true</HardwareCursor>`, `<AlphaCursorSupport>true</AlphaCursorSupport>`,
/// `<CursorMaxX/Y> >= 128` for 4K 200%-300% High-DPI sprites, `<XorCursorSupportLevel> >= 2`).
pub fn ensure_hardware_cursor(xml: &str) -> Result<(String, bool), VddError> {
    let mut out = xml.to_string();
    let mut changed = false;

    // 1. Legacy MttVDD v23/v24 `<options><HardwareCursor>false</HardwareCursor></options>`.
    if let Some((next, c)) = upsert_tag_in_section(&out, "options", "HardwareCursor", "true", true) {
        out = next;
        changed |= c;
    }

    // 2. Modern MttVDD v24.12+/v25+ `<cursor>...</cursor>` block.
    if out.contains("<cursor>") && out.contains("</cursor>") {
        for (tag, val) in [
            ("HardwareCursor", "true"),
            ("AlphaCursorSupport", "true"),
        ] {
            if let Some((next, c)) = upsert_tag_in_section(&out, "cursor", tag, val, false) {
                out = next;
                changed |= c;
            }
        }
        for (tag, min_val) in [
            ("CursorMaxX", 128u32),
            ("CursorMaxY", 128u32),
            ("XorCursorSupportLevel", 2u32),
        ] {
            if let Some((next, c)) = ensure_min_u32_tag_in_section(&out, "cursor", tag, min_val) {
                out = next;
                changed |= c;
            }
        }
    } else {
        let close_pos = out
            .find("</vdd_settings>")
            .ok_or_else(|| VddError::XmlFormat("missing </vdd_settings> closing tag".into()))?;
        let block = concat!(
            "    <cursor>
",
            "        <HardwareCursor>true</HardwareCursor>
",
            "        <CursorMaxX>128</CursorMaxX>
",
            "        <CursorMaxY>128</CursorMaxY>
",
            "        <AlphaCursorSupport>true</AlphaCursorSupport>
",
            "        <XorCursorSupportLevel>2</XorCursorSupportLevel>
",
            "    </cursor>
",
        );
        let mut next = String::with_capacity(out.len() + block.len());
        next.push_str(&out[..close_pos]);
        next.push_str(block);
        next.push_str(&out[close_pos..]);
        out = next;
        changed = true;
    }

    Ok((out, changed))
}

/// File variant of [`ensure_hardware_cursor`]; creates a default settings file if missing.
pub fn ensure_hardware_cursor_in_file(path: &Path) -> Result<bool, VddError> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let xml = default_vdd_settings_xml(1, "default", VddResolution::clamped(1920, 1080, 60));
        std::fs::write(path, &xml)?;
        sync_secondary_settings_files(path, &xml);
        return Ok(true);
    }
    let existing = std::fs::read_to_string(path)?;
    let (updated, changed) = ensure_hardware_cursor(&existing)?;
    if changed {
        std::fs::write(path, &updated)?;
        sync_secondary_settings_files(path, &updated);
    }
    Ok(changed)
}

fn upsert_tag_in_section(
    xml: &str,
    section: &str,
    tag: &str,
    desired: &str,
    only_if_tag_present: bool,
) -> Option<(String, bool)> {
    let sec_open = format!("<{section}>");
    let sec_close = format!("</{section}>");
    let sec_start = xml.find(&sec_open)?;
    let sec_end = xml[sec_start..].find(&sec_close)? + sec_start;
    let block = &xml[sec_start..sec_end];

    let tag_open = format!("<{tag}>");
    let tag_close = format!("</{tag}>");
    if let Some(open_rel) = block.find(&tag_open) {
        let val_rel = open_rel + tag_open.len();
        let close_rel = block[val_rel..].find(&tag_close)? + val_rel;
        let cur = block[val_rel..close_rel].trim();
        if cur.eq_ignore_ascii_case(desired) {
            return Some((xml.to_string(), false));
        }
        let abs_start = sec_start + val_rel;
        let abs_end = sec_start + close_rel;
        let mut out = String::with_capacity(xml.len() + desired.len());
        out.push_str(&xml[..abs_start]);
        out.push_str(desired);
        out.push_str(&xml[abs_end..]);
        Some((out, true))
    } else if only_if_tag_present {
        Some((xml.to_string(), false))
    } else {
        let entry = format!("    <{tag}>{desired}</{tag}>
    ");
        let mut out = String::with_capacity(xml.len() + entry.len());
        out.push_str(&xml[..sec_end]);
        out.push_str(&entry);
        out.push_str(&xml[sec_end..]);
        Some((out, true))
    }
}

fn ensure_min_u32_tag_in_section(
    xml: &str,
    section: &str,
    tag: &str,
    min_val: u32,
) -> Option<(String, bool)> {
    let sec_open = format!("<{section}>");
    let sec_close = format!("</{section}>");
    let sec_start = xml.find(&sec_open)?;
    let sec_end = xml[sec_start..].find(&sec_close)? + sec_start;
    let block = &xml[sec_start..sec_end];

    if let Some(cur) = extract_tag_u32(block, tag) {
        if cur >= min_val {
            return Some((xml.to_string(), false));
        }
    }
    let val_str = min_val.to_string();
    upsert_tag_in_section(xml, section, tag, &val_str, false)
}

/// Disables `<D3D12SwapChain>true</D3D12SwapChain>` if present (improves stability on older GPUs).
pub fn disable_d3d12_swapchain(xml: &str) -> (String, bool) {
    if xml.contains("<D3D12SwapChain>true</D3D12SwapChain>") {
        (
            xml.replace(
                "<D3D12SwapChain>true</D3D12SwapChain>",
                "<D3D12SwapChain>false</D3D12SwapChain>",
            ),
            true,
        )
    } else {
        (xml.to_string(), false)
    }
}

/// Ensures `<D3D12SwapChain>false</D3D12SwapChain>` in `path` on disk (avoiding WDDM / D3D12
/// boot and black-screen compatibility issues on older or hybrid GPUs).
pub fn ensure_safe_iddcx_in_file(path: &Path) -> Result<bool, VddError> {
    if !path.exists() {
        return Ok(false);
    }
    let existing = std::fs::read_to_string(path)?;
    let (updated, changed) = disable_d3d12_swapchain(&existing);
    if changed {
        std::fs::write(path, &updated)?;
        sync_secondary_settings_files(path, &updated);
    }
    Ok(changed)
}

/// Writes `<monitors><count>N</count></monitors>` directly to `path`.
pub fn set_monitor_count_in_file(path: &Path, count: u32) -> Result<(), VddError> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let xml = default_vdd_settings_xml(count, "default", VddResolution::clamped(1920, 1080, 60));
        std::fs::write(path, &xml)?;
        sync_secondary_settings_files(path, &xml);
        return Ok(());
    }
    let existing = std::fs::read_to_string(path)?;
    let updated = set_monitor_count(&existing, count)?;
    std::fs::write(path, &updated)?;
    sync_secondary_settings_files(path, &updated);
    Ok(())
}

/// Writes `<gpu><friendlyname>...</friendlyname></gpu>` (and disables D3D12SwapChain if enabled).
pub fn set_gpu_in_file(path: &Path, friendly_name: &str) -> Result<bool, VddError> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let xml = default_vdd_settings_xml(1, friendly_name, VddResolution::clamped(1920, 1080, 60));
        std::fs::write(path, &xml)?;
        sync_secondary_settings_files(path, &xml);
        return Ok(true);
    }
    let existing = std::fs::read_to_string(path)?;
    let cur = parse_gpu_friendly_name(&existing);
    let escaped = escape_xml_text(friendly_name);
    let mut updated = if cur.as_deref() != Some(escaped.as_str()) {
        set_gpu_friendly_name(&existing, friendly_name)?
    } else {
        existing.clone()
    };
    let (updated2, d3d_changed) = disable_d3d12_swapchain(&updated);
    updated = updated2;
    let changed = updated != existing || d3d_changed;
    if changed {
        std::fs::write(path, &updated)?;
        sync_secondary_settings_files(path, &updated);
    }
    Ok(changed)
}

fn parse_global_refresh_rates(xml: &str) -> Vec<u32> {
    let mut rates = Vec::new();
    let Some(start) = xml.find("<global>") else {
        return rates;
    };
    let Some(end_rel) = xml[start..].find("</global>") else {
        return rates;
    };
    let mut cursor = &xml[start..start + end_rel];
    while let Some(open) = cursor.find("<g_refresh_rate>") {
        let rest = &cursor[open + "<g_refresh_rate>".len()..];
        let Some(close) = rest.find("</g_refresh_rate>") else {
            break;
        };
        if let Ok(val) = rest[..close].trim().parse::<u32>() {
            rates.push(val);
        }
        cursor = &rest[close + "</g_refresh_rate>".len()..];
    }
    rates
}

fn extract_tag_u32(block: &str, tag: &str) -> Option<u32> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    block[start..end].trim().parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XML: &str = r#"<?xml version='1.0' encoding='utf-8'?>
<vdd_settings>
    <monitors>
        <count>1</count>
    </monitors>
    <global>
        <g_refresh_rate>60</g_refresh_rate>
        <g_refresh_rate>120</g_refresh_rate>
    </global>
    <resolutions>
        <resolution>
            <width>1920</width>
            <height>1080</height>
            <refresh_rate>60</refresh_rate>
        </resolution>
    </resolutions>
</vdd_settings>"#;

    #[test]
    fn parse_and_update_monitor_count() {
        assert_eq!(parse_monitor_count(SAMPLE_XML), Some(1));
        let updated = set_monitor_count(SAMPLE_XML, 2).unwrap();
        assert_eq!(parse_monitor_count(&updated), Some(2));
    }

    #[test]
    fn detects_existing_and_inserts_custom_resolution() {
        let fhd_60 = VddResolution::new(1920, 1080, 60).unwrap();
        let fhd_120 = VddResolution::new(1920, 1080, 120).unwrap();
        let custom = VddResolution::new(2560, 1600, 90).unwrap();

        assert!(has_resolution(SAMPLE_XML, fhd_60));
        assert!(has_resolution(SAMPLE_XML, fhd_120));
        assert!(!has_resolution(SAMPLE_XML, custom));

        let (updated, changed) = ensure_resolution(SAMPLE_XML, custom).unwrap();
        assert!(changed);
        assert!(has_resolution(&updated, custom));

        let (_, changed_again) = ensure_resolution(&updated, custom).unwrap();
        assert!(!changed_again);
    }

    #[test]
    fn pool_merge_is_incremental_and_idempotent() {
        let custom = VddResolution::new(1920, 1080, 60).unwrap();
        let (merged, changed) = ensure_resolution_pool(SAMPLE_XML, custom).unwrap();
        assert!(changed);
        for &(w, h) in STANDARD_RESOLUTION_POOL {
            assert!(has_resolution(&merged, VddResolution::new(w, h, 60).unwrap()), "{w}x{h}");
        }
        // Existing entry kept exactly once; user sections untouched.
        assert_eq!(merged.matches("<width>1920</width>\n            <height>1080</height>").count()
            + merged.matches("<width>1920</width>\r\n            <height>1080</height>").count(), 1);
        assert!(merged.contains("<g_refresh_rate>120</g_refresh_rate>"));
        let (_, again) = ensure_resolution_pool(&merged, custom).unwrap();
        assert!(!again);
    }

    #[test]
    fn upgrades_legacy_and_disabled_hardware_cursor_for_4k_high_dpi() {
        let legacy_xml = r#"<?xml version='1.0' encoding='utf-8'?>
<vdd_settings>
    <monitors><count>1</count></monitors>
    <options>
        <HardwareCursor>false</HardwareCursor>
    </options>
</vdd_settings>"#;
        let (up1, ch1) = ensure_hardware_cursor(legacy_xml).unwrap();
        assert!(ch1);
        assert!(!up1.contains("<HardwareCursor>false</HardwareCursor>"));
        assert!(up1.contains("<CursorMaxX>128</CursorMaxX>"));
        assert!(up1.contains("<XorCursorSupportLevel>2</XorCursorSupportLevel>"));
        let (_, ch1_again) = ensure_hardware_cursor(&up1).unwrap();
        assert!(!ch1_again);

        let undersized_v25 = r#"<?xml version='1.0' encoding='utf-8'?>
<vdd_settings>
    <monitors><count>1</count></monitors>
    <cursor>
        <HardwareCursor>false</HardwareCursor>
        <CursorMaxX>64</CursorMaxX>
        <CursorMaxY>64</CursorMaxY>
        <AlphaCursorSupport>false</AlphaCursorSupport>
    </cursor>
</vdd_settings>"#;
        let (up2, ch2) = ensure_hardware_cursor(undersized_v25).unwrap();
        assert!(ch2);
        assert!(up2.contains("<HardwareCursor>true</HardwareCursor>"));
        assert!(up2.contains("<CursorMaxX>128</CursorMaxX>"));
        assert!(up2.contains("<CursorMaxY>128</CursorMaxY>"));
        assert!(up2.contains("<AlphaCursorSupport>true</AlphaCursorSupport>"));
        assert!(up2.contains("<XorCursorSupportLevel>2</XorCursorSupportLevel>"));
        let (_, ch2_again) = ensure_hardware_cursor(&up2).unwrap();
        assert!(!ch2_again);
    }

    #[test]
    fn escapes_xml_special_chars_in_gpu_friendly_name() {
        let base = default_vdd_settings_xml(
            1,
            "AMD Radeon(TM) RX & <Graphics>",
            VddResolution::clamped(1920, 1080, 60),
        );
        assert!(base.contains("<friendlyname>AMD Radeon(TM) RX &amp; &lt;Graphics&gt;</friendlyname>"));
        let updated = set_gpu_friendly_name(&base, "Intel Iris & Xe").unwrap();
        assert_eq!(
            parse_gpu_friendly_name(&updated).as_deref(),
            Some("Intel Iris &amp; Xe")
        );
    }

    #[test]
    fn places_preferred_mode_first_and_updates_v26_fallback() {
        let base = default_vdd_settings_xml(1, "default", VddResolution::clamped(1920, 1080, 60));
        assert!(base.contains("<g_refresh_rate>144</g_refresh_rate>"));
        assert!(base.contains("<fallback_width>1920</fallback_width>"));

        let mode_4k144 = VddResolution::clamped(3840, 2160, 144);
        let (updated, changed) = ensure_preferred_mode_first(&base, mode_4k144).unwrap();
        assert!(changed);
        let first_res_pos = updated.find("<resolution>").unwrap();
        let first_3840_pos = updated.find("<width>3840</width>").unwrap();
        let first_1920_pos = updated.find("<width>1920</width>").unwrap();
        assert!(first_3840_pos > first_res_pos && first_3840_pos < first_1920_pos);
        assert!(updated.contains("<fallback_width>3840</fallback_width>"));
        assert!(updated.contains("<fallback_height>2160</fallback_height>"));
        assert!(updated.contains("<fallback_refresh>144</fallback_refresh>"));
        assert!(updated.contains("<D3D12SwapChain>false</D3D12SwapChain>"));

        let (_, changed_again) = ensure_preferred_mode_first(&updated, mode_4k144).unwrap();
        assert!(!changed_again);
    }
}
