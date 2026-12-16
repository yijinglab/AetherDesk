//! Cross-platform terminal font preferences, JSON persistence, pure-Rust OpenType/TrueType SFNT
//! family-name parsing, system monospace/CJK font enumeration, and native font-file picker.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_FONT_PX: u16 = 15;
pub const MIN_FONT_PX: u16 = 11;
pub const MAX_FONT_PX: u16 = 26;
pub const DEFAULT_LINE_HEIGHT_PCT: u16 = 115;

fn default_auto() -> String {
    "Auto".to_string()
}

fn default_font_size() -> u16 {
    DEFAULT_FONT_PX
}

fn default_line_height_pct() -> u16 {
    DEFAULT_LINE_HEIGHT_PCT
}

/// User-customizable terminal typography preferences persisted locally on the Viewer machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalFontPrefs {
    /// Selected monospace family (`"Auto"` = platform default, or e.g. `"JetBrains Mono"`).
    #[serde(default = "default_auto")]
    pub font_family: String,
    /// Optional path to a user-imported `.ttf` / `.otf` / `.ttc` font file (e.g. a Nerd Font).
    #[serde(default)]
    pub custom_font_path: Option<String>,
    /// Selected CJK fallback family (`"Auto"` = platform default CJK font).
    #[serde(default = "default_auto")]
    pub cjk_fallback: String,
    /// Logical font size in pixels (`11..=26`, default `15`).
    #[serde(default = "default_font_size")]
    pub font_size: u16,
    /// Line-height percentage (`105` compact, `115` standard, `130` relaxed).
    #[serde(default = "default_line_height_pct")]
    pub line_height_pct: u16,
}

impl Default for TerminalFontPrefs {
    fn default() -> Self {
        Self {
            font_family: default_auto(),
            custom_font_path: None,
            cjk_fallback: default_auto(),
            font_size: DEFAULT_FONT_PX,
            line_height_pct: DEFAULT_LINE_HEIGHT_PCT,
        }
    }
}

impl TerminalFontPrefs {
    pub fn sanitized(mut self) -> Self {
        let fam = self.font_family.trim().to_string();
        self.font_family = if fam.is_empty() { default_auto() } else { fam };
        let cjk = self.cjk_fallback.trim().to_string();
        self.cjk_fallback = if cjk.is_empty() { default_auto() } else { cjk };
        self.custom_font_path = self
            .custom_font_path
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        self.font_size = self.font_size.clamp(MIN_FONT_PX, MAX_FONT_PX);
        self.line_height_pct = self.line_height_pct.clamp(100, 150);
        self
    }

    pub fn is_auto_family(&self) -> bool {
        self.font_family.is_empty() || self.font_family.eq_ignore_ascii_case("auto")
    }

    pub fn is_auto_cjk(&self) -> bool {
        self.cjk_fallback.is_empty() || self.cjk_fallback.eq_ignore_ascii_case("auto")
    }

    pub fn custom_font_label(&self) -> Option<String> {
        let path = self.custom_font_path.as_deref()?;
        if let Ok(bytes) = std::fs::read(path) {
            if let Some((fam, _)) = parse_sfnt_font_info(&bytes) {
                return Some(fam);
            }
        }
        Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn prefs_path() -> Option<PathBuf> {
        #[cfg(target_os = "windows")]
        {
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .map(|d| d.join("AetherDesk").join("terminal-prefs.json"))
        }
        #[cfg(target_os = "macos")]
        {
            std::env::var_os("HOME").map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("AetherDesk")
                    .join("terminal-prefs.json")
            })
        }
        #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
        {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|d| d.join("aetherdesk").join("terminal-prefs.json"))
        }
    }

    pub fn load() -> Self {
        let Some(path) = Self::prefs_path() else {
            return Self::default();
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str::<Self>(&raw)
            .map(Self::sanitized)
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = Self::prefs_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match serde_json::to_string_pretty(self) {
            Ok(json) => {
                if let Err(err) = std::fs::write(&path, json) {
                    tracing::warn!("failed saving terminal font prefs to {}: {err}", path.display());
                }
            }
            Err(err) => {
                tracing::warn!("failed serializing terminal font prefs: {err}");
            }
        }
    }
}

/// One discovered installed font family on the local Viewer machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFont {
    pub family: String,
    pub path: Option<String>,
}

const PREFERRED_MONO_ORDER: &[&str] = &[
    "JetBrains Mono",
    "JetBrainsMono Nerd Font",
    "JetBrainsMono NF",
    "Cascadia Mono",
    "Cascadia Code",
    "Fira Code",
    "FiraCode Nerd Font",
    "MesloLGS NF",
    "MesloLGM NF",
    "Sarasa Mono SC",
    "Sarasa Fixed SC",
    "Maple Mono",
    "Maple Mono NF CN",
    "LXGW WenKai Mono",
    "Hack",
    "Iosevka",
    "Source Code Pro",
    "SF Mono",
    "Menlo",
    "Consolas",
    "DejaVu Sans Mono",
    "Ubuntu Mono",
    "Liberation Mono",
    "Noto Sans Mono",
    "Monaco",
    "Courier New",
];

const PREFERRED_CJK_ORDER: &[&str] = &[
    "Sarasa Mono SC",
    "Sarasa Fixed SC",
    "LXGW WenKai Mono",
    "PingFang SC",
    "Microsoft YaHei UI",
    "Microsoft YaHei",
    "Noto Sans Mono CJK SC",
    "Noto Sans CJK SC",
    "Source Han Sans SC",
    "Hiragino Sans GB",
    "WenQuanYi Micro Hei",
    "DengXian",
    "SimHei",
];

fn mono_priority(family: &str) -> (usize, String) {
    let lower = family.to_ascii_lowercase();
    if let Some(pos) = PREFERRED_MONO_ORDER
        .iter()
        .position(|p| p.eq_ignore_ascii_case(family))
    {
        return (pos, lower);
    }
    // Boost user-installed Nerd Fonts / Mono / Code fonts above obscure legacy fixed fonts
    if lower.contains("nerd") || lower.contains(" nf") || lower.ends_with("nf") {
        return (PREFERRED_MONO_ORDER.len() + 1, lower);
    }
    if lower.contains("mono") || lower.contains("code") {
        return (PREFERRED_MONO_ORDER.len() + 2, lower);
    }
    (PREFERRED_MONO_ORDER.len() + 3, lower)
}

fn cjk_priority(family: &str) -> (usize, String) {
    let lower = family.to_ascii_lowercase();
    if let Some(pos) = PREFERRED_CJK_ORDER
        .iter()
        .position(|p| p.eq_ignore_ascii_case(family))
    {
        return (pos, lower);
    }
    (PREFERRED_CJK_ORDER.len() + 1, lower)
}

pub(crate) fn sort_mono_fonts(fonts: &mut [DiscoveredFont]) {
    fonts.sort_by_key(|f| mono_priority(&f.family));
}

fn sort_cjk_fonts(fonts: &mut [DiscoveredFont]) {
    fonts.sort_by_key(|f| cjk_priority(&f.family));
}

// ============================================================================
// Pure-Rust TrueType / OpenType SFNT (`name` + `post`) Metadata Parser
// ============================================================================

fn read_be_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let sl = bytes.get(off..off + 2)?;
    Some(u16::from_be_bytes([sl[0], sl[1]]))
}

fn read_be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let sl = bytes.get(off..off + 4)?;
    Some(u32::from_be_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

/// Parses an OpenType / TrueType (`.ttf`, `.otf`, `.ttc`) font binary and returns
/// `(family_name, is_fixed_pitch)` from its `name` and `post` tables without external crates.
pub fn parse_sfnt_font_info(bytes: &[u8]) -> Option<(String, bool)> {
    let tag = bytes.get(0..4)?;
    let sfnt_off = if tag == b"ttcf" {
        // TrueType Collection header: tag(4) + major(2) + minor(2) + numFonts(4) + offset0(4)
        read_be_u32(bytes, 12)? as usize
    } else if tag == b"\x00\x01\x00\x00" || tag == b"OTTO" || tag == b"true" {
        0
    } else {
        return None;
    };

    let num_tables = read_be_u16(bytes, sfnt_off + 4)? as usize;
    let mut name_table: Option<(usize, usize)> = None;
    let mut post_table: Option<(usize, usize)> = None;

    for i in 0..num_tables.min(128) {
        let rec = sfnt_off + 12 + i * 16;
        let t_tag = bytes.get(rec..rec + 4)?;
        let t_off = read_be_u32(bytes, rec + 8)? as usize;
        let t_len = read_be_u32(bytes, rec + 12)? as usize;
        if t_tag == b"name" {
            name_table = Some((t_off, t_len));
        } else if t_tag == b"post" {
            post_table = Some((t_off, t_len));
        }
    }

    let is_fixed = post_table
        .and_then(|(off, len)| {
            if len >= 16 {
                read_be_u32(bytes, off + 12).map(|v| v != 0)
            } else {
                None
            }
        })
        .unwrap_or(false);

    let (n_off, n_len) = name_table?;
    let n_end = n_off.checked_add(n_len)?;
    if n_end > bytes.len() || n_len < 6 {
        return None;
    }
    let count = read_be_u16(bytes, n_off + 2)? as usize;
    let str_storage = n_off.checked_add(read_be_u16(bytes, n_off + 4)? as usize)?;

    let mut best_rank: u8 = u8::MAX;
    let mut best_name: Option<String> = None;

    for i in 0..count.min(256) {
        let r = n_off + 6 + i * 12;
        if r + 12 > n_end {
            break;
        }
        let platform_id = read_be_u16(bytes, r)?;
        let encoding_id = read_be_u16(bytes, r + 2)?;
        let lang_id = read_be_u16(bytes, r + 4)?;
        let name_id = read_be_u16(bytes, r + 6)?;
        let len = read_be_u16(bytes, r + 8)? as usize;
        let off = read_be_u16(bytes, r + 10)? as usize;
        if name_id != 16 && name_id != 1 {
            continue;
        }
        let s_start = str_storage.checked_add(off)?;
        let s_end = s_start.checked_add(len)?;
        if s_end > bytes.len() || len == 0 {
            continue;
        }
        let raw = &bytes[s_start..s_end];

        let (decoded, rank) = if (platform_id == 3 && (encoding_id == 1 || encoding_id == 10))
            || platform_id == 0
        {
            if len % 2 != 0 {
                continue;
            }
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            let s = String::from_utf16_lossy(&u16s).trim().to_string();
            let is_en_us = platform_id == 3 && lang_id == 0x0409;
            let base = if name_id == 16 { 0 } else { 4 };
            let r = base + if is_en_us { 0 } else { 1 };
            (s, r)
        } else if platform_id == 1 && encoding_id == 0 {
            let s: String = raw
                .iter()
                .filter(|&&b| (0x20..=0x7E).contains(&b))
                .map(|&b| b as char)
                .collect();
            let base = if name_id == 16 { 2 } else { 6 };
            (s.trim().to_string(), base)
        } else {
            continue;
        };

        if !decoded.is_empty() && rank < best_rank {
            best_rank = rank;
            best_name = Some(decoded);
        }
    }

    best_name.map(|name| (name, is_fixed))
}

// ============================================================================
// Platform-Specific System Monospace & CJK Font Discovery + Native File Picker
// ============================================================================

#[cfg(target_os = "windows")]
mod platform {
    use super::{sort_cjk_fonts, sort_mono_fonts, DiscoveredFont, PREFERRED_CJK_ORDER};
    use std::{
        collections::HashSet,
        ffi::c_void,
        mem::size_of,
        path::PathBuf,
        ptr,
    };

    #[repr(C)]
    struct LogFontW {
        lf_height: i32,
        lf_width: i32,
        lf_escapement: i32,
        lf_orientation: i32,
        lf_weight: i32,
        lf_italic: u8,
        lf_underline: u8,
        lf_strike_out: u8,
        lf_char_set: u8,
        lf_out_precision: u8,
        lf_clip_precision: u8,
        lf_quality: u8,
        lf_pitch_and_family: u8,
        lf_face_name: [u16; 32],
    }

    type FontEnumProcW =
        unsafe extern "system" fn(*const LogFontW, *const c_void, u32, isize) -> i32;

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn EnumFontFamiliesExW(
            hdc: isize,
            lp_logfont: *const LogFontW,
            lp_proc: FontEnumProcW,
            l_param: isize,
            dw_flags: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    }

    struct EnumCtx {
        mono_seen: HashSet<String>,
        mono: Vec<DiscoveredFont>,
        cjk_seen: HashSet<String>,
        cjk: Vec<DiscoveredFont>,
    }

    unsafe extern "system" fn enum_font_cb(
        lpelfe: *const LogFontW,
        _lpntme: *const c_void,
        _font_type: u32,
        l_param: isize,
    ) -> i32 {
        if lpelfe.is_null() || l_param == 0 {
            return 1;
        }
        let ctx = &mut *(l_param as *mut EnumCtx);
        let lf = &*lpelfe;
        let nul = lf
            .lf_face_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(lf.lf_face_name.len());
        let name = String::from_utf16_lossy(&lf.lf_face_name[..nul])
            .trim()
            .to_string();
        if name.is_empty() || name.starts_with('@') {
            return 1;
        }
        let lower = name.to_ascii_lowercase();
        let is_fixed = (lf.lf_pitch_and_family & 0x03) == 1;
        if is_fixed && ctx.mono_seen.insert(lower.clone()) {
            ctx.mono.push(DiscoveredFont {
                family: name.clone(),
                path: None,
            });
        }
        let is_cjk = PREFERRED_CJK_ORDER
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&name))
            || lower.contains("yahei")
            || lower.contains("sarasa")
            || lower.contains("wenkai")
            || lower.contains("noto sans cjk")
            || lower.contains("source han");
        if is_cjk && ctx.cjk_seen.insert(lower) {
            ctx.cjk.push(DiscoveredFont {
                family: name,
                path: None,
            });
        }
        1
    }

    pub fn discover_system_fonts() -> (Vec<DiscoveredFont>, Vec<DiscoveredFont>) {
        let mut ctx = EnumCtx {
            mono_seen: HashSet::new(),
            mono: Vec::new(),
            cjk_seen: HashSet::new(),
            cjk: Vec::new(),
        };
        unsafe {
            let hdc = CreateCompatibleDC(0);
            if hdc != 0 {
                let mut lf: LogFontW = std::mem::zeroed();
                lf.lf_char_set = 1; // DEFAULT_CHARSET
                let _ = EnumFontFamiliesExW(
                    hdc,
                    &lf,
                    enum_font_cb,
                    (&mut ctx as *mut EnumCtx) as isize,
                    0,
                );
                let _ = DeleteDC(hdc);
            }
        }
        if ctx.mono.is_empty() {
            ctx.mono.push(DiscoveredFont {
                family: "Consolas".into(),
                path: None,
            });
        }
        if ctx.cjk.is_empty() {
            ctx.cjk.push(DiscoveredFont {
                family: "Microsoft YaHei UI".into(),
                path: None,
            });
        }
        sort_mono_fonts(&mut ctx.mono);
        sort_cjk_fonts(&mut ctx.cjk);
        (ctx.mono, ctx.cjk)
    }

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: isize,
        h_instance: isize,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: usize,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    type FnGetOpenFileNameW = unsafe extern "system" fn(*mut OpenFileNameW) -> i32;

    pub fn pick_font_file_blocking() -> Option<PathBuf> {
        unsafe {
            let hmod = LoadLibraryA(b"comdlg32.dll\0".as_ptr());
            if hmod.is_null() {
                return None;
            }
            let proc = GetProcAddress(hmod, b"GetOpenFileNameW\0".as_ptr());
            if proc.is_null() {
                return None;
            }
            let get_open_file_name =
                std::mem::transmute::<*const c_void, FnGetOpenFileNameW>(proc);

            let filter: Vec<u16> =
                "字体文件 (*.ttf;*.otf;*.ttc)\0*.ttf;*.otf;*.ttc\0所有文件 (*.*)\0*.*\0\0"
                    .encode_utf16()
                    .collect();
            let title: Vec<u16> = "选择终端字体文件\0".encode_utf16().collect();
            let mut file_buf = vec![0u16; 1024];

            // OFN_FILEMUSTEXIST (0x1000) | OFN_PATHMUSTEXIST (0x0800) | OFN_NOCHANGEDIR (0x0008)
            let mut ofn = OpenFileNameW {
                l_struct_size: size_of::<OpenFileNameW>() as u32,
                hwnd_owner: 0,
                h_instance: 0,
                lpstr_filter: filter.as_ptr(),
                lpstr_custom_filter: ptr::null_mut(),
                n_max_cust_filter: 0,
                n_filter_index: 1,
                lpstr_file: file_buf.as_mut_ptr(),
                n_max_file: file_buf.len() as u32,
                lpstr_file_title: ptr::null_mut(),
                n_max_file_title: 0,
                lpstr_initial_dir: ptr::null(),
                lpstr_title: title.as_ptr(),
                flags: 0x1000 | 0x0800 | 0x0008,
                n_file_offset: 0,
                n_file_extension: 0,
                lpstr_def_ext: ptr::null(),
                l_cust_data: 0,
                lpfn_hook: 0,
                lp_template_name: ptr::null(),
                pv_reserved: ptr::null_mut(),
                dw_reserved: 0,
                flags_ex: 0,
            };
            if get_open_file_name(&mut ofn) != 0 {
                let nul = file_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(file_buf.len());
                let path_str = String::from_utf16_lossy(&file_buf[..nul]);
                if !path_str.trim().is_empty() {
                    return Some(PathBuf::from(path_str));
                }
            }
            None
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{parse_sfnt_font_info, sort_cjk_fonts, sort_mono_fonts, DiscoveredFont};
    use std::{
        collections::HashSet,
        path::{Path, PathBuf},
        process::Command,
    };

    fn is_font_ext(path: &Path) -> bool {
        matches!(
            path.extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .as_deref(),
            Some("ttf" | "otf" | "ttc")
        )
    }

    fn style_is_non_regular(stem_lower: &str) -> bool {
        (stem_lower.contains("bold")
            || stem_lower.contains("italic")
            || stem_lower.contains("oblique")
            || stem_lower.contains("thin")
            || stem_lower.contains("light")
            || stem_lower.contains("black")
            || stem_lower.contains("heavy"))
            && !stem_lower.contains("regular")
    }

    fn scan_dir(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
        if out.len() >= 600 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            if out.len() >= 600 {
                break;
            }
            let p = entry.path();
            if p.is_dir() && depth > 0 {
                scan_dir(&p, depth - 1, out);
            } else if p.is_file() && is_font_ext(&p) {
                out.push(p);
            }
        }
    }

    pub fn discover_system_fonts() -> (Vec<DiscoveredFont>, Vec<DiscoveredFont>) {
        let mut mono_seen: HashSet<String> = HashSet::new();
        let mut mono: Vec<DiscoveredFont> = Vec::new();
        let mut cjk_seen: HashSet<String> = HashSet::new();
        let mut cjk: Vec<DiscoveredFont> = Vec::new();

        // Guaranteed fast built-in macOS system fonts
        for &(fam, path) in &[
            ("Menlo", "/System/Library/Fonts/Menlo.ttc"),
            ("SF Mono", "/System/Library/Fonts/SFNSMono.ttf"),
            ("Monaco", "/System/Library/Fonts/Monaco.ttf"),
            ("Courier", "/System/Library/Fonts/Courier.ttc"),
        ] {
            if Path::new(path).is_file() && mono_seen.insert(fam.to_ascii_lowercase()) {
                mono.push(DiscoveredFont {
                    family: fam.into(),
                    path: Some(path.into()),
                });
            }
        }
        for &(fam, path) in &[
            ("PingFang SC", "/System/Library/Fonts/PingFang.ttc"),
            ("Hiragino Sans GB", "/System/Library/Fonts/Hiragino Sans GB.ttc"),
            ("STHeiti", "/System/Library/Fonts/STHeiti Medium.ttc"),
            (
                "Arial Unicode MS",
                "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
            ),
        ] {
            if Path::new(path).is_file() && cjk_seen.insert(fam.to_ascii_lowercase()) {
                cjk.push(DiscoveredFont {
                    family: fam.into(),
                    path: Some(path.into()),
                });
            }
        }

        // Scan user & library font folders for JetBrains Mono, Fira Code, Nerd Fonts, Sarasa, etc.
        let mut files = Vec::new();
        let mut dirs = vec![
            PathBuf::from("/Library/Fonts"),
            PathBuf::from("/System/Library/Fonts/Supplemental"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join("Library").join("Fonts"));
        }
        for d in dirs {
            scan_dir(&d, 2, &mut files);
        }
        // Prefer Regular files before Bold/Italic variants
        files.sort_by_key(|p| {
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            (style_is_non_regular(&stem), stem)
        });

        for p in files {
            let Ok(meta) = std::fs::metadata(&p) else {
                continue;
            };
            if meta.len() > 8 * 1024 * 1024 {
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let Some((fam, is_fixed)) = parse_sfnt_font_info(&bytes) else {
                continue;
            };
            let fl = fam.to_ascii_lowercase();
            let looks_mono = is_fixed
                || fl.contains("mono")
                || fl.contains("code")
                || fl.contains("nerd")
                || fl.contains(" nf")
                || fl.contains("meslo")
                || fl.contains("hack")
                || fl.contains("iosevka")
                || fl.contains("consolas")
                || fl.contains("courier");
            if looks_mono && mono_seen.insert(fl.clone()) {
                mono.push(DiscoveredFont {
                    family: fam.clone(),
                    path: Some(p.to_string_lossy().into_owned()),
                });
            }
            if (fl.contains("sarasa")
                || fl.contains("wenkai")
                || fl.contains("pingfang")
                || fl.contains("noto sans cjk")
                || fl.contains("source han"))
                && cjk_seen.insert(fl)
            {
                cjk.push(DiscoveredFont {
                    family: fam,
                    path: Some(p.to_string_lossy().into_owned()),
                });
            }
        }

        sort_mono_fonts(&mut mono);
        sort_cjk_fonts(&mut cjk);
        (mono, cjk)
    }

    pub fn pick_font_file_blocking() -> Option<PathBuf> {
        let out = Command::new("osascript")
            .args([
                "-e",
                r#"POSIX path of (choose file of type {"ttf","otf","ttc","public.font"} with prompt "选择终端字体文件")"#,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
mod platform {
    use super::{sort_cjk_fonts, sort_mono_fonts, DiscoveredFont};
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        process::Command,
    };

    fn style_rank(style: &str) -> u8 {
        let s = style.trim().to_ascii_lowercase();
        if s.is_empty() || s == "regular" || s == "normal" || s == "book" || s == "roman" {
            0
        } else if s == "medium" {
            1
        } else if !s.contains("bold") && !s.contains("italic") && !s.contains("oblique") {
            2
        } else {
            3
        }
    }

    fn query_fc_list(pattern: &str) -> Vec<DiscoveredFont> {
        let Ok(out) = Command::new("fc-list")
            .args([pattern, "--format=%{family[0]}\t%{style[0]}\t%{file}\n"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let mut best: HashMap<String, (u8, String, String)> = HashMap::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut parts = line.split('\t');
            let Some(fam) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let style = parts.next().unwrap_or("");
            let Some(file) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let ext_ok = matches!(
                Path::new(file)
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .as_deref(),
                Some("ttf" | "otf" | "ttc")
            );
            if !ext_ok {
                continue;
            }
            let rank = style_rank(style);
            let key = fam.to_ascii_lowercase();
            let replace = match best.get(&key) {
                None => true,
                Some((prev_r, _, _)) => rank < *prev_r,
            };
            if replace {
                best.insert(key, (rank, fam.to_string(), file.to_string()));
            }
        }
        best.into_values()
            .map(|(_, family, path)| DiscoveredFont {
                family,
                path: Some(path),
            })
            .collect()
    }

    pub fn discover_system_fonts() -> (Vec<DiscoveredFont>, Vec<DiscoveredFont>) {
        let mut mono = query_fc_list(":spacing=100");
        if mono.is_empty() {
            for &(fam, path) in &[
                (
                    "JetBrains Mono",
                    "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
                ),
                (
                    "DejaVu Sans Mono",
                    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
                ),
                (
                    "DejaVu Sans Mono",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                ),
                (
                    "Liberation Mono",
                    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
                ),
                ("Noto Sans Mono", "/usr/share/fonts/noto/NotoSansMono-Regular.ttf"),
            ] {
                if Path::new(path).is_file() && !mono.iter().any(|f| f.family == fam) {
                    mono.push(DiscoveredFont {
                        family: fam.into(),
                        path: Some(path.into()),
                    });
                }
            }
        }

        let mut cjk = query_fc_list(":lang=zh");
        if cjk.is_empty() {
            for &(fam, path) in &[
                (
                    "Noto Sans CJK SC",
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                ),
                (
                    "Noto Sans CJK SC",
                    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                ),
                (
                    "WenQuanYi Micro Hei",
                    "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
                ),
                (
                    "WenQuanYi Micro Hei",
                    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
                ),
            ] {
                if Path::new(path).is_file() && !cjk.iter().any(|f| f.family == fam) {
                    cjk.push(DiscoveredFont {
                        family: fam.into(),
                        path: Some(path.into()),
                    });
                }
            }
        }

        sort_mono_fonts(&mut mono);
        sort_cjk_fonts(&mut cjk);
        (mono, cjk)
    }

    pub fn pick_font_file_blocking() -> Option<PathBuf> {
        if let Ok(out) = Command::new("zenity")
            .args([
                "--file-selection",
                "--title=选择终端字体文件",
                "--file-filter=字体文件 (*.ttf *.otf *.ttc) | *.ttf *.otf *.ttc",
            ])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(PathBuf::from(s));
                }
            }
        }
        if let Ok(out) = Command::new("kdialog")
            .args(["--getopenfilename", ".", "*.ttf *.otf *.ttc"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(PathBuf::from(s));
                }
            }
        }
        None
    }
}

pub fn discover_system_fonts() -> (Vec<DiscoveredFont>, Vec<DiscoveredFont>) {
    platform::discover_system_fonts()
}

pub fn pick_font_file_blocking() -> Option<PathBuf> {
    platform::pick_font_file_blocking()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_font_prefs_roundtrip_and_clamp() {
        let raw = r#"{"font_family":"JetBrains Mono","font_size":99,"line_height_pct":40}"#;
        let parsed: TerminalFontPrefs = serde_json::from_str(raw).unwrap();
        let clean = parsed.sanitized();
        assert_eq!(clean.font_family, "JetBrains Mono");
        assert_eq!(clean.cjk_fallback, "Auto");
        assert_eq!(clean.font_size, MAX_FONT_PX);
        assert_eq!(clean.line_height_pct, 100);
        assert!(clean.custom_font_path.is_none());
    }

    #[test]
    fn sort_mono_fonts_prioritizes_developer_fonts() {
        let mut list = vec![
            DiscoveredFont {
                family: "Zebra Mono".into(),
                path: None,
            },
            DiscoveredFont {
                family: "Consolas".into(),
                path: None,
            },
            DiscoveredFont {
                family: "JetBrains Mono".into(),
                path: None,
            },
            DiscoveredFont {
                family: "Cascadia Mono".into(),
                path: None,
            },
        ];
        sort_mono_fonts(&mut list);
        assert_eq!(list[0].family, "JetBrains Mono");
        assert_eq!(list[1].family, "Cascadia Mono");
        assert_eq!(list[2].family, "Consolas");
    }

    #[test]
    fn parse_sfnt_reads_synthetic_ttf_family_and_fixed_pitch() {
        // Minimal valid TrueType SFNT containing `name` (UTF-16BE Windows nameID=16) + `post` (isFixedPitch=1)
        let fam_utf16: Vec<u8> = "JetBrains Mono"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let name_off: u32 = 12 + 2 * 16; // 44
        let mut name_tbl = Vec::new();
        name_tbl.extend_from_slice(&0u16.to_be_bytes()); // format
        name_tbl.extend_from_slice(&1u16.to_be_bytes()); // count
        name_tbl.extend_from_slice(&18u16.to_be_bytes()); // stringOffset = 6 + 12
        // Record: platform=3, encoding=1, lang=0x0409, nameID=16, len, off=0
        name_tbl.extend_from_slice(&3u16.to_be_bytes());
        name_tbl.extend_from_slice(&1u16.to_be_bytes());
        name_tbl.extend_from_slice(&0x0409u16.to_be_bytes());
        name_tbl.extend_from_slice(&16u16.to_be_bytes());
        name_tbl.extend_from_slice(&(fam_utf16.len() as u16).to_be_bytes());
        name_tbl.extend_from_slice(&0u16.to_be_bytes());
        name_tbl.extend_from_slice(&fam_utf16);

        let post_off = name_off + name_tbl.len() as u32;
        let mut post_tbl = vec![0u8; 32];
        post_tbl[12..16].copy_from_slice(&1u32.to_be_bytes()); // isFixedPitch = 1

        let mut sfnt = Vec::new();
        sfnt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // sfntVersion
        sfnt.extend_from_slice(&2u16.to_be_bytes()); // numTables
        sfnt.extend_from_slice(&[0u8; 6]); // searchRange/entrySelector/rangeShift
        // Directory entry 1: name
        sfnt.extend_from_slice(b"name");
        sfnt.extend_from_slice(&0u32.to_be_bytes());
        sfnt.extend_from_slice(&name_off.to_be_bytes());
        sfnt.extend_from_slice(&(name_tbl.len() as u32).to_be_bytes());
        // Directory entry 2: post
        sfnt.extend_from_slice(b"post");
        sfnt.extend_from_slice(&0u32.to_be_bytes());
        sfnt.extend_from_slice(&post_off.to_be_bytes());
        sfnt.extend_from_slice(&(post_tbl.len() as u32).to_be_bytes());
        sfnt.extend_from_slice(&name_tbl);
        sfnt.extend_from_slice(&post_tbl);

        let info = parse_sfnt_font_info(&sfnt).expect("valid synthetic SFNT");
        assert_eq!(info, ("JetBrains Mono".to_string(), true));
    }
}
