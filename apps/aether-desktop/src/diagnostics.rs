//! Built-in one-click diagnostic bundle exporter (`.zip`).
//!
//! Collects redacted runtime diagnostics (app version, OS/arch, elevation, display & virtual
//! display topology, `vdd_settings.xml`, physical GPU, live host/viewer pipeline telemetry, and
//! recent log tail) into a standard PKZIP archive using zero external compression crates so the
//! workspace MIT license purity gate (`cargo deny check licenses`) stays completely clean.

use parking_lot::Mutex;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Live telemetry counters updated by Host (`presenter.rs`) and Viewer (`viewer_worker.rs`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct DiagnosticTelemetry {
    pub host_encoder_label: String,
    pub host_encode_latency_ms: f32,
    pub host_encoded_fps: u16,
    pub host_network_path: String,
    pub viewer_target_label: String,
    pub viewer_channel: String,
    pub viewer_rtt: String,
    pub viewer_fps: String,
    pub viewer_bitrate: String,
    pub viewer_loss: String,
    pub viewer_codec: String,
    pub viewer_resolution: String,
    pub updated_unix_secs: u64,
}

static TELEMETRY: OnceLock<Mutex<DiagnosticTelemetry>> = OnceLock::new();

fn telemetry_cell() -> &'static Mutex<DiagnosticTelemetry> {
    TELEMETRY.get_or_init(|| Mutex::new(DiagnosticTelemetry::default()))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn update_host_telemetry(
    encoder_label: &str,
    encode_latency_us: u32,
    encoded_fps: u16,
    network_path: &str,
) {
    let mut g = telemetry_cell().lock();
    if !encoder_label.is_empty() {
        g.host_encoder_label = encoder_label.to_string();
    }
    g.host_encode_latency_ms = encode_latency_us as f32 / 1000.0;
    g.host_encoded_fps = encoded_fps;
    if !network_path.is_empty() {
        g.host_network_path = network_path.to_string();
    }
    g.updated_unix_secs = unix_now_secs();
}

#[allow(clippy::too_many_arguments)]
pub fn update_viewer_telemetry(
    target_label: &str,
    channel: &str,
    rtt: &str,
    fps: &str,
    bitrate: &str,
    loss: &str,
    codec: &str,
    resolution: &str,
) {
    let mut g = telemetry_cell().lock();
    g.viewer_target_label = target_label.to_string();
    g.viewer_channel = channel.to_string();
    g.viewer_rtt = rtt.to_string();
    g.viewer_fps = fps.to_string();
    g.viewer_bitrate = bitrate.to_string();
    g.viewer_loss = loss.to_string();
    g.viewer_codec = codec.to_string();
    g.viewer_resolution = resolution.to_string();
    g.updated_unix_secs = unix_now_secs();
}

/// Redacts passcodes, passwords, private keys, auth tokens, and E2EE keys from diagnostic logs
/// and configs while keeping errors, timestamps, codec names, and display metadata intact.
pub fn redact_sensitive_text(input: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "unattended_password",
        "relay_secret",
        "relay_token",
        "control_token",
        "signing_key",
        "private_key",
        "secret_key",
        "e2ee_key",
        "passcode",
        "password",
        "auth_token",
        "token",
        "secret",
    ];
    let mut out = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        if lower.contains("authorization: bearer ") {
            out.push_str("Authorization: Bearer [REDACTED]\n");
            continue;
        }
        let mut redacted_line = line.to_string();
        for key in SENSITIVE_KEYS {
            if let Some(pos) = redacted_line.to_ascii_lowercase().find(key) {
                // Only redact when followed by `=`, `:`, or `":`
                let after = &redacted_line[pos + key.len()..];
                let trimmed = after.trim_start_matches(['"', '\'', ' ']);
                if trimmed.starts_with('=') || trimmed.starts_with(':') {
                    let prefix = &redacted_line[..pos + key.len()];
                    let had_newline = redacted_line.ends_with('\n');
                    redacted_line = if had_newline {
                        format!("{prefix}=[REDACTED]\n")
                    } else {
                        format!("{prefix}=[REDACTED]")
                    };
                    break;
                }
            }
        }
        out.push_str(&redacted_line);
    }
    out
}

/// Pure-Rust zero-dependency PKZIP 2.0 (STORE method + IEEE 802.3 CRC-32 + UTF-8 filenames).
pub struct ZipBuilder {
    buf: Vec<u8>,
    entries: Vec<ZipCentralEntry>,
}

struct ZipCentralEntry {
    name: Vec<u8>,
    crc32: u32,
    size: u32,
    local_offset: u32,
}

impl ZipBuilder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(16 * 1024),
            entries: Vec::new(),
        }
    }

    pub fn add_file(&mut self, name: &str, data: &[u8]) {
        let name_bytes = name.replace('\\', "/").into_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let local_offset = self.buf.len() as u32;

        // Local File Header (30 bytes + filename)
        self.buf.extend_from_slice(&0x0403_4B50u32.to_le_bytes()); // signature
        self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // compression method = STORE
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        self.buf.extend_from_slice(&0x5821u16.to_le_bytes()); // mod date
        self.buf.extend_from_slice(&crc.to_le_bytes());
        self.buf.extend_from_slice(&size.to_le_bytes()); // compressed size
        self.buf.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        self.buf
            .extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        self.buf.extend_from_slice(&name_bytes);
        self.buf.extend_from_slice(data);

        self.entries.push(ZipCentralEntry {
            name: name_bytes,
            crc32: crc,
            size,
            local_offset,
        });
    }

    pub fn finish(mut self) -> Vec<u8> {
        let cd_offset = self.buf.len() as u32;
        for e in &self.entries {
            // Central Directory Header (46 bytes + filename)
            self.buf.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version made by
            self.buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.buf.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // STORE
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            self.buf.extend_from_slice(&0x5821u16.to_le_bytes()); // mod date
            self.buf.extend_from_slice(&e.crc32.to_le_bytes());
            self.buf.extend_from_slice(&e.size.to_le_bytes());
            self.buf.extend_from_slice(&e.size.to_le_bytes());
            self.buf
                .extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk start
            self.buf.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            self.buf.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            self.buf.extend_from_slice(&e.local_offset.to_le_bytes());
            self.buf.extend_from_slice(&e.name);
        }
        let cd_size = (self.buf.len() as u32).saturating_sub(cd_offset);
        let count = self.entries.len() as u16;

        // End of Central Directory Record (22 bytes)
        self.buf.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&count.to_le_bytes());
        self.buf.extend_from_slice(&cd_size.to_le_bytes());
        self.buf.extend_from_slice(&cd_offset.to_le_bytes());
        self.buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
        self.buf
    }
}

pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn format_utc_timestamp(secs: u64) -> String {
    // Civil date from Unix days (Howard Hinnant's algorithm, pure integer arithmetic).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}{m:02}{d:02}-{hour:02}{min:02}{sec:02}Z")
}

fn preferred_export_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
            let desk = PathBuf::from(&profile).join("Desktop");
            if desk.is_dir() {
                return desk;
            }
            let dl = PathBuf::from(&profile).join("Downloads");
            if dl.is_dir() {
                return dl;
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            let desk = PathBuf::from(&home).join("Desktop");
            if desk.is_dir() {
                return desk;
            }
            let dl = PathBuf::from(&home).join("Downloads");
            if dl.is_dir() {
                return dl;
            }
        }
    }
    std::env::temp_dir()
}

/// Size-capped append log: the service-launched Host has no console, so without it a session
/// leaves no record. The previous file is kept once as `*.old`.
#[cfg(any(target_os = "windows", test))]
pub(crate) struct CappedLog {
    path: PathBuf,
    file: fs::File,
    written: u64,
    limit: u64,
}

#[cfg(any(target_os = "windows", test))]
impl CappedLog {
    pub(crate) fn open(path: PathBuf, limit: u64) -> std::io::Result<Self> {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            written,
            limit,
        })
    }

    /// `%ProgramData%\AetherDesk\aether-desktop.log`, which the diagnostics export collects.
    #[cfg(target_os = "windows")]
    pub(crate) fn host_log() -> Option<Self> {
        let dir = PathBuf::from(std::env::var_os("ProgramData")?).join("AetherDesk");
        fs::create_dir_all(&dir).ok()?;
        Self::open(dir.join("aether-desktop.log"), 8 * 1024 * 1024).ok()
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        let old = self.path.with_extension("old");
        let _ = fs::remove_file(&old);
        fs::rename(&self.path, &old)?;
        self.file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        Ok(())
    }
}

#[cfg(any(target_os = "windows", test))]
impl std::io::Write for CappedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written > 0 && self.written + buf.len() as u64 > self.limit {
            // If rotation fails (file locked by a reader), keep appending rather than lose lines.
            let _ = self.rotate();
            self.written = 0;
        }
        let n = std::io::Write::write(&mut self.file, buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.file)
    }
}

fn candidate_log_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            let base = PathBuf::from(local).join("AetherDesk");
            paths.push(base.join("aether-desktop.log"));
            paths.push(base.join("logs").join("aether-desktop.log"));
            paths.push(base.join("service.log"));
        }
        if let Some(pd) = std::env::var_os("ProgramData").filter(|s| !s.is_empty()) {
            let base = PathBuf::from(pd).join("AetherDesk");
            paths.push(base.join("aether-desktop.log"));
            paths.push(base.join("service.log"));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            let h = PathBuf::from(home);
            paths.push(h.join(".local/share/aetherdesk/aether-desktop.log"));
            paths.push(h.join("Library/Logs/AetherDesk/aether-desktop.log"));
        }
        paths.push(PathBuf::from("/var/log/aetherdesk.log"));
    }
    paths
}

fn read_tail_redacted(path: &Path, max_bytes: usize) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let slice = if bytes.len() > max_bytes {
        &bytes[bytes.len() - max_bytes..]
    } else {
        &bytes[..]
    };
    let text = String::from_utf8_lossy(slice);
    Some(redact_sensitive_text(&text))
}

#[derive(Serialize)]
struct DisplayDiagEntry {
    device_name: String,
    device_string: String,
    adapter_device_id: String,
    owner: String,
    attached: bool,
    is_primary: bool,
    has_monitor: bool,
    width: u32,
    height: u32,
    refresh_hz: u32,
}

/// Exports a redacted diagnostic `.zip` bundle to the user's Desktop (or Downloads/Temp fallback)
/// and returns the created archive path.
pub fn export_diagnostic_bundle(extra_context: Option<&str>) -> Result<PathBuf, String> {
    let now = unix_now_secs();
    let ts = format_utc_timestamp(now);
    let out_dir = preferred_export_dir();
    fs::create_dir_all(&out_dir).map_err(|e| format!("创建导出目录失败: {e}"))?;
    let out_path = out_dir.join(format!("aetherdesk-diagnostics-{ts}.zip"));

    let mut zip = ZipBuilder::new();
    let displays = aether_vdd::display::list_displays();
    let vdd_state = aether_vdd::pnp::query_vdd_device_state();
    let vdd_problem = aether_vdd::pnp::query_vdd_problem_code();
    let best_gpu = aether_vdd::gpu::best_physical_gpu();
    let elevated = aether_input::is_process_elevated();
    let telemetry = telemetry_cell().lock().clone();

    let mut summary = String::new();
    summary.push_str("=== AetherDesk Diagnostic Report ===\n");
    summary.push_str(&format!("Timestamp (UTC): {ts}\n"));
    summary.push_str(&format!("Version: v{}\n", env!("CARGO_PKG_VERSION")));
    summary.push_str(&format!(
        "Platform: {} / {}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    summary.push_str(&format!("Process Elevated: {elevated}\n"));
    summary.push_str(&format!("PID: {}\n", std::process::id()));
    summary.push_str(&format!("MttVDD PnP State: {vdd_state:?}\n"));
    summary.push_str(&format!("MttVDD Problem Code: {vdd_problem:?}\n"));
    summary.push_str(&format!(
        "MttVDD Managed Marker: {}\n",
        aether_vdd::host::is_managed_by_aether()
    ));
    summary.push_str(&format!(
        "MttVDD Owner Marker: {}\n",
        aether_vdd::host::owner_marker_present()
    ));
    summary.push_str(&format!(
        "Best Physical GPU: {}\n",
        best_gpu
            .as_ref()
            .map(|g| g.friendly_name.as_str())
            .unwrap_or("<none>")
    ));
    summary.push_str(&format!("Attached Displays ({}):\n", displays.len()));
    for d in &displays {
        summary.push_str(&format!(
            "  - {} | {} | id={} | owner={:?} | attached={} | primary={} | {}x{}@{}Hz\n",
            d.device_name,
            d.device_string,
            d.adapter_device_id,
            d.owner,
            d.attached,
            d.is_primary,
            d.width,
            d.height,
            d.refresh_hz
        ));
    }
    summary.push_str(&format!(
        "Gateway Port Mapping: {}\n",
        aether_net::nat_traversal::active_gateway_mapping_summary()
    ));
    summary.push_str("\n=== Live Telemetry Snapshot ===\n");
    summary.push_str(&format!(
        "Host Encoder: {} ({:.1} ms, {} FPS, path={})\n",
        telemetry.host_encoder_label,
        telemetry.host_encode_latency_ms,
        telemetry.host_encoded_fps,
        telemetry.host_network_path
    ));
    summary.push_str(&format!(
        "Viewer Session: target={} | channel={} | rtt={} | fps={} | bitrate={} | loss={} | codec={} | res={}\n",
        telemetry.viewer_target_label,
        telemetry.viewer_channel,
        telemetry.viewer_rtt,
        telemetry.viewer_fps,
        telemetry.viewer_bitrate,
        telemetry.viewer_loss,
        telemetry.viewer_codec,
        telemetry.viewer_resolution
    ));
    if let Some(extra) = extra_context.filter(|s| !s.trim().is_empty()) {
        summary.push_str("\n=== Extra Context ===\n");
        summary.push_str(&redact_sensitive_text(extra));
        summary.push('\n');
    }
    zip.add_file("summary.txt", summary.as_bytes());

    let diag_displays: Vec<DisplayDiagEntry> = displays
        .iter()
        .map(|d| DisplayDiagEntry {
            device_name: d.device_name.clone(),
            device_string: d.device_string.clone(),
            adapter_device_id: d.adapter_device_id.clone(),
            owner: format!("{:?}", d.owner),
            attached: d.attached,
            is_primary: d.is_primary,
            has_monitor: d.has_monitor,
            width: d.width,
            height: d.height,
            refresh_hz: d.refresh_hz,
        })
        .collect();
    if let Ok(json) = serde_json::to_string_pretty(&diag_displays) {
        zip.add_file("displays.json", json.as_bytes());
    }
    if let Ok(json) = serde_json::to_string_pretty(&telemetry) {
        zip.add_file("telemetry.json", json.as_bytes());
    }

    let settings_xml = aether_vdd::xml::settings_path();
    if let Ok(raw_xml) = fs::read_to_string(&settings_xml) {
        let safe_xml = redact_sensitive_text(&raw_xml);
        zip.add_file("vdd_settings.xml", safe_xml.as_bytes());
    }

    let mut found_logs = 0usize;
    for (idx, p) in candidate_log_paths().into_iter().enumerate() {
        if let Some(tail) = read_tail_redacted(&p, 1024 * 1024) {
            let fname = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app.log");
            zip.add_file(&format!("logs/{idx}_{fname}"), tail.as_bytes());
            found_logs += 1;
        }
    }
    if found_logs == 0 {
        zip.add_file(
            "logs/README.txt",
            b"No persistent log files found on disk; launch with RUST_LOG=info to capture verbose logs.\n",
        );
    }

    let archive = zip.finish();
    fs::write(&out_path, archive).map_err(|e| format!("写入诊断包失败: {e}"))?;
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_passcodes_without_corrupting_diagnostics() {
        let raw = concat!(
            "2026-12-16 INFO connected encoder=NVENC HEVC 1920x1080\n",
            "passcode=123456\n",
            "\"unattended_password\": \"SuperSecret!99\"\n",
            "Authorization: Bearer eyJhbGciOi.fake.token\n",
            "relay_token: my-private-cluster-token\n",
            "RTT=12.4ms loss=0.1%\n"
        );
        let safe = redact_sensitive_text(raw);
        assert!(safe.contains("encoder=NVENC HEVC 1920x1080"));
        assert!(safe.contains("RTT=12.4ms loss=0.1%"));
        assert!(!safe.contains("123456"));
        assert!(!safe.contains("SuperSecret!99"));
        assert!(!safe.contains("eyJhbGciOi"));
        assert!(!safe.contains("my-private-cluster-token"));
        assert!(safe.contains("[REDACTED]"));
    }

    #[test]
    fn capped_log_rotates_and_keeps_one_old_file() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("aether-log-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aether-desktop.log");
        let mut log = CappedLog::open(path.clone(), 16).unwrap();
        log.write_all(b"first line 1\n").unwrap();
        log.write_all(b"second line\n").unwrap();
        log.write_all(b"third line 3\n").unwrap();
        drop(log);
        assert_eq!(fs::read(&path).unwrap(), b"third line 3\n");
        assert_eq!(fs::read(path.with_extension("old")).unwrap(), b"second line\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn zip_builder_produces_valid_pkzip_archive_with_crc32() {
        // Known IEEE CRC-32 test vector: CRC32("123456789") == 0xCBF43926
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

        let mut zb = ZipBuilder::new();
        zb.add_file("summary.txt", b"hello aetherdesk");
        zb.add_file("logs/recent.log", b"line1\nline2\n");
        let bytes = zb.finish();

        // Local file header signature at offset 0
        assert_eq!(&bytes[0..4], &0x0403_4B50u32.to_le_bytes());
        // End of Central Directory signature at len - 22
        let eocd = &bytes[bytes.len() - 22..];
        assert_eq!(&eocd[0..4], &0x0605_4B50u32.to_le_bytes());
        // Entry count == 2
        assert_eq!(u16::from_le_bytes([eocd[8], eocd[9]]), 2);
        assert_eq!(u16::from_le_bytes([eocd[10], eocd[11]]), 2);
    }
}
