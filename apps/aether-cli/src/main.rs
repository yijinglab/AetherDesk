use aether_codec::{CodecPreference, StreamResolution};
use aether_crypto::{generate_6digit_passcode, DeviceIdentity};
use aether_input::enable_per_monitor_dpi_awareness;
use aether_proto::format_short_code_pretty;
use aether_render::DisplayScaleMode;
use aether_vdd::{VddController, VddResolution};
use aether_viewer::{run_viewer_session, ViewerSessionConfig};
use clap::{Parser, Subcommand};
use std::{path::PathBuf, sync::Arc};

#[derive(Debug, Parser)]
#[command(name = "aether-cli", about = "AetherDesk command-line viewer and diagnostics utility")]
struct Cli {
    #[arg(long, default_value = "aether_identity.key")]
    key_file: PathBuf,

    #[arg(long, env = "AETHER_SIGNAL_URL", default_value = "http://127.0.0.1:8440")]
    signal_url: String,

    #[arg(long, env = "AETHER_RELAY_URL")]
    relay_url: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Display or initialize local cryptographic identity and 9-digit short code
    Info,
    /// Connect to a remote desk by 9-digit short code or aether:// ticket
    Connect {
        target: String,
        passcode: String,
        #[arg(long, default_value_t = false)]
        yuv444: bool,
        /// Stream resolution: native (follow host), auto (match window), 2160p/4k, 1440p/2k, 1080p/1k, or 720p
        #[arg(long, default_value = "native", value_parser = parse_resolution)]
        resolution: StreamResolution,
        /// Display scaling mode: fit, 100%, 150%, or stretch
        #[arg(long, default_value = "fit", value_parser = parse_scale)]
        scale: DisplayScaleMode,
        /// Target frame rate: auto (negotiate 30-120), 30, 60, 90, or 120
        #[arg(long, default_value = "auto", value_parser = parse_fps)]
        fps: u8,
        /// Target video bitrate in Mbps: auto (negotiate 8-1000), 8, or 10-1000
        #[arg(long, default_value = "auto", value_parser = parse_bitrate_mbps)]
        bitrate: u32,
        /// Video codec: auto (H.265 when supported), h264, or h265
        #[arg(long, default_value = "auto", value_parser = parse_codec)]
        codec: CodecPreference,
        /// Disable remote desktop loopback audio playback
        #[arg(long, default_value_t = false)]
        no_audio: bool,
        /// Initial Host monitor index (0-based)
        #[arg(long, default_value_t = 0)]
        monitor: u8,
    },
    /// Inspect or control VirtualDrivers/Virtual-Display-Driver (MttVDD) on this host
    Vdd {
        #[command(subcommand)]
        action: VddAction,
    },
}

#[derive(Debug, Subcommand)]
enum VddAction {
    /// Probe driver pipe, XML config, and active virtual displays
    Status,
    /// Set active virtual monitor count (e.g. 1 to attach, 0 to remove)
    Count { count: u32 },
    /// Change the active virtual display resolution (auto-injects into vdd_settings.xml if needed)
    SetRes {
        width: u32,
        height: u32,
        #[arg(long, default_value_t = 60)]
        hz: u32,
    },
    /// Pin the virtual display driver to a specific GPU friendly name
    SetGpu { name: String },
    /// Automatically detect the best physical GPU (excluding virtual adapters) and bind it in XML
    AutoGpu,
    /// Change the active virtual display DPI scale (100..=400, no logoff required)
    SetDpi { percent: u32 },
    /// Safely restart the Virtual Display Driver PnP device to reload vdd_settings.xml
    Reload,
}

fn parse_codec(raw: &str) -> Result<CodecPreference, String> {
    CodecPreference::parse(raw)
        .ok_or_else(|| format!("unknown codec {raw:?}; use auto, h264, or h265"))
}

fn parse_resolution(raw: &str) -> Result<StreamResolution, String> {
    StreamResolution::parse(raw).ok_or_else(|| {
        format!("unknown resolution {raw:?}; use native, auto, 2160p/4k, 1440p/2k, 1080p, or 720p")
    })
}

fn parse_scale(raw: &str) -> Result<DisplayScaleMode, String> {
    DisplayScaleMode::parse(raw)
        .ok_or_else(|| format!("unknown scale {raw:?}; use fit, 100%, 150%, or stretch"))
}

fn parse_fps(raw: &str) -> Result<u8, String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("auto") {
        return Ok(0);
    }
    match s.parse::<u8>() {
        Ok(v @ (30 | 60 | 90 | 120)) => Ok(v),
        _ => Err(format!("unsupported fps {raw:?}; use auto, 30, 60, 90, or 120")),
    }
}

fn parse_bitrate_mbps(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("auto") {
        return Ok(0);
    }
    match s.parse::<u32>() {
        Ok(v) if (1..=1000).contains(&v) => Ok(v),
        _ => Err(format!(
            "unsupported bitrate {raw:?}; use auto, 8, or 10-1000 Mbps"
        )),
    }
}

#[cfg(target_os = "windows")]
mod win_timer {
    #[link(name = "winmm")]
    extern "system" {
        fn timeBeginPeriod(uPeriod: u32) -> u32;
        fn timeEndPeriod(uPeriod: u32) -> u32;
    }

    pub struct HighResTimerGuard(bool);

    impl HighResTimerGuard {
        pub fn enable_1ms() -> Self {
            let ok = unsafe { timeBeginPeriod(1) == 0 };
            Self(ok)
        }
    }

    impl Drop for HighResTimerGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    let _ = timeEndPeriod(1);
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_timer {
    pub struct HighResTimerGuard;
    impl HighResTimerGuard {
        pub fn enable_1ms() -> Self {
            Self
        }
    }
}

fn main() -> anyhow::Result<()> {
    let _timer_guard = win_timer::HighResTimerGuard::enable_1ms();
    enable_per_monitor_dpi_awareness();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let identity = Arc::new(DeviceIdentity::load_or_create(&cli.key_file)?);

    match cli.command {
        Commands::Info => {
            println!(
                "Device Short Code : {}",
                format_short_code_pretty(identity.short_code())
            );
            println!("Public EndpointId : {}", hex::encode(identity.public_bytes()));
            println!("Sample Passcode   : {}", generate_6digit_passcode());
            Ok(())
        }
        Commands::Vdd { action } => {
            let vdd = VddController::new();
            match action {
                VddAction::Status => {
                    let st = vdd.probe();
                    println!("VDD Pipe Online   : {}", st.pipe_online);
                    println!(
                        "Settings Path     : {} (exists={})",
                        st.settings_path.display(),
                        st.settings_exists
                    );
                    println!("Configured Count  : {:?}", st.configured_count);
                    println!("Configured GPU    : {:?}", st.configured_gpu);
                    if let Some(gpu) = &st.detected_physical_gpu {
                        println!(
                            "Detected Best GPU : {} ({} MiB VRAM)",
                            gpu.friendly_name,
                            gpu.dedicated_vram_bytes / (1024 * 1024)
                        );
                    }
                    if st.active_displays.is_empty() {
                        println!("Active Displays   : none");
                    } else {
                        for d in &st.active_displays {
                            println!(
                                "Active Display    : {} ({}) {}x{}@{}Hz primary={}",
                                d.device_name,
                                d.device_string,
                                d.width,
                                d.height,
                                d.refresh_hz,
                                d.is_primary
                            );
                        }
                    }
                }
                VddAction::Count { count } => {
                    vdd.set_display_count(count)?;
                    println!("Set virtual display count to {count}");
                }
                VddAction::SetRes { width, height, hz } => {
                    let mode = VddResolution::new(width, height, hz)?;
                    let info = vdd.set_resolution(mode)?;
                    println!(
                        "Virtual display {} switched to {}x{}@{}Hz",
                        info.device_name, info.width, info.height, info.refresh_hz
                    );
                }
                VddAction::SetGpu { name } => {
                    vdd.set_gpu(&name)?;
                    println!("Assigned virtual display GPU to \"{name}\" and restarted device");
                }
                VddAction::AutoGpu => {
                    match vdd.ensure_physical_gpu_bound(true)? {
                        Some(name) => println!("Bound virtual display to physical GPU \"{name}\""),
                        None => println!("No physical AMD/Intel/NVIDIA GPU detected via DXGI"),
                    }
                }
                VddAction::SetDpi { percent } => {
                    let (dev, applied) = vdd.set_dpi(percent)?;
                    println!("Virtual display {dev} DPI set to {applied}%");
                }
                VddAction::Reload => {
                    vdd.reload_driver()?;
                    println!("Restarted Virtual Display Driver PnP device");
                }
            }
            Ok(())
        }
        Commands::Connect {
            target,
            passcode,
            yuv444,
            resolution,
            scale,
            fps,
            bitrate,
            codec,
            no_audio,
            monitor,
        } => run_viewer_session(ViewerSessionConfig {
            target,
            peer_alias: String::new(),
            passcode,
            signal_url: Some(cli.signal_url),
            relay_url: cli.relay_url,
            identity,
            resolution,
            scale,
            codec,
            yuv444,
            fps,
            bitrate_mbps: bitrate,
            audio_enabled: !no_audio,
            initial_monitor: monitor,
            fluid_motion: false,
        }),
    }
}
