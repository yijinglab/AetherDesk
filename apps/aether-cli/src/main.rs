use aether_codec::ScreenDecoder;
use aether_crypto::{generate_6digit_passcode, DeviceIdentity};
use aether_input::enable_per_monitor_dpi_awareness;
use aether_media::FrameReassembler;
use aether_net::{AetherNode, IncomingDatagram, ViewerSession};
use aether_proto::{format_short_code_pretty, summarize_target_label, ControlMessage, InputEvent};
use aether_render::{build_viewport_loop, run_viewport_blocking, ViewportEvent, ViewportProxy};
use clap::{Parser, Subcommand};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc::UnboundedReceiver;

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
    },
}

fn main() -> anyhow::Result<()> {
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
        Commands::Connect { target, passcode } => {
            let short_label = summarize_target_label(&target);
            let (event_loop, proxy) = build_viewport_loop()?;
            let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;

            let session = rt.block_on(async {
                let node = AetherNode::bind(
                    identity,
                    Some(cli.signal_url),
                    cli.relay_url,
                )
                .await?;
                node.connect_viewer(&target, &passcode).await
            })?;

            let init_w = session.desktop_width;
            let init_h = session.desktop_height;
            let title = format!("AetherDesk - {short_label}");

            rt.spawn(drive_viewer_network(session, proxy, input_rx));
            run_viewport_blocking(event_loop, title, init_w, init_h, input_tx)?;
            Ok(())
        }
    }
}

async fn drive_viewer_network(
    session: ViewerSession,
    proxy: ViewportProxy,
    mut input_rx: UnboundedReceiver<InputEvent>,
) {
    let conn_for_dgram = session.conn.clone();
    let proxy_for_dgram = proxy.clone();

    let dgram_task = tokio::spawn(async move {
        let mut reassembler = FrameReassembler::new(4);
        let mut decoder = ScreenDecoder::new();
        let start_epoch = Instant::now();
        let mut fps_counter = 0u32;
        let mut last_fps_tick = Instant::now();

        while let Ok(dgram) = ViewerSession::next_datagram(&conn_for_dgram).await {
            if let IncomingDatagram::VideoShard(bytes) = dgram {
                let now_us = start_epoch.elapsed().as_micros() as u32;
                if let Ok(Some(frame)) = reassembler.push_datagram(bytes) {
                    reassembler.update_arrival_clock(now_us, frame.capture_ts_us);
                    if let Ok(planes) = decoder.decode_packet(&frame.bitstream) {
                        fps_counter += 1;
                        let _ = proxy_for_dgram.send_event(ViewportEvent::PresentFrame(planes));
                    }
                }
            }
            if last_fps_tick.elapsed() >= Duration::from_secs(1) {
                let stats = reassembler.snapshot_and_decay_stats();
                let loss_pct = f32::from(stats.loss_rate_permille) / 10.0;
                let q_ms = (stats.estimated_queuing_delay_us as f32) / 1000.0;
                let _ = proxy_for_dgram.send_event(ViewportEvent::UpdateTitleStats(format!(
                    "{fps_counter} FPS | Loss {loss_pct:.1}% | Queue {q_ms:.1}ms"
                )));
                fps_counter = 0;
                last_fps_tick = Instant::now();
            }
        }
        let _ = proxy_for_dgram.send_event(ViewportEvent::CloseSession);
    });

    let mut input_tx_stream = session.input_tx;
    let input_send_task = tokio::spawn(async move {
        while let Some(ev) = input_rx.recv().await {
            if let Ok(framed) = ev.encode_framed() {
                if input_tx_stream.write_all(&framed).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut ctrl_rx = session.ctrl_rx;
    let mut fallback_decoder = ScreenDecoder::new();
    while let Ok(msg) = aether_net::read_control_msg(&mut ctrl_rx).await {
        match msg {
            ControlMessage::VideoFrameReliable { payload, .. } => {
                if let Ok(planes) = fallback_decoder.decode_packet(&payload) {
                    let _ = proxy.send_event(ViewportEvent::PresentFrame(planes));
                }
            }
            ControlMessage::CursorShape {
                hotspot_x,
                hotspot_y,
                width,
                height,
                rgba_pixels,
                ..
            } => {
                let _ = proxy.send_event(ViewportEvent::UpdateCursorShape {
                    rgba: rgba_pixels,
                    width,
                    height,
                    hotspot_x,
                    hotspot_y,
                });
            }
            _ => {}
        }
    }

    input_send_task.abort();
    dgram_task.abort();
}
