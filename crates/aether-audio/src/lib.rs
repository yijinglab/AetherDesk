mod codec;
mod dsp;
mod jitter;

#[cfg(target_os = "windows")]
mod win_wasapi;
#[cfg(target_os = "macos")]
mod mac_audio;
#[cfg(target_os = "linux")]
mod linux_pulse;

#[cfg(target_os = "macos")]
pub use mac_audio::push_macos_loopback_f32;

pub use codec::{AudioDecoder, AudioEncoder};
pub use dsp::{
    convert_i16_to_f32_into, convert_interleaved_to_stereo_48k, convert_stereo_48k_to_interleaved,
    is_frame_silent, AUDIO_BITRATE_BPS, AUDIO_CHANNELS, AUDIO_FRAME_FLOATS, AUDIO_FRAME_SAMPLES,
    AUDIO_SAMPLE_RATE,
};
pub use jitter::{AudioJitterBuffer, JitterAction};

use aether_proto::{AudioDatagram, AUDIO_CODEC_OPUS, AUDIO_FLAG_STEREO};
use bytes::Bytes;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const DTX_SILENCE_HOLD_FRAMES: u32 = 10;

/// Spawns the Host desktop audio capture + Opus encoder thread. Captures WASAPI loopback audio
/// when available and transmits `AudioDatagram` frames over `send_dgram` with silence suppression.
pub fn spawn_host_audio_sender(
    stop_flag: Arc<AtomicBool>,
    send_dgram: impl Fn(Bytes) -> bool + Send + 'static,
) -> JoinHandle<()> {
    spawn_host_audio_sender_with_mute(stop_flag, Arc::new(AtomicBool::new(false)), send_dgram)
}

/// Spawns the Host desktop audio capture + Opus encoder thread with dynamic viewer-mute pause
/// control (`stream_muted == true` drains WASAPI loopback silently without encoding/transmitting).
pub fn spawn_host_audio_sender_with_mute(
    stop_flag: Arc<AtomicBool>,
    stream_muted: Arc<AtomicBool>,
    send_dgram: impl Fn(Bytes) -> bool + Send + 'static,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("aether-audio-host".into())
        .spawn(move || {
            #[cfg(target_os = "windows")]
            {
                run_host_audio_loop_windows(stop_flag, stream_muted, send_dgram);
            }
            #[cfg(target_os = "macos")]
            {
                mac_audio::run_host_audio_loop_macos(stop_flag, stream_muted, send_dgram);
            }
            #[cfg(target_os = "linux")]
            {
                linux_pulse::run_host_audio_loop_linux(stop_flag, stream_muted, send_dgram);
            }
            #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
            {
                let _ = (stop_flag, stream_muted, send_dgram);
            }
        })
        .expect("spawn aether-audio-host")
}

#[cfg(target_os = "windows")]
fn run_host_audio_loop_windows(
    stop_flag: Arc<AtomicBool>,
    stream_muted: Arc<AtomicBool>,
    send_dgram: impl Fn(Bytes) -> bool + Send + 'static,
) {
    let _com = win_wasapi::ComScope::init_mta();
    let Ok(mut encoder) = AudioEncoder::new() else {
        tracing::warn!("failed to initialize Host Opus encoder");
        return;
    };

    let mut capturer: Option<win_wasapi::AudioLoopbackCapturer> = None;
    let mut last_open_attempt = Instant::now() - Duration::from_secs(5);
    let mut pcm_fifo: Vec<f32> = Vec::with_capacity(AUDIO_FRAME_FLOATS * 4);
    let mut seq = 1u32;
    let mut timestamp_samples = 0u32;
    let mut silent_streak = 0u32;

    while !stop_flag.load(Ordering::Relaxed) {
        if capturer.is_none() {
            if last_open_attempt.elapsed() < Duration::from_secs(1) {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            last_open_attempt = Instant::now();
            match win_wasapi::AudioLoopbackCapturer::open() {
                Ok(cap) => {
                    pcm_fifo.clear();
                    capturer = Some(cap);
                }
                Err(err) => {
                    tracing::debug!("WASAPI loopback open deferred: {err:#}");
                    continue;
                }
            }
        }

        let Some(ref mut cap) = capturer else {
            continue;
        };
        match cap.read_stereo_48k(&mut pcm_fifo) {
            Ok(_) => {}
            Err(err) => {
                tracing::info!("WASAPI capture device changed/lost ({err:#}); reopening");
                capturer = None;
                pcm_fifo.clear();
                continue;
            }
        }

        if stream_muted.load(Ordering::Relaxed) {
            pcm_fifo.clear();
            silent_streak = DTX_SILENCE_HOLD_FRAMES.saturating_add(1);
            thread::sleep(Duration::from_millis(10));
            continue;
        }

        let mut offset = 0usize;
        while offset + AUDIO_FRAME_FLOATS <= pcm_fifo.len() {
            let chunk = &pcm_fifo[offset..offset + AUDIO_FRAME_FLOATS];
            offset += AUDIO_FRAME_FLOATS;

            if is_frame_silent(chunk) {
                silent_streak = silent_streak.saturating_add(1);
                if silent_streak > DTX_SILENCE_HOLD_FRAMES {
                    seq = seq.wrapping_add(1).max(1);
                    timestamp_samples = timestamp_samples.wrapping_add(AUDIO_FRAME_SAMPLES as u32);
                    continue;
                }
            } else {
                silent_streak = 0;
            }

            if let Ok(encoded) = encoder.encode_frame(chunk) {
                let dgram = AudioDatagram {
                    flags: AUDIO_FLAG_STEREO,
                    codec: AUDIO_CODEC_OPUS,
                    seq,
                    timestamp_samples,
                    payload: encoded,
                };
                if !send_dgram(dgram.encode()) {
                    return;
                }
            }
            seq = seq.wrapping_add(1).max(1);
            timestamp_samples = timestamp_samples.wrapping_add(AUDIO_FRAME_SAMPLES as u32);
        }
        if offset > 0 {
            pcm_fifo.drain(..offset);
        }

        thread::sleep(Duration::from_millis(5));
    }
}

/// Viewer-side Opus + jitter-buffer + WASAPI audio playback controller.
pub struct ViewerAudioHandle {
    jitter: Arc<Mutex<AudioJitterBuffer>>,
    muted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ViewerAudioHandle {
    pub fn spawn() -> Self {
        Self::spawn_with_mute(false)
    }

    pub fn spawn_with_mute(initial_muted: bool) -> Self {
        let jitter = Arc::new(Mutex::new(AudioJitterBuffer::new()));
        let muted = Arc::new(AtomicBool::new(initial_muted));
        let stop = Arc::new(AtomicBool::new(false));

        let jitter_t = jitter.clone();
        let muted_t = muted.clone();
        let stop_t = stop.clone();

        let thread = thread::Builder::new()
            .name("aether-audio-viewer".into())
            .spawn(move || {
                #[cfg(target_os = "windows")]
                run_viewer_audio_loop_windows(jitter_t, muted_t, stop_t);
                #[cfg(target_os = "macos")]
                mac_audio::run_viewer_audio_loop_macos(jitter_t, muted_t, stop_t);
                #[cfg(target_os = "linux")]
                linux_pulse::run_viewer_audio_loop_linux(jitter_t, muted_t, stop_t);
                #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
                {
                    let _ = (jitter_t, muted_t);
                    while !stop_t.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            })
            .expect("spawn aether-audio-viewer");

        Self {
            jitter,
            muted,
            stop,
            thread: Some(thread),
        }
    }

    pub fn push_packet(&self, pkt: AudioDatagram) {
        if self.muted.load(Ordering::Relaxed) || pkt.codec != AUDIO_CODEC_OPUS {
            return;
        }
        let mut guard = self
            .jitter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(pkt.seq, pkt.payload);
    }

    pub fn set_muted(&self, mute: bool) {
        self.muted.store(mute, Ordering::Relaxed);
        if mute {
            self.jitter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
    }

    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    pub fn toggle_muted(&self) -> bool {
        let next = !self.is_muted();
        self.set_muted(next);
        next
    }

    pub fn signal_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    pub fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ViewerAudioHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

#[cfg(target_os = "windows")]
fn run_viewer_audio_loop_windows(
    jitter: Arc<Mutex<AudioJitterBuffer>>,
    muted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let _com = win_wasapi::ComScope::init_mta();
    let Ok(mut decoder) = AudioDecoder::new() else {
        tracing::warn!("failed to initialize Viewer Opus decoder");
        return;
    };

    let mut player: Option<win_wasapi::AudioPlayer> = None;
    let mut last_open_attempt = Instant::now() - Duration::from_secs(5);
    let mut applied_mute = muted.load(Ordering::Relaxed);
    let mut pcm_out = vec![0.0f32; AUDIO_FRAME_FLOATS];
    let silence_frame = vec![0.0f32; AUDIO_FRAME_FLOATS];

    while !stop.load(Ordering::Relaxed) {
        if player.is_none() {
            if last_open_attempt.elapsed() < Duration::from_secs(1) {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            last_open_attempt = Instant::now();
            match win_wasapi::AudioPlayer::open() {
                Ok(mut p) => {
                    applied_mute = muted.load(Ordering::Relaxed);
                    p.set_muted(applied_mute);
                    player = Some(p);
                }
                Err(err) => {
                    tracing::debug!("WASAPI playback open deferred: {err:#}");
                    continue;
                }
            }
        }

        let Some(ref mut p) = player else {
            continue;
        };

        let now_muted = muted.load(Ordering::Relaxed);
        if now_muted != applied_mute {
            applied_mute = now_muted;
            p.set_muted(now_muted);
            jitter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }

        let padding = match p.current_padding_frames() {
            Ok(pad) => pad,
            Err(_) => {
                player = None;
                continue;
            }
        };

        // Keep WASAPI render buffer at ~20-40ms to ride OS scheduling jitter without adding latency.
        let target_fill = (AUDIO_FRAME_SAMPLES as u32)
            .min(p.buffer_frames().saturating_sub(AUDIO_FRAME_SAMPLES as u32));
        if padding <= target_fill {
            if applied_mute {
                if p.write_silence(AUDIO_FRAME_SAMPLES as u32).is_err() {
                    player = None;
                    continue;
                }
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            let action = jitter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop_next();

            let (samples_to_write, is_silence): (&[f32], bool) = match action {
                JitterAction::Play(pkt) => {
                    if decoder.decode_frame(&pkt, &mut pcm_out).is_ok() {
                        (&pcm_out, false)
                    } else if decoder.decode_plc(&mut pcm_out).is_ok() {
                        (&pcm_out, false)
                    } else {
                        (&silence_frame, true)
                    }
                }
                JitterAction::ConcealPlc => {
                    if decoder.decode_plc(&mut pcm_out).is_ok() {
                        (&pcm_out, false)
                    } else {
                        (&silence_frame, true)
                    }
                }
                JitterAction::Silence => (&silence_frame, true),
            };

            let write_res = if is_silence {
                p.write_silence(AUDIO_FRAME_SAMPLES as u32)
            } else {
                p.write_stereo_48k(samples_to_write)
            };
            if write_res.is_err() {
                player = None;
                continue;
            }
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(test)]
mod viewer_mute_tests {
    use super::*;

    #[test]
    fn viewer_audio_handle_respects_initial_mute_and_toggles() {
        let handle = ViewerAudioHandle::spawn_with_mute(true);
        assert!(handle.is_muted());
        assert!(!handle.toggle_muted());
        assert!(!handle.is_muted());
        assert!(handle.toggle_muted());
        assert!(handle.is_muted());
        handle.set_muted(false);
        assert!(!handle.is_muted());
        handle.stop_and_join();
    }
}
