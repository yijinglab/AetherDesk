//! Linux low-latency audio playback and desktop loopback capture via runtime-`dlopen`ed
//! `libpulse-simple.so.0` (works transparently over both PipeWire `pipewire-pulse` on Ubuntu &
//! Arch Linux + Niri and classic PulseAudio with zero build-time C header dependencies).

use crate::{
    is_frame_silent, AudioDecoder, AudioEncoder, AudioJitterBuffer, JitterAction,
    AUDIO_FRAME_FLOATS, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE, DTX_SILENCE_HOLD_FRAMES,
};
use aether_proto::{AudioDatagram, AUDIO_CODEC_OPUS, AUDIO_FLAG_STEREO};
use bytes::Bytes;
use std::ffi::{c_char, c_int, c_void, CString};
use std::process::Command;
use std::ptr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock,
};
use std::thread;
use std::time::{Duration, Instant};

const PA_STREAM_PLAYBACK: c_int = 1;
const PA_STREAM_RECORD: c_int = 2;
const PA_SAMPLE_FLOAT32LE: c_int = 5;

#[repr(C)]
struct PaSampleSpec {
    format: c_int,
    rate: u32,
    channels: u8,
}

#[repr(C)]
struct PaBufferAttr {
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    fragsize: u32,
}

type PaSimpleNewFn = unsafe extern "C" fn(
    server: *const c_char,
    name: *const c_char,
    dir: c_int,
    dev: *const c_char,
    stream_name: *const c_char,
    ss: *const PaSampleSpec,
    map: *const c_void,
    attr: *const PaBufferAttr,
    error: *mut c_int,
) -> *mut c_void;

type PaSimpleWriteFn =
    unsafe extern "C" fn(s: *mut c_void, data: *const c_void, bytes: usize, error: *mut c_int) -> c_int;
type PaSimpleReadFn =
    unsafe extern "C" fn(s: *mut c_void, data: *mut c_void, bytes: usize, error: *mut c_int) -> c_int;
type PaSimpleFlushFn = unsafe extern "C" fn(s: *mut c_void, error: *mut c_int) -> c_int;
type PaSimpleFreeFn = unsafe extern "C" fn(s: *mut c_void);

struct PulseSimpleApi {
    _lib: *mut c_void,
    pa_simple_new: PaSimpleNewFn,
    pa_simple_write: PaSimpleWriteFn,
    pa_simple_read: PaSimpleReadFn,
    pa_simple_flush: PaSimpleFlushFn,
    pa_simple_free: PaSimpleFreeFn,
}

unsafe impl Send for PulseSimpleApi {}
unsafe impl Sync for PulseSimpleApi {}

impl PulseSimpleApi {
    fn load() -> Option<&'static Self> {
        static API: OnceLock<Option<PulseSimpleApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let lib = [b"libpulse-simple.so.0\0".as_slice(), b"libpulse-simple.so\0".as_slice()]
                .into_iter()
                .find_map(|name| {
                    let h = libc::dlopen(name.as_ptr() as *const c_char, libc::RTLD_NOW | libc::RTLD_LOCAL);
                    if h.is_null() { None } else { Some(h) }
                })?;

            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let p = libc::dlsym(lib, concat!($name, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        libc::dlclose(lib);
                        return None;
                    }
                    std::mem::transmute::<*mut c_void, $ty>(p)
                }};
            }

            Some(PulseSimpleApi {
                _lib: lib,
                pa_simple_new: sym!("pa_simple_new", PaSimpleNewFn),
                pa_simple_write: sym!("pa_simple_write", PaSimpleWriteFn),
                pa_simple_read: sym!("pa_simple_read", PaSimpleReadFn),
                pa_simple_flush: sym!("pa_simple_flush", PaSimpleFlushFn),
                pa_simple_free: sym!("pa_simple_free", PaSimpleFreeFn),
            })
        })
        .as_ref()
    }
}

struct PulseHandle {
    api: &'static PulseSimpleApi,
    raw: *mut c_void,
}

impl Drop for PulseHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                (self.api.pa_simple_free)(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

fn open_pulse_playback(api: &'static PulseSimpleApi) -> Option<PulseHandle> {
    let app = CString::new("AetherDesk").ok()?;
    let stream = CString::new("Remote Desktop Audio").ok()?;
    let ss = PaSampleSpec {
        format: PA_SAMPLE_FLOAT32LE,
        rate: AUDIO_SAMPLE_RATE,
        channels: 2,
    };
    let frame_bytes = (AUDIO_FRAME_FLOATS * std::mem::size_of::<f32>()) as u32;
    let attr = PaBufferAttr {
        maxlength: u32::MAX,
        tlength: frame_bytes * 2,
        prebuf: u32::MAX,
        minreq: frame_bytes / 2,
        fragsize: u32::MAX,
    };
    let mut err: c_int = 0;
    let raw = unsafe {
        (api.pa_simple_new)(
            ptr::null(),
            app.as_ptr(),
            PA_STREAM_PLAYBACK,
            ptr::null(),
            stream.as_ptr(),
            &ss,
            ptr::null(),
            &attr,
            &mut err,
        )
    };
    if raw.is_null() {
        None
    } else {
        Some(PulseHandle { api, raw })
    }
}

fn detect_default_monitor_source() -> Option<String> {
    let out = Command::new("pactl").arg("get-default-sink").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let sink = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sink.is_empty() {
        None
    } else {
        Some(format!("{sink}.monitor"))
    }
}

fn open_pulse_loopback_capture(api: &'static PulseSimpleApi) -> Option<PulseHandle> {
    let app = CString::new("AetherDesk").ok()?;
    let stream = CString::new("Desktop Loopback").ok()?;
    let ss = PaSampleSpec {
        format: PA_SAMPLE_FLOAT32LE,
        rate: AUDIO_SAMPLE_RATE,
        channels: 2,
    };
    let frame_bytes = (AUDIO_FRAME_FLOATS * std::mem::size_of::<f32>()) as u32;
    let attr = PaBufferAttr {
        maxlength: u32::MAX,
        tlength: u32::MAX,
        prebuf: u32::MAX,
        minreq: u32::MAX,
        fragsize: frame_bytes,
    };

    let mut candidates = vec!["@DEFAULT_MONITOR@".to_string()];
    if let Some(mon) = detect_default_monitor_source() {
        candidates.push(mon);
    }

    for dev in candidates {
        let Ok(dev_c) = CString::new(dev.as_str()) else {
            continue;
        };
        let mut err: c_int = 0;
        let raw = unsafe {
            (api.pa_simple_new)(
                ptr::null(),
                app.as_ptr(),
                PA_STREAM_RECORD,
                dev_c.as_ptr(),
                stream.as_ptr(),
                &ss,
                ptr::null(),
                &attr,
                &mut err,
            )
        };
        if !raw.is_null() {
            tracing::info!("Linux PipeWire/Pulse loopback audio ready (source={dev}, 48kHz stereo f32)");
            return Some(PulseHandle { api, raw });
        }
    }
    None
}

pub fn run_viewer_audio_loop_linux(
    jitter: Arc<Mutex<AudioJitterBuffer>>,
    muted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let Some(api) = PulseSimpleApi::load() else {
        tracing::debug!("libpulse-simple.so.0 not found; Linux viewer audio playback disabled");
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(25));
        }
        return;
    };
    let Ok(mut decoder) = AudioDecoder::new() else {
        tracing::warn!("failed to initialize Linux Viewer Opus decoder");
        return;
    };

    let mut player: Option<PulseHandle> = None;
    let mut last_open_attempt = Instant::now() - Duration::from_secs(5);
    let mut applied_mute = muted.load(Ordering::Relaxed);
    let mut pcm_out = vec![0.0f32; AUDIO_FRAME_FLOATS];
    let silence = vec![0.0f32; AUDIO_FRAME_FLOATS];
    let byte_len = AUDIO_FRAME_FLOATS * std::mem::size_of::<f32>();

    while !stop.load(Ordering::Relaxed) {
        if player.is_none() {
            if last_open_attempt.elapsed() < Duration::from_secs(1) {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            last_open_attempt = Instant::now();
            player = open_pulse_playback(api);
            if player.is_some() {
                tracing::info!("Linux PipeWire/Pulse playback ready (48000 Hz, 2 ch, 32-bit float)");
            } else {
                continue;
            }
        }

        let Some(ref p) = player else {
            continue;
        };

        let now_muted = muted.load(Ordering::Relaxed);
        if now_muted != applied_mute {
            applied_mute = now_muted;
            jitter
                .lock()
                .unwrap_or_else(|po| po.into_inner())
                .clear();
            let mut err: c_int = 0;
            unsafe {
                let _ = (api.pa_simple_flush)(p.raw, &mut err);
            }
        }

        if applied_mute {
            thread::sleep(Duration::from_millis(20));
            continue;
        }

        let action = jitter
            .lock()
            .unwrap_or_else(|po| po.into_inner())
            .pop_next();
        let samples: &[f32] = match action {
            JitterAction::Play(pkt) => {
                if decoder.decode_frame(&pkt, &mut pcm_out).is_ok()
                    || decoder.decode_plc(&mut pcm_out).is_ok()
                {
                    &pcm_out
                } else {
                    &silence
                }
            }
            JitterAction::ConcealPlc => {
                if decoder.decode_plc(&mut pcm_out).is_ok() {
                    &pcm_out
                } else {
                    &silence
                }
            }
            JitterAction::Silence => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };

        let mut err: c_int = 0;
        let rc = unsafe {
            (api.pa_simple_write)(p.raw, samples.as_ptr() as *const c_void, byte_len, &mut err)
        };
        if rc < 0 {
            player = None;
        }
    }
}

pub fn run_host_audio_loop_linux(
    stop_flag: Arc<AtomicBool>,
    stream_muted: Arc<AtomicBool>,
    send_dgram: impl Fn(Bytes) -> bool + Send + 'static,
) {
    let Some(api) = PulseSimpleApi::load() else {
        tracing::debug!("libpulse-simple.so.0 not found; Linux host loopback audio disabled");
        return;
    };
    let Ok(mut encoder) = AudioEncoder::new() else {
        tracing::warn!("failed to initialize Linux Host Opus encoder");
        return;
    };

    let mut capturer: Option<PulseHandle> = None;
    let mut last_open_attempt = Instant::now() - Duration::from_secs(5);
    let mut frame = vec![0.0f32; AUDIO_FRAME_FLOATS];
    let byte_len = AUDIO_FRAME_FLOATS * std::mem::size_of::<f32>();
    let mut seq = 1u32;
    let mut timestamp_samples = 0u32;
    let mut silent_streak = 0u32;

    while !stop_flag.load(Ordering::Relaxed) {
        if capturer.is_none() {
            if last_open_attempt.elapsed() < Duration::from_secs(2) {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            last_open_attempt = Instant::now();
            capturer = open_pulse_loopback_capture(api);
            if capturer.is_none() {
                continue;
            }
        }

        let Some(ref cap) = capturer else {
            continue;
        };

        let mut err: c_int = 0;
        let rc = unsafe {
            (api.pa_simple_read)(cap.raw, frame.as_mut_ptr() as *mut c_void, byte_len, &mut err)
        };
        if rc < 0 {
            capturer = None;
            continue;
        }

        if stream_muted.load(Ordering::Relaxed) {
            silent_streak = DTX_SILENCE_HOLD_FRAMES.saturating_add(1);
            continue;
        }

        if is_frame_silent(&frame) {
            silent_streak = silent_streak.saturating_add(1);
            if silent_streak > DTX_SILENCE_HOLD_FRAMES {
                seq = seq.wrapping_add(1).max(1);
                timestamp_samples = timestamp_samples.wrapping_add(AUDIO_FRAME_SAMPLES as u32);
                continue;
            }
        } else {
            silent_streak = 0;
        }

        if let Ok(encoded) = encoder.encode_frame(&frame) {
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
}
