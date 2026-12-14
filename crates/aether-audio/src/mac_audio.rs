//! Native macOS low-latency audio playback (`AudioToolbox` `AudioQueue`) and `ScreenCaptureKit`
//! system loopback audio consumer (`SCStreamOutputTypeAudio` 48 kHz stereo float32).

use crate::{
    is_frame_silent, AudioDecoder, AudioEncoder, AudioJitterBuffer, JitterAction,
    AUDIO_FRAME_FLOATS, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE, DTX_SILENCE_HOLD_FRAMES,
};
use aether_proto::{AudioDatagram, AUDIO_CODEC_OPUS, AUDIO_FLAG_STEREO};
use bytes::Bytes;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, OnceLock,
};
use std::thread;
use std::time::{Duration, Instant};

const MAX_LOOPBACK_QUEUE_FLOATS: usize = (AUDIO_SAMPLE_RATE as usize) * 2; // 1 second cap
static SC_LOOPBACK_PUSHES: AtomicU64 = AtomicU64::new(0);

fn loopback_queue() -> &'static Mutex<VecDeque<f32>> {
    static Q: OnceLock<Mutex<VecDeque<f32>>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(VecDeque::with_capacity(AUDIO_FRAME_FLOATS * 8)))
}

/// Called by `aether-capture`'s macOS `ScreenCaptureKit` audio callback (`SCStreamOutputTypeAudio`,
/// macOS 13+) with interleaved 48 kHz stereo `f32` samples.
pub fn push_macos_loopback_f32(interleaved_stereo_48k: &[f32]) {
    if interleaved_stereo_48k.is_empty() {
        return;
    }
    SC_LOOPBACK_PUSHES.fetch_add(1, Ordering::Relaxed);
    let mut q = loopback_queue()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let overflow = q
        .len()
        .saturating_add(interleaved_stereo_48k.len())
        .saturating_sub(MAX_LOOPBACK_QUEUE_FLOATS);
    if overflow > 0 {
        let drop_n = overflow.min(q.len());
        q.drain(..drop_n);
    }
    q.extend(interleaved_stereo_48k.iter().copied());
}

pub fn run_host_audio_loop_macos(
    stop_flag: Arc<AtomicBool>,
    stream_muted: Arc<AtomicBool>,
    send_dgram: impl Fn(Bytes) -> bool + Send + 'static,
) {
    let Ok(mut encoder) = AudioEncoder::new() else {
        tracing::warn!("failed to initialize macOS Host Opus encoder");
        return;
    };

    // Clear stale pre-session samples.
    loopback_queue()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();

    let mut pcm_fifo: Vec<f32> = Vec::with_capacity(AUDIO_FRAME_FLOATS * 4);
    let mut seq = 1u32;
    let mut timestamp_samples = 0u32;
    let mut silent_streak = 0u32;
    let started_at = Instant::now();
    let initial_pushes = SC_LOOPBACK_PUSHES.load(Ordering::Relaxed);
    let mut logged_active = false;
    let mut logged_no_audio_warn = false;

    while !stop_flag.load(Ordering::Relaxed) {
        {
            let mut q = loopback_queue()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !q.is_empty() {
                pcm_fifo.extend(q.drain(..));
            }
        }
        if !logged_no_audio_warn
            && started_at.elapsed() >= Duration::from_secs(5)
            && SC_LOOPBACK_PUSHES.load(Ordering::Relaxed) == initial_pushes
        {
            logged_no_audio_warn = true;
            tracing::warn!(
                "macOS Host received 0 ScreenCaptureKit audio buffers after 5s (requires macOS 13+ with 'Screen & System Audio Recording' permission granted)"
            );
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
                if !logged_active {
                    logged_active = true;
                    tracing::info!("macOS Host Opus system audio streaming active (48000 Hz stereo)");
                }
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

type OSStatus = i32;
type AudioQueueRef = *mut c_void;
type CFRunLoopRef = *mut c_void;
type CFStringRef = *const c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct AudioStreamBasicDescription {
    m_sample_rate: f64,
    m_format_id: u32,
    m_format_flags: u32,
    m_bytes_per_packet: u32,
    m_frames_per_packet: u32,
    m_bytes_per_frame: u32,
    m_channels_per_frame: u32,
    m_bits_per_channel: u32,
    m_reserved: u32,
}

#[repr(C)]
struct AudioQueueBuffer {
    m_audio_data_bytes_capacity: u32,
    m_audio_data: *mut c_void,
    m_audio_data_byte_size: u32,
    m_user_data: *mut c_void,
    m_packet_description_capacity: u32,
    m_packet_descriptions: *mut c_void,
    m_packet_description_count: u32,
}

type AudioQueueOutputCallback =
    unsafe extern "C" fn(in_user_data: *mut c_void, in_aq: AudioQueueRef, in_buf: *mut AudioQueueBuffer);

#[link(name = "AudioToolbox", kind = "framework")]
extern "C" {
    fn AudioQueueNewOutput(
        in_format: *const AudioStreamBasicDescription,
        in_callback_proc: AudioQueueOutputCallback,
        in_user_data: *mut c_void,
        in_callback_run_loop: CFRunLoopRef,
        in_callback_run_loop_mode: CFStringRef,
        in_flags: u32,
        out_aq: *mut AudioQueueRef,
    ) -> OSStatus;
    fn AudioQueueAllocateBuffer(
        in_aq: AudioQueueRef,
        in_buffer_byte_size: u32,
        out_buffer: *mut *mut AudioQueueBuffer,
    ) -> OSStatus;
    fn AudioQueueEnqueueBuffer(
        in_aq: AudioQueueRef,
        in_buffer: *mut AudioQueueBuffer,
        in_num_packet_descs: u32,
        in_packet_descs: *const c_void,
    ) -> OSStatus;
    fn AudioQueueSetParameter(in_aq: AudioQueueRef, in_param_id: u32, in_value: f32) -> OSStatus;
    fn AudioQueuePrime(
        in_aq: AudioQueueRef,
        in_number_of_frames_to_prepare: u32,
        out_number_of_frames_prepared: *mut u32,
    ) -> OSStatus;
    fn AudioQueueStart(in_aq: AudioQueueRef, in_start_time: *const c_void) -> OSStatus;
    fn AudioQueueStop(in_aq: AudioQueueRef, in_immediate: u8) -> OSStatus;
    fn AudioQueueDispose(in_aq: AudioQueueRef, in_immediate: u8) -> OSStatus;
}

const K_AUDIO_QUEUE_PARAM_VOLUME: u32 = 1;

const K_AUDIO_FORMAT_LINEAR_PCM: u32 = 0x6C70_636D; // 'lpcm'
const K_AUDIO_FORMAT_FLAG_IS_FLOAT: u32 = 1 << 0;
const K_AUDIO_FORMAT_FLAG_IS_PACKED: u32 = 1 << 3;
const NUM_AQ_BUFFERS: usize = 4;

struct MacPlaybackState {
    jitter: Arc<Mutex<AudioJitterBuffer>>,
    muted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    decoder: AudioDecoder,
    pcm_out: Vec<f32>,
}

fn fill_audio_buffer(state: &mut MacPlaybackState, buf: *mut AudioQueueBuffer) {
    let byte_len = AUDIO_FRAME_FLOATS * std::mem::size_of::<f32>();
    unsafe {
        if buf.is_null() || (*buf).m_audio_data.is_null() {
            return;
        }
        let dst = std::slice::from_raw_parts_mut((*buf).m_audio_data as *mut f32, AUDIO_FRAME_FLOATS);
        if state.muted.load(Ordering::Relaxed) || state.stop.load(Ordering::Relaxed) {
            dst.fill(0.0);
        } else {
            let action = state
                .jitter
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pop_next();
            match action {
                JitterAction::Play(pkt) => {
                    if state.decoder.decode_frame(&pkt, &mut state.pcm_out).is_ok() {
                        dst.copy_from_slice(&state.pcm_out[..AUDIO_FRAME_FLOATS]);
                    } else if state.decoder.decode_plc(&mut state.pcm_out).is_ok() {
                        dst.copy_from_slice(&state.pcm_out[..AUDIO_FRAME_FLOATS]);
                    } else {
                        dst.fill(0.0);
                    }
                }
                JitterAction::ConcealPlc => {
                    if state.decoder.decode_plc(&mut state.pcm_out).is_ok() {
                        dst.copy_from_slice(&state.pcm_out[..AUDIO_FRAME_FLOATS]);
                    } else {
                        dst.fill(0.0);
                    }
                }
                JitterAction::Silence => {
                    dst.fill(0.0);
                }
            }
        }
        (*buf).m_audio_data_byte_size = byte_len as u32;
    }
}

unsafe extern "C" fn aq_output_cb(
    in_user_data: *mut c_void,
    in_aq: AudioQueueRef,
    in_buf: *mut AudioQueueBuffer,
) {
    if in_user_data.is_null() || in_aq.is_null() || in_buf.is_null() {
        return;
    }
    let state = &mut *(in_user_data as *mut MacPlaybackState);
    if state.stop.load(Ordering::Relaxed) {
        return;
    }
    fill_audio_buffer(state, in_buf);
    let _ = AudioQueueEnqueueBuffer(in_aq, in_buf, 0, ptr::null());
}

pub fn run_viewer_audio_loop_macos(
    jitter: Arc<Mutex<AudioJitterBuffer>>,
    muted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) {
    let Ok(decoder) = AudioDecoder::new() else {
        tracing::warn!("failed to initialize macOS Viewer Opus decoder");
        return;
    };

    let mut state = Box::new(MacPlaybackState {
        jitter,
        muted,
        stop: stop.clone(),
        decoder,
        pcm_out: vec![0.0f32; AUDIO_FRAME_FLOATS],
    });

    let asbd = AudioStreamBasicDescription {
        m_sample_rate: f64::from(AUDIO_SAMPLE_RATE),
        m_format_id: K_AUDIO_FORMAT_LINEAR_PCM,
        m_format_flags: K_AUDIO_FORMAT_FLAG_IS_FLOAT | K_AUDIO_FORMAT_FLAG_IS_PACKED,
        m_bytes_per_packet: 8,
        m_frames_per_packet: 1,
        m_bytes_per_frame: 8,
        m_channels_per_frame: 2,
        m_bits_per_channel: 32,
        m_reserved: 0,
    };

    let mut queue: AudioQueueRef = ptr::null_mut();
    while !stop.load(Ordering::Relaxed) {
        // Pass NULL for `inCallbackRunLoop` so AudioToolbox drives `aq_output_cb` on its own
        // dedicated real-time CoreAudio thread (avoids CFRunLoop starvation on Rust worker threads).
        let status = unsafe {
            AudioQueueNewOutput(
                &asbd,
                aq_output_cb,
                (&mut *state as *mut MacPlaybackState) as *mut c_void,
                ptr::null_mut(),
                ptr::null(),
                0,
                &mut queue,
            )
        };
        if status != 0 || queue.is_null() {
            tracing::warn!(
                "macOS AudioQueueNewOutput unavailable (OSStatus={status}); retrying in 1s"
            );
            queue = ptr::null_mut();
            for _ in 0..20 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            continue;
        }

        let buf_bytes = (AUDIO_FRAME_FLOATS * std::mem::size_of::<f32>()) as u32;
        for _ in 0..NUM_AQ_BUFFERS {
            let mut buf: *mut AudioQueueBuffer = ptr::null_mut();
            let alloc_st = unsafe { AudioQueueAllocateBuffer(queue, buf_bytes, &mut buf) };
            if alloc_st == 0 && !buf.is_null() {
                fill_audio_buffer(&mut state, buf);
                unsafe {
                    let _ = AudioQueueEnqueueBuffer(queue, buf, 0, ptr::null());
                }
            }
        }

        unsafe {
            let _ = AudioQueueSetParameter(queue, K_AUDIO_QUEUE_PARAM_VOLUME, 1.0);
            let _ = AudioQueuePrime(queue, 0, ptr::null_mut());
        }
        let start_st = unsafe { AudioQueueStart(queue, ptr::null()) };
        if start_st != 0 {
            tracing::warn!("macOS AudioQueueStart failed (OSStatus={start_st}); retrying in 1s");
            unsafe {
                let _ = AudioQueueDispose(queue, 1);
            }
            queue = ptr::null_mut();
            for _ in 0..20 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            continue;
        }
        tracing::info!(
            "macOS AudioQueue playback ready (48000 Hz, 2 ch, 32-bit float, CoreAudio RT thread)"
        );
        break;
    }

    if queue.is_null() {
        return;
    }

    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(20));
    }

    unsafe {
        let _ = AudioQueueStop(queue, 1);
        let _ = AudioQueueDispose(queue, 1);
    }
    drop(state);
}
