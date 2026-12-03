pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: usize = 2;
pub const AUDIO_FRAME_SAMPLES: usize = 960;
pub const AUDIO_FRAME_FLOATS: usize = AUDIO_FRAME_SAMPLES * AUDIO_CHANNELS;
pub const AUDIO_BITRATE_BPS: i32 = 96_000;

/// Converts interleaved `f32` PCM (`src_rate` Hz, `src_channels` channels) into interleaved stereo
/// (`2` channels) at `48_000 Hz`, appending directly to `out`.
pub fn convert_interleaved_to_stereo_48k(
    src: &[f32],
    src_rate: u32,
    src_channels: u16,
    out: &mut Vec<f32>,
) {
    convert_interleaved_pcm(src, src_rate, src_channels, AUDIO_SAMPLE_RATE, out);
}

/// Converts interleaved stereo `48_000 Hz` `f32` PCM into (`dst_rate`, `dst_channels`) `f32` PCM,
/// appending to `out` (used when WASAPI render fallback opens at a non-48kHz mix format).
pub fn convert_stereo_48k_to_interleaved(
    src_stereo_48k: &[f32],
    dst_rate: u32,
    dst_channels: u16,
    out: &mut Vec<f32>,
) {
    let ch = usize::from(dst_channels.max(1));
    if dst_rate == AUDIO_SAMPLE_RATE && ch == AUDIO_CHANNELS {
        out.extend_from_slice(src_stereo_48k);
        return;
    }
    let in_frames = src_stereo_48k.len() / AUDIO_CHANNELS;
    if in_frames == 0 || dst_rate == 0 {
        return;
    }
    let out_frames = if dst_rate == AUDIO_SAMPLE_RATE {
        in_frames
    } else {
        ((u64::from(in_frames as u32) * u64::from(dst_rate)) / u64::from(AUDIO_SAMPLE_RATE))
            .max(1) as usize
    };
    out.reserve(out_frames * ch);
    for i in 0..out_frames {
        let pos = if dst_rate == AUDIO_SAMPLE_RATE || out_frames == 1 {
            i as f64
        } else {
            (i as f64) * (f64::from(AUDIO_SAMPLE_RATE) / f64::from(dst_rate))
        };
        let idx0 = (pos.floor() as usize).min(in_frames - 1);
        let idx1 = (idx0 + 1).min(in_frames - 1);
        let frac = (pos - (idx0 as f64)) as f32;
        let l = src_stereo_48k[idx0 * 2]
            + (src_stereo_48k[idx1 * 2] - src_stereo_48k[idx0 * 2]) * frac;
        let r = src_stereo_48k[idx0 * 2 + 1]
            + (src_stereo_48k[idx1 * 2 + 1] - src_stereo_48k[idx0 * 2 + 1]) * frac;
        match ch {
            1 => out.push(((l + r) * 0.5).clamp(-1.0, 1.0)),
            2 => {
                out.push(l);
                out.push(r);
            }
            n => {
                out.push(l);
                out.push(r);
                for _ in 2..n {
                    out.push(0.0);
                }
            }
        }
    }
}

fn mix_frame_to_stereo(src: &[f32], frame_idx: usize, ch: usize) -> (f32, f32) {
    let base = frame_idx * ch;
    match ch {
        0 => (0.0, 0.0),
        1 => {
            let s = src[base];
            (s, s)
        }
        2 => (src[base], src[base + 1]),
        c if c >= 6 => {
            // Standard 5.1/7.1 downmix: FL + 0.707*FC + 0.5*SL, FR + 0.707*FC + 0.5*SR
            let fl = src[base];
            let fr = src[base + 1];
            let fc = src[base + 2];
            let sl = src[base + 4];
            let sr = src[base + 5];
            let l = (fl + 0.707 * fc + 0.5 * sl).clamp(-1.0, 1.0);
            let r = (fr + 0.707 * fc + 0.5 * sr).clamp(-1.0, 1.0);
            (l, r)
        }
        _ => (src[base], src[base + 1]),
    }
}

fn convert_interleaved_pcm(
    src: &[f32],
    src_rate: u32,
    src_channels: u16,
    dst_rate: u32,
    out: &mut Vec<f32>,
) {
    let ch = usize::from(src_channels);
    if ch == 0 || src_rate == 0 || dst_rate == 0 {
        return;
    }
    let in_frames = src.len() / ch;
    if in_frames == 0 {
        return;
    }

    if src_rate == dst_rate && ch == 2 {
        out.extend_from_slice(&src[..in_frames * 2]);
        return;
    }

    if src_rate == dst_rate {
        out.reserve(in_frames * 2);
        for i in 0..in_frames {
            let (l, r) = mix_frame_to_stereo(src, i, ch);
            out.push(l);
            out.push(r);
        }
        return;
    }

    let out_frames =
        ((u64::from(in_frames as u32) * u64::from(dst_rate)) / u64::from(src_rate)).max(1)
            as usize;
    out.reserve(out_frames * 2);
    let step = f64::from(src_rate) / f64::from(dst_rate);
    for i in 0..out_frames {
        let pos = (i as f64) * step;
        let idx0 = (pos.floor() as usize).min(in_frames - 1);
        let idx1 = (idx0 + 1).min(in_frames - 1);
        let frac = (pos - (idx0 as f64)) as f32;
        let (l0, r0) = mix_frame_to_stereo(src, idx0, ch);
        let (l1, r1) = mix_frame_to_stereo(src, idx1, ch);
        out.push(l0 + (l1 - l0) * frac);
        out.push(r0 + (r1 - r0) * frac);
    }
}

/// Converts signed 16-bit PCM samples to normalized `f32` (`[-1.0, 1.0]`).
pub fn convert_i16_to_f32_into(src: &[i16], out: &mut Vec<f32>) {
    out.clear();
    out.reserve(src.len());
    for &s in src {
        out.push(f32::from(s) / 32768.0);
    }
}

/// Returns `true` when every sample in `pcm` is effectively silent (`|x| < 1e-4`).
pub fn is_frame_silent(pcm: &[f32]) -> bool {
    pcm.iter().all(|&s| s.abs() < 1e-4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stereo_passthrough_and_mono_upmix() {
        let stereo = [0.25f32, -0.5, 0.75, -0.25];
        let mut out = Vec::new();
        convert_interleaved_to_stereo_48k(&stereo, 48_000, 2, &mut out);
        assert_eq!(out, stereo);

        out.clear();
        convert_interleaved_to_stereo_48k(&[0.5f32, -0.25], 48_000, 1, &mut out);
        assert_eq!(out, vec![0.5, 0.5, -0.25, -0.25]);
    }

    #[test]
    fn test_44100_to_48000_resampling_and_silence_detection() {
        // 10 ms at 44.1 kHz = 441 stereo frames -> 480 stereo frames at 48 kHz = 960 floats.
        let in_frames = 441usize;
        let mut src = Vec::with_capacity(in_frames * 2);
        for i in 0..in_frames {
            let v = (i as f32 / in_frames as f32) * 0.5;
            src.push(v);
            src.push(-v);
        }
        let mut out = Vec::new();
        convert_interleaved_to_stereo_48k(&src, 44_100, 2, &mut out);
        assert_eq!(out.len(), 480 * 2);
        assert!(!is_frame_silent(&out));

        let quiet = vec![0.000_05f32; AUDIO_FRAME_FLOATS];
        assert!(is_frame_silent(&quiet));
    }
}
