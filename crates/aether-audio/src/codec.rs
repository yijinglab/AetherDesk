use crate::dsp::{AUDIO_BITRATE_BPS, AUDIO_CHANNELS, AUDIO_FRAME_FLOATS, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE};
use bytes::Bytes;
use rusty_opus::{Application, OpusDecoder, OpusEncoder};

/// Low-latency 48 kHz stereo Opus frame encoder (20 ms frames = 960 samples per channel).
pub struct AudioEncoder {
    inner: OpusEncoder,
    out_buf: Vec<u8>,
}

impl AudioEncoder {
    pub fn new() -> anyhow::Result<Self> {
        let mut inner = OpusEncoder::new(
            AUDIO_SAMPLE_RATE as i32,
            AUDIO_CHANNELS,
            Application::RestrictedLowDelay,
        )
        .map_err(|e| anyhow::anyhow!("OpusEncoder init failed: {e:?}"))?;
        inner.bitrate_bps = AUDIO_BITRATE_BPS;
        Ok(Self {
            inner,
            out_buf: vec![0u8; 1500],
        })
    }

    pub fn encode_frame(&mut self, pcm: &[f32]) -> anyhow::Result<Bytes> {
        if pcm.len() != AUDIO_FRAME_FLOATS {
            anyhow::bail!(
                "expected {AUDIO_FRAME_FLOATS} interleaved floats per 20ms frame, got {}",
                pcm.len()
            );
        }
        let encoded_len = self
            .inner
            .encode(pcm, AUDIO_FRAME_SAMPLES, &mut self.out_buf)
            .map_err(|e| anyhow::anyhow!("Opus encode failed: {e:?}"))?;
        Ok(Bytes::copy_from_slice(&self.out_buf[..encoded_len]))
    }
}

/// Low-latency 48 kHz stereo Opus frame decoder with built-in packet-loss concealment (PLC).
pub struct AudioDecoder {
    inner: OpusDecoder,
}

impl AudioDecoder {
    pub fn new() -> anyhow::Result<Self> {
        let inner = OpusDecoder::new(AUDIO_SAMPLE_RATE as i32, AUDIO_CHANNELS)
            .map_err(|e| anyhow::anyhow!("OpusDecoder init failed: {e:?}"))?;
        Ok(Self { inner })
    }

    pub fn decode_frame(&mut self, packet: &[u8], out: &mut [f32]) -> anyhow::Result<usize> {
        if out.len() < AUDIO_FRAME_FLOATS {
            anyhow::bail!("audio decode output buffer too small: {}", out.len());
        }
        self.inner
            .decode(packet, AUDIO_FRAME_SAMPLES, out)
            .map_err(|e| anyhow::anyhow!("Opus decode failed: {e:?}"))
    }

    pub fn decode_plc(&mut self, out: &mut [f32]) -> anyhow::Result<usize> {
        if out.len() < AUDIO_FRAME_FLOATS {
            anyhow::bail!("audio PLC output buffer too small: {}", out.len());
        }
        self.inner
            .decode(&[], AUDIO_FRAME_SAMPLES, out)
            .map_err(|e| anyhow::anyhow!("Opus PLC failed: {e:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opus_encode_decode_and_plc() {
        let mut enc = AudioEncoder::new().expect("encoder init");
        let mut dec = AudioDecoder::new().expect("decoder init");

        let mut pcm = Vec::with_capacity(AUDIO_FRAME_FLOATS);
        for i in 0..AUDIO_FRAME_SAMPLES {
            let phase = (i as f32) * 2.0 * std::f32::consts::PI * 440.0 / (AUDIO_SAMPLE_RATE as f32);
            let sample = phase.sin() * 0.4;
            pcm.push(sample);
            pcm.push(-sample);
        }

        let pkt = enc.encode_frame(&pcm).expect("encode 20ms sine");
        assert!(!pkt.is_empty() && pkt.len() < 1000, "unexpected packet len {}", pkt.len());

        let mut out = vec![0.0f32; AUDIO_FRAME_FLOATS];
        let decoded_samples = dec.decode_frame(&pkt, &mut out).expect("decode packet");
        assert_eq!(decoded_samples, AUDIO_FRAME_SAMPLES);
        let energy: f32 = out.iter().map(|s| s * s).sum();
        assert!(energy > 0.1, "decoded energy unexpectedly low: {energy}");

        let plc_samples = dec.decode_plc(&mut out).expect("PLC should succeed");
        assert_eq!(plc_samples, AUDIO_FRAME_SAMPLES);
    }
}
