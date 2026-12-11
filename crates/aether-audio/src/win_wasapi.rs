use crate::dsp::{
    convert_i16_to_f32_into, convert_interleaved_to_stereo_48k, convert_stereo_48k_to_interleaved,
    AUDIO_CHANNELS, AUDIO_SAMPLE_RATE,
};
use anyhow::Context;
use windows::{
    core::GUID,
    Win32::{
        Foundation::BOOL,
        Media::Audio::{
            eConsole, eRender, IAudioCaptureClient, IAudioClient, IAudioRenderClient, IMMDevice,
            IMMDeviceEnumerator, ISimpleAudioVolume, MMDeviceEnumerator, AUDCLNT_BUFFERFLAGS_SILENT,
            AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
            AUDCLNT_STREAMFLAGS_LOOPBACK, AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, WAVEFORMATEX,
            WAVEFORMATEXTENSIBLE,
        },
        System::Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
            COINIT_MULTITHREADED,
        },
    },
};

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 0x0003;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

const KSDATAFORMAT_SUBTYPE_PCM: GUID =
    GUID::from_values(0x0000_0001, 0x0000, 0x0010, [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: GUID =
    GUID::from_values(0x0000_0003, 0x0000, 0x0010, [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71]);

pub(crate) struct ComScope(bool);

impl ComScope {
    pub(crate) fn init_mta() -> Self {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self(hr.is_ok())
    }
}

impl Drop for ComScope {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct MixSpec {
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    is_float: bool,
}

fn target_stereo_48k_f32_format() -> WAVEFORMATEX {
    let channels = AUDIO_CHANNELS as u16;
    let bits = 32u16;
    let block_align = channels * (bits / 8);
    WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_IEEE_FLOAT,
        nChannels: channels,
        nSamplesPerSec: AUDIO_SAMPLE_RATE,
        nAvgBytesPerSec: AUDIO_SAMPLE_RATE * u32::from(block_align),
        nBlockAlign: block_align,
        wBitsPerSample: bits,
        cbSize: 0,
    }
}

unsafe fn parse_mix_spec(ptr: *const WAVEFORMATEX) -> anyhow::Result<MixSpec> {
    let wfx = std::ptr::read_unaligned(ptr);
    let format_tag = wfx.wFormatTag;
    let cb_size = wfx.cbSize;
    let sample_rate = wfx.nSamplesPerSec;
    let channels = wfx.nChannels;
    let bits_per_sample = wfx.wBitsPerSample;

    let is_float = if format_tag == WAVE_FORMAT_IEEE_FLOAT {
        true
    } else if format_tag == WAVE_FORMAT_PCM {
        false
    } else if format_tag == WAVE_FORMAT_EXTENSIBLE && cb_size >= 22 {
        let ext = std::ptr::read_unaligned(ptr as *const WAVEFORMATEXTENSIBLE);
        let sub_format: GUID = ext.SubFormat;
        if sub_format == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT {
            true
        } else if sub_format == KSDATAFORMAT_SUBTYPE_PCM {
            false
        } else {
            anyhow::bail!("unsupported WASAPI extensible subformat");
        }
    } else {
        anyhow::bail!("unsupported WASAPI wave format tag {format_tag}");
    };
    Ok(MixSpec {
        sample_rate,
        channels,
        bits_per_sample,
        is_float,
    })
}

unsafe fn open_default_render_device() -> anyhow::Result<IMMDevice> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        .context("CoCreateInstance(MMDeviceEnumerator) failed")?;
    enumerator
        .GetDefaultAudioEndpoint(eRender, eConsole)
        .context("GetDefaultAudioEndpoint(eRender) failed")
}

/// Host-side WASAPI shared-mode loopback capturer normalized to 48 kHz interleaved stereo `f32`.
pub struct AudioLoopbackCapturer {
    _client: IAudioClient,
    capture: IAudioCaptureClient,
    spec: MixSpec,
    scratch_f32: Vec<f32>,
}

impl AudioLoopbackCapturer {
    pub fn open() -> anyhow::Result<Self> {
        unsafe {
            let device = open_default_render_device()?;
            let client: IAudioClient = device
                .Activate(CLSCTX_ALL, None)
                .context("IMMDevice::Activate(IAudioClient) failed")?;

            let wanted = target_stereo_48k_f32_format();
            let auto_flags = AUDCLNT_STREAMFLAGS_LOOPBACK
                | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
                | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
            let (client, spec) = if client
                .Initialize(AUDCLNT_SHAREMODE_SHARED, auto_flags, 400_000, 0, &wanted, None)
                .is_ok()
            {
                (
                    client,
                    MixSpec {
                        sample_rate: AUDIO_SAMPLE_RATE,
                        channels: AUDIO_CHANNELS as u16,
                        bits_per_sample: 32,
                        is_float: true,
                    },
                )
            } else {
                // Failed Initialize can taint the IAudioClient instance; activate a clean one.
                let fresh: IAudioClient = device
                    .Activate(CLSCTX_ALL, None)
                    .context("IMMDevice::Activate(IAudioClient) fallback failed")?;
                let raw_ptr = fresh
                    .GetMixFormat()
                    .context("GetMixFormat fallback failed")?;
                let spec_res = parse_mix_spec(raw_ptr);
                let init_res = if spec_res.is_ok() {
                    fresh.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        AUDCLNT_STREAMFLAGS_LOOPBACK,
                        400_000,
                        0,
                        raw_ptr,
                        None,
                    )
                } else {
                    Ok(())
                };
                CoTaskMemFree(Some(raw_ptr as *const core::ffi::c_void));
                let spec = spec_res?;
                init_res.context("WASAPI loopback Initialize fallback failed")?;
                (fresh, spec)
            };

            let capture: IAudioCaptureClient = client
                .GetService()
                .context("GetService(IAudioCaptureClient) failed")?;
            client.Start().context("IAudioClient::Start failed")?;
            tracing::info!(
                "WASAPI loopback capture ready ({} Hz, {} ch, {}-bit float={})",
                spec.sample_rate,
                spec.channels,
                spec.bits_per_sample,
                spec.is_float
            );
            Ok(Self {
                _client: client,
                capture,
                spec,
                scratch_f32: Vec::with_capacity(4096),
            })
        }
    }

    pub fn read_stereo_48k(&mut self, out: &mut Vec<f32>) -> anyhow::Result<bool> {
        let mut any = false;
        unsafe {
            loop {
                let packet_frames = self.capture.GetNextPacketSize()?;
                if packet_frames == 0 {
                    break;
                }
                let mut data_ptr: *mut u8 = std::ptr::null_mut();
                let mut num_frames = 0u32;
                let mut flags = 0u32;
                self.capture
                    .GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)?;

                if num_frames > 0 {
                    any = true;
                    let total_samples = (num_frames as usize) * usize::from(self.spec.channels);
                    if (flags & (AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)) != 0 || data_ptr.is_null() {
                        let out_frames = ((u64::from(num_frames) * u64::from(AUDIO_SAMPLE_RATE))
                            / u64::from(self.spec.sample_rate.max(1)))
                        .max(1) as usize;
                        out.resize(out.len() + out_frames * AUDIO_CHANNELS, 0.0);
                    } else if self.spec.is_float && self.spec.bits_per_sample == 32 {
                        let slice = std::slice::from_raw_parts(data_ptr as *const f32, total_samples);
                        convert_interleaved_to_stereo_48k(
                            slice,
                            self.spec.sample_rate,
                            self.spec.channels,
                            out,
                        );
                    } else if !self.spec.is_float && self.spec.bits_per_sample == 16 {
                        let slice = std::slice::from_raw_parts(data_ptr as *const i16, total_samples);
                        convert_i16_to_f32_into(slice, &mut self.scratch_f32);
                        convert_interleaved_to_stereo_48k(
                            &self.scratch_f32,
                            self.spec.sample_rate,
                            self.spec.channels,
                            out,
                        );
                    }
                }
                self.capture.ReleaseBuffer(num_frames)?;
            }
        }
        Ok(any)
    }
}

/// Viewer-side WASAPI shared-mode renderer consuming 48 kHz interleaved stereo `f32` PCM.
pub struct AudioPlayer {
    client: IAudioClient,
    render: IAudioRenderClient,
    simple_volume: Option<ISimpleAudioVolume>,
    buffer_frames: u32,
    spec: MixSpec,
    is_muted: bool,
    resample_buf: Vec<f32>,
}

impl AudioPlayer {
    pub fn open() -> anyhow::Result<Self> {
        unsafe {
            let device = open_default_render_device()?;
            let client: IAudioClient = device
                .Activate(CLSCTX_ALL, None)
                .context("IMMDevice::Activate(IAudioClient) failed")?;

            let wanted = target_stereo_48k_f32_format();
            let auto_flags =
                AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
            let (client, spec) = if client
                .Initialize(AUDCLNT_SHAREMODE_SHARED, auto_flags, 600_000, 0, &wanted, None)
                .is_ok()
            {
                (
                    client,
                    MixSpec {
                        sample_rate: AUDIO_SAMPLE_RATE,
                        channels: AUDIO_CHANNELS as u16,
                        bits_per_sample: 32,
                        is_float: true,
                    },
                )
            } else {
                let fresh: IAudioClient = device
                    .Activate(CLSCTX_ALL, None)
                    .context("IMMDevice::Activate(IAudioClient) render fallback failed")?;
                let raw_ptr = fresh
                    .GetMixFormat()
                    .context("GetMixFormat render fallback failed")?;
                let spec_res = parse_mix_spec(raw_ptr);
                let init_res = if spec_res.is_ok() {
                    fresh.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        0,
                        600_000,
                        0,
                        raw_ptr,
                        None,
                    )
                } else {
                    Ok(())
                };
                CoTaskMemFree(Some(raw_ptr as *const core::ffi::c_void));
                let spec = spec_res?;
                init_res.context("WASAPI render Initialize fallback failed")?;
                (fresh, spec)
            };

            let buffer_frames = client.GetBufferSize().unwrap_or(2880);
            let render: IAudioRenderClient = client
                .GetService()
                .context("GetService(IAudioRenderClient) failed")?;
            let simple_volume: Option<ISimpleAudioVolume> = client.GetService().ok();
            client.Start().context("IAudioClient::Start render failed")?;
            tracing::info!(
                "WASAPI audio playback ready ({} Hz, {} ch, buf={} frames, session_vol={})",
                spec.sample_rate,
                spec.channels,
                buffer_frames,
                simple_volume.is_some()
            );
            Ok(Self {
                client,
                render,
                simple_volume,
                buffer_frames,
                spec,
                is_muted: false,
                resample_buf: Vec::with_capacity(2048),
            })
        }
    }

    /// Applies immediate 0-ms mute via Windows WASAPI `ISimpleAudioVolume` and flushes any
    /// already-queued ring-buffer samples (`Stop -> Reset -> Start`) when muting.
    pub fn set_muted(&mut self, muted: bool) {
        self.is_muted = muted;
        unsafe {
            if let Some(ref vol) = self.simple_volume {
                let _ = vol.SetMute(BOOL::from(muted), std::ptr::null());
            }
            if muted {
                let _ = self.client.Stop();
                let _ = self.client.Reset();
                let _ = self.client.Start();
            }
        }
    }

    pub fn write_silence(&self, max_frames: u32) -> anyhow::Result<usize> {
        if max_frames == 0 {
            return Ok(0);
        }
        unsafe {
            let padding = self.client.GetCurrentPadding()?;
            let avail = self.buffer_frames.saturating_sub(padding);
            let frames_to_write = avail.min(max_frames);
            if frames_to_write == 0 {
                return Ok(0);
            }
            let ptr = self.render.GetBuffer(frames_to_write)?;
            if !ptr.is_null() {
                let block_align = usize::from(self.spec.channels.max(1))
                    * usize::from((self.spec.bits_per_sample / 8).max(1));
                std::ptr::write_bytes(ptr, 0, (frames_to_write as usize) * block_align);
            }
            self.render
                .ReleaseBuffer(frames_to_write, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)?;
            Ok(frames_to_write as usize)
        }
    }

    pub fn current_padding_frames(&self) -> anyhow::Result<u32> {
        Ok(unsafe { self.client.GetCurrentPadding()? })
    }

    pub fn buffer_frames(&self) -> u32 {
        self.buffer_frames
    }

    pub fn write_stereo_48k(&mut self, pcm: &[f32]) -> anyhow::Result<usize> {
        if self.is_muted {
            return self.write_silence((pcm.len() / AUDIO_CHANNELS).max(1) as u32);
        }
        let samples_f32: &[f32] = if self.spec.sample_rate == AUDIO_SAMPLE_RATE
            && usize::from(self.spec.channels) == AUDIO_CHANNELS
        {
            pcm
        } else {
            self.resample_buf.clear();
            convert_stereo_48k_to_interleaved(
                pcm,
                self.spec.sample_rate,
                self.spec.channels,
                &mut self.resample_buf,
            );
            &self.resample_buf
        };

        let ch = usize::from(self.spec.channels.max(1));
        let frames_to_write = (samples_f32.len() / ch) as u32;
        if frames_to_write == 0 {
            return Ok(0);
        }

        unsafe {
            let padding = self.client.GetCurrentPadding()?;
            let avail = self.buffer_frames.saturating_sub(padding);
            if avail < frames_to_write {
                return Ok(0);
            }
            let ptr = self.render.GetBuffer(frames_to_write)?;
            let mut release_flags = 0u32;
            if !ptr.is_null() {
                if self.spec.is_float && self.spec.bits_per_sample == 32 {
                    let dst = std::slice::from_raw_parts_mut(
                        ptr as *mut f32,
                        (frames_to_write as usize) * ch,
                    );
                    dst.copy_from_slice(&samples_f32[..dst.len()]);
                } else if !self.spec.is_float && self.spec.bits_per_sample == 16 {
                    let dst = std::slice::from_raw_parts_mut(
                        ptr as *mut i16,
                        (frames_to_write as usize) * ch,
                    );
                    for (d, &s) in dst.iter_mut().zip(samples_f32.iter()) {
                        *d = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
                    }
                } else if !self.spec.is_float && self.spec.bits_per_sample == 32 {
                    let dst = std::slice::from_raw_parts_mut(
                        ptr as *mut i32,
                        (frames_to_write as usize) * ch,
                    );
                    for (d, &s) in dst.iter_mut().zip(samples_f32.iter()) {
                        *d = (s.clamp(-1.0, 1.0) * 2_147_483_647.0) as i32;
                    }
                } else {
                    let block_align =
                        ch * usize::from((self.spec.bits_per_sample / 8).max(1));
                    std::ptr::write_bytes(ptr, 0, (frames_to_write as usize) * block_align);
                    release_flags = AUDCLNT_BUFFERFLAGS_SILENT.0 as u32;
                }
            }
            self.render.ReleaseBuffer(frames_to_write, release_flags)?;
        }
        Ok(frames_to_write as usize)
    }
}
