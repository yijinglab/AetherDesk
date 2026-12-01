//! Hardware H.264 encoding through a Media Foundation encoder MFT
//! (NVIDIA NVENC, Intel Quick Sync, AMD AMF, ...).
//!
//! The encoder takes CPU NV12 frames and produces an Annex-B H.264 byte stream in the Constrained
//! Baseline profile, so the Viewer's existing OpenH264 decoder can decode it unchanged.
//! Hardware encoder MFTs are asynchronous: input and output are driven by
//! `METransformNeedInput` / `METransformHaveOutput` events, which are polled here without blocking.

use std::{
    collections::VecDeque,
    mem::ManuallyDrop,
    sync::OnceLock,
    time::{Duration, Instant},
};
use windows::{
    core::{Interface, GUID, PWSTR, VARIANT},
    Win32::{
        Media::MediaFoundation::{
            eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_Base, ICodecAPI, IMFActivate,
            IMFMediaEventGenerator, IMFMediaType, IMFSample, IMFTransform, MFCreateMediaType,
            MFCreateMemoryBuffer, MFCreateSample, MFStartup, MFTEnumEx,
            CODECAPI_AVEncCommonMeanBitRate, CODECAPI_AVEncCommonRateControlMode,
            CODECAPI_AVEncMPVDefaultBPictureCount, CODECAPI_AVEncMPVGOPSize,
            CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode, METransformHaveOutput,
            METransformNeedInput, MFMediaType_Video, MFSampleExtension_CleanPoint,
            MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
            MFSTARTUP_FULL, MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE,
            MFT_ENUM_FLAG_SORTANDFILTER, MFT_FRIENDLY_NAME_Attribute,
            MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
            MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
            MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES,
            MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO, MF_EVENT_FLAG_NO_WAIT,
            MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
            MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY, MF_MT_AVG_BITRATE,
            MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
            MF_MT_MAJOR_TYPE, MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_SUBTYPE,
            MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
        },
        System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED},
    },
};

/// How long to wait for the MFT to ask for the next input frame before dropping a frame.
const NEED_INPUT_TIMEOUT: Duration = Duration::from_millis(100);
/// How long to wait for the encoded output of a frame just submitted. Later outputs are not
/// lost: they are returned together with the next frame.
const OUTPUT_TIMEOUT: Duration = Duration::from_millis(40);

fn hr_err(context: &str, err: windows::core::Error) -> String {
    format!("{context}: {err}")
}

pub(crate) fn ensure_media_foundation() -> Result<(), String> {
    static STARTED: OnceLock<Result<(), String>> = OnceLock::new();
    STARTED
        .get_or_init(|| unsafe {
            MFStartup(MF_VERSION, MFSTARTUP_FULL).map_err(|e| hr_err("MFStartup", e))
        })
        .clone()
}

fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Iterates `(nal_type, start_offset_including_start_code)` over an Annex-B byte stream.
fn annexb_nal_starts(data: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let (is_start, code_len) = if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            (true, 3)
        } else if i + 4 <= data.len()
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            (true, 4)
        } else {
            (false, 0)
        };
        if is_start {
            if let Some(&header) = data.get(i + code_len) {
                out.push((header & 0x1F, i));
            }
            i += code_len;
        } else {
            i += 1;
        }
    }
    out
}

/// Copies the SPS (7) and PPS (8) NAL units, with their start codes, out of an Annex-B stream.
fn extract_parameter_sets(data: &[u8]) -> Vec<u8> {
    let starts = annexb_nal_starts(data);
    let mut out = Vec::new();
    for (idx, &(nal_type, start)) in starts.iter().enumerate() {
        if nal_type == 7 || nal_type == 8 {
            let end = starts.get(idx + 1).map_or(data.len(), |&(_, s)| s);
            out.extend_from_slice(&data[start..end]);
        }
    }
    out
}

pub struct MfH264Encoder {
    activate: IMFActivate,
    transform: IMFTransform,
    events: IMFMediaEventGenerator,
    codec_api: Option<ICodecAPI>,
    name: String,
    fps: u32,
    provides_samples: bool,
    output_buffer_size: u32,
    need_input: u32,
    frame_index: i64,
    ready: VecDeque<(Vec<u8>, bool)>,
    parameter_sets: Vec<u8>,
}

impl MfH264Encoder {
    /// Opens the first hardware H.264 encoder MFT that accepts the requested configuration.
    pub fn new(width: u32, height: u32, bitrate_kbps: u32, fps: u32) -> Result<Self, String> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            ensure_media_foundation()?;

            let input = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_NV12,
            };
            let output = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };
            let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
            let mut count = 0u32;
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                Some(&input as *const _),
                Some(&output as *const _),
                &mut list,
                &mut count,
            )
            .map_err(|e| hr_err("MFTEnumEx", e))?;
            if list.is_null() || count == 0 {
                if !list.is_null() {
                    CoTaskMemFree(Some(list as *const _));
                }
                return Err("no hardware H.264 encoder found".into());
            }

            let mut errors = Vec::new();
            let mut chosen = None;
            let slots = std::slice::from_raw_parts_mut(list, count as usize);
            for slot in slots.iter_mut() {
                let Some(activate) = slot.take() else {
                    continue;
                };
                if chosen.is_some() {
                    continue;
                }
                match Self::open(activate.clone(), width, height, bitrate_kbps, fps) {
                    Ok(enc) => chosen = Some(enc),
                    Err(err) => {
                        let _ = activate.ShutdownObject();
                        errors.push(err);
                    }
                }
            }
            CoTaskMemFree(Some(list as *const _));

            chosen.ok_or_else(|| format!("no usable hardware H.264 encoder: {}", errors.join("; ")))
        }
    }

    unsafe fn open(
        activate: IMFActivate,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
    ) -> Result<Self, String> {
        let name = Self::friendly_name(&activate);
        let transform: IMFTransform = activate
            .ActivateObject()
            .map_err(|e| hr_err("ActivateObject", e))?;
        let attrs = transform
            .GetAttributes()
            .map_err(|e| hr_err("GetAttributes", e))?;
        if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) == 0 {
            return Err(format!("{name}: synchronous MFT is not supported"));
        }
        attrs
            .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
            .map_err(|e| hr_err("MF_TRANSFORM_ASYNC_UNLOCK", e))?;
        let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);

        let bitrate_bps = bitrate_kbps.saturating_mul(1_000);
        let codec_api: Option<ICodecAPI> = transform.cast().ok();
        if let Some(api) = &codec_api {
            // Best effort: not every vendor implements every property.
            let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &VARIANT::from(true));
            let _ = api.SetValue(
                &CODECAPI_AVEncCommonRateControlMode,
                &VARIANT::from(eAVEncCommonRateControlMode_CBR.0 as u32),
            );
            let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &VARIANT::from(bitrate_bps));
            let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &VARIANT::from(0u32));
            // Keyframes are requested explicitly on loss; avoid periodic IDR bursts.
            let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &VARIANT::from(fps * 60));
        }

        // Encoders require the output type before the input type.
        let out_type = Self::video_type(&MFVideoFormat_H264, width, height, fps)?;
        out_type
            .SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)
            .map_err(|e| hr_err("MF_MT_AVG_BITRATE", e))?;
        out_type
            .SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)
            .map_err(|e| hr_err("MF_MT_MPEG2_PROFILE", e))?;
        transform
            .SetOutputType(0, &out_type, 0)
            .map_err(|e| hr_err(&format!("{name}: SetOutputType"), e))?;

        let in_type = Self::video_type(&MFVideoFormat_NV12, width, height, fps)?;
        let _ = in_type.SetUINT32(&MF_MT_DEFAULT_STRIDE, width);
        transform
            .SetInputType(0, &in_type, 0)
            .map_err(|e| hr_err(&format!("{name}: SetInputType"), e))?;

        let info = transform
            .GetOutputStreamInfo(0)
            .map_err(|e| hr_err("GetOutputStreamInfo", e))?;
        let provides_flags = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
            | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
        let provides_samples = (info.dwFlags & provides_flags) != 0;
        let output_buffer_size = info.cbSize.max(width * height * 3 / 2);

        let events: IMFMediaEventGenerator = transform
            .cast()
            .map_err(|e| hr_err("IMFMediaEventGenerator", e))?;
        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
            .map_err(|e| hr_err("BEGIN_STREAMING", e))?;
        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
            .map_err(|e| hr_err("START_OF_STREAM", e))?;

        let mut enc = Self {
            activate,
            transform,
            events,
            codec_api,
            name,
            fps: fps.max(1),
            provides_samples,
            output_buffer_size,
            need_input: 0,
            frame_index: 0,
            ready: VecDeque::new(),
            parameter_sets: Vec::new(),
        };
        enc.load_sequence_header();
        Ok(enc)
    }

    unsafe fn video_type(
        subtype: &GUID,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<IMFMediaType, String> {
        let t = MFCreateMediaType().map_err(|e| hr_err("MFCreateMediaType", e))?;
        t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| hr_err("MF_MT_MAJOR_TYPE", e))?;
        t.SetGUID(&MF_MT_SUBTYPE, subtype)
            .map_err(|e| hr_err("MF_MT_SUBTYPE", e))?;
        t.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height))
            .map_err(|e| hr_err("MF_MT_FRAME_SIZE", e))?;
        t.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps.max(1), 1))
            .map_err(|e| hr_err("MF_MT_FRAME_RATE", e))?;
        t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| hr_err("MF_MT_INTERLACE_MODE", e))?;
        Ok(t)
    }

    unsafe fn friendly_name(activate: &IMFActivate) -> String {
        let mut raw = PWSTR::null();
        let mut len = 0u32;
        if activate
            .GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut raw, &mut len)
            .is_ok()
            && !raw.is_null()
        {
            let name = raw.to_string().unwrap_or_default();
            CoTaskMemFree(Some(raw.0 as *const _));
            if !name.is_empty() {
                return name;
            }
        }
        "Hardware H.264 encoder".into()
    }

    /// Some encoders publish SPS/PPS only in the output media type, not in the byte stream.
    unsafe fn load_sequence_header(&mut self) {
        let Ok(current) = self.transform.GetOutputCurrentType(0) else {
            return;
        };
        let Ok(size) = current.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) else {
            return;
        };
        if size == 0 {
            return;
        }
        let mut blob = vec![0u8; size as usize];
        if current
            .GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None)
            .is_ok()
        {
            let sets = extract_parameter_sets(&blob);
            if !sets.is_empty() {
                self.parameter_sets = sets;
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Changes the target bitrate without re-creating the encoder (where the driver supports it).
    pub fn set_bitrate(&mut self, bitrate_kbps: u32) -> bool {
        let Some(api) = &self.codec_api else {
            return false;
        };
        unsafe {
            api.SetValue(
                &CODECAPI_AVEncCommonMeanBitRate,
                &VARIANT::from(bitrate_kbps.saturating_mul(1_000)),
            )
            .is_ok()
        }
    }

    /// Encodes one tightly packed NV12 frame (`width * height * 3 / 2` bytes).
    ///
    /// Returns the Annex-B bytes of every output produced since the last call (normally exactly
    /// this frame) and whether they contain a keyframe, or `None` if the encoder had nothing ready.
    pub fn encode_nv12(
        &mut self,
        nv12: &[u8],
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        unsafe {
            if force_keyframe {
                if let Some(api) = &self.codec_api {
                    let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(1u32));
                }
            }

            if !self.pump_events(|enc| enc.need_input > 0, NEED_INPUT_TIMEOUT)? {
                return Ok(self.take_ready());
            }

            let sample = self.make_input_sample(nv12)?;
            self.transform
                .ProcessInput(0, &sample, 0)
                .map_err(|e| hr_err("ProcessInput", e))?;
            self.need_input -= 1;
            self.frame_index += 1;

            self.pump_events(|enc| !enc.ready.is_empty(), OUTPUT_TIMEOUT)?;
            Ok(self.take_ready())
        }
    }

    fn take_ready(&mut self) -> Option<(Vec<u8>, bool)> {
        if self.ready.is_empty() {
            return None;
        }
        let mut bytes = Vec::new();
        let mut keyframe = false;
        while let Some((chunk, kf)) = self.ready.pop_front() {
            keyframe |= kf;
            bytes.extend_from_slice(&chunk);
        }
        Some((bytes, keyframe))
    }

    unsafe fn make_input_sample(&self, nv12: &[u8]) -> Result<IMFSample, String> {
        let len = u32::try_from(nv12.len()).map_err(|_| "frame too large".to_string())?;
        let buffer = MFCreateMemoryBuffer(len).map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        buffer
            .Lock(&mut ptr, None, None)
            .map_err(|e| hr_err("input Lock", e))?;
        std::ptr::copy_nonoverlapping(nv12.as_ptr(), ptr, nv12.len());
        let _ = buffer.Unlock();
        buffer
            .SetCurrentLength(len)
            .map_err(|e| hr_err("SetCurrentLength", e))?;

        let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
        sample
            .AddBuffer(&buffer)
            .map_err(|e| hr_err("AddBuffer", e))?;
        let duration = 10_000_000i64 / i64::from(self.fps);
        let _ = sample.SetSampleTime(self.frame_index * duration);
        let _ = sample.SetSampleDuration(duration);
        Ok(sample)
    }

    /// Handles queued MFT events until `done` is true or `timeout` passes. Returns whether `done`.
    unsafe fn pump_events(&mut self, done: fn(&Self) -> bool, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if done(self) {
                return Ok(true);
            }
            match self.events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                Ok(event) => {
                    let kind = event.GetType().map_err(|e| hr_err("event GetType", e))?;
                    if kind == METransformNeedInput.0 as u32 {
                        self.need_input += 1;
                    } else if kind == METransformHaveOutput.0 as u32 {
                        self.collect_output()?;
                    }
                }
                Err(err) if err.code() == MF_E_NO_EVENTS_AVAILABLE => {
                    if Instant::now() >= deadline {
                        return Ok(false);
                    }
                    std::thread::sleep(Duration::from_micros(250));
                }
                Err(err) => return Err(hr_err("GetEvent", err)),
            }
        }
    }

    unsafe fn collect_output(&mut self) -> Result<(), String> {
        let own_sample = if self.provides_samples {
            None
        } else {
            let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
            let buffer = MFCreateMemoryBuffer(self.output_buffer_size)
                .map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| hr_err("AddBuffer", e))?;
            Some(sample)
        };

        let mut out = [MFT_OUTPUT_DATA_BUFFER {
            dwStreamID: 0,
            pSample: ManuallyDrop::new(own_sample),
            dwStatus: 0,
            pEvents: ManuallyDrop::new(None),
        }];
        let mut status = 0u32;
        let result = self.transform.ProcessOutput(0, &mut out, &mut status);
        let sample = ManuallyDrop::take(&mut out[0].pSample);
        drop(ManuallyDrop::take(&mut out[0].pEvents));

        match result {
            Ok(()) => {
                if let Some(sample) = sample {
                    self.store_output(&sample)?;
                }
                Ok(())
            }
            Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                let new_type = self
                    .transform
                    .GetOutputAvailableType(0, 0)
                    .map_err(|e| hr_err("GetOutputAvailableType", e))?;
                self.transform
                    .SetOutputType(0, &new_type, 0)
                    .map_err(|e| hr_err("SetOutputType after stream change", e))?;
                self.load_sequence_header();
                Ok(())
            }
            Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(()),
            Err(err) => Err(hr_err("ProcessOutput", err)),
        }
    }

    unsafe fn store_output(&mut self, sample: &IMFSample) -> Result<(), String> {
        let buffer = sample
            .ConvertToContiguousBuffer()
            .map_err(|e| hr_err("ConvertToContiguousBuffer", e))?;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0u32;
        buffer
            .Lock(&mut ptr, None, Some(&mut len as *mut u32))
            .map_err(|e| hr_err("output Lock", e))?;
        let mut bytes = std::slice::from_raw_parts(ptr, len as usize).to_vec();
        let _ = buffer.Unlock();
        if bytes.is_empty() {
            return Ok(());
        }

        let nals = annexb_nal_starts(&bytes);
        let has_idr = nals.iter().any(|&(t, _)| t == 5);
        let has_sps = nals.iter().any(|&(t, _)| t == 7);
        let clean_point = sample.GetUINT32(&MFSampleExtension_CleanPoint).unwrap_or(0) != 0;
        let keyframe = has_idr || clean_point;

        if has_sps {
            let sets = extract_parameter_sets(&bytes);
            if !sets.is_empty() {
                self.parameter_sets = sets;
            }
        } else if keyframe && !self.parameter_sets.is_empty() {
            // The Viewer may join at any keyframe, so every keyframe must carry SPS/PPS.
            let mut with_sets = self.parameter_sets.clone();
            with_sets.extend_from_slice(&bytes);
            bytes = with_sets;
        }
        self.ready.push_back((bytes, keyframe));
        Ok(())
    }
}

impl Drop for MfH264Encoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            let _ = self.activate.ShutdownObject();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parameter_set_extraction() {
        let stream = [
            0, 0, 0, 1, 0x67, 1, 2, // SPS
            0, 0, 1, 0x68, 3, // PPS
            0, 0, 0, 1, 0x65, 9, 9, // IDR
        ];
        let nals: Vec<u8> = annexb_nal_starts(&stream).iter().map(|&(t, _)| t).collect();
        assert_eq!(nals, vec![7, 8, 5]);
        assert_eq!(
            extract_parameter_sets(&stream),
            vec![0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3]
        );
    }
}
