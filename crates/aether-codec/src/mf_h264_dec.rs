//! Hardware H.264 decoding through the Microsoft H.264 decoder MFT with DXVA (D3D11) acceleration.
//!
//! Decodes on the GPU when a D3D11 video device is available and falls back to the MFT's own
//! multithreaded software path otherwise. Output surfaces are locked read-only via `IMF2DBuffer2`
//! (`MF2DBuffer_LockFlags_Read`, avoiding any writeback copy on unlock) and returned directly as
//! semi-planar `NV12` (`Y` + interleaved `UV`) so `wgpu` uploads `R8Unorm` + `Rg8Unorm` textures
//! without per-pixel CPU deinterleaving.

use crate::{
    mf_h264::ensure_media_foundation, nv12_layout::plan_nv12_copy, ChromaMode, DecodedYuvPlanes,
    VideoCodec,
};
use std::{
    mem::ManuallyDrop,
    sync::OnceLock,
    time::{Duration, Instant},
};
use windows::{
    core::{Interface, PWSTR, VARIANT},
    Win32::{
        Foundation::BOOL,
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0},
            Direct3D11::{
                D3D11CreateDevice, ID3D11Device, ID3D11Multithread, ID3D11Texture2D,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
            },
        },
        Media::MediaFoundation::{
            ICodecAPI, IMF2DBuffer, IMF2DBuffer2, IMFActivate, IMFDXGIBuffer,
            IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaEventGenerator, IMFSample, IMFTransform,
            METransformHaveOutput, METransformNeedInput, MF2DBuffer_LockFlags_Read,
            MFCreateDXGIDeviceManager, MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample,
            MFMediaType_Video, MFTEnumEx, MFVideoFormat_H264, MFVideoFormat_HEVC,
            MFVideoFormat_NV12, MFVideoInterlace_Progressive, CLSID_MSH264DecoderMFT,
            CLSID_MSH265DecoderMFT, CODECAPI_AVLowLatencyMode, MFT_CATEGORY_VIDEO_DECODER,
            MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
            MFT_ENUM_FLAG_SYNCMFT, MFT_FRIENDLY_NAME_Attribute,
            MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
            MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
            MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
            MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
            MFT_REGISTER_TYPE_INFO, MF_EVENT_FLAG_NO_WAIT, MF_E_NOTACCEPTING,
            MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
            MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY, MF_MT_FRAME_SIZE,
            MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE, MF_SA_D3D11_AWARE,
            MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK,
        },
        System::Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_INPROC_SERVER,
            COINIT_MULTITHREADED,
        },
    },
};

fn hr_err(context: &str, err: windows::core::Error) -> String {
    format!("{context}: {err}")
}

/// `(Width, Height)` of the D3D11 surface behind a DXVA output buffer. Querying live per-sample
/// dimensions avoids stale `cached_surface_height` or stale `1920x1080` `MF_MT_FRAME_SIZE` after
/// a dynamic upswitch to 2.8K / 4K.
unsafe fn dxgi_surface_dims(buffer: &IMFMediaBuffer) -> Option<(u32, u32)> {
    let dxgi = buffer.cast::<IMFDXGIBuffer>().ok()?;
    let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
    dxgi.GetResource(&ID3D11Texture2D::IID, &mut raw).ok()?;
    if raw.is_null() {
        return None;
    }
    let texture = ID3D11Texture2D::from_raw(raw);
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    texture.GetDesc(&mut desc);
    Some((desc.Width, desc.Height))
}

pub struct MfH264Decoder {
    activate: Option<IMFActivate>,
    transform: IMFTransform,
    events: Option<IMFMediaEventGenerator>,
    need_input: u32,
    _device: Option<ID3D11Device>,
    _manager: Option<IMFDXGIDeviceManager>,
    name: String,
    provides_samples: bool,
    output_buffer_size: u32,
    /// Decoder output surface size; the height is usually padded to a multiple of 16.
    coded: (u32, u32),
    frame_index: i64,
    stream_changed: bool,
    initial_coded_placeholder: bool,
    input_ring: [Option<(IMFSample, IMFMediaBuffer, u32)>; 4],
    input_cursor: usize,
    output_sample: Option<(IMFSample, u32)>,
}

// SAFETY: every object here is created after joining the COM multithreaded apartment and is
// free-threaded (the Microsoft H.264 MFT is registered `Both`, and the D3D11 device has
// multithread protection enabled). The decoder is only ever used by one task at a time.
unsafe impl Send for MfH264Decoder {}

impl MfH264Decoder {
    unsafe fn activate_friendly_name(act: &IMFActivate) -> Option<String> {
        let mut raw = PWSTR::null();
        let mut len = 0u32;
        if act
            .GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut raw, &mut len)
            .is_ok()
            && !raw.is_null()
        {
            let s = raw.to_string().unwrap_or_default();
            CoTaskMemFree(Some(raw.0 as *const _));
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }

    unsafe fn open_fallback_hevc_decoder() -> Result<(IMFTransform, IMFActivate, Option<String>), String> {
        let input = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_HEVC,
        };
        let output = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_NV12,
        };
        let flags = MFT_ENUM_FLAG_HARDWARE
            | MFT_ENUM_FLAG_SYNCMFT
            | MFT_ENUM_FLAG_ASYNCMFT
            | MFT_ENUM_FLAG_SORTANDFILTER;
        let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0u32;
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_DECODER,
            flags,
            Some(&input as *const _),
            Some(&output as *const _),
            &mut list,
            &mut count,
        )
        .map_err(|e| hr_err("MFTEnumEx(HEVC decoder)", e))?;
        if list.is_null() || count == 0 {
            if !list.is_null() {
                CoTaskMemFree(Some(list as *const _));
            }
            return Err("no registered HEVC decoder MFT found".into());
        }
        let slots = std::slice::from_raw_parts_mut(list, count as usize);
        let mut activates = Vec::with_capacity(count as usize);
        for s in slots.iter_mut() {
            if let Some(a) = s.take() {
                activates.push(a);
            }
        }
        CoTaskMemFree(Some(list as *const _));
        for act in activates {
            let fname = Self::activate_friendly_name(&act);
            if let Ok(t) = act.ActivateObject::<IMFTransform>() {
                return Ok((t, act, fname));
            }
            let _ = act.ShutdownObject();
        }
        Err("registered HEVC decoder MFTs failed to activate".into())
    }

    /// Whether the Microsoft HEVC decoder MFT can be created (requires the HEVC Video Extension
    /// on some Windows editions). Cached for the process lifetime.
    pub fn hevc_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            // Probe on a dedicated thread: `MfH264Decoder::new` calls CoInitializeEx(MTA). If the
            // caller is the winit main thread, winit's later OleInitialize (drag-and-drop) fails
            // with RPC_E_CHANGED_MODE and panics, aborting the viewer process.
            std::thread::spawn(|| Self::new(VideoCodec::Hevc).is_ok())
                .join()
                .unwrap_or(false)
        })
    }

    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            ensure_media_foundation()?;

            let clsid = match codec {
                VideoCodec::H264 => &CLSID_MSH264DecoderMFT,
                VideoCodec::Hevc => &CLSID_MSH265DecoderMFT,
            };
            let (transform, activate, oem_name): (IMFTransform, Option<IMFActivate>, Option<String>) =
                match CoCreateInstance(clsid, None, CLSCTX_INPROC_SERVER) {
                    Ok(t) => (t, None, None),
                    Err(ms_err) if codec == VideoCodec::Hevc => {
                        // Fallback when Microsoft Store "HEVC Video Extensions" is not installed:
                        // probe any OEM/GPU-registered hardware HEVC decoder MFT (e.g. Intel QSV).
                        let (t, act, fname) = Self::open_fallback_hevc_decoder().map_err(|fb_err| {
                            format!(
                                "{}; fallback MFT: {fb_err}",
                                hr_err("create Microsoft HEVC decoder", ms_err)
                            )
                        })?;
                        (t, Some(act), fname)
                    }
                    Err(e) => {
                        return Err(hr_err(
                            &format!("create Microsoft {} decoder", codec.label()),
                            e,
                        ));
                    }
                };
            let attrs = transform
                .GetAttributes()
                .map_err(|e| hr_err("GetAttributes", e))?;
            let is_async = attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0;
            let events = if is_async {
                attrs
                    .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                    .map_err(|e| hr_err("MF_TRANSFORM_ASYNC_UNLOCK(decoder)", e))?;
                Some(
                    transform
                        .cast::<IMFMediaEventGenerator>()
                        .map_err(|e| hr_err("IMFMediaEventGenerator(decoder)", e))?,
                )
            } else {
                None
            };
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
            if let Ok(api) = transform.cast::<ICodecAPI>() {
                let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &VARIANT::from(true));
            }

            // DXVA: hand the MFT a D3D11 video device. Without it the MFT decodes in software.
            let mut device = None;
            let mut manager = None;
            if attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0 {
                if let Ok((dev, mgr)) = Self::create_dxva_manager() {
                    if transform
                        .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize)
                        .is_ok()
                    {
                        device = Some(dev);
                        manager = Some(mgr);
                    }
                }
            }
            let base_label = oem_name.unwrap_or_else(|| format!("Microsoft {} decoder", codec.label()));
            let name = if manager.is_some() {
                format!("{base_label} (DXVA NV12)")
            } else {
                format!("{base_label} (NV12 software)")
            };

            let in_type = MFCreateMediaType().map_err(|e| hr_err("MFCreateMediaType", e))?;
            in_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| hr_err("MF_MT_MAJOR_TYPE", e))?;
            in_type
                .SetGUID(
                    &MF_MT_SUBTYPE,
                    &match codec {
                        VideoCodec::H264 => MFVideoFormat_H264,
                        VideoCodec::Hevc => MFVideoFormat_HEVC,
                    },
                )
                .map_err(|e| hr_err("MF_MT_SUBTYPE", e))?;
            let _ =
                in_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32);
            let mut used_size_placeholder = false;
            if let Err(first_err) = transform.SetInputType(0, &in_type, 0) {
                // OEM hardware decoder MFTs (e.g. Intel Hardware H265 Decoder MFT) require an
                // initial non-zero MF_MT_FRAME_SIZE before dynamic stream-change negotiation.
                // Prefer 4K (3840x2160) first so OEM DXVA pools never cap max resolution at 1080p!
                let _ = in_type.SetUINT64(&MF_MT_FRAME_SIZE, (3840u64 << 32) | 2160u64);
                if transform.SetInputType(0, &in_type, 0).is_err() {
                    let _ = in_type.SetUINT64(&MF_MT_FRAME_SIZE, (1920u64 << 32) | 1080u64);
                    transform
                        .SetInputType(0, &in_type, 0)
                        .map_err(|_| hr_err("SetInputType", first_err))?;
                }
                used_size_placeholder = true;
            }

            let mut dec = Self {
                activate,
                transform,
                events,
                need_input: 0,
                _device: device,
                _manager: manager,
                name,
                provides_samples: false,
                output_buffer_size: 0,
                coded: (0, 0),
                frame_index: 0,
                stream_changed: false,
                initial_coded_placeholder: used_size_placeholder,
                input_ring: Default::default(),
                input_cursor: 0,
                output_sample: None,
            };
            dec.select_nv12_output()?;
            if dec.initial_coded_placeholder {
                // Do not treat the dummy pre-stream SetInputType placeholder as a real SPS bound.
                dec.coded = (0, 0);
            }
            dec.transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(|e| hr_err("BEGIN_STREAMING", e))?;
            dec.transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .map_err(|e| hr_err("START_OF_STREAM", e))?;
            Ok(dec)
        }
    }

    unsafe fn create_dxva_manager() -> Result<(ID3D11Device, IMFDXGIDeviceManager), String> {
        let mut device: Option<ID3D11Device> = None;
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            None,
            D3D11_CREATE_DEVICE_FLAG(
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0 | D3D11_CREATE_DEVICE_BGRA_SUPPORT.0,
            ),
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            None,
        )
        .map_err(|e| hr_err("D3D11CreateDevice (video)", e))?;
        let device = device.ok_or("D3D11 device is None")?;
        if let Ok(mt) = device.cast::<ID3D11Multithread>() {
            let _ = mt.SetMultithreadProtected(BOOL(1));
        }

        let mut token = 0u32;
        let mut manager: Option<IMFDXGIDeviceManager> = None;
        MFCreateDXGIDeviceManager(&mut token, &mut manager)
            .map_err(|e| hr_err("MFCreateDXGIDeviceManager", e))?;
        let manager = manager.ok_or("DXGI device manager is None")?;
        manager
            .ResetDevice(&device, token)
            .map_err(|e| hr_err("ResetDevice", e))?;
        Ok((device, manager))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Picks NV12 among the decoder's output types and refreshes the output buffer requirements.
    unsafe fn select_nv12_output(&mut self) -> Result<(), String> {
        let mut index = 0u32;
        loop {
            let candidate = self
                .transform
                .GetOutputAvailableType(0, index)
                .map_err(|e| hr_err("no NV12 output type", e))?;
            if candidate.GetGUID(&MF_MT_SUBTYPE).ok() == Some(MFVideoFormat_NV12) {
                self.transform
                    .SetOutputType(0, &candidate, 0)
                    .map_err(|e| hr_err("SetOutputType NV12", e))?;
                break;
            }
            index += 1;
        }
        if let Ok(current) = self.transform.GetOutputCurrentType(0) {
            if let Ok(packed) = current.GetUINT64(&MF_MT_FRAME_SIZE) {
                self.coded = ((packed >> 32) as u32, packed as u32);
            }
        }
        let info = self
            .transform
            .GetOutputStreamInfo(0)
            .map_err(|e| hr_err("GetOutputStreamInfo", e))?;
        let provides_flags = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
            | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
        self.provides_samples = (info.dwFlags & provides_flags) != 0;
        self.output_buffer_size = info.cbSize;
        self.initial_coded_placeholder = false;
        self.output_sample = None;
        Ok(())
    }

    /// Decodes one Annex-B access unit into dual-plane `NV12` (`y_plane` + interleaved `u_plane`).
    pub fn decode(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        self.decode_into(annexb, width, height, bt709, None)
    }

    /// Decodes one Annex-B access unit into dual-plane `NV12`, reusing `recycle`'s plane buffers
    /// when available to avoid multi-megabyte per-frame heap churn.
    pub fn decode_into(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        unsafe {
            if self.events.is_some() {
                return self.decode_into_async(annexb, width, height, bt709, recycle);
            }
            let sample = self.make_input_sample(annexb)?;
            let mut recycle_slot = recycle;
            let mut latest = None;
            match self.transform.ProcessInput(0, &sample, 0) {
                Ok(()) => {}
                Err(err) if err.code() == MF_E_NOTACCEPTING => {
                    if let Some(planes) =
                        self.drain_outputs(width, height, bt709, &mut recycle_slot)?
                    {
                        latest = Some(planes);
                    }
                    self.transform
                        .ProcessInput(0, &sample, 0)
                        .map_err(|e| hr_err("ProcessInput", e))?;
                }
                Err(err) => return Err(hr_err("ProcessInput", err)),
            }
            self.frame_index += 1;
            if let Some(planes) = self.drain_outputs(width, height, bt709, &mut recycle_slot)? {
                latest = Some(planes);
            }
            Ok(latest)
        }
    }

    unsafe fn decode_into_async(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        mut recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let mut latest: Option<DecodedYuvPlanes> = None;
        let deadline_in = Instant::now() + Duration::from_millis(20);
        while self.need_input == 0 {
            self.pump_async_events(width, height, bt709, &mut recycle, &mut latest)?;
            if self.need_input > 0 || Instant::now() >= deadline_in {
                break;
            }
            std::thread::yield_now();
            std::thread::sleep(Duration::from_millis(1));
        }
        if self.need_input == 0 {
            return Ok(latest);
        }
        let sample = self.make_input_sample(annexb)?;
        self.transform
            .ProcessInput(0, &sample, 0)
            .map_err(|e| hr_err("ProcessInput(async dec)", e))?;
        self.need_input = self.need_input.saturating_sub(1);
        self.frame_index += 1;

        let start_out = Instant::now();
        let mut deadline_out = start_out + Duration::from_millis(20);
        loop {
            self.stream_changed = false;
            self.pump_async_events(width, height, bt709, &mut recycle, &mut latest)?;
            if self.stream_changed {
                // Give DXVA 45 ms to allocate new >1080p/4K NV12 surfaces and emit the IDR frame.
                deadline_out = Instant::now() + Duration::from_millis(45);
            }
            if latest.is_some() || Instant::now() >= deadline_out {
                break;
            }
            if start_out.elapsed() < Duration::from_millis(2) {
                std::hint::spin_loop();
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        Ok(latest)
    }

    unsafe fn pump_async_events(
        &mut self,
        width: u32,
        height: u32,
        bt709: bool,
        recycle: &mut Option<DecodedYuvPlanes>,
        latest: &mut Option<DecodedYuvPlanes>,
    ) -> Result<(), String> {
        let Some(events) = self.events.clone() else {
            return Ok(());
        };
        loop {
            match events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                Ok(ev) => {
                    let kind = ev.GetType().map_err(|e| hr_err("dec event GetType", e))?;
                    if kind == METransformNeedInput.0 as u32 {
                        self.need_input += 1;
                    } else if kind == METransformHaveOutput.0 as u32 {
                        self.collect_one_output(width, height, bt709, recycle, latest)?;
                    }
                }
                Err(err) if err.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                Err(err) => return Err(hr_err("dec GetEvent", err)),
            }
        }
        Ok(())
    }

    unsafe fn collect_one_output(
        &mut self,
        width: u32,
        height: u32,
        bt709: bool,
        recycle: &mut Option<DecodedYuvPlanes>,
        latest: &mut Option<DecodedYuvPlanes>,
    ) -> Result<bool, String> {
        let own_sample = if self.provides_samples {
            None
        } else {
            let size = self
                .output_buffer_size
                .max(self.coded.0 * self.coded.1 * 3 / 2)
                .max(width * height * 3 / 2);
            let need_alloc = match self.output_sample {
                Some((_, cap)) => cap < size,
                None => true,
            };
            if need_alloc {
                let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
                let buffer =
                    MFCreateMemoryBuffer(size).map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
                sample
                    .AddBuffer(&buffer)
                    .map_err(|e| hr_err("AddBuffer", e))?;
                self.output_sample = Some((sample, size));
            }
            self.output_sample.as_ref().map(|(s, _)| s.clone())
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
                    let reuse = latest.take().or_else(|| recycle.take());
                    *latest = Some(self.read_nv12_picture(&sample, width, height, bt709, reuse)?);
                }
                Ok(true)
            }
            Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(false),
            Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                self.select_nv12_output()?;
                self.stream_changed = true;
                // Return without calling ProcessOutput recursively so Async MFTs never fail with
                // E_UNEXPECTED (0x8000FFFF); sync callers loop in `drain_outputs`.
                Ok(true)
            }
            Err(err) => Err(hr_err("ProcessOutput", err)),
        }
    }

    unsafe fn make_input_sample(&mut self, data: &[u8]) -> Result<IMFSample, String> {
        let len = u32::try_from(data.len()).map_err(|_| "packet too large".to_string())?;
        let need = len.max(1);
        let slot_idx = self.input_cursor % self.input_ring.len();
        self.input_cursor = self.input_cursor.wrapping_add(1);
        let need_alloc = match self.input_ring[slot_idx] {
            Some((_, _, cap)) => cap < need,
            None => true,
        };
        if need_alloc {
            let buffer =
                MFCreateMemoryBuffer(need).map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
            let sample = MFCreateSample().map_err(|e| hr_err("MFCreateSample", e))?;
            sample
                .AddBuffer(&buffer)
                .map_err(|e| hr_err("AddBuffer", e))?;
            self.input_ring[slot_idx] = Some((sample, buffer, need));
        }
        let (sample, buffer, _) = self.input_ring[slot_idx]
            .as_ref()
            .expect("input sample cached");
        let mut ptr: *mut u8 = std::ptr::null_mut();
        buffer
            .Lock(&mut ptr, None, None)
            .map_err(|e| hr_err("input Lock", e))?;
        if !data.is_empty() {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        let _ = buffer.Unlock();
        buffer
            .SetCurrentLength(len)
            .map_err(|e| hr_err("SetCurrentLength", e))?;
        let _ = sample.SetSampleTime(self.frame_index * 166_667);
        let _ = sample.SetSampleDuration(166_667);
        Ok(sample.clone())
    }

    /// Pulls every ready output picture on a synchronous decoder MFT and returns the newest one.
    unsafe fn drain_outputs(
        &mut self,
        width: u32,
        height: u32,
        bt709: bool,
        recycle: &mut Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let mut latest: Option<DecodedYuvPlanes> = None;
        for _ in 0..16 {
            if !self.collect_one_output(width, height, bt709, recycle, &mut latest)? {
                break;
            }
        }
        Ok(latest)
    }

    /// Copies a decoded NV12 surface (cropped to `width x height`) directly into dual-plane `NV12`
    /// (`y_plane` + interleaved `UV` in `u_plane`) without CPU chroma deinterleaving.
    unsafe fn read_nv12_picture(
        &mut self,
        sample: &IMFSample,
        width: u32,
        height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<DecodedYuvPlanes, String> {
        let buffer = sample
            .GetBufferByIndex(0)
            .map_err(|e| hr_err("GetBufferByIndex", e))?;
        // Size of the picture the decoder actually produced. The packet header carries the size the
        // Host *announced*, and the two differ for the output that is still in flight when the
        // stream is resized: the decoder then hands back a picture of the previous size while the
        // header already names the new one. Trusting the header there read past the surface
        // (`range end index .. out of range`), so the decoder-reported size always wins.
        let coded_w = if self.coded.0 > 0 { self.coded.0 } else { width };
        let coded_h = if self.coded.1 > 0 { self.coded.1 } else { height };

        // Prefer IMF2DBuffer2::Lock2DSize(Read) so Unlock2D never writes CPU memory back to VRAM.
        let mut base: *mut u8 = std::ptr::null_mut();
        let mut pitch = 0i32;
        let two_d2 = buffer.cast::<IMF2DBuffer2>().ok();
        let two_d = buffer.cast::<IMF2DBuffer>().ok();
        let locked_2d = if let Some(ref b2d2) = two_d2 {
            let mut buf_start: *mut u8 = std::ptr::null_mut();
            let mut buf_len = 0u32;
            b2d2.Lock2DSize(
                MF2DBuffer_LockFlags_Read,
                &mut base,
                &mut pitch,
                &mut buf_start,
                &mut buf_len,
            )
            .is_ok()
                && pitch > 0
        } else if let Some(ref b2d) = two_d {
            b2d.Lock2D(&mut base, &mut pitch).is_ok() && pitch > 0
        } else {
            false
        };

        let mut contiguous_len = 0u32;
        if !locked_2d {
            buffer
                .Lock(&mut base, None, Some(&mut contiguous_len as *mut u32))
                .map_err(|e| hr_err("output Lock", e))?;
            pitch = coded_w as i32;
        }
        let unlock = || {
            if locked_2d {
                if let Some(ref b2d2) = two_d2 {
                    let _ = b2d2.Unlock2D();
                } else if let Some(ref b2d) = two_d {
                    let _ = b2d.Unlock2D();
                }
            } else {
                let _ = buffer.Unlock();
            }
        };

        let pitch = pitch as usize;
        let live_dxgi_dims = if locked_2d {
            dxgi_surface_dims(&buffer)
        } else {
            None
        };
        if let Some((tex_w, tex_h)) = live_dxgi_dims {
            // Reject stale pre-resize surfaces smaller than the active >1080p stream.
            if (width >= 2 && tex_w + 32 < width) || (height >= 2 && tex_h + 32 < height) {
                unlock();
                return Err(format!(
                    "stale DXVA surface {tex_w}x{tex_h} for stream {width}x{height}"
                ));
            }
        }
        let effective_coded = match live_dxgi_dims {
            Some((tex_w, tex_h)) if tex_w > self.coded.0 || tex_h > self.coded.1 => (tex_w, tex_h),
            _ => self.coded,
        };
        let surface_rows = live_dxgi_dims.map_or(coded_h, |(_, th)| th) as usize;
        // Every byte range read below must lie inside the mapped surface (bounds are unit-tested in
        // `nv12_layout`); a mismatch becomes a decode error, which makes the viewer ask for a
        // keyframe, instead of a panic that ends the session.
        let plan = match plan_nv12_copy((width, height), effective_coded, pitch, surface_rows) {
            Ok(plan) => plan,
            Err(err) => {
                unlock();
                return Err(err);
            }
        };
        if !locked_2d && (contiguous_len as usize) < plan.total {
            unlock();
            return Err(format!(
                "decoded buffer too small ({contiguous_len} < {})",
                plan.total
            ));
        }
        let (w, h, uv_base, total_needed) = (plan.width, plan.height, plan.uv_base, plan.total);
        let ch = h / 2;
        let src = std::slice::from_raw_parts(base, total_needed);
        let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
            width: 0,
            height: 0,
            chroma: ChromaMode::Nv12,
            bt709,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
        });
        out.y_plane.resize(w * h, 0);
        if pitch == w {
            out.y_plane.copy_from_slice(&src[..w * h]);
        } else {
            for row in 0..h {
                out.y_plane[row * w..(row + 1) * w]
                    .copy_from_slice(&src[row * pitch..row * pitch + w]);
            }
        }

        // Interleaved UV rows: `(h / 2)` lines, each `w` bytes (`(w / 2)` `[U, V]` pairs).
        out.u_plane.resize(w * ch, 0);
        if pitch == w {
            out.u_plane.copy_from_slice(&src[uv_base..uv_base + w * ch]);
        } else {
            for row in 0..ch {
                let row_start = uv_base + row * pitch;
                out.u_plane[row * w..(row + 1) * w]
                    .copy_from_slice(&src[row_start..row_start + w]);
            }
        }
        unlock();

        out.width = w as u32;
        out.height = h as u32;
        out.chroma = ChromaMode::Nv12;
        out.bt709 = bt709;
        out.v_plane.clear();
        Ok(out)
    }
}

impl Drop for MfH264Decoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            if let Some(ref act) = self.activate {
                let _ = act.ShutdownObject();
            }
        }
    }
}
