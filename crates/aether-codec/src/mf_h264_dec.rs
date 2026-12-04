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
use std::{mem::ManuallyDrop, sync::OnceLock};
use windows::{
    core::{Interface, VARIANT},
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
            ICodecAPI, IMF2DBuffer, IMF2DBuffer2, IMFDXGIBuffer, IMFDXGIDeviceManager,
            IMFMediaBuffer, IMFSample, IMFTransform, MF2DBuffer_LockFlags_Read,
            IMFActivate, MFCreateDXGIDeviceManager, MFCreateMediaType, MFCreateMemoryBuffer,
            MFCreateSample, MFTEnumEx, CLSID_MSH264DecoderMFT, CLSID_MSH265DecoderMFT,
            CODECAPI_AVLowLatencyMode, MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_ASYNCMFT,
            MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
            MFT_REGISTER_TYPE_INFO,
            MFMediaType_Video, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
            MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
            MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
            MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
            MFVideoFormat_H264, MFVideoFormat_HEVC, MFVideoFormat_NV12,
            MFVideoInterlace_Progressive, MF_E_NOTACCEPTING, MF_E_TRANSFORM_NEED_MORE_INPUT,
            MF_E_TRANSFORM_STREAM_CHANGE, MF_LOW_LATENCY, MF_MT_FRAME_SIZE,
            MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE, MF_SA_D3D11_AWARE,
        },
        System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED},
    },
};

fn hr_err(context: &str, err: windows::core::Error) -> String {
    format!("{context}: {err}")
}

/// Height of the D3D11 surface behind a DXVA output buffer. When such a buffer is locked, the
/// NV12 chroma plane starts after this many luma rows, which can exceed the picture height.
unsafe fn dxgi_surface_height(buffer: &IMFMediaBuffer) -> Option<u32> {
    let dxgi = buffer.cast::<IMFDXGIBuffer>().ok()?;
    let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
    dxgi.GetResource(&ID3D11Texture2D::IID, &mut raw).ok()?;
    if raw.is_null() {
        return None;
    }
    let texture = ID3D11Texture2D::from_raw(raw);
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    texture.GetDesc(&mut desc);
    Some(desc.Height)
}

pub struct MfH264Decoder {
    transform: IMFTransform,
    _device: Option<ID3D11Device>,
    _manager: Option<IMFDXGIDeviceManager>,
    name: String,
    provides_samples: bool,
    output_buffer_size: u32,
    /// Decoder output surface size; the height is usually padded to a multiple of 16.
    coded: (u32, u32),
    frame_index: i64,
    cached_surface_height: Option<u32>,
    input_sample: Option<(IMFSample, IMFMediaBuffer, u32)>,
    output_sample: Option<(IMFSample, u32)>,
}

// SAFETY: every object here is created after joining the COM multithreaded apartment and is
// free-threaded (the Microsoft H.264 MFT is registered `Both`, and the D3D11 device has
// multithread protection enabled). The decoder is only ever used by one task at a time.
unsafe impl Send for MfH264Decoder {}

impl MfH264Decoder {
    unsafe fn open_fallback_hevc_decoder() -> Result<IMFTransform, String> {
        use windows::Win32::System::Com::CoTaskMemFree;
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
            if let Ok(t) = act.ActivateObject::<IMFTransform>() {
                return Ok(t);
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
            let transform: IMFTransform = match CoCreateInstance(clsid, None, CLSCTX_INPROC_SERVER)
            {
                Ok(t) => t,
                Err(ms_err) if codec == VideoCodec::Hevc => {
                    // Fallback when Microsoft Store "HEVC Video Extensions" is not installed:
                    // probe any OEM/GPU-registered hardware HEVC decoder MFT.
                    Self::open_fallback_hevc_decoder().map_err(|fb_err| {
                        format!(
                            "{}; fallback MFT: {fb_err}",
                            hr_err("create Microsoft HEVC decoder", ms_err)
                        )
                    })?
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
            let name = if manager.is_some() {
                format!("Microsoft {} decoder (DXVA NV12)", codec.label())
            } else {
                format!("Microsoft {} decoder (NV12 software)", codec.label())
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
            transform
                .SetInputType(0, &in_type, 0)
                .map_err(|e| hr_err("SetInputType", e))?;

            let mut dec = Self {
                transform,
                _device: device,
                _manager: manager,
                name,
                provides_samples: false,
                output_buffer_size: 0,
                coded: (0, 0),
                frame_index: 0,
                cached_surface_height: None,
                input_sample: None,
                output_sample: None,
            };
            dec.select_nv12_output()?;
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
        self.cached_surface_height = None;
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

    unsafe fn make_input_sample(&mut self, data: &[u8]) -> Result<IMFSample, String> {
        let len = u32::try_from(data.len()).map_err(|_| "packet too large".to_string())?;
        let need = len.max(1);
        let need_alloc = match self.input_sample {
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
            self.input_sample = Some((sample, buffer, need));
        }
        let (sample, buffer, _) = self.input_sample.as_ref().expect("input sample cached");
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

    /// Pulls every ready output picture and returns the newest one.
    unsafe fn drain_outputs(
        &mut self,
        width: u32,
        height: u32,
        bt709: bool,
        recycle: &mut Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let mut latest: Option<DecodedYuvPlanes> = None;
        for _ in 0..16 {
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
                    let buffer = MFCreateMemoryBuffer(size)
                        .map_err(|e| hr_err("MFCreateMemoryBuffer", e))?;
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
                        latest = Some(self.read_nv12_picture(
                            &sample,
                            width,
                            height,
                            bt709,
                            reuse,
                        )?);
                    }
                }
                Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    self.select_nv12_output()?;
                }
                Err(err) => return Err(hr_err("ProcessOutput", err)),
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
        let surface_rows = if locked_2d {
            match self.cached_surface_height {
                Some(cached) => cached,
                None => {
                    let h_surf = dxgi_surface_height(&buffer).unwrap_or(coded_h);
                    self.cached_surface_height = Some(h_surf);
                    h_surf
                }
            }
        } else {
            coded_h
        } as usize;
        // Every byte range read below must lie inside the mapped surface (bounds are unit-tested in
        // `nv12_layout`); a mismatch becomes a decode error, which makes the viewer ask for a
        // keyframe, instead of a panic that ends the session.
        let plan = match plan_nv12_copy((width, height), self.coded, pitch, surface_rows) {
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
        }
    }
}
