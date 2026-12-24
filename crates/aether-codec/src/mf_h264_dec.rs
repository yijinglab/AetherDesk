//! Hardware H.264 & H.265/HEVC decoding through Microsoft / OEM Media Foundation decoder MFTs
//! with explicit D3D11VA (`IMFDXGIBuffer` -> `CopySubresourceRegion` staging) acceleration.
//!
//! Why explicit `CopySubresourceRegion` staging is critical on AMD Ryzen APU / Radeon iGPUs:
//! DXVA D3D11 decoder MFTs emit output frames as slices (`GetSubresourceIndex()`) inside a
//! `D3D11_BIND_DECODER` `Texture2DArray`. Calling `IMF2DBuffer2::Lock2DSize` directly on that
//! decoder texture on AMD WDDM drivers either fails to detile VCN DCC memory (returning all-zero
//! `Y=0, U=0, V=0` bytes -> solid green screen) or maps a single-frame staging buffer smaller than
//! a pre-allocated 4K texture descriptor (`0xC0000005` out-of-bounds read crash). Copying the exact
//! subresource slice via `ID3D11DeviceContext::CopySubresourceRegion` into a linear
//! `D3D11_USAGE_STAGING` NV12 texture forces WDDM to detile and synchronize VCN hardware cleanly.

use crate::{
    mf_h264::ensure_media_foundation,
    nv12_layout::{
        count_leading_zero_uv_rows, infer_nv12_surface_rows, is_nv12_zero_poisoned,
        plan_nv12_copy, plan_nv12_copy_bounded, repair_shifted_uv_plane_in_place,
    },
    ChromaMode, ChromaSiting, DecodedYuvPlanes, VideoCodec,
};
use std::{
    mem::ManuallyDrop,
    sync::OnceLock,
    time::{Duration, Instant},
};
use windows::{
    core::{Interface, GUID, PWSTR, VARIANT},
    Win32::{
        Foundation::{BOOL, HANDLE, LUID},
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0},
            Direct3D11::{
                D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
                ID3D11Resource, ID3D11ShaderResourceView, ID3D11Texture2D,
                D3D11_BIND_SHADER_RESOURCE, D3D11_BOX, D3D11_CPU_ACCESS_READ,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
                D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
            },
            Dxgi::Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC},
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

/// Acquires both `IMFDXGIDeviceManager::LockDevice` (outer lock used by async DXVA hardware MFT
/// worker threads on AMD/NVIDIA/Intel) and `ID3D11Multithread::Enter` (inner immediate-context lock),
/// preventing concurrent `ID3D11DeviceContext` state corruption during dynamic stream resolution changes.
struct MfD3d11LockGuard<'a> {
    dxgi_manager: Option<&'a crate::gpu_surface::SharedDxgiManagerHandle>,
    mt: Option<&'a ID3D11Multithread>,
}

impl<'a> MfD3d11LockGuard<'a> {
    /// Fail-closed DXGI + D3D11 immediate-context lock acquisition.
    /// Returns `None` if a `SharedDxgiManagerHandle` is attached and `LockDevice` fails, preventing
    /// concurrent unlocked `ID3D11DeviceContext` access alongside async DXVA hardware MFT threads.
    fn try_acquire(
        dxgi_manager: Option<&'a crate::gpu_surface::SharedDxgiManagerHandle>,
        mt: Option<&'a ID3D11Multithread>,
    ) -> Option<Self> {
        let locked_mgr = match dxgi_manager {
            Some(mgr) => {
                if !mgr.lock_device() {
                    return None;
                }
                Some(mgr)
            }
            None => None,
        };
        if let Some(m) = mt {
            unsafe {
                m.Enter();
            }
        }
        Some(Self {
            dxgi_manager: locked_mgr,
            mt,
        })
    }
}

impl Drop for MfD3d11LockGuard<'_> {
    fn drop(&mut self) {
        if let Some(m) = self.mt {
            unsafe {
                m.Leave();
            }
        }
        if let Some(mgr) = self.dxgi_manager {
            mgr.unlock_device();
        }
    }
}

/// Extracts `(ID3D11Texture2D, subresource_index, D3D11_TEXTURE2D_DESC)` from a DXVA output buffer.
unsafe fn extract_dxgi_texture_slice(
    buffer: &IMFMediaBuffer,
) -> Option<(ID3D11Texture2D, u32, D3D11_TEXTURE2D_DESC)> {
    let dxgi = buffer.cast::<IMFDXGIBuffer>().ok()?;
    let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
    dxgi.GetResource(&ID3D11Texture2D::IID, &mut raw).ok()?;
    if raw.is_null() {
        return None;
    }
    let texture = ID3D11Texture2D::from_raw(raw);
    let subresource = dxgi.GetSubresourceIndex().unwrap_or(0);
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    texture.GetDesc(&mut desc);
    Some((texture, subresource, desc))
}

pub struct MfH264Decoder {
    activate: Option<IMFActivate>,
    transform: IMFTransform,
    events: Option<IMFMediaEventGenerator>,
    need_input: u32,
    device: Option<ID3D11Device>,
    d3d_context: Option<ID3D11DeviceContext>,
    multithread: Option<ID3D11Multithread>,
    dxgi_manager: Option<std::sync::Arc<crate::gpu_surface::SharedDxgiManagerHandle>>,
    shared_adapter_luid: Option<LUID>,
    gpu_srv_ring: Vec<(
        std::sync::Arc<ID3D11Texture2D>,
        ID3D11ShaderResourceView,
        ID3D11ShaderResourceView,
        u32,
        u32,
    )>,
    gpu_zc_verified: bool,
    staging_ring: Vec<(std::sync::Arc<ID3D11Texture2D>, u32, u32)>,
    is_hw_dxva: bool,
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
// free-threaded (the Microsoft H.264/HEVC MFTs are registered `Both`, and the D3D11 device has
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

    unsafe fn open_fallback_subtype_decoder(
        subtype: &GUID,
        label: &str,
    ) -> Result<(IMFTransform, IMFActivate, Option<String>), String> {
        let input = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: *subtype,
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
        .map_err(|e| hr_err(&format!("MFTEnumEx({label} decoder)"), e))?;
        if list.is_null() || count == 0 {
            if !list.is_null() {
                CoTaskMemFree(Some(list as *const _));
            }
            return Err(format!("no registered {label} decoder MFT found"));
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
        Err(format!("registered {label} decoder MFTs failed to activate"))
    }

    /// Whether a genuine DXVA D3D11 hardware HEVC decoder MFT can be created. Cached per process.
    pub fn hevc_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            // Probe on a dedicated thread: `CoInitializeEx(MTA)` on winit's main STA thread would
            // break `OleInitialize` drag-and-drop with `RPC_E_CHANGED_MODE`.
            std::thread::spawn(|| Self::new_hardware_only(VideoCodec::Hevc).is_ok())
                .join()
                .unwrap_or(false)
        })
    }

    /// Whether a genuine DXVA D3D11 hardware AV1 decoder MFT can be created. Cached per process.
    pub fn av1_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            std::thread::spawn(|| Self::new_hardware_only(VideoCodec::Av1).is_ok())
                .join()
                .unwrap_or(false)
        })
    }

    /// Opens the Media Foundation decoder requiring genuine D3D11 DXVA hardware acceleration
    /// (rejecting silent CPU software MFT fallback so hardware tier probing stays truthful).
    pub fn new_hardware_only(codec: VideoCodec) -> Result<Self, String> {
        Self::open_internal(codec, true)
    }

    #[allow(dead_code)]
    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        Self::open_internal(codec, false)
    }

    fn open_internal(codec: VideoCodec, require_dxva_hw: bool) -> Result<Self, String> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            ensure_media_foundation()?;

            const MF_VIDEO_FORMAT_AV1: GUID =
                GUID::from_u128(0x31305641_0000_0010_8000_00aa00389b71);
            let (transform, activate, oem_name): (IMFTransform, Option<IMFActivate>, Option<String>) =
                match codec {
                    VideoCodec::Av1 => {
                        let (t, act, fname) =
                            Self::open_fallback_subtype_decoder(&MF_VIDEO_FORMAT_AV1, "AV1")?;
                        (t, Some(act), fname)
                    }
                    VideoCodec::H264 | VideoCodec::Hevc => {
                        let clsid = match codec {
                            VideoCodec::H264 => &CLSID_MSH264DecoderMFT,
                            VideoCodec::Hevc => &CLSID_MSH265DecoderMFT,
                            VideoCodec::Av1 => unreachable!(),
                        };
                        match CoCreateInstance(clsid, None, CLSCTX_INPROC_SERVER) {
                            Ok(t) => (t, None, None),
                            Err(ms_err) if codec == VideoCodec::Hevc => {
                                let (t, act, fname) = Self::open_fallback_subtype_decoder(
                                    &MFVideoFormat_HEVC,
                                    "HEVC",
                                )
                                .map_err(|fb_err| {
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
                        }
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

            // DXVA: hand the MFT a D3D11 video device + immediate context (reusing the shared
            // Viewport render ID3D11Device when active for true VRAM zero-copy presentation).
            let mut device = None;
            let mut d3d_context = None;
            let mut multithread = None;
            let mut dxgi_manager = None;
            let mut shared_adapter_luid = None;
            if attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0 {
                if let Ok((dev, ctx, mt, mgr, dev_h, luid)) = Self::create_dxva_manager() {
                    if transform
                        .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize)
                        .is_ok()
                    {
                        device = Some(dev);
                        d3d_context = Some(ctx);
                        multithread = mt;
                        dxgi_manager = Some(std::sync::Arc::new(
                            crate::gpu_surface::SharedDxgiManagerHandle::new(mgr, dev_h),
                        ));
                        shared_adapter_luid = luid;
                    } else if let Some(h) = dev_h {
                        let _ = mgr.CloseDeviceHandle(h);
                    }
                }
            }
            let is_hw_dxva = dxgi_manager.is_some();
            if require_dxva_hw && !is_hw_dxva {
                if let Some(ref act) = activate {
                    let _ = act.ShutdownObject();
                }
                return Err(format!(
                    "Media Foundation {} MFT lacks D3D11 DXVA hardware acceleration",
                    codec.label()
                ));
            }

            let base_label = oem_name.unwrap_or_else(|| format!("Microsoft {} decoder", codec.label()));
            let name = if is_hw_dxva {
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
                        VideoCodec::Av1 => MF_VIDEO_FORMAT_AV1,
                    },
                )
                .map_err(|e| hr_err("MF_MT_SUBTYPE", e))?;
            let _ =
                in_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32);
            let mut used_size_placeholder = false;
            if let Err(first_err) = transform.SetInputType(0, &in_type, 0) {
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
                device,
                d3d_context,
                multithread,
                dxgi_manager,
                shared_adapter_luid,
                gpu_srv_ring: Vec::with_capacity(4),
                gpu_zc_verified: false,
                staging_ring: Vec::with_capacity(3),
                is_hw_dxva,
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

    unsafe fn create_dxva_manager() -> Result<
        (
            ID3D11Device,
            ID3D11DeviceContext,
            Option<ID3D11Multithread>,
            IMFDXGIDeviceManager,
            Option<HANDLE>,
            Option<LUID>,
        ),
        String,
    > {
        let (device, context, multithread, shared_luid) =
            if let Some(shared) = crate::gpu_surface::get_shared_d3d11_render_device() {
                (
                    shared.device,
                    shared.context,
                    shared.multithread,
                    Some(shared.adapter_luid),
                )
            } else {
                let mut device: Option<ID3D11Device> = None;
                let mut context: Option<ID3D11DeviceContext> = None;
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
                    Some(&mut context),
                )
                .map_err(|e| hr_err("D3D11CreateDevice (video)", e))?;
                let device = device.ok_or("D3D11 device is None")?;
                let context = context.ok_or("D3D11 immediate context is None")?;
                let multithread = device.cast::<ID3D11Multithread>().ok();
                if let Some(ref mt) = multithread {
                    let _ = mt.SetMultithreadProtected(BOOL(1));
                }
                (device, context, multithread, None)
            };

        let mut token = 0u32;
        let mut manager: Option<IMFDXGIDeviceManager> = None;
        MFCreateDXGIDeviceManager(&mut token, &mut manager)
            .map_err(|e| hr_err("MFCreateDXGIDeviceManager", e))?;
        let manager = manager.ok_or("DXGI device manager is None")?;
        manager
            .ResetDevice(&device, token)
            .map_err(|e| hr_err("ResetDevice", e))?;
        let dev_handle = manager.OpenDeviceHandle().ok();
        Ok((device, context, multithread, manager, dev_handle, shared_luid))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    #[allow(dead_code)]
    pub fn is_hardware(&self) -> bool {
        self.is_hw_dxva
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
        self.gpu_zc_verified = false;
        Ok(())
    }

    /// Decodes one Annex-B access unit into dual-plane `NV12` (`y_plane` + interleaved `u_plane`).
    #[allow(dead_code)]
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
            let nv12_bytes = |w: u32, h: u32| -> Result<u32, String> {
                let bytes = u64::from(w)
                    .checked_mul(u64::from(h))
                    .and_then(|p| p.checked_mul(3))
                    .map(|p| p / 2)
                    .ok_or_else(|| format!("MF output buffer size overflow ({w}x{h})"))?;
                if bytes > 256 * 1024 * 1024 {
                    return Err(format!("MF output buffer size exceeds 256 MiB ({w}x{h})"));
                }
                Ok(bytes as u32)
            };
            let size = self
                .output_buffer_size
                .max(nv12_bytes(self.coded.0, self.coded.1)?)
                .max(nv12_bytes(width, height)?);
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
                    match self.read_nv12_picture(&sample, width, height, bt709, reuse) {
                        Ok(planes) => *latest = Some(planes),
                        Err(err) if err.starts_with("stale DXVA surface ") => {
                            let _ = self.select_nv12_output();
                            self.stream_changed = true;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Ok(true)
            }
            Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(false),
            Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                self.select_nv12_output()?;
                self.stream_changed = true;
                Ok(true)
            }
            Err(err) => Err(hr_err("ProcessOutput", err)),
        }
    }

    unsafe fn make_input_sample(&mut self, data: &[u8]) -> Result<IMFSample, String> {
        let len = u32::try_from(data.len()).map_err(|_| "packet too large".to_string())?;
        // Pad allocated buffer by 64 zeroed bytes (`AV_INPUT_BUFFER_PADDING_SIZE`) so hardware
        // VCN/DXVA bitstream prefetchers never fault across a page boundary.
        let need = len.saturating_add(64).max(64);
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
        std::ptr::write_bytes(ptr.add(data.len()), 0, 64);
        let _ = buffer.Unlock();
        buffer
            .SetCurrentLength(len)
            .map_err(|e| hr_err("SetCurrentLength", e))?;
        let _ = sample.SetSampleTime(self.frame_index * 166_667);
        let _ = sample.SetSampleDuration(166_667);
        Ok(sample.clone())
    }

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

    /// Reads an `IMFDXGIBuffer` decoder `Texture2DArray` slice (`GetSubresourceIndex()`) by copying
    /// it via GPU `CopySubresourceRegion` into a linear `D3D11_USAGE_STAGING` NV12 texture.
    /// Eliminates AMD Ryzen APU `Lock2DSize` all-zero green screens and `buf_len` OOB crashes.
    unsafe fn try_read_dxgi_subresource_staged(
        &mut self,
        buffer: &IMFMediaBuffer,
        width: u32,
        height: u32,
        bt709: bool,
        mut recycle: Option<DecodedYuvPlanes>,
    ) -> Option<Result<DecodedYuvPlanes, String>> {
        // Release any previous zero-copy `Arc<ID3D11Texture2D>` carried by the recycled frame
        // BEFORE scanning `self.staging_ring` for `Arc::strong_count == 1`, otherwise the recycled
        // slot itself starves the 3-slot staging ring and forces a premature Lock2D CPU fallback.
        if let Some(prev) = recycle.as_mut() {
            prev.gpu_surface = None;
        }
        let device = self.device.as_ref()?.clone();
        let ctx = self.d3d_context.as_ref()?.clone();
        let (src_tex, subresource, desc) = extract_dxgi_texture_slice(buffer)?;
        if desc.Format != DXGI_FORMAT_NV12 || desc.Width < 2 || desc.Height < 2 {
            return None;
        }
        if subresource >= desc.ArraySize.max(1) {
            return Some(Err(format!(
                "DXVA subresource index {subresource} out of bounds (ArraySize={})",
                desc.ArraySize
            )));
        }
        if (width >= 2 && desc.Width + 32 < width) || (height >= 2 && desc.Height + 32 < height) {
            return Some(Err(format!(
                "stale DXVA surface {}x{} for stream {width}x{height}",
                desc.Width, desc.Height
            )));
        }

        let Some(_lock) = MfD3d11LockGuard::try_acquire(
            self.dxgi_manager.as_deref(),
            self.multithread.as_ref(),
        ) else {
            return None;
        };

        // True GPU-to-GPU VRAM Zero-Copy fast path: after frame #1 passes the staging canary
        // with zero UV row shift on this shared render `ID3D11Device`, copy the decoded DXVA
        // `Texture2DArray` slice straight into a 4-slot `D3D11_USAGE_DEFAULT | BIND_SHADER_RESOURCE`
        // NV12 texture matching `(desc.Width, desc.Height)` 1:1 and hand its cached SRVs directly
        // to the native D3D11 presenter (0 staging, 0 `Map(READ)`, 0 CPU bytes touched).
        if self.gpu_zc_verified
            && self.shared_adapter_luid.is_some()
            && crate::gpu_surface::gpu_zero_copy_allowed()
            && crate::gpu_surface::gpu_decoder_zero_copy_ring_allowed()
        {
            let before_gpu = self.gpu_srv_ring.len();
            self.gpu_srv_ring.retain(|(t, _, _, sw, sh)| {
                std::sync::Arc::strong_count(t) > 1 || (*sw == desc.Width && *sh == desc.Height)
            });
            if self.gpu_srv_ring.len() != before_gpu {
                ctx.Flush();
            }
            let mut gpu_idx = self.gpu_srv_ring.iter().position(|(t, _, _, sw, sh)| {
                *sw == desc.Width && *sh == desc.Height && std::sync::Arc::strong_count(t) == 1
            });
            if gpu_idx.is_none() && self.gpu_srv_ring.len() < 4 {
                let gpu_desc = D3D11_TEXTURE2D_DESC {
                    Width: desc.Width,
                    Height: desc.Height,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_NV12,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                    CPUAccessFlags: 0,
                    MiscFlags: 0,
                };
                let mut tex: Option<ID3D11Texture2D> = None;
                if device.CreateTexture2D(&gpu_desc, None, Some(&mut tex)).is_ok() {
                    if let Some(created) = tex {
                        if let Ok((srv_y, srv_uv)) =
                            crate::gpu_surface::create_nv12_srvs(&device, &created)
                        {
                            self.gpu_srv_ring.push((
                                std::sync::Arc::new(created),
                                srv_y,
                                srv_uv,
                                desc.Width,
                                desc.Height,
                            ));
                            gpu_idx = Some(self.gpu_srv_ring.len() - 1);
                        }
                    }
                }
            }
            if let Some(idx) = gpu_idx {
                let (tex_arc, srv_y, srv_uv, tw, th) = {
                    let slot = &self.gpu_srv_ring[idx];
                    (
                        std::sync::Arc::clone(&slot.0),
                        slot.1.clone(),
                        slot.2.clone(),
                        slot.3,
                        slot.4,
                    )
                };
                if let (Ok(dst_res), Ok(src_res)) =
                    (tex_arc.as_ref().cast::<ID3D11Resource>(), src_tex.cast::<ID3D11Resource>())
                {
                    if desc.ArraySize <= 1 && desc.MipLevels <= 1 && subresource == 0 {
                        ctx.CopyResource(&dst_res, &src_res);
                    } else {
                        let src_box = D3D11_BOX {
                            left: 0,
                            top: 0,
                            front: 0,
                            right: tw,
                            bottom: th,
                            back: 1,
                        };
                        ctx.CopySubresourceRegion(
                            &dst_res,
                            0,
                            0,
                            0,
                            0,
                            &src_res,
                            subresource,
                            Some(&src_box),
                        );
                    }
                    ctx.Flush();
                    let disp_w =
                        ((if width >= 2 { width.min(tw) } else { tw }) & !1).max(2);
                    let disp_h =
                        ((if height >= 2 { height.min(th) } else { th }) & !1).max(2);
                    let surf = crate::gpu_surface::GpuDecodedSurface::from_win_d3d11_gpu_nv12(
                        device,
                        ctx,
                        self.multithread.clone(),
                        self.dxgi_manager.clone(),
                        tex_arc,
                        srv_y,
                        srv_uv,
                        disp_w,
                        disp_h,
                        tw,
                        th,
                        self.shared_adapter_luid.unwrap(),
                    );
                    let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
                        width: 0,
                        height: 0,
                        chroma: ChromaMode::Nv12,
                        bt709,
                        chroma_siting: ChromaSiting::Unknown,
                        y_plane: Vec::new(),
                        u_plane: Vec::new(),
                        v_plane: Vec::new(),
                        gpu_surface: None,
                    });
                    out.width = disp_w;
                    out.height = disp_h;
                    out.chroma = ChromaMode::Nv12;
                    out.bt709 = bt709;
                    out.y_plane.clear();
                    out.u_plane.clear();
                    out.v_plane.clear();
                    out.gpu_surface = Some(surf);
                    return Some(Ok(out));
                }
            }
        }

        // Drop any idle mismatched-size staging textures without touching slots still owned by
        // in-flight zero-copy render frames (`Arc::strong_count > 1`).
        let before_len = self.staging_ring.len();
        self.staging_ring.retain(|(t, sw, sh)| {
            std::sync::Arc::strong_count(t) > 1 || (*sw == desc.Width && *sh == desc.Height)
        });
        if self.staging_ring.len() != before_len {
            ctx.Flush();
        }

        // Only reuse a staging texture whose `Arc::strong_count == 1` (100% exclusive to decoder)
        // so `CopyResource` / `Map` can NEVER race with `aether-render` holding a zero-copy frame!
        let mut chosen_idx = self.staging_ring.iter().position(|(t, sw, sh)| {
            *sw == desc.Width && *sh == desc.Height && std::sync::Arc::strong_count(t) == 1
        });
        if chosen_idx.is_none() {
            if self.staging_ring.len() >= 3 {
                tracing::debug!(
                    "DXVA NV12 staging ring saturated (3 in-flight frames); falling back to Lock2D"
                );
                return None;
            }
            // Staging texture MUST match `(desc.Width, desc.Height)` 1:1 on Win11 24H2 `d3d11.dll`
            // so planar `DXGI_FORMAT_NV12` copies never misalign sub-planes or fault inside `d3d11.dll`.
            let st_desc = D3D11_TEXTURE2D_DESC {
                Width: desc.Width,
                Height: desc.Height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut tex: Option<ID3D11Texture2D> = None;
            if let Err(e) = device.CreateTexture2D(&st_desc, None, Some(&mut tex)) {
                tracing::debug!("DXVA NV12 staging CreateTexture2D failed ({e}); falling back to Lock2D");
                return None;
            }
            let created = tex?;
            self.staging_ring
                .push((std::sync::Arc::new(created), desc.Width, desc.Height));
            chosen_idx = Some(self.staging_ring.len() - 1);
        }
        let slot_idx = chosen_idx?;
        let (staging_tex, st_w, st_h) = &self.staging_ring[slot_idx];
        let staging_tex_arc = std::sync::Arc::clone(staging_tex);
        let (st_w, st_h) = (*st_w, *st_h);
        let dst_res: ID3D11Resource = match staging_tex.as_ref().cast() {
            Ok(r) => r,
            Err(_) => return None,
        };
        let src_res: ID3D11Resource = match src_tex.cast() {
            Ok(r) => r,
            Err(_) => return None,
        };
        if desc.ArraySize <= 1 && desc.MipLevels <= 1 && subresource == 0 {
            ctx.CopyResource(&dst_res, &src_res);
        } else {
            let src_box = D3D11_BOX {
                left: 0,
                top: 0,
                front: 0,
                right: st_w,
                bottom: st_h,
                back: 1,
            };
            ctx.CopySubresourceRegion(
                &dst_res,
                0,
                0,
                0,
                0,
                &src_res,
                subresource,
                Some(&src_box),
            );
        }

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        if let Err(e) = ctx.Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) {
            tracing::debug!("DXVA NV12 staging Map failed ({e}); falling back to Lock2D");
            return None;
        }
        if mapped.pData.is_null() || mapped.RowPitch == 0 {
            ctx.Unmap(&dst_res, 0);
            return None;
        }

        let effective_coded = (
            if self.coded.0 > 0 { self.coded.0.min(st_w) } else { st_w },
            if self.coded.1 > 0 { self.coded.1.min(st_h) } else { st_h },
        );
        let pitch = mapped.RowPitch as usize;
        let surface_rows = infer_nv12_surface_rows(st_h, pitch, mapped.DepthPitch);
        let plan = match plan_nv12_copy((width, height), effective_coded, pitch, surface_rows) {
            Ok(p) => p,
            Err(err) => {
                ctx.Unmap(&dst_res, 0);
                return Some(Err(err));
            }
        };

        let (w, h, mut uv_base, total_needed) =
            (plan.width, plan.height, plan.uv_base, plan.total);
        let ch = h / 2;
        let mapped_cap = if (mapped.DepthPitch as usize) >= total_needed {
            mapped.DepthPitch as usize
        } else {
            total_needed
        };
        let src = std::slice::from_raw_parts(mapped.pData as *const u8, mapped_cap);
        let zero_uv_rows =
            count_leading_zero_uv_rows(&src[uv_base..], pitch, w, 64.min(ch.saturating_sub(1)));
        let mut need_in_place_uv_shift = 0usize;
        if zero_uv_rows > 0 {
            let shifted_end = uv_base + (zero_uv_rows + ch).saturating_sub(1) * pitch + w;
            if (mapped.DepthPitch as usize) >= shifted_end {
                uv_base += zero_uv_rows * pitch;
            } else {
                need_in_place_uv_shift = zero_uv_rows;
            }
        }
        // Fast-path D3D11 Viewer GPU Zero-Copy: when no in-place UV shift repair is required and
        // `AETHER_GPU_ZERO_COPY != 0`, verify non-zero canary samples directly on the mapped DX11
        // staging slice and hand the `ID3D11Texture2D` straight to `aether-render` with ZERO `Vec<u8>`
        // intermediate copy!
        if need_in_place_uv_shift == 0 && crate::gpu_surface::gpu_zero_copy_allowed() {
            let mut all_zero = true;
            let step_y = (h / 8).max(1);
            let step_x = (w / 8).max(1);
            'canary: for ry in (0..h).step_by(step_y) {
                let row_off = ry * pitch;
                for rx in (0..w).step_by(step_x) {
                    if src[row_off + rx] != 0 {
                        all_zero = false;
                        break 'canary;
                    }
                }
            }
            if all_zero {
                let step_uv = (ch / 8).max(1);
                'uv_canary: for ry in (0..ch).step_by(step_uv) {
                    let row_off = uv_base + ry * pitch;
                    for rx in (0..w).step_by(step_x) {
                        if src[row_off + rx] != 0 {
                            all_zero = false;
                            break 'uv_canary;
                        }
                    }
                }
            }
            ctx.Unmap(&dst_res, 0);
            if all_zero {
                return Some(Err(format!(
                    "{} DXVA NV12 surface {w}x{h} returned poisoned all-zero YUV (driver green-screen guard)",
                    self.name
                )));
            }
            if zero_uv_rows == 0 && self.shared_adapter_luid.is_some() {
                self.gpu_zc_verified = true;
            }
            let surf = crate::gpu_surface::GpuDecodedSurface::from_win_d3d11_staging(
                ctx.clone(),
                self.multithread.clone(),
                self.dxgi_manager.clone(),
                staging_tex_arc,
                w as u32,
                h as u32,
                uv_base,
                mapped_cap,
            );
            let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
                width: 0,
                height: 0,
                chroma: ChromaMode::Nv12,
                bt709,
                chroma_siting: ChromaSiting::Unknown,
                y_plane: Vec::new(),
                u_plane: Vec::new(),
                v_plane: Vec::new(),
                gpu_surface: None,
            });
            out.width = w as u32;
            out.height = h as u32;
            out.chroma = ChromaMode::Nv12;
            out.bt709 = bt709;
            out.y_plane.clear();
            out.u_plane.clear();
            out.v_plane.clear();
            out.gpu_surface = Some(surf);
            return Some(Ok(out));
        }

        let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
            width: 0,
            height: 0,
            chroma: ChromaMode::Nv12,
            bt709,
            chroma_siting: ChromaSiting::Unknown,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
            gpu_surface: None,
        });
        out.gpu_surface = None;
        out.y_plane.resize(w * h, 0);
        if pitch == w {
            out.y_plane.copy_from_slice(&src[..w * h]);
        } else {
            for row in 0..h {
                out.y_plane[row * w..(row + 1) * w]
                    .copy_from_slice(&src[row * pitch..row * pitch + w]);
            }
        }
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
        ctx.Unmap(&dst_res, 0);
        if need_in_place_uv_shift > 0 {
            repair_shifted_uv_plane_in_place(&mut out.u_plane, w, ch, need_in_place_uv_shift);
        }

        if is_nv12_zero_poisoned(&out.y_plane, &out.u_plane, w, h) {
            return Some(Err(format!(
                "DXVA {} surface {}x{} returned poisoned all-zero YUV (driver green-screen guard)",
                self.name, w, h
            )));
        }

        out.width = w as u32;
        out.height = h as u32;
        out.chroma = ChromaMode::Nv12;
        out.bt709 = bt709;
        out.v_plane.clear();
        Some(Ok(out))
    }

    /// Copies a decoded NV12 surface (cropped to `width x height`) directly into dual-plane `NV12`
    /// (`y_plane` + interleaved `UV` in `u_plane`) without CPU chroma deinterleaving.
    unsafe fn read_nv12_picture(
        &mut self,
        sample: &IMFSample,
        width: u32,
        height: u32,
        bt709: bool,
        mut recycle: Option<DecodedYuvPlanes>,
    ) -> Result<DecodedYuvPlanes, String> {
        let buffer = sample
            .GetBufferByIndex(0)
            .map_err(|e| hr_err("GetBufferByIndex", e))?;

        // Primary hardware DXVA path: explicit subresource staging copy (detiles AMD VCN cleanly).
        if self.is_hw_dxva {
            if let Some(res) =
                self.try_read_dxgi_subresource_staged(&buffer, width, height, bt709, recycle.take())
            {
                return res;
            }
        }

        let coded_w = if self.coded.0 > 0 { self.coded.0 } else { width };
        let coded_h = if self.coded.1 > 0 { self.coded.1 } else { height };

        let mut base: *mut u8 = std::ptr::null_mut();
        let mut pitch = 0i32;
        let mut mapped_2d_len: Option<usize> = None;
        let two_d2 = buffer.cast::<IMF2DBuffer2>().ok();
        let two_d = buffer.cast::<IMF2DBuffer>().ok();
        let locked_2d = if let Some(ref b2d2) = two_d2 {
            let mut buf_start: *mut u8 = std::ptr::null_mut();
            let mut buf_len = 0u32;
            let ok = b2d2
                .Lock2DSize(
                    MF2DBuffer_LockFlags_Read,
                    &mut base,
                    &mut pitch,
                    &mut buf_start,
                    &mut buf_len,
                )
                .is_ok();
            if ok && (pitch <= 0 || base.is_null()) {
                let _ = b2d2.Unlock2D();
                false
            } else if ok {
                // Respect any positive offset between `buf_start` and `base` when computing remaining bytes.
                let rem = if !buf_start.is_null() && (base as usize) >= (buf_start as usize) {
                    (buf_len as usize).saturating_sub((base as usize) - (buf_start as usize))
                } else {
                    buf_len as usize
                };
                if rem > 0 {
                    mapped_2d_len = Some(rem);
                }
                true
            } else {
                false
            }
        } else if let Some(ref b2d) = two_d {
            let ok = b2d.Lock2D(&mut base, &mut pitch).is_ok();
            if ok && (pitch <= 0 || base.is_null()) {
                let _ = b2d.Unlock2D();
                false
            } else {
                ok
            }
        } else {
            false
        };

        let mut contiguous_len = 0u32;
        if !locked_2d {
            buffer
                .Lock(&mut base, None, Some(&mut contiguous_len as *mut u32))
                .map_err(|e| hr_err("output Lock", e))?;
            if base.is_null() {
                let _ = buffer.Unlock();
                return Err("output Lock returned null pointer".into());
            }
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
            extract_dxgi_texture_slice(&buffer).map(|(_, _, d)| (d.Width, d.Height))
        } else {
            None
        };
        if let Some((tex_w, tex_h)) = live_dxgi_dims {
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
        let bound_len = if locked_2d {
            mapped_2d_len
        } else {
            Some(contiguous_len as usize)
        };
        let plan =
            match plan_nv12_copy_bounded((width, height), effective_coded, pitch, surface_rows, bound_len) {
                Ok(plan) => plan,
                Err(err) => {
                    unlock();
                    return Err(err);
                }
            };
        let (w, h, uv_base, total_needed) = (plan.width, plan.height, plan.uv_base, plan.total);
        let ch = h / 2;
        let src = std::slice::from_raw_parts(base, total_needed);
        let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
            width: 0,
            height: 0,
            chroma: ChromaMode::Nv12,
            bt709,
            chroma_siting: ChromaSiting::Unknown,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
            gpu_surface: None,
        });
        out.gpu_surface = None;
        out.y_plane.resize(w * h, 0);
        if pitch == w {
            out.y_plane.copy_from_slice(&src[..w * h]);
        } else {
            for row in 0..h {
                out.y_plane[row * w..(row + 1) * w]
                    .copy_from_slice(&src[row * pitch..row * pitch + w]);
            }
        }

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

        if is_nv12_zero_poisoned(&out.y_plane, &out.u_plane, w, h) {
            return Err(format!(
                "{} output {}x{} returned poisoned all-zero YUV (driver green-screen guard)",
                self.name, w, h
            ));
        }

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
            {
                let _lock = MfD3d11LockGuard::try_acquire(
                    self.dxgi_manager.as_deref(),
                    self.multithread.as_ref(),
                );
                self.gpu_srv_ring.clear();
                self.staging_ring.clear();
                if let Some(ref ctx) = self.d3d_context {
                    ctx.Flush();
                }
            }
            self.dxgi_manager = None;
        }
    }
}
