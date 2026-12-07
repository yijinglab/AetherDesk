//! Direct AMD AMF (`amfrt64.dll`) zero-copy D3D11 hardware H.265/H.264 encoder and hardware
//! H.265/H.264 decoder (works on AMD dGPUs like RX 480 / RX 5000-7000 and Ryzen APU iGPUs
//! without Microsoft Store HEVC Video Extensions).

use crate::amf_ffi::{
    wide_z, AMFBuffer, AMFComponent, AMFContext, AMFData, AMFSurface, AMFVariantStruct,
    AmfRuntime, AMF_DX11_0, AMF_EOF, AMF_INPUT_FULL, AMF_MEMORY_HOST, AMF_OK, AMF_REPEAT,
    AMF_SURFACE_NV12,
};
use crate::rate_plan::{mf_peak_bitrate_bps, single_frame_vbv_bits};
use crate::{copy_strided_plane_into, ChromaMode, DecodedYuvPlanes, VideoCodec};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::Interface;
use windows::Win32::Foundation::BOOL;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Texture2D,
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::{
    Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC},
    IDXGIDevice, IDXGIKeyedMutex, IDXGIResource,
};

const AMD_VENDOR_ID: u32 = 0x1002;

static AMF_RUNTIME: OnceLock<Result<AmfRuntime, String>> = OnceLock::new();

fn get_amf_runtime() -> Result<&'static AmfRuntime, String> {
    AMF_RUNTIME
        .get_or_init(AmfRuntime::load)
        .as_ref()
        .map_err(Clone::clone)
}

unsafe fn set_prop(comp: *mut AMFComponent, name: &str, val: AMFVariantStruct) {
    let w = wide_z(name);
    let rc = ((*(*comp).pVtbl).SetProperty)(comp, w.as_ptr(), val);
    if rc != AMF_OK {
        tracing::warn!("AMF SetProperty({name}) returned {rc}");
    }
}

unsafe fn set_surface_prop(surf: *mut AMFSurface, name: &str, val: AMFVariantStruct) {
    let w = wide_z(name);
    let _ = ((*(*surf).pVtbl).SetProperty)(surf, w.as_ptr(), val);
}

fn check_amd_device(device: &ID3D11Device) -> Result<(), String> {
    unsafe {
        let dxgi: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("ID3D11Device->IDXGIDevice failed: {e}"))?;
        let adapter = dxgi
            .GetAdapter()
            .map_err(|e| format!("IDXGIDevice::GetAdapter failed: {e}"))?;
        let desc = adapter
            .GetDesc()
            .map_err(|e| format!("IDXGIAdapter::GetDesc failed: {e}"))?;
        if desc.VendorId != AMD_VENDOR_ID {
            return Err(format!(
                "D3D11 adapter vendor 0x{:04x} is not AMD",
                desc.VendorId
            ));
        }
    }
    Ok(())
}

/// Creates a dedicated `ID3D11Device` on the exact same AMD `IDXGIAdapter` as the capture device
/// so AMF's internal `ID3D11Multithread` lock never contends with DXGI capture or `VideoProcessorBlt`.
fn create_independent_amd_device(capture_device: &ID3D11Device) -> Result<(ID3D11Device, ID3D11DeviceContext), String> {
    unsafe {
        let dxgi: IDXGIDevice = capture_device
            .cast()
            .map_err(|e| format!("ID3D11Device->IDXGIDevice failed: {e}"))?;
        let adapter = dxgi
            .GetAdapter()
            .map_err(|e| format!("IDXGIDevice::GetAdapter failed: {e}"))?;
        let mut dev_opt: Option<ID3D11Device> = None;
        let mut ctx_opt: Option<ID3D11DeviceContext> = None;
        let flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
        let res = D3D11CreateDevice(
            Some(&adapter),
            D3D_DRIVER_TYPE_UNKNOWN,
            None,
            flags,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut dev_opt),
            None,
            Some(&mut ctx_opt),
        );
        if res.is_err() {
            D3D11CreateDevice(
                Some(&adapter),
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut dev_opt),
                None,
                Some(&mut ctx_opt),
            )
            .map_err(|e| format!("D3D11CreateDevice (independent AMF device) failed: {e}"))?;
        }
        let dev = dev_opt.ok_or_else(|| "independent AMF D3D11Device is None".to_string())?;
        let ctx = ctx_opt.ok_or_else(|| "independent AMF ID3D11DeviceContext is None".to_string())?;
        if let Ok(mt) = dev.cast::<ID3D11Multithread>() {
            let _ = mt.SetMultithreadProtected(BOOL(1));
        }
        if let Ok(dxgi_dev) = dev.cast::<IDXGIDevice>() {
            let _ = dxgi_dev.SetGPUThreadPriority(7);
        }
        Ok((dev, ctx))
    }
}

unsafe fn extract_amf_packet(out_data: *mut AMFData, codec: VideoCodec) -> Option<(Vec<u8>, bool)> {
    let buf = out_data as *mut AMFBuffer;
    let size = ((*(*buf).pVtbl).GetSize)(buf);
    let ptr = ((*(*buf).pVtbl).GetNative)(buf) as *const u8;
    let mut payload = Vec::new();
    if !ptr.is_null() && size > 0 {
        payload.extend_from_slice(std::slice::from_raw_parts(ptr, size));
    }
    let _ = ((*(*buf).pVtbl).Release)(buf);
    if payload.is_empty() {
        return None;
    }
    let is_key = is_annexb_keyframe(&payload, codec);
    Some((payload, is_key))
}

/// Zero-copy D3D11 -> AMD AMF hardware encoder (`AMFVideoEncoderHW_HEVC` / `AMFVideoEncoderVCE_AVC`)
/// with a dedicated background `QueryOutput` thread so `SubmitInput` never blocks on output polling.
pub struct AmfEncoder {
    context: *mut AMFContext,
    encoder: *mut AMFComponent,
    encode_device: ID3D11Device,
    encode_context: Option<ID3D11DeviceContext>,
    independent_device: bool,
    shared_textures: HashMap<usize, ID3D11Texture2D>,
    local_nv12_pool: [Option<ID3D11Texture2D>; 8],
    last_local_nv12: Option<ID3D11Texture2D>,
    local_pool_cursor: usize,
    width: u32,
    height: u32,
    codec: VideoCodec,
    label: String,
    frames_submitted: u64,
    frames_emitted: u64,
    last_emitted_at: Instant,
    qp_cap_released: bool,
    sharpness_boost: bool,
    applied_bitrate_bps: u64,
    last_rate_update: Instant,
    output_rx: Option<mpsc::Receiver<Result<(Vec<u8>, bool), String>>>,
    stop_flag: Arc<AtomicBool>,
    query_thread: Option<JoinHandle<()>>,
}

unsafe impl Send for AmfEncoder {}

impl Drop for AmfEncoder {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        unsafe {
            if !self.encoder.is_null() {
                // Wake any QueryOutput(timeout=16ms) call immediately before joining.
                let _ = ((*(*self.encoder).pVtbl).Flush)(self.encoder);
            }
        }
        if let Some(handle) = self.query_thread.take() {
            let _ = handle.join();
        }
        self.output_rx = None;
        unsafe {
            if !self.encoder.is_null() {
                let _ = ((*(*self.encoder).pVtbl).Terminate)(self.encoder);
                let _ = ((*(*self.encoder).pVtbl).Release)(self.encoder);
            }
            if !self.context.is_null() {
                let _ = ((*(*self.context).pVtbl).Terminate)(self.context);
                let _ = ((*(*self.context).pVtbl).Release)(self.context);
            }
        }
    }
}

impl AmfEncoder {
    pub fn new_d3d11(
        device: &ID3D11Device,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        check_amd_device(device)?;
        let rt = get_amf_runtime()?;

        unsafe {
            let mut context: *mut AMFContext = std::ptr::null_mut();
            let rc = ((*(*rt.factory).pVtbl).CreateContext)(rt.factory, &mut context);
            if rc != AMF_OK || context.is_null() {
                return Err(format!("AMF CreateContext failed: {rc}"));
            }

            let (encode_device, encode_context, independent_device) = match create_independent_amd_device(device) {
                Ok((dev, ctx)) => {
                    tracing::info!("AMF encoder using dedicated independent D3D11Device (KeyedMutex + 8-slot local VRAM pool)");
                    (dev, Some(ctx), true)
                }
                Err(err) => {
                    tracing::warn!("AMF independent D3D11Device unavailable ({err}); sharing capture device");
                    (device.clone(), None, false)
                }
            };

            let rc = ((*(*context).pVtbl).InitDX11)(context, encode_device.as_raw(), AMF_DX11_0);
            if rc != AMF_OK {
                let _ = ((*(*context).pVtbl).Release)(context);
                return Err(format!("AMF InitDX11 failed: {rc}"));
            }

            let comp_id = match codec {
                VideoCodec::Hevc => wide_z("AMFVideoEncoderHW_HEVC"),
                VideoCodec::H264 => wide_z("AMFVideoEncoderVCE_AVC"),
            };
            let mut encoder: *mut AMFComponent = std::ptr::null_mut();
            let rc = ((*(*rt.factory).pVtbl).CreateComponent)(
                rt.factory,
                context,
                comp_id.as_ptr(),
                &mut encoder,
            );
            if rc != AMF_OK || encoder.is_null() {
                let _ = ((*(*context).pVtbl).Terminate)(context);
                let _ = ((*(*context).pVtbl).Release)(context);
                return Err(format!(
                    "AMF CreateComponent({}) failed: {rc}",
                    codec.label()
                ));
            }

            let stop_flag = Arc::new(AtomicBool::new(false));
            let mut enc = Self {
                context,
                encoder,
                encode_device,
                encode_context,
                independent_device,
                shared_textures: HashMap::new(),
                local_nv12_pool: Default::default(),
                last_local_nv12: None,
                local_pool_cursor: 0,
                width,
                height,
                codec,
                label: format!("AMD AMF Direct (VRAM zero-copy, {} ULL async)", codec.label()),
                frames_submitted: 0,
                frames_emitted: 0,
                last_emitted_at: Instant::now(),
                qp_cap_released: false,
                sharpness_boost: false,
                applied_bitrate_bps: 0,
                last_rate_update: Instant::now(),
                output_rx: None,
                stop_flag: Arc::clone(&stop_flag),
                query_thread: None,
            };

            enc.configure_properties(bitrate_kbps, fps);

            let rc = ((*(*enc.encoder).pVtbl).Init)(
                enc.encoder,
                AMF_SURFACE_NV12,
                width as i32,
                height as i32,
            );
            if rc != AMF_OK {
                return Err(format!(
                    "AMF {} Init({width}x{height}) failed: {rc}",
                    codec.label()
                ));
            }

            let (output_tx, output_rx) = mpsc::channel::<Result<(Vec<u8>, bool), String>>();
            let enc_addr = enc.encoder as usize;
            let query_handle = std::thread::Builder::new()
                .name("amf-query-out".into())
                .spawn(move || {
                    let raw_enc = enc_addr as *mut AMFComponent;
                    while !stop_flag.load(Ordering::Relaxed) {
                        let t_q = Instant::now();
                        let mut out_data: *mut AMFData = std::ptr::null_mut();
                        let rc = unsafe { ((*(*raw_enc).pVtbl).QueryOutput)(raw_enc, &mut out_data) };
                        if rc == AMF_OK && !out_data.is_null() {
                            if let Some(pkt) = unsafe { extract_amf_packet(out_data, codec) } {
                                if output_tx.send(Ok(pkt)).is_err() {
                                    break;
                                }
                            }
                            continue;
                        }
                        if rc == AMF_EOF {
                            break;
                        }
                        if rc == AMF_REPEAT || rc == AMF_OK {
                            // On Polaris (RX 480 VCE 3.4) where QueryTimeout is ignored,
                            // QueryOutput returns AMF_REPEAT immediately; sleep 1 ms off the
                            // submit thread instead of busy-spinning.
                            if t_q.elapsed() < Duration::from_micros(500) {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            continue;
                        }
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        if output_tx
                            .send(Err(format!("AMF QueryOutput failed: {rc}")))
                            .is_err()
                        {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                })
                .map_err(|e| format!("failed to spawn AMF QueryOutput thread: {e}"))?;

            enc.output_rx = Some(output_rx);
            enc.query_thread = Some(query_handle);

            Ok(enc)
        }
    }

    fn effective_rc_fps(&self, requested_fps: u32) -> u32 {
        if self.width >= 3840 {
            requested_fps.clamp(15, 30)
        } else {
            requested_fps.clamp(15, 120)
        }
    }

    unsafe fn configure_properties(&mut self, bitrate_kbps: u32, fps: u32) {
        let capped_kbps = if self.codec == VideoCodec::Hevc {
            bitrate_kbps.clamp(1_500, 100_000)
        } else {
            bitrate_kbps.clamp(1_500, 150_000)
        };
        let bitrate_bps = u64::from(capped_kbps) * 1_000;
        let peak_bps = u64::from(mf_peak_bitrate_bps(
            bitrate_bps.min(u64::from(u32::MAX)) as u32,
            self.codec == VideoCodec::Hevc,
        ));
        let enc_fps = self.effective_rc_fps(fps);
        let min_vbv = u64::from(single_frame_vbv_bits(
            bitrate_bps.min(u64::from(u32::MAX)) as u32,
            enc_fps,
            self.width,
            self.height,
        ));
        let vbv_floor = if bitrate_kbps <= 4_000 {
            1_500_000
        } else {
            4_000_000
        };
        let vbv_bits = (bitrate_bps / 2).clamp(min_vbv.max(vbv_floor), 32_000_000);
        let low_rate_4k = self.width >= 2560 && bitrate_kbps <= 4_000;
        let init_max_qp_i: i64 = if low_rate_4k { 35 } else { 30 };
        let init_max_qp_p: i64 = if low_rate_4k { 35 } else { 32 };
        // Keep VBAQ OFF at all resolutions in ULL mode: on Polaris (RX 480), VBAQ launches a
        // D3D11 compute shader on the 3D queue that stalls for 50-250 ms behind DWM window dragging
        // and contends with VideoProcessorBlt CSC. High bitrate + MaxQP=34 + DeBlocking keeps text sharp.
        let use_vbaq = false;
        self.applied_bitrate_bps = bitrate_bps;
        self.last_rate_update = Instant::now();

        match self.codec {
            VideoCodec::Hevc => {
                set_prop(self.encoder, "HevcUsage", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcQualityPreset", AMFVariantStruct::from_i64(10));
                set_prop(self.encoder, "LowLatencyInternal", AMFVariantStruct::from_bool(true));
                set_prop(self.encoder, "HevcRateControlPreAnalysisEnable", AMFVariantStruct::from_bool(false));
                set_prop(self.encoder, "HevcRateControlSkipFrameEnable", AMFVariantStruct::from_bool(false));
                // 0 ms non-blocking QueryOutput so the background thread never holds AMF's
                // internal component lock against SubmitInput (bg thread sleeps 1 ms on AMF_REPEAT).
                set_prop(self.encoder, "HevcQueryTimeout", AMFVariantStruct::from_i64(0));
                // 1 = LATENCY_CONSTRAINED_VBR in VideoEncoderHEVC.h (native ULL mode on Polaris & RDNA).
                set_prop(self.encoder, "HevcRateControlMethod", AMFVariantStruct::from_i64(1));
                set_prop(
                    self.encoder,
                    "HevcFrameSize",
                    AMFVariantStruct::from_size(self.width as i32, self.height as i32),
                );
                set_prop(self.encoder, "HevcFrameRate", AMFVariantStruct::from_rate(enc_fps, 1));
                set_prop(self.encoder, "HevcTargetBitrate", AMFVariantStruct::from_i64(bitrate_bps as i64));
                set_prop(self.encoder, "HevcVBVBufferSize", AMFVariantStruct::from_i64(vbv_bits as i64));
                set_prop(self.encoder, "HevcGOPSize", AMFVariantStruct::from_i64(600));
                set_prop(self.encoder, "HevcMaxNumRefFrames", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcHeaderInsertionMode", AMFVariantStruct::from_i64(2));
                set_prop(self.encoder, "HevcEnableVBAQ", AMFVariantStruct::from_bool(use_vbaq));
                set_prop(self.encoder, "HevcHighMotionQualityBoostEnable", AMFVariantStruct::from_bool(true));
                // VideoEncoderHEVC.h: HevcDeBlockingFilter = true enables in-loop deblocking to eliminate 8x8/16x16 block seams.
                set_prop(self.encoder, "HevcDeBlockingFilter", AMFVariantStruct::from_bool(true));
                // Match D3D11VideoProcessor output (BT.709 Studio 16..235) using exact AMF VideoEncoderHEVC.h property names.
                set_prop(self.encoder, "HevcNominalRange", AMFVariantStruct::from_i64(0));
                set_prop(self.encoder, "HevcOutColorProfile", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcMinQP_I", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "HevcMinQP_P", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "HevcMaxQP_I", AMFVariantStruct::from_i64(init_max_qp_i));
                set_prop(self.encoder, "HevcMaxQP_P", AMFVariantStruct::from_i64(init_max_qp_p));
                if self.width >= 2560 {
                    set_prop(self.encoder, "HevcQuarterPixel", AMFVariantStruct::from_bool(false));
                }
            }
            VideoCodec::H264 => {
                set_prop(self.encoder, "Usage", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "QualityPreset", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "LowLatencyInternal", AMFVariantStruct::from_bool(true));
                set_prop(self.encoder, "EnablePreAnalysis", AMFVariantStruct::from_bool(false));
                set_prop(self.encoder, "RateControlPreanalysisEnable", AMFVariantStruct::from_bool(false));
                set_prop(self.encoder, "RateControlSkipFrameEnable", AMFVariantStruct::from_bool(false));
                set_prop(self.encoder, "QueryTimeout", AMFVariantStruct::from_i64(0));
                // 3 = LATENCY_CONSTRAINED_VBR in VideoEncoderVCE.h (native ULL mode).
                set_prop(self.encoder, "RateControlMethod", AMFVariantStruct::from_i64(3));
                set_prop(
                    self.encoder,
                    "FrameSize",
                    AMFVariantStruct::from_size(self.width as i32, self.height as i32),
                );
                set_prop(self.encoder, "FrameRate", AMFVariantStruct::from_rate(enc_fps, 1));
                set_prop(self.encoder, "TargetBitrate", AMFVariantStruct::from_i64(bitrate_bps as i64));
                set_prop(self.encoder, "PeakBitrate", AMFVariantStruct::from_i64(peak_bps as i64));
                set_prop(self.encoder, "VBVBufferSize", AMFVariantStruct::from_i64(vbv_bits as i64));
                set_prop(self.encoder, "BPicturesPattern", AMFVariantStruct::from_i64(0));
                set_prop(self.encoder, "IDRPeriod", AMFVariantStruct::from_i64(300));
                set_prop(self.encoder, "MaxNumRefFrames", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "EnableVBAQ", AMFVariantStruct::from_bool(use_vbaq));
                set_prop(self.encoder, "HighMotionQualityBoostEnable", AMFVariantStruct::from_bool(true));
                set_prop(self.encoder, "DeBlockingFilter", AMFVariantStruct::from_bool(true));
                set_prop(self.encoder, "MinQP", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "MaxQP", AMFVariantStruct::from_i64(init_max_qp_p));
                if self.width >= 2560 {
                    set_prop(self.encoder, "QuarterPixel", AMFVariantStruct::from_bool(false));
                }
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    fn apply_qp_limits(&self) {
        // Hard QP ceiling <= 35 even under weak networks; stop-motion settle frames temporarily
        // tighten MaxQP to 24/25 to refine residual text edges.
        let (max_qp_i, max_qp_p) = if self.sharpness_boost {
            (24i64, 25i64)
        } else if self.qp_cap_released {
            (35i64, 35i64)
        } else {
            (30i64, 32i64)
        };
        unsafe {
            match self.codec {
                VideoCodec::Hevc => {
                    set_prop(self.encoder, "HevcMaxQP_I", AMFVariantStruct::from_i64(max_qp_i));
                    set_prop(self.encoder, "HevcMaxQP_P", AMFVariantStruct::from_i64(max_qp_p));
                }
                VideoCodec::H264 => {
                    set_prop(self.encoder, "MaxQP", AMFVariantStruct::from_i64(max_qp_p));
                }
            }
        }
    }

    pub fn set_qp_cap_released(&mut self, released: bool) {
        if self.qp_cap_released == released {
            return;
        }
        self.qp_cap_released = released;
        self.apply_qp_limits();
    }

    pub fn set_sharpness_boost(&mut self, active: bool) {
        if self.sharpness_boost == active {
            return;
        }
        self.sharpness_boost = active;
        self.apply_qp_limits();
    }

    pub fn reconfigure_bitrate(&mut self, bitrate_kbps: u32, _fps: u32) -> Result<(), String> {
        let capped_kbps = if self.codec == VideoCodec::Hevc {
            bitrate_kbps.clamp(1_500, 100_000)
        } else {
            bitrate_kbps.clamp(1_500, 150_000)
        };
        let bitrate_bps = u64::from(capped_kbps) * 1_000;
        // Throttle dynamic rate changes (deadband >=15%, interval >=2.5s) and never touch
        // init-only PeakBitrate (returns AMF_ALREADY_INITIALIZED=12) or FrameRate (forces
        // 65-200 ms VCE pipeline stall on Polaris).
        let delta = self.applied_bitrate_bps.abs_diff(bitrate_bps);
        if self.applied_bitrate_bps > 0
            && (delta * 100 < self.applied_bitrate_bps * 15
                || self.last_rate_update.elapsed() < Duration::from_millis(2500))
        {
            return Ok(());
        }
        self.applied_bitrate_bps = bitrate_bps;
        self.last_rate_update = Instant::now();
        let enc_fps = self.effective_rc_fps(30);
        let min_vbv = u64::from(single_frame_vbv_bits(
            bitrate_bps.min(u64::from(u32::MAX)) as u32,
            enc_fps,
            self.width,
            self.height,
        ));
        let vbv_floor = if capped_kbps <= 4_000 {
            1_500_000
        } else {
            4_000_000
        };
        let vbv_bits = (bitrate_bps / 2).clamp(min_vbv.max(vbv_floor), 32_000_000);
        let low_rate_4k = self.width >= 2560 && capped_kbps <= 4_000;
        let (max_qp_i, max_qp_p): (i64, i64) = if self.sharpness_boost {
            (24, 25)
        } else if self.qp_cap_released || low_rate_4k {
            (35, 35)
        } else {
            (30, 32)
        };
        unsafe {
            match self.codec {
                VideoCodec::Hevc => {
                    set_prop(self.encoder, "HevcTargetBitrate", AMFVariantStruct::from_i64(bitrate_bps as i64));
                    set_prop(self.encoder, "HevcVBVBufferSize", AMFVariantStruct::from_i64(vbv_bits as i64));
                    set_prop(self.encoder, "HevcMaxQP_I", AMFVariantStruct::from_i64(max_qp_i));
                    set_prop(self.encoder, "HevcMaxQP_P", AMFVariantStruct::from_i64(max_qp_p));
                }
                VideoCodec::H264 => {
                    set_prop(self.encoder, "TargetBitrate", AMFVariantStruct::from_i64(bitrate_bps as i64));
                    set_prop(self.encoder, "VBVBufferSize", AMFVariantStruct::from_i64(vbv_bits as i64));
                    set_prop(self.encoder, "MaxQP", AMFVariantStruct::from_i64(max_qp_p));
                }
            }
        }
        Ok(())
    }

    fn open_for_encode_device(
        &mut self,
        capture_texture: &ID3D11Texture2D,
    ) -> Result<ID3D11Texture2D, String> {
        if !self.independent_device {
            return Ok(capture_texture.clone());
        }
        let key = capture_texture.as_raw() as usize;
        if let Some(cached) = self.shared_textures.get(&key) {
            return Ok(cached.clone());
        }
        unsafe {
            let dxgi_res: IDXGIResource = capture_texture
                .cast()
                .map_err(|e| format!("NV12 texture -> IDXGIResource failed: {e}"))?;
            let shared_handle = dxgi_res
                .GetSharedHandle()
                .map_err(|e| format!("IDXGIResource::GetSharedHandle failed: {e}"))?;
            let mut opened: Option<ID3D11Texture2D> = None;
            self.encode_device
                .OpenSharedResource(shared_handle, &mut opened)
                .map_err(|e| format!("ID3D11Device::OpenSharedResource(NV12) failed: {e}"))?;
            let tex = opened.ok_or_else(|| "OpenSharedResource returned None".to_string())?;
            if self.shared_textures.len() >= 16 {
                self.shared_textures.clear();
            }
            self.shared_textures.insert(key, tex.clone());
            Ok(tex)
        }
    }

    pub fn encode_dxgi_surface(
        &mut self,
        texture: &ID3D11Texture2D,
        force_idr: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        // Hard-cap in-flight frames inside AMF's hardware queue to <= 2:
        // 1. Keeps VCE/VCN 100% fed with async overlap (frame N encoding while N+1 submits),
        // 2. Prevents 15-frame (250-500 ms) input queue buildup that causes sluggish window drag,
        // 3. Prevents AMF_INPUT_FULL (25) and guarantees NV12 ring textures (8 slots) never collide.
        const MAX_IN_FLIGHT: u64 = 2;
        let mut drained_older_pkt: Option<(Vec<u8>, bool)> = None;
        let mut effective_force_idr = force_idr;
        // When in_flight is full, drain 1 completed packet to free a slot, then STILL submit the
        // current `texture` (never silently swallow the incoming frame or a force_idr request).
        if self.frames_submitted.saturating_sub(self.frames_emitted) >= MAX_IN_FLIGHT {
            if let Some(pkt) = self.try_recv_encoded()? {
                drained_older_pkt = Some(pkt);
            } else if let Some(rx) = self.output_rx.as_ref() {
                match rx.recv_timeout(Duration::from_millis(8)) {
                    Ok(Ok(pkt)) => {
                        self.frames_emitted = self.frames_emitted.saturating_add(1);
                        self.last_emitted_at = Instant::now();
                        drained_older_pkt = Some(pkt);
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(mpsc::RecvTimeoutError::Timeout)
                    | Err(mpsc::RecvTimeoutError::Disconnected) => {
                        // Watchdog: if AMF silently dropped a frame during a DXGI ACCESS_LOST
                        // mode-switch flicker (>120ms with no output), release 1 in-flight slot
                        // and force a clean IDR so the pipeline can never permanently deadlock.
                        if self.last_emitted_at.elapsed() >= Duration::from_millis(120) {
                            tracing::warn!(
                                "AMF {} in_flight watchdog reset after {}ms (submitted={}, emitted={}); forcing IDR",
                                self.codec.label(),
                                self.last_emitted_at.elapsed().as_millis(),
                                self.frames_submitted,
                                self.frames_emitted,
                            );
                            self.frames_emitted = self.frames_submitted;
                            self.last_emitted_at = Instant::now();
                            effective_force_idr = true;
                        } else if !effective_force_idr {
                            self.release_skipped_bridge(texture);
                            return Ok(None);
                        }
                    }
                }
            } else if !effective_force_idr {
                self.release_skipped_bridge(texture);
                return Ok(None);
            }
        }

        let shared_tex = self.open_for_encode_device(texture)?;
        // When using an independent encode D3D11Device, synchronize on the shared texture's
        // IDXGIKeyedMutex, perform a 0.08ms VRAM-to-VRAM CopyResource into our 4-slot local
        // non-shared NV12 pool, and immediately ReleaseSync(0). This guarantees:
        // 1. VideoProcessorBlt on Device_Capture 100% finished before reading (zero tearing),
        // 2. AMF async VCE reads a private local texture never overwritten while in_flight <= 2.
        let submit_tex = if self.independent_device {
            if let Some(ref enc_ctx) = self.encode_context {
                let slot = self.local_pool_cursor % self.local_nv12_pool.len();
                self.local_pool_cursor = self.local_pool_cursor.wrapping_add(1);
                if self.local_nv12_pool[slot].is_none() {
                    let desc = D3D11_TEXTURE2D_DESC {
                        Width: self.width,
                        Height: self.height,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_NV12,
                        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                        Usage: D3D11_USAGE_DEFAULT,
                        BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                        CPUAccessFlags: 0,
                        MiscFlags: 0,
                    };
                    let mut local: Option<ID3D11Texture2D> = None;
                    unsafe {
                        self.encode_device
                            .CreateTexture2D(&desc, None, Some(&mut local))
                            .map_err(|e| format!("CreateTexture2D(local AMF NV12) failed: {e}"))?;
                    }
                    self.local_nv12_pool[slot] = local;
                }
                let local_tex = self.local_nv12_pool[slot]
                    .as_ref()
                    .expect("local NV12 slot initialized")
                    .clone();
                unsafe {
                    if let Ok(km) = shared_tex.cast::<IDXGIKeyedMutex>() {
                        // Symmetric Key 0 mutex with 8-slot local VRAM pool: never deadlocks on
                        // skipped frames and strictly serializes Capture -> Encode VRAM copies.
                        let hr = (Interface::vtable(&km).AcquireSync)(Interface::as_raw(&km), 0, 100);
                        if hr.0 != 0 {
                            return Ok(drained_older_pkt);
                        }
                        enc_ctx.CopyResource(&local_tex, &shared_tex);
                        let _ = km.ReleaseSync(0);
                        enc_ctx.Flush();
                    } else {
                        // Driver fell back to D3D11_RESOURCE_MISC_SHARED + D3D11_QUERY_EVENT fence
                        // in d3d11_csc.rs (e.g. AMD Polaris RX 480); pixels are already committed.
                        enc_ctx.CopyResource(&local_tex, &shared_tex);
                        enc_ctx.Flush();
                    }
                }
                self.last_local_nv12 = Some(local_tex.clone());
                local_tex
            } else {
                shared_tex
            }
        } else {
            shared_tex
        };

        unsafe {
            let mut surface: *mut AMFSurface = std::ptr::null_mut();
            let rc = ((*(*self.context).pVtbl).CreateSurfaceFromDX11Native)(
                self.context,
                submit_tex.as_raw(),
                &mut surface,
                std::ptr::null_mut(),
            );
            if rc != AMF_OK || surface.is_null() {
                return Err(format!("AMF CreateSurfaceFromDX11Native failed: {rc}"));
            }

            if effective_force_idr {
                match self.codec {
                    VideoCodec::Hevc => {
                        set_surface_prop(
                            surface,
                            "HevcForcePictureType",
                            AMFVariantStruct::from_i64(2), // IDR
                        );
                        set_surface_prop(
                            surface,
                            "HevcInsertHeader",
                            AMFVariantStruct::from_bool(true),
                        );
                    }
                    VideoCodec::H264 => {
                        set_surface_prop(
                            surface,
                            "ForcePictureType",
                            AMFVariantStruct::from_i64(2), // IDR
                        );
                        set_surface_prop(
                            surface,
                            "InsertSPS",
                            AMFVariantStruct::from_bool(true),
                        );
                        set_surface_prop(
                            surface,
                            "InsertPPS",
                            AMFVariantStruct::from_bool(true),
                        );
                    }
                }
            }

            let t0 = Instant::now();
            // Submit current frame without ever touching QueryOutput on this thread:
            // the dedicated `amf-query-out` thread drains finished bitstreams continuously.
            let submit_deadline = Instant::now() + Duration::from_millis(12);
            let mut input_full_retries = 0u32;
            loop {
                let rc = ((*(*self.encoder).pVtbl).SubmitInput)(
                    self.encoder,
                    surface as *mut AMFData,
                );
                if rc == AMF_OK {
                    if self.frames_submitted == self.frames_emitted {
                        self.last_emitted_at = Instant::now();
                    }
                    self.frames_submitted = self.frames_submitted.saturating_add(1);
                    break;
                }
                if rc == AMF_INPUT_FULL {
                    if Instant::now() < submit_deadline {
                        input_full_retries += 1;
                        std::thread::yield_now();
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    let _ = ((*(*surface).pVtbl).Release)(surface);
                    return if drained_older_pkt.is_some() {
                        Ok(drained_older_pkt)
                    } else {
                        self.try_recv_encoded()
                    };
                }
                let _ = ((*(*surface).pVtbl).Release)(surface);
                return Err(format!("AMF SubmitInput failed: {rc}"));
            }
            let submit_us = t0.elapsed().as_micros();
            let _ = ((*(*surface).pVtbl).Release)(surface);

            let completed_pkt = if drained_older_pkt.is_some() {
                drained_older_pkt
            } else {
                self.try_recv_encoded()?
            };
            if self.frames_submitted % 60 == 1 {
                tracing::info!(
                    "AMF {} async: submit={:.1}ms full_retries={} in_flight={} (submitted={}, emitted={})",
                    self.codec.label(),
                    submit_us as f64 / 1000.0,
                    input_full_retries,
                    self.frames_submitted.saturating_sub(self.frames_emitted),
                    self.frames_submitted,
                    self.frames_emitted,
                );
            }
            Ok(completed_pkt)
        }
    }

    /// Non-blocking drain of any completed encoded frame from the background `QueryOutput` thread.
    /// Returns Key 1 -> Key 0 on a skipped bridge texture so Capture's KeyedMutex ring never stalls.
    fn release_skipped_bridge(&mut self, texture: &ID3D11Texture2D) {
        if !self.independent_device {
            return;
        }
        if let Ok(shared_tex) = self.open_for_encode_device(texture) {
            unsafe {
                if let Ok(km) = shared_tex.cast::<IDXGIKeyedMutex>() {
                    let hr = (Interface::vtable(&km).AcquireSync)(Interface::as_raw(&km), 1, 0);
                    if hr.0 == 0 {
                        let _ = km.ReleaseSync(0);
                        if let Some(ref enc_ctx) = self.encode_context {
                            enc_ctx.Flush();
                        }
                    }
                }
            }
        }
    }

    /// Re-encodes the last private local NV12 surface without touching Capture's `shared_bridge`
    /// (whose KeyedMutex has already been returned to Key 0).
    pub fn reencode_last_surface(
        &mut self,
        fallback_texture: &ID3D11Texture2D,
        force_idr: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        if !self.independent_device {
            return self.encode_dxgi_surface(fallback_texture, force_idr);
        }
        let Some(prev_local) = self.last_local_nv12.clone() else {
            return Ok(None);
        };
        let Some(enc_ctx) = self.encode_context.clone() else {
            return Ok(None);
        };
        const MAX_IN_FLIGHT: u64 = 2;
        let mut drained_older_pkt: Option<(Vec<u8>, bool)> = None;
        if self.frames_submitted.saturating_sub(self.frames_emitted) >= MAX_IN_FLIGHT {
            if let Some(pkt) = self.try_recv_encoded()? {
                drained_older_pkt = Some(pkt);
            } else if let Some(rx) = self.output_rx.as_ref() {
                if let Ok(Ok(pkt)) = rx.recv_timeout(Duration::from_millis(8)) {
                    self.frames_emitted = self.frames_emitted.saturating_add(1);
                    self.last_emitted_at = Instant::now();
                    drained_older_pkt = Some(pkt);
                } else if !force_idr {
                    return Ok(None);
                }
            }
        }
        let slot = self.local_pool_cursor % self.local_nv12_pool.len();
        self.local_pool_cursor = self.local_pool_cursor.wrapping_add(1);
        if self.local_nv12_pool[slot].is_none() {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: self.width,
                Height: self.height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut local: Option<ID3D11Texture2D> = None;
            unsafe {
                self.encode_device
                    .CreateTexture2D(&desc, None, Some(&mut local))
                    .map_err(|e| format!("CreateTexture2D(local AMF NV12) failed: {e}"))?;
            }
            self.local_nv12_pool[slot] = local;
        }
        let dst_tex = self.local_nv12_pool[slot]
            .as_ref()
            .expect("local NV12 slot initialized")
            .clone();
        unsafe {
            enc_ctx.CopyResource(&dst_tex, &prev_local);
            enc_ctx.Flush();
            let mut surface: *mut AMFSurface = std::ptr::null_mut();
            let rc = ((*(*self.context).pVtbl).CreateSurfaceFromDX11Native)(
                self.context,
                dst_tex.as_raw(),
                &mut surface,
                std::ptr::null_mut(),
            );
            if rc != AMF_OK || surface.is_null() {
                return Err(format!("AMF reencode CreateSurfaceFromDX11Native failed: {rc}"));
            }
            if force_idr {
                match self.codec {
                    VideoCodec::Hevc => {
                        set_surface_prop(surface, "HevcForcePictureType", AMFVariantStruct::from_i64(2));
                        set_surface_prop(surface, "HevcInsertHeader", AMFVariantStruct::from_bool(true));
                    }
                    VideoCodec::H264 => {
                        set_surface_prop(surface, "ForcePictureType", AMFVariantStruct::from_i64(2));
                        set_surface_prop(surface, "InsertSPS", AMFVariantStruct::from_bool(true));
                        set_surface_prop(surface, "InsertPPS", AMFVariantStruct::from_bool(true));
                    }
                }
            }
            let submit_deadline = Instant::now() + Duration::from_millis(12);
            loop {
                let rc = ((*(*self.encoder).pVtbl).SubmitInput)(self.encoder, surface as *mut AMFData);
                if rc == AMF_OK {
                    if self.frames_submitted == self.frames_emitted {
                        self.last_emitted_at = Instant::now();
                    }
                    self.frames_submitted = self.frames_submitted.saturating_add(1);
                    break;
                }
                if rc == AMF_INPUT_FULL && Instant::now() < submit_deadline {
                    std::thread::yield_now();
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                let _ = ((*(*surface).pVtbl).Release)(surface);
                return if drained_older_pkt.is_some() {
                    Ok(drained_older_pkt)
                } else {
                    self.try_recv_encoded()
                };
            }
            let _ = ((*(*surface).pVtbl).Release)(surface);
            if drained_older_pkt.is_some() {
                Ok(drained_older_pkt)
            } else {
                self.try_recv_encoded()
            }
        }
    }

    pub fn poll_pending(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.try_recv_encoded()
    }

    fn try_recv_encoded(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        let Some(rx) = self.output_rx.as_ref() else {
            return Ok(None);
        };
        // Never concatenate multiple encoded access units into one packet: gluing a stale P-frame
        // ahead of an IDR marks the whole packet `is_keyframe = true` and feeds the broken P-frame
        // into the hardware decoder first. Caller drains extra frames via `poll_pending()`.
        match rx.try_recv() {
            Ok(Ok((bytes, is_kf))) => {
                self.frames_emitted = self.frames_emitted.saturating_add(1);
                self.last_emitted_at = Instant::now();
                Ok(Some((bytes, is_kf)))
            }
            Ok(Err(err)) => Err(err),
            Err(mpsc::TryRecvError::Empty) | Err(mpsc::TryRecvError::Disconnected) => Ok(None),
        }
    }
}

/// Direct AMD AMF (`amfrt64.dll`) hardware H.265/H.264 decoder (works without MS Store HEVC extension).
pub struct AmfDecoder {
    context: *mut AMFContext,
    decoder: *mut AMFComponent,
    codec: VideoCodec,
    initialized_dims: (u32, u32),
    label: String,
}

unsafe impl Send for AmfDecoder {}

impl Drop for AmfDecoder {
    fn drop(&mut self) {
        unsafe {
            if !self.decoder.is_null() {
                let _ = ((*(*self.decoder).pVtbl).Terminate)(self.decoder);
                let _ = ((*(*self.decoder).pVtbl).Release)(self.decoder);
            }
            if !self.context.is_null() {
                let _ = ((*(*self.context).pVtbl).Terminate)(self.context);
                let _ = ((*(*self.context).pVtbl).Release)(self.context);
            }
        }
    }
}

impl AmfDecoder {
    pub fn hevc_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| Self::new(VideoCodec::Hevc).is_ok())
    }

    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        let rt = get_amf_runtime()?;
        unsafe {
            let mut context: *mut AMFContext = std::ptr::null_mut();
            let rc = ((*(*rt.factory).pVtbl).CreateContext)(rt.factory, &mut context);
            if rc != AMF_OK || context.is_null() {
                return Err(format!("AMF decoder CreateContext failed: {rc}"));
            }
            let rc = ((*(*context).pVtbl).InitDX11)(context, std::ptr::null_mut(), AMF_DX11_0);
            if rc != AMF_OK {
                let _ = ((*(*context).pVtbl).Release)(context);
                return Err(format!("AMF decoder InitDX11 failed: {rc}"));
            }

            let comp_id = match codec {
                VideoCodec::Hevc => wide_z("AMFVideoDecoderHW_H265_HEVC"),
                VideoCodec::H264 => wide_z("AMFVideoDecoderUVD_H264_AVC"),
            };
            let mut decoder: *mut AMFComponent = std::ptr::null_mut();
            let rc = ((*(*rt.factory).pVtbl).CreateComponent)(
                rt.factory,
                context,
                comp_id.as_ptr(),
                &mut decoder,
            );
            if rc != AMF_OK || decoder.is_null() {
                let _ = ((*(*context).pVtbl).Terminate)(context);
                let _ = ((*(*context).pVtbl).Release)(context);
                return Err(format!("AMF CreateComponent({} decoder) failed: {rc}", codec.label()));
            }

            // Low-latency decode order without DPB reordering delay.
            set_prop(decoder, "LowLatencyDecode", AMFVariantStruct::from_bool(true));
            set_prop(decoder, "ReorderMode", AMFVariantStruct::from_i64(1));
            set_prop(decoder, "TimestampMode", AMFVariantStruct::from_i64(1));
            set_prop(decoder, "SurfaceCopy", AMFVariantStruct::from_bool(false));

            Ok(Self {
                context,
                decoder,
                codec,
                initialized_dims: (0, 0),
                label: format!("AMD AMF Direct ({} HW)", codec.label()),
            })
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    fn ensure_init(&mut self, width: u32, height: u32) -> Result<(), String> {
        if self.initialized_dims == (width, height) {
            return Ok(());
        }
        unsafe {
            let rc = if self.initialized_dims == (0, 0) {
                ((*(*self.decoder).pVtbl).Init)(
                    self.decoder,
                    AMF_SURFACE_NV12,
                    width as i32,
                    height as i32,
                )
            } else {
                ((*(*self.decoder).pVtbl).ReInit)(self.decoder, width as i32, height as i32)
            };
            if rc != AMF_OK {
                return Err(format!(
                    "AMF {} decoder Init/ReInit({width}x{height}) failed: {rc}",
                    self.codec.label()
                ));
            }
        }
        self.initialized_dims = (width, height);
        Ok(())
    }

    pub fn decode_into(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        if annexb.is_empty() {
            return Ok(None);
        }
        self.ensure_init(width.max(2), height.max(2))?;

        unsafe {
            let mut buf: *mut AMFBuffer = std::ptr::null_mut();
            let rc = ((*(*self.context).pVtbl).AllocBuffer)(
                self.context,
                AMF_MEMORY_HOST,
                annexb.len(),
                &mut buf,
            );
            if rc != AMF_OK || buf.is_null() {
                return Err(format!("AMF AllocBuffer failed: {rc}"));
            }
            let dst = ((*(*buf).pVtbl).GetNative)(buf) as *mut u8;
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(annexb.as_ptr(), dst, annexb.len());
            }
            let mut recycle_slot = recycle;
            let mut latest: Option<DecodedYuvPlanes> = None;

            let drain_one_surface = |surf: *mut AMFSurface,
                                     req_w: u32,
                                     req_h: u32,
                                     reuse: Option<DecodedYuvPlanes>|
             -> Result<Option<DecodedYuvPlanes>, String> {
                let conv_rc = ((*(*surf).pVtbl).Convert)(surf, AMF_MEMORY_HOST);
                if conv_rc != AMF_OK {
                    let _ = ((*(*surf).pVtbl).Release)(surf);
                    return Err(format!("AMF surface Convert(HOST) failed: {conv_rc}"));
                }
                let y_plane_obj = ((*(*surf).pVtbl).GetPlaneAt)(surf, 0);
                let uv_plane_obj = ((*(*surf).pVtbl).GetPlaneAt)(surf, 1);
                if y_plane_obj.is_null() || uv_plane_obj.is_null() {
                    let _ = ((*(*surf).pVtbl).Release)(surf);
                    return Ok(None);
                }
                let surf_w = ((*(*y_plane_obj).pVtbl).GetWidth)(y_plane_obj).max(2) as usize;
                let surf_h = ((*(*y_plane_obj).pVtbl).GetHeight)(y_plane_obj).max(2) as usize;
                // Crop away any hardware CTU/macroblock alignment padding (e.g. 2176 -> 2160 on 4K
                // HEVC or 1088 -> 1080) so bottom chroma padding never appears as green/blue bars.
                let w =
                    (if req_w >= 2 { (req_w as usize).min(surf_w) } else { surf_w } & !1)
                        .max(2);
                let h =
                    (if req_h >= 2 { (req_h as usize).min(surf_h) } else { surf_h } & !1)
                        .max(2);
                let y_pitch =
                    ((*(*y_plane_obj).pVtbl).GetHPitch)(y_plane_obj).max(w as i32) as usize;
                let uv_pitch =
                    ((*(*uv_plane_obj).pVtbl).GetHPitch)(uv_plane_obj).max(w as i32) as usize;
                let y_off_x = ((*(*y_plane_obj).pVtbl).GetOffsetX)(y_plane_obj).max(0) as usize;
                let y_off_y = ((*(*y_plane_obj).pVtbl).GetOffsetY)(y_plane_obj).max(0) as usize;
                let uv_off_x =
                    ((*(*uv_plane_obj).pVtbl).GetOffsetX)(uv_plane_obj).max(0) as usize;
                let uv_off_y =
                    ((*(*uv_plane_obj).pVtbl).GetOffsetY)(uv_plane_obj).max(0) as usize;
                let y_ptr = ((*(*y_plane_obj).pVtbl).GetNative)(y_plane_obj) as *const u8;
                let uv_ptr = ((*(*uv_plane_obj).pVtbl).GetNative)(uv_plane_obj) as *const u8;

                if y_ptr.is_null() || uv_ptr.is_null() {
                    let _ = ((*(*surf).pVtbl).Release)(surf);
                    return Ok(None);
                }

                let mut out = reuse.unwrap_or_else(|| DecodedYuvPlanes {
                    width: w as u32,
                    height: h as u32,
                    chroma: ChromaMode::Nv12,
                    bt709,
                    y_plane: Vec::new(),
                    u_plane: Vec::new(),
                    v_plane: Vec::new(),
                });
                out.width = w as u32;
                out.height = h as u32;
                out.chroma = ChromaMode::Nv12;
                out.bt709 = bt709;
                out.v_plane.clear();

                let uv_h = h / 2;
                let y_start = y_off_y * y_pitch + y_off_x;
                let uv_start = uv_off_y * uv_pitch + uv_off_x;
                let y_bytes = (h - 1) * y_pitch + w;
                let uv_bytes = (uv_h.saturating_sub(1)) * uv_pitch + w;
                let y_slice = std::slice::from_raw_parts(y_ptr.add(y_start), y_bytes);
                let uv_slice = std::slice::from_raw_parts(uv_ptr.add(uv_start), uv_bytes);
                copy_strided_plane_into(y_slice, y_pitch, w, h, &mut out.y_plane);
                copy_strided_plane_into(uv_slice, uv_pitch, w, uv_h, &mut out.u_plane);
                let _ = ((*(*surf).pVtbl).Release)(surf);
                Ok(Some(out))
            };

            // Never silently drop an input packet on `AMF_INPUT_FULL`: drain queued surfaces first
            // and retry `SubmitInput` so the decoder's DPB reference chain stays 100% intact.
            let submit_deadline = Instant::now() + Duration::from_millis(25);
            loop {
                let rc = ((*(*self.decoder).pVtbl).SubmitInput)(self.decoder, buf as *mut AMFData);
                if rc == AMF_OK {
                    break;
                }
                if rc == AMF_INPUT_FULL && Instant::now() < submit_deadline {
                    let mut out_data: *mut AMFData = std::ptr::null_mut();
                    let qrc = ((*(*self.decoder).pVtbl).QueryOutput)(self.decoder, &mut out_data);
                    if qrc == AMF_OK && !out_data.is_null() {
                        let reuse = latest.take().or_else(|| recycle_slot.take());
                        if let Some(planes) =
                            drain_one_surface(out_data as *mut AMFSurface, width, height, reuse)?
                        {
                            latest = Some(planes);
                        }
                        continue;
                    }
                    if qrc == crate::amf_ffi::AMF_RESOLUTION_CHANGED {
                        let _ = ((*(*self.decoder).pVtbl).ReInit)(
                            self.decoder,
                            width.max(2) as i32,
                            height.max(2) as i32,
                        );
                        self.initialized_dims = (width.max(2), height.max(2));
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                let _ = ((*(*buf).pVtbl).Release)(buf);
                return Err(format!("AMF decoder SubmitInput failed: {rc}"));
            }
            let _ = ((*(*buf).pVtbl).Release)(buf);

            let deadline = Instant::now() + Duration::from_millis(25);
            loop {
                let mut out_data: *mut AMFData = std::ptr::null_mut();
                let rc = ((*(*self.decoder).pVtbl).QueryOutput)(self.decoder, &mut out_data);
                if rc == AMF_OK && !out_data.is_null() {
                    let reuse = latest.take().or_else(|| recycle_slot.take());
                    if let Some(planes) =
                        drain_one_surface(out_data as *mut AMFSurface, width, height, reuse)?
                    {
                        latest = Some(planes);
                    }
                    // Continue non-blocking drain in case an earlier surface was still queued.
                    continue;
                }
                if rc == crate::amf_ffi::AMF_RESOLUTION_CHANGED {
                    let _ = ((*(*self.decoder).pVtbl).ReInit)(
                        self.decoder,
                        width.max(2) as i32,
                        height.max(2) as i32,
                    );
                    self.initialized_dims = (width.max(2), height.max(2));
                    continue;
                }
                if rc == AMF_REPEAT && latest.is_none() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                return Ok(latest);
            }
        }
    }
}

fn is_annexb_keyframe(data: &[u8], codec: VideoCodec) -> bool {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        let code_len = if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            3
        } else if i + 4 < data.len()
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            4
        } else {
            i += 1;
            continue;
        };
        if let Some(&hdr) = data.get(i + code_len) {
            let is_idr = match codec {
                VideoCodec::H264 => (hdr & 0x1F) == 5,
                VideoCodec::Hevc => matches!((hdr >> 1) & 0x3F, 19 | 20 | 21),
            };
            if is_idr {
                return true;
            }
        }
        i += code_len + 1;
    }
    false
}
