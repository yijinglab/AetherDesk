//! Direct AMD AMF (`amfrt64.dll`) zero-copy D3D11 hardware H.265/H.264 encoder and hardware
//! H.265/H.264 decoder (works on AMD dGPUs like RX 480 / RX 5000-7000 and Ryzen APU iGPUs
//! without Microsoft Store HEVC Video Extensions).

use crate::amf_ffi::{
    wide_z, AMFBuffer, AMFComponent, AMFContext, AMFData, AMFSurface, AMFVariantStruct,
    AmfRuntime, AMF_DX11_0, AMF_EOF, AMF_INPUT_FULL, AMF_MEMORY_HOST, AMF_OK, AMF_REPEAT,
    AMF_SURFACE_NV12,
};
use crate::rate_plan::single_frame_vbv_bits;
use crate::{copy_strided_plane_into, ChromaMode, DecodedYuvPlanes, VideoCodec};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::core::Interface;
use windows::Win32::Foundation::BOOL;
use windows::Win32::Graphics::Direct3D11::{
    ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Resource, ID3D11Texture2D,
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::{
    Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC},
    IDXGIDevice,
};

const AMD_VENDOR_ID: u32 = 0x1002;

static AMF_RUNTIME: OnceLock<Result<AmfRuntime, String>> = OnceLock::new();

fn get_amf_runtime() -> Result<&'static AmfRuntime, String> {
    AMF_RUNTIME
        .get_or_init(AmfRuntime::load)
        .as_ref()
        .map_err(Clone::clone)
}

unsafe fn try_set_prop(comp: *mut AMFComponent, name: &str, val: AMFVariantStruct) -> bool {
    let w = wide_z(name);
    ((*(*comp).pVtbl).SetProperty)(comp, w.as_ptr(), val) == AMF_OK
}

unsafe fn set_prop(comp: *mut AMFComponent, name: &str, val: AMFVariantStruct) {
    let w = wide_z(name);
    let rc = ((*(*comp).pVtbl).SetProperty)(comp, w.as_ptr(), val);
    if rc != AMF_OK {
        tracing::debug!("AMF SetProperty({name}) skipped/rejected with code {rc}");
    }
}

unsafe fn set_surface_prop(surf: *mut AMFSurface, name: &str, val: AMFVariantStruct) {
    let w = wide_z(name);
    let _ = ((*(*surf).pVtbl).SetProperty)(surf, w.as_ptr(), val);
}

/// Polaris VCE 3.4 H.264 safety ceiling (35 Mbps) preventing fixed-point RC divider overflow
/// and macroblock mosaic artifacts above ~35-45 Mbps on RX 400/500 GPUs (FFmpeg Ticket #7591).
const POLARIS_H264_MAX_KBPS: u32 = 35_000;

fn is_amd_polaris_device(device_id: u32) -> bool {
    matches!(device_id, 0x67C0..=0x67FF | 0x6980..=0x699F | 0x6FDF)
}

struct AmfD3d11Lock<'a>(Option<&'a ID3D11Multithread>);

impl<'a> AmfD3d11Lock<'a> {
    fn acquire(mt: Option<&'a ID3D11Multithread>) -> Self {
        if let Some(m) = mt {
            unsafe {
                m.Enter();
            }
        }
        Self(mt)
    }
}

impl Drop for AmfD3d11Lock<'_> {
    fn drop(&mut self) {
        if let Some(m) = self.0 {
            unsafe {
                m.Leave();
            }
        }
    }
}

fn check_amd_device(device: &ID3D11Device) -> Result<u32, String> {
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
        Ok(desc.DeviceId)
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

/// Single-device zero-copy D3D11 -> AMD AMF hardware encoder (`AMFVideoEncoderHW_HEVC` /
/// `AMFVideoEncoderVCE_AVC`).
///
/// Runs directly on the capture `ID3D11Device` with `QueryTimeout = 0` and on-thread `in_flight`-gated
/// `QueryOutput` polling:
/// 1. Eliminates cross-device `OpenSharedResource` / `KeyedMutex` / CPU fence spin-waits (`csc` < 0.5 ms,
///    zero scanout tearing by WDDM hardware FIFO ordering),
/// 2. Eliminates 1000 Hz background thread `ID3D11Multithread` lock contention and 16 extra 4K NV12 textures,
/// 3. Configures HEVC High Tier Level 5.2 and H.264 High Profile Level 5.2 (up to 100 Mbps) with
///    1.0 s VBV protection against Polaris VCE 3.4 high-bitrate RC overflow (FFmpeg #7591).
pub struct AmfEncoder {
    context: *mut AMFContext,
    encoder: *mut AMFComponent,
    device: ID3D11Device,
    imm_context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    reencode_nv12: Option<ID3D11Texture2D>,
    width: u32,
    height: u32,
    codec: VideoCodec,
    is_polaris: bool,
    label: String,
    frames_submitted: u64,
    frames_emitted: u64,
    last_emitted_at: Instant,
    pending_force_idr: bool,
    idr_boost: u32,
    qp_cap_released: bool,
    sharpness_boost: bool,
    applied_bitrate_bps: u64,
    applied_rc_fps: u32,
    last_rate_update: Instant,
}

unsafe impl Send for AmfEncoder {}

impl Drop for AmfEncoder {
    fn drop(&mut self) {
        unsafe {
            if !self.encoder.is_null() {
                let _ = ((*(*self.encoder).pVtbl).Flush)(self.encoder);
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
        imm_context: &ID3D11DeviceContext,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        let device_id = check_amd_device(device)?;
        let is_polaris = is_amd_polaris_device(device_id);
        let rt = get_amf_runtime()?;

        unsafe {
            let multithread = device.cast::<ID3D11Multithread>().ok();
            if let Some(ref mt) = multithread {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }
            if is_polaris && codec == VideoCodec::H264 {
                tracing::info!(
                    "Polaris VCE 3.4 H.264 safety clamp active (device=0x{device_id:04x}, max={POLARIS_H264_MAX_KBPS} kbps)"
                );
            }
            let mut context: *mut AMFContext = std::ptr::null_mut();
            let rc = ((*(*rt.factory).pVtbl).CreateContext)(rt.factory, &mut context);
            if rc != AMF_OK || context.is_null() {
                return Err(format!("AMF CreateContext failed: {rc}"));
            }

            let rc = ((*(*context).pVtbl).InitDX11)(context, device.as_raw(), AMF_DX11_0);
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

            let label = match codec {
                VideoCodec::Hevc => {
                    "AMD AMF Direct (VRAM zero-copy, HEVC High L5.2 ULL)".to_string()
                }
                VideoCodec::H264 => {
                    "AMD AMF Direct (VRAM zero-copy, H.264 High L5.2 ULL)".to_string()
                }
            };

            let mut enc = Self {
                context,
                encoder,
                device: device.clone(),
                imm_context: imm_context.clone(),
                multithread,
                reencode_nv12: None,
                width,
                height,
                codec,
                is_polaris,
                label,
                frames_submitted: 0,
                frames_emitted: 0,
                last_emitted_at: Instant::now(),
                pending_force_idr: true,
                idr_boost: 3,
                qp_cap_released: false,
                sharpness_boost: false,
                applied_bitrate_bps: 0,
                applied_rc_fps: 0,
                last_rate_update: Instant::now(),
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

            Ok(enc)
        }
    }

    fn effective_rc_fps(&self, requested_fps: u32) -> u32 {
        if self.width >= 3840 {
            requested_fps.clamp(15, 60)
        } else {
            requested_fps.clamp(15, 120)
        }
    }

    fn compute_vbv_bits(&self, bitrate_bps: u64, enc_fps: u32) -> u64 {
        let min_vbv = u64::from(single_frame_vbv_bits(
            bitrate_bps.min(u64::from(u32::MAX)) as u32,
            enc_fps,
            self.width,
            self.height,
        ));
        match self.codec {
            VideoCodec::Hevc => (bitrate_bps / 2).clamp(min_vbv.max(4_000_000), 80_000_000),
            // Polaris VCE 3.4 H.264 high-bitrate protection (FFmpeg #7591): above 30 Mbps, VCE 3.4's
            // fixed-point RC divider requires a >= 1.0s VBV buffer size to prevent bitrate inversion
            // and severe macroblock mosaic.
            VideoCodec::H264 => {
                if bitrate_bps > 30_000_000 {
                    bitrate_bps.clamp(min_vbv.max(16_000_000), 100_000_000)
                } else {
                    (bitrate_bps * 3 / 4).clamp(min_vbv.max(6_000_000), 60_000_000)
                }
            }
        }
    }

    fn clamp_codec_kbps(&self, bitrate_kbps: u32) -> (u32, u64) {
        if self.codec == VideoCodec::H264 && self.is_polaris {
            (
                bitrate_kbps.clamp(1_500, POLARIS_H264_MAX_KBPS),
                u64::from(POLARIS_H264_MAX_KBPS) * 1_000,
            )
        } else if self.codec == VideoCodec::Hevc {
            (bitrate_kbps.clamp(1_500, 100_000), 120_000_000)
        } else {
            // VideoEncoderVCE_AVC validates PeakBitrate <= 100_000_000 (returns AMF_OUT_OF_RANGE=5
            // above 100M, which would leave PeakBitrate stuck at its 20M default < TargetBitrate!).
            (bitrate_kbps.clamp(1_500, 100_000), 100_000_000)
        }
    }

    unsafe fn configure_properties(&mut self, bitrate_kbps: u32, fps: u32) {
        let (capped_kbps, max_peak_bps) = self.clamp_codec_kbps(bitrate_kbps);
        let bitrate_bps = u64::from(capped_kbps) * 1_000;
        let peak_bps = ((bitrate_bps * 13) / 10)
            .min(max_peak_bps)
            .max(bitrate_bps);
        let enc_fps = self.effective_rc_fps(fps);
        // `HevcVBVBufferSize` / `VBVBufferSize` are static pre-Init properties in AMD AMF
        // (`VideoEncoderHEVC.h`): size them once at Init with >=30 Mbps headroom so dynamic ABR
        // ramps never need mid-stream VBV mutation (which stalls the VCE worker thread).
        let static_vbv_ref_bps = bitrate_bps.max(16_000_000).min(max_peak_bps);
        let vbv_bits = self.compute_vbv_bits(static_vbv_ref_bps, enc_fps);
        let init_max_qp_i: i64 = 30;
        let init_max_qp_p: i64 = 32;
        self.applied_bitrate_bps = bitrate_bps;
        self.applied_rc_fps = enc_fps;
        self.last_rate_update = Instant::now();

        match self.codec {
            VideoCodec::Hevc => {
                // Usage 2 = LOW_LATENCY MUST be preferred on AMD Polaris / VCE 3.4: `HevcUsage = 1`
                // (`ULTRA_LOW_LATENCY`) locks `HevcProfileLevel` (at L4.1, breaking 4K 3840x2160!),
                // `HevcHeaderInsertionMode = 2` (omitting inline VPS/SPS/PPS!), and VBV/PeakBitrate
                // with `AMF_ACCESS_DENIED=3`. Zero-reorder decode is already enforced directly in
                // `VplDecoder` (`DecodeFrameAsync(NULL)`) and `AmfDecoder` (`ReorderMode = 2`).
                if !try_set_prop(self.encoder, "HevcUsage", AMFVariantStruct::from_i64(2)) {
                    set_prop(self.encoder, "HevcUsage", AMFVariantStruct::from_i64(1));
                }
                let _ = try_set_prop(
                    self.encoder,
                    "HevcQualityPreset",
                    AMFVariantStruct::from_i64(10),
                );
                set_prop(self.encoder, "LowLatencyInternal", AMFVariantStruct::from_bool(true));
                // High Tier (1) + Level 5.2 (156) / 5.1 (153) unlocks >40 Mbps 4K HEVC cleanly.
                let _ = try_set_prop(self.encoder, "HevcTier", AMFVariantStruct::from_i64(1));
                if !try_set_prop(self.encoder, "HevcProfileLevel", AMFVariantStruct::from_i64(156))
                {
                    let _ = try_set_prop(
                        self.encoder,
                        "HevcProfileLevel",
                        AMFVariantStruct::from_i64(153),
                    );
                }
                // 1ms native Win32 completion-event wait inside `QueryOutput` (only called when
                // `in_flight > 0`), eliminating busy `QueryTimeout=0` + `thread::sleep(1ms)` lock
                // contention against AMF's GPU harvest thread.
                set_prop(self.encoder, "HevcQueryTimeout", AMFVariantStruct::from_i64(1));
                // Prefer LATENCY_CONSTRAINED_VBR (1), fallback PEAK_CONSTRAINED_VBR (2).
                if !try_set_prop(
                    self.encoder,
                    "HevcRateControlMethod",
                    AMFVariantStruct::from_i64(1),
                ) {
                    let _ = try_set_prop(
                        self.encoder,
                        "HevcRateControlMethod",
                        AMFVariantStruct::from_i64(2),
                    );
                }
                let _ = try_set_prop(
                    self.encoder,
                    "HevcRateControlPreAnalysisEnable",
                    AMFVariantStruct::from_bool(false),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "HevcRateControlSkipFrameEnable",
                    AMFVariantStruct::from_bool(false),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "HevcFillerDataEnable",
                    AMFVariantStruct::from_bool(false),
                );
                set_prop(
                    self.encoder,
                    "HevcFrameSize",
                    AMFVariantStruct::from_size(self.width as i32, self.height as i32),
                );
                set_prop(self.encoder, "HevcFrameRate", AMFVariantStruct::from_rate(enc_fps, 1));
                set_prop(
                    self.encoder,
                    "HevcTargetBitrate",
                    AMFVariantStruct::from_i64(bitrate_bps as i64),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "HevcPeakBitrate",
                    AMFVariantStruct::from_i64(peak_bps as i64),
                );
                set_prop(
                    self.encoder,
                    "HevcVBVBufferSize",
                    AMFVariantStruct::from_i64(vbv_bits as i64),
                );
                set_prop(self.encoder, "HevcGOPSize", AMFVariantStruct::from_i64(600));
                set_prop(self.encoder, "HevcMaxNumRefFrames", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcHeaderInsertionMode", AMFVariantStruct::from_i64(2));
                let _ = try_set_prop(
                    self.encoder,
                    "HevcEnableVBAQ",
                    AMFVariantStruct::from_bool(false),
                );
                // Note: `HevcDeBlockingFilter` is `AMF_VIDEO_ENCODER_HEVC_DE_BLOCKING_FILTER_DISABLE`
                // (`false` = ENABLE loop deblocking filter).
                set_prop(
                    self.encoder,
                    "HevcDeBlockingFilter",
                    AMFVariantStruct::from_bool(false),
                );
                set_prop(self.encoder, "HevcNominalRange", AMFVariantStruct::from_i64(0));
                set_prop(self.encoder, "HevcOutColorProfile", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcMinQP_I", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "HevcMinQP_P", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "HevcMaxQP_I", AMFVariantStruct::from_i64(init_max_qp_i));
                set_prop(self.encoder, "HevcMaxQP_P", AMFVariantStruct::from_i64(init_max_qp_p));
                // Keep hardware Half-Pixel motion estimation active across all resolutions (and
                // Quarter-Pixel active up to 2K) so VCE's dedicated ME units are fully utilized.
                if self.width >= 3200 && self.is_polaris {
                    let _ = try_set_prop(
                        self.encoder,
                        "HevcQuarterPixel",
                        AMFVariantStruct::from_bool(false),
                    );
                }
            }
            VideoCodec::H264 => {
                // Usage 2 = LOW_LATENCY unlocks Profile=High(100), ProfileLevel=52, PeakBitrate,
                // VBVBufferSize, and RateControlMethod (Usage 1 = ULTRA_LOW_LATENCY locked them
                // with AMF_ACCESS_DENIED=3 and forced Baseline/Main L4.1).
                if !try_set_prop(self.encoder, "Usage", AMFVariantStruct::from_i64(2)) {
                    set_prop(self.encoder, "Usage", AMFVariantStruct::from_i64(0));
                }
                set_prop(self.encoder, "Profile", AMFVariantStruct::from_i64(100)); // High
                if !try_set_prop(self.encoder, "ProfileLevel", AMFVariantStruct::from_i64(52)) {
                    set_prop(self.encoder, "ProfileLevel", AMFVariantStruct::from_i64(51));
                }
                let _ = try_set_prop(self.encoder, "CABACEnable", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "QualityPreset", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "LowLatencyInternal", AMFVariantStruct::from_bool(true));
                let _ = try_set_prop(
                    self.encoder,
                    "BPicturesPattern",
                    AMFVariantStruct::from_i64(0),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "RateControlPreanalysisEnable",
                    AMFVariantStruct::from_bool(false),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "RateControlSkipFrameEnable",
                    AMFVariantStruct::from_bool(false),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "FillerDataEnable",
                    AMFVariantStruct::from_bool(false),
                );
                set_prop(self.encoder, "QueryTimeout", AMFVariantStruct::from_i64(1));
                // PEAK_CONSTRAINED_VBR (2) paired with 1.0s VBV avoids Polaris VCE 3.4 >35M
                // LCVBR bitrate inversion (FFmpeg #7591); fallback LATENCY_CONSTRAINED_VBR (3).
                if !try_set_prop(
                    self.encoder,
                    "RateControlMethod",
                    AMFVariantStruct::from_i64(2),
                ) {
                    let _ = try_set_prop(
                        self.encoder,
                        "RateControlMethod",
                        AMFVariantStruct::from_i64(3),
                    );
                }
                set_prop(
                    self.encoder,
                    "FrameSize",
                    AMFVariantStruct::from_size(self.width as i32, self.height as i32),
                );
                set_prop(self.encoder, "FrameRate", AMFVariantStruct::from_rate(enc_fps, 1));
                set_prop(
                    self.encoder,
                    "TargetBitrate",
                    AMFVariantStruct::from_i64(bitrate_bps as i64),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "PeakBitrate",
                    AMFVariantStruct::from_i64(peak_bps as i64),
                );
                set_prop(
                    self.encoder,
                    "VBVBufferSize",
                    AMFVariantStruct::from_i64(vbv_bits as i64),
                );
                set_prop(self.encoder, "IDRPeriod", AMFVariantStruct::from_i64(300));
                set_prop(self.encoder, "MaxNumRefFrames", AMFVariantStruct::from_i64(1));
                let _ =
                    try_set_prop(self.encoder, "EnableVBAQ", AMFVariantStruct::from_bool(false));
                set_prop(self.encoder, "DeBlockingFilter", AMFVariantStruct::from_bool(true));
                set_prop(self.encoder, "MinQP", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "MaxQP", AMFVariantStruct::from_i64(init_max_qp_p));
                if self.width >= 3200 && self.is_polaris {
                    let _ = try_set_prop(
                        self.encoder,
                        "QuarterPixel",
                        AMFVariantStruct::from_bool(false),
                    );
                }
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    pub fn is_polaris(&self) -> bool {
        self.is_polaris
    }

    pub fn request_idr(&mut self) {
        self.pending_force_idr = true;
    }

    pub fn set_idr_boost(&mut self, factor: u32) {
        let clamped = factor.clamp(1, 8);
        if self.idr_boost == clamped {
            return;
        }
        self.idr_boost = clamped;
        self.apply_qp_caps();
    }

    pub fn has_pending(&self) -> bool {
        self.in_flight() > 0
    }

    fn apply_qp_caps(&mut self) {
        let (max_qp_i, max_qp_p) = if self.sharpness_boost && !self.qp_cap_released {
            (24i64, 25i64)
        } else if self.qp_cap_released {
            // Relax QP up to 38/40 under severe bandwidth caps so 4K native-res keyframes shrink
            // to ~60-90 KB instead of blowing up to 350+ KB and triggering Relay head-drops.
            (38i64, 40i64)
        } else if self.idr_boost <= 1 {
            // Tier-5 Public Relay (`idr_boost == 1`): keep 4K IDR bursts compact (~90-140 KB)
            // while keeping P-frames crisp at MaxQP 32.
            (34i64, 32i64)
        } else {
            (30i64, 32i64)
        };
        let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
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
        self.apply_qp_caps();
    }

    pub fn set_sharpness_boost(&mut self, active: bool) {
        if self.sharpness_boost == active {
            return;
        }
        // Avoid mid-flight AMF property lock contention if an async surface is still encoding.
        if active && self.in_flight() > 0 {
            return;
        }
        self.sharpness_boost = active;
        self.apply_qp_caps();
    }

    pub fn reconfigure_bitrate(&mut self, bitrate_kbps: u32, fps: u32) -> Result<(), String> {
        let (capped_kbps, max_peak_bps) = self.clamp_codec_kbps(bitrate_kbps);
        let bitrate_bps = u64::from(capped_kbps) * 1_000;
        let enc_fps = self.effective_rc_fps(fps);
        let fps_changed = self.applied_rc_fps != 0 && self.applied_rc_fps != enc_fps;
        let delta = self.applied_bitrate_bps.abs_diff(bitrate_bps);
        // React promptly to congestion reductions (>=15% drop after >=350ms), and allow smooth
        // 750ms HEVC 4K climbs up to 80-100 Mbps while keeping H.264 VCE 3.4 steady at 1.2s.
        let is_reduction = bitrate_bps < self.applied_bitrate_bps;
        let min_interval = if is_reduction {
            Duration::from_millis(350)
        } else if self.codec == VideoCodec::Hevc {
            Duration::from_millis(750)
        } else {
            Duration::from_millis(1200)
        };
        if !fps_changed
            && self.applied_bitrate_bps > 0
            && (delta * 100 < self.applied_bitrate_bps * 15
                || self.last_rate_update.elapsed() < min_interval)
        {
            return Ok(());
        }
        self.applied_bitrate_bps = bitrate_bps;
        self.applied_rc_fps = enc_fps;
        self.last_rate_update = Instant::now();
        let peak_bps = ((bitrate_bps * 13) / 10)
            .min(max_peak_bps)
            .max(bitrate_bps);
        // Only mutate true dynamic AMF properties (`TargetBitrate`, `PeakBitrate`, `FrameRate`);
        // never mutate static `HevcVBVBufferSize` / `VBVBufferSize` after `Init()`.
        let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
        unsafe {
            match self.codec {
                VideoCodec::Hevc => {
                    if fps_changed {
                        set_prop(
                            self.encoder,
                            "HevcFrameRate",
                            AMFVariantStruct::from_rate(enc_fps, 1),
                        );
                    }
                    set_prop(
                        self.encoder,
                        "HevcTargetBitrate",
                        AMFVariantStruct::from_i64(bitrate_bps as i64),
                    );
                    let _ = try_set_prop(
                        self.encoder,
                        "HevcPeakBitrate",
                        AMFVariantStruct::from_i64(peak_bps as i64),
                    );
                }
                VideoCodec::H264 => {
                    if fps_changed {
                        set_prop(
                            self.encoder,
                            "FrameRate",
                            AMFVariantStruct::from_rate(enc_fps, 1),
                        );
                    }
                    set_prop(
                        self.encoder,
                        "TargetBitrate",
                        AMFVariantStruct::from_i64(bitrate_bps as i64),
                    );
                    let _ = try_set_prop(
                        self.encoder,
                        "PeakBitrate",
                        AMFVariantStruct::from_i64(peak_bps as i64),
                    );
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn in_flight(&self) -> u64 {
        self.frames_submitted.saturating_sub(self.frames_emitted)
    }

    /// Single-packet poll; does zero FFI calls when `in_flight == 0`.
    fn query_one_output(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        if self.in_flight() == 0 {
            return Ok(None);
        }
        unsafe {
            let mut out_data: *mut AMFData = std::ptr::null_mut();
            let rc = ((*(*self.encoder).pVtbl).QueryOutput)(self.encoder, &mut out_data);
            if rc == AMF_OK && !out_data.is_null() {
                self.frames_emitted = self.frames_emitted.saturating_add(1);
                self.last_emitted_at = Instant::now();
                return Ok(extract_amf_packet(out_data, self.codec));
            }
            if rc == AMF_REPEAT || rc == AMF_OK || rc == AMF_EOF {
                return Ok(None);
            }
            Err(format!("AMF QueryOutput failed: {rc}"))
        }
    }

    /// Hybrid event + wall-clock deadline harvest: uses native `QueryTimeout = 1` event wakeups on
    /// modern drivers, and smoothly falls back to micro-yield + 1 ms user-space sleeps on older
    /// Polaris drivers where `HevcQueryTimeout` is ignored (`QueryOutput` returns in ~1 us).
    fn poll_until_output(&mut self, budget: Duration) -> Result<Option<(Vec<u8>, bool)>, String> {
        if self.in_flight() == 0 {
            return Ok(None);
        }
        let start = Instant::now();
        let deadline = start + budget;
        loop {
            let call_t0 = Instant::now();
            if let Some(pkt) = self.query_one_output()? {
                return Ok(Some(pkt));
            }
            if self.in_flight() == 0 {
                return Ok(None);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            if now.saturating_duration_since(call_t0) < Duration::from_micros(250) {
                if now.saturating_duration_since(start) < Duration::from_micros(400) {
                    std::hint::spin_loop();
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(Duration::from_millis(1).min(deadline - now));
                }
            }
        }
    }

    pub fn encode_dxgi_surface(
        &mut self,
        texture: &ID3D11Texture2D,
        force_idr: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.pending_force_idr |= force_idr;
        const MAX_IN_FLIGHT: u64 = 2;

        let mut drained_older_pkt = self.query_one_output()?;

        if self.in_flight() >= MAX_IN_FLIGHT && drained_older_pkt.is_none() {
            drained_older_pkt = self.poll_until_output(Duration::from_millis(14))?;
            if self.in_flight() >= MAX_IN_FLIGHT && drained_older_pkt.is_none() {
                if self.last_emitted_at.elapsed() >= Duration::from_millis(150) {
                    tracing::warn!(
                        "AMF {} in_flight watchdog reset after {}ms (submitted={}, emitted={}); latching IDR",
                        self.codec.label(),
                        self.last_emitted_at.elapsed().as_millis(),
                        self.frames_submitted,
                        self.frames_emitted,
                    );
                    self.frames_emitted = self.frames_submitted;
                    self.last_emitted_at = Instant::now();
                    self.pending_force_idr = true;
                } else {
                    // Leave `self.pending_force_idr` intact so a forced IDR is never lost!
                    return Ok(None);
                }
            }
        }

        unsafe {
            // Match FFmpeg `amf_submit_frame_locked` (`libavcodec/amfenc.c`): hold
            // `ID3D11Multithread` across `CreateSurfaceFromDX11Native` and `SubmitInput`
            // (without a redundant second `Flush()`, as `d3d11_csc` / `reencode_last_surface`
            // already flushed), and release BEFORE `QueryOutput`!
            let mut surface: *mut AMFSurface = std::ptr::null_mut();
            let tag_idr = self.pending_force_idr;
            {
                let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                let rc = ((*(*self.context).pVtbl).CreateSurfaceFromDX11Native)(
                    self.context,
                    texture.as_raw(),
                    &mut surface,
                    std::ptr::null_mut(),
                );
                if rc != AMF_OK || surface.is_null() {
                    return Err(format!("AMF CreateSurfaceFromDX11Native failed: {rc}"));
                }

                if tag_idr {
                    match self.codec {
                        VideoCodec::Hevc => {
                            set_surface_prop(
                                surface,
                                "HevcForcePictureType",
                                AMFVariantStruct::from_i64(2),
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
                                AMFVariantStruct::from_i64(2),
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
            }

            let t0 = Instant::now();
            let submit_deadline = t0 + Duration::from_millis(12);
            let mut input_full_retries = 0u32;
            loop {
                let rc = {
                    let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                    ((*(*self.encoder).pVtbl).SubmitInput)(self.encoder, surface as *mut AMFData)
                };
                if rc == AMF_OK {
                    if self.in_flight() == 0 {
                        self.last_emitted_at = Instant::now();
                    }
                    self.frames_submitted = self.frames_submitted.saturating_add(1);
                    if tag_idr {
                        // Clear `pending_force_idr` ONLY after AMF actually accepted the IDR surface!
                        self.pending_force_idr = false;
                    }
                    break;
                }
                if rc == AMF_INPUT_FULL {
                    if drained_older_pkt.is_none() {
                        // `QueryTimeout = 1` waits up to 1ms on AMF's internal Win32 event.
                        drained_older_pkt = self.query_one_output()?;
                    }
                    if Instant::now() < submit_deadline {
                        input_full_retries += 1;
                        std::thread::yield_now();
                        continue;
                    }
                    let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                    let _ = ((*(*surface).pVtbl).Release)(surface);
                    return Ok(drained_older_pkt);
                }
                let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                let _ = ((*(*surface).pVtbl).Release)(surface);
                return Err(format!("AMF SubmitInput failed: {rc}"));
            }
            let submit_us = t0.elapsed().as_micros();
            {
                let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                let _ = ((*(*surface).pVtbl).Release)(surface);
            }

            // Event-driven harvest (`QueryTimeout = 1` ms per poll): wakes immediately (<0.05ms)
            // when VCE finishes so both 1080p/2K (~2-4ms) and 4K (~9-15ms) return in the same call
            // (`in_flight == 0`), avoiding 1-frame pipeline lag and concurrent CSC+VCE contention.
            if drained_older_pkt.is_none() {
                let harvest_budget = Duration::from_millis(if self.width >= 3200 { 18 } else { 6 });
                drained_older_pkt = self.poll_until_output(harvest_budget)?;
            }

            if self.frames_submitted % 60 == 1 {
                tracing::info!(
                    "AMF {} single-device: submit={:.2}ms full_retries={} in_flight={} (submitted={}, emitted={})",
                    self.codec.label(),
                    submit_us as f64 / 1000.0,
                    input_full_retries,
                    self.in_flight(),
                    self.frames_submitted,
                    self.frames_emitted,
                );
            }
            Ok(drained_older_pkt)
        }
    }

    /// Re-encodes `fallback_texture` through a private same-device NV12 scratch texture so AMF never
    /// sees an identical `ID3D11Texture2D` pointer still cached in its DPB reference table.
    pub fn reencode_last_surface(
        &mut self,
        fallback_texture: &ID3D11Texture2D,
        force_idr: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        unsafe {
            if self.reencode_nv12.is_none() {
                let desc = D3D11_TEXTURE2D_DESC {
                    Width: self.width,
                    Height: self.height,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_NV12,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                    CPUAccessFlags: 0,
                    MiscFlags: 0,
                };
                let mut tex: Option<ID3D11Texture2D> = None;
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .map_err(|e| format!("CreateTexture2D(AMF reencode NV12) failed: {e}"))?;
                self.reencode_nv12 = tex;
            }
            let scratch = self
                .reencode_nv12
                .as_ref()
                .expect("AMF reencode NV12 initialized")
                .clone();
            {
                let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                let dst_res: ID3D11Resource = scratch.cast().map_err(|e| e.to_string())?;
                let src_res: ID3D11Resource = fallback_texture.cast().map_err(|e| e.to_string())?;
                self.imm_context.CopyResource(&dst_res, &src_res);
                self.imm_context.Flush();
            }
            self.encode_dxgi_surface(&scratch, force_idr)
        }
    }

    pub fn poll_pending(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.poll_until_output(Duration::from_millis(4))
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

    unsafe fn create_configured_component(
        context: *mut AMFContext,
        codec: VideoCodec,
    ) -> Result<*mut AMFComponent, String> {
        let rt = get_amf_runtime()?;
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
            return Err(format!(
                "AMF CreateComponent({} decoder) failed: {rc}",
                codec.label()
            ));
        }

        // Per AMD official `VideoDecoderUVD.h`:
        // - `AMF_VIDEO_DECODER_MODE_LOW_LATENCY = 2` (0-frame DPB delay; `1` is `COMPLIANT`)
        // - `AMF_TS_DECODE = 2` (decode-order output; `1` is `AMF_TS_SORT`).
        set_prop(decoder, "LowLatencyDecode", AMFVariantStruct::from_bool(true));
        set_prop(decoder, "ReorderMode", AMFVariantStruct::from_i64(2));
        set_prop(decoder, "TimestampMode", AMFVariantStruct::from_i64(2));
        set_prop(decoder, "SurfaceCopy", AMFVariantStruct::from_bool(false));
        Ok(decoder)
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

            let decoder = match Self::create_configured_component(context, codec) {
                Ok(d) => d,
                Err(e) => {
                    let _ = ((*(*context).pVtbl).Terminate)(context);
                    let _ = ((*(*context).pVtbl).Release)(context);
                    return Err(e);
                }
            };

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

    unsafe fn recreate_and_init(&mut self, width: u32, height: u32) -> Result<(), String> {
        if !self.decoder.is_null() {
            let _ = ((*(*self.decoder).pVtbl).Flush)(self.decoder);
            let _ = ((*(*self.decoder).pVtbl).Terminate)(self.decoder);
            let _ = ((*(*self.decoder).pVtbl).Release)(self.decoder);
            self.decoder = std::ptr::null_mut();
        }
        self.initialized_dims = (0, 0);
        let dec = Self::create_configured_component(self.context, self.codec)?;
        let rc = ((*(*dec).pVtbl).Init)(
            dec,
            AMF_SURFACE_NV12,
            width as i32,
            height as i32,
        );
        if rc != AMF_OK {
            let _ = ((*(*dec).pVtbl).Terminate)(dec);
            let _ = ((*(*dec).pVtbl).Release)(dec);
            return Err(format!(
                "AMF {} decoder recreate Init({width}x{height}) failed: {rc}",
                self.codec.label()
            ));
        }
        self.decoder = dec;
        self.initialized_dims = (width, height);
        Ok(())
    }

    fn ensure_init(&mut self, width: u32, height: u32) -> Result<(), String> {
        if self.initialized_dims == (width, height) && !self.decoder.is_null() {
            return Ok(());
        }
        unsafe {
            if self.initialized_dims == (0, 0) && !self.decoder.is_null() {
                let rc = ((*(*self.decoder).pVtbl).Init)(
                    self.decoder,
                    AMF_SURFACE_NV12,
                    width as i32,
                    height as i32,
                );
                if rc != AMF_OK {
                    return Err(format!(
                        "AMF {} decoder Init({width}x{height}) failed: {rc}",
                        self.codec.label()
                    ));
                }
                self.initialized_dims = (width, height);
                Ok(())
            } else {
                // AMD `AMFComponent::ReInit(w, h)` does NOT grow the internal UVD/VCN DX11
                // surface pool above the initial `Init()` dimensions (e.g. initial 1600x1088
                // corrupts 2624x1760 / 2880x1920 / 3840x2160 with luma-over-UV pink/green tint)
                // and can reset low-latency properties. Always recreate the component cleanly.
                self.recreate_and_init(width, height)
            }
        }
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
                // Reject stale/undersized surfaces if the driver ever returns a pre-resize buffer
                // smaller than the active stream (prevents 1600x1088 pink/green stride wrap on 2.8K/4K).
                if (req_w >= 2 && surf_w + 32 < req_w as usize)
                    || (req_h >= 2 && surf_h + 32 < req_h as usize)
                {
                    let _ = ((*(*surf).pVtbl).Release)(surf);
                    return Err(format!(
                        "AMF output surface {surf_w}x{surf_h} smaller than stream {req_w}x{req_h}"
                    ));
                }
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
                        if let Err(e) = self.recreate_and_init(width.max(2), height.max(2)) {
                            let _ = ((*(*buf).pVtbl).Release)(buf);
                            return Err(e);
                        }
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
                    self.recreate_and_init(width.max(2), height.max(2))?;
                    let mut retry_buf: *mut AMFBuffer = std::ptr::null_mut();
                    let arc = ((*(*self.context).pVtbl).AllocBuffer)(
                        self.context,
                        AMF_MEMORY_HOST,
                        annexb.len(),
                        &mut retry_buf,
                    );
                    if arc == AMF_OK && !retry_buf.is_null() {
                        let rdst = ((*(*retry_buf).pVtbl).GetNative)(retry_buf) as *mut u8;
                        if !rdst.is_null() {
                            std::ptr::copy_nonoverlapping(annexb.as_ptr(), rdst, annexb.len());
                        }
                        let _ = ((*(*self.decoder).pVtbl).SubmitInput)(
                            self.decoder,
                            retry_buf as *mut AMFData,
                        );
                        let _ = ((*(*retry_buf).pVtbl).Release)(retry_buf);
                    }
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
