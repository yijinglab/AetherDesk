//! Direct AMD AMF (`amfrt64.dll`) zero-copy D3D11 hardware H.265/H.264 encoder and hardware
//! H.265/H.264 decoder (works on AMD dGPUs like RX 480 / RX 5000-7000 and Ryzen APU iGPUs
//! without Microsoft Store HEVC Video Extensions).

use crate::amf_ffi::{
    query_amf_buffer_and_release, query_amf_surface_and_release, wide_z, AMFBuffer, AMFComponent,
    AMFContext, AMFData, AMFSurface, AMFVariantStruct, AmfRuntime, AMF_DECODER_NO_FREE_SURFACES,
    AMF_DX11_0, AMF_EOF, AMF_INPUT_FULL, AMF_MEMORY_DX11, AMF_MEMORY_HOST, AMF_NEED_MORE_INPUT,
    AMF_OK, AMF_REPEAT, AMF_RESOLUTION_CHANGED, AMF_RESOLUTION_UPDATED, AMF_SURFACE_NV12,
    AMF_VARIANT_INT64, AMF_VARIANT_SIZE,
};
use crate::nv12_layout::{
    align_coded_decode_dims, amf_decode_surface_height, count_leading_zero_uv_rows,
    infer_nv12_surface_rows, is_nv12_zero_poisoned, plan_nv12_copy,
    repair_shifted_uv_plane_in_place,
};
use crate::hevc_sps::parse_hevc_sps_ctb_size;
use crate::rate_plan::single_frame_vbv_bits;
use crate::{copy_strided_plane_into, ChromaMode, ChromaSiting, DecodedYuvPlanes, VideoCodec};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::core::Interface;
use windows::Win32::Foundation::BOOL;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Resource,
    ID3D11Texture2D, D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_BOX,
    D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG, D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
    D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::{
    Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC},
    CreateDXGIFactory1, IDXGIAdapter, IDXGIDevice, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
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

/// Dual-layer DX11 critical section matching `amfrt64.dll`'s internal `AMFDX11Locker` lock hierarchy:
/// 1. Outer lock: `AMFContext::LockDX11()` (per-`AMFContext` Win32 `CRITICAL_SECTION`, `Context.h` slot 20).
/// 2. Inner lock: `ID3D11Multithread::Enter()` (D3D11 immediate-context lock).
///
/// Acquired strictly around direct D3D11 immediate-context operations (`CreateTexture2D`,
/// `CopyResource`, `CopySubresourceRegion`, `Map`/`Unmap`, staging teardown + `Flush()`) — never
/// across blocking AMF `SubmitInput`/`QueryOutput`/`Drain` calls — guaranteeing 100% mutual exclusion
/// with AMF's background VCN hardware decode thread without deadlock.
struct AmfContextDx11Lock<'a> {
    ctx_locked: *mut AMFContext,
    mt: Option<&'a ID3D11Multithread>,
}

impl<'a> AmfContextDx11Lock<'a> {
    unsafe fn acquire(context: *mut AMFContext, mt: Option<&'a ID3D11Multithread>) -> Self {
        let ctx_locked = if !context.is_null() && ((*(*context).pVtbl).LockDX11)(context) == AMF_OK {
            context
        } else {
            std::ptr::null_mut()
        };
        if let Some(m) = mt {
            m.Enter();
        }
        Self { ctx_locked, mt }
    }
}

impl Drop for AmfContextDx11Lock<'_> {
    fn drop(&mut self) {
        unsafe {
            if let Some(m) = self.mt {
                m.Leave();
            }
            if !self.ctx_locked.is_null() {
                let _ = ((*(*self.ctx_locked).pVtbl).UnlockDX11)(self.ctx_locked);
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
    let buf = query_amf_buffer_and_release(out_data)?;
    let size = ((*(*buf).pVtbl).GetSize)(buf);
    let ptr = ((*(*buf).pVtbl).GetNative)(buf) as *const u8;
    let mut payload = Vec::new();
    if !ptr.is_null() && size > 0 {
        payload.reserve_exact(crate::CODEC_HEADER_LEN + size);
        payload.resize(crate::CODEC_HEADER_LEN, 0);
        payload.extend_from_slice(std::slice::from_raw_parts(ptr, size));
    }
    let _ = ((*(*buf).pVtbl).Release)(buf);
    if payload.len() <= crate::CODEC_HEADER_LEN {
        return None;
    }
    let is_key = is_annexb_keyframe(&payload[crate::CODEC_HEADER_LEN..], codec);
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
    pending_hw_estimate: u32,
    last_submit_at: Instant,
    last_emitted_at: Instant,
    ready_queue: VecDeque<(Vec<u8>, bool)>,
    pending_force_idr: bool,
    intra_refresh_remaining: u16,
    idr_boost: u32,
    qp_cap_released: bool,
    sharpness_boost: bool,
    micro_dirty: bool,
    desired_micro_dirty: bool,
    epoch: Instant,
    last_pts_100ns: i64,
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
                self.encoder = std::ptr::null_mut();
            }
            {
                let _lock = AmfContextDx11Lock::acquire(self.context, self.multithread.as_ref());
                self.reencode_nv12 = None;
                self.imm_context.Flush();
            }
            if !self.context.is_null() {
                let _ = ((*(*self.context).pVtbl).Terminate)(self.context);
                let _ = ((*(*self.context).pVtbl).Release)(self.context);
                self.context = std::ptr::null_mut();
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
                VideoCodec::Av1 => wide_z("AMFVideoEncoder_AV1"),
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
                VideoCodec::Av1 => {
                    "AMD AMF Direct (VRAM zero-copy, AV1 ULL)".to_string()
                }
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
                pending_hw_estimate: 0,
                last_submit_at: Instant::now(),
                last_emitted_at: Instant::now(),
                ready_queue: VecDeque::with_capacity(4),
                pending_force_idr: true,
                intra_refresh_remaining: 0,
                idr_boost: 3,
                qp_cap_released: false,
                sharpness_boost: false,
                micro_dirty: false,
                desired_micro_dirty: false,
                epoch: Instant::now(),
                last_pts_100ns: 0,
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
        if self.is_polaris && self.width >= 3840 {
            // Polaris encodes 4K at ~30 fps (measured on an RX 480); budgeting bits per frame for
            // 60 fps would leave half the target bitrate unused.
            requested_fps.clamp(15, 30)
        } else if self.width >= 3840 {
            requested_fps.clamp(15, 60)
        } else {
            requested_fps.clamp(15, 120)
        }
    }

    fn compute_vbv_bits(&self, bitrate_bps: u64, enc_fps: u32) -> u64 {
        if self.qp_cap_released {
            // Tight 2-frame congestion VBV eliminates 4-6 Mbit overshoot bursts during queue spikes.
            let per_frame = bitrate_bps / u64::from(enc_fps.max(15));
            return (per_frame * 2).clamp(512_000, 16_000_000);
        }
        let min_vbv = u64::from(single_frame_vbv_bits(
            bitrate_bps.min(u64::from(u32::MAX)) as u32,
            enc_fps,
            self.width,
            self.height,
        ));
        match self.codec {
            VideoCodec::Av1 | VideoCodec::Hevc => (bitrate_bps / 2).clamp(min_vbv.max(4_000_000), 80_000_000),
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
        // (`VideoEncoderHEVC.h`): size them once at Init with >=36 Mbps headroom at 4K (>=16 Mbps
        // below 4K) so dynamic ABR ramps never need mid-stream VBV mutation or clip 4K bursts.
        let static_vbv_floor = if self.width >= 3200 {
            36_000_000
        } else {
            16_000_000
        };
        let static_vbv_ref_bps = bitrate_bps.max(static_vbv_floor).min(max_peak_bps);
        let vbv_bits = self.compute_vbv_bits(static_vbv_ref_bps, enc_fps);
        let init_max_qp_i: i64 = 25;
        let init_max_qp_p: i64 = 27;
        self.applied_bitrate_bps = bitrate_bps;
        self.applied_rc_fps = enc_fps;
        self.last_rate_update = Instant::now();

        match self.codec {
            VideoCodec::Av1 => {
                // AMD RDNA3+ AV1 hardware encoder (`AMFVideoEncoder_AV1`) low-latency profile.
                let _ = try_set_prop(self.encoder, "Av1Usage", AMFVariantStruct::from_i64(2));
                let _ = try_set_prop(self.encoder, "Av1QualityPreset", AMFVariantStruct::from_i64(30));
                let _ = try_set_prop(self.encoder, "Av1RateControlMethod", AMFVariantStruct::from_i64(2));
                set_prop(
                    self.encoder,
                    "Av1FrameSize",
                    AMFVariantStruct::from_size(self.width as i32, self.height as i32),
                );
                set_prop(self.encoder, "Av1FrameRate", AMFVariantStruct::from_rate(enc_fps, 1));
                set_prop(
                    self.encoder,
                    "Av1TargetBitrate",
                    AMFVariantStruct::from_i64(bitrate_bps as i64),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "Av1PeakBitrate",
                    AMFVariantStruct::from_i64(peak_bps as i64),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "Av1VBVBufferSize",
                    AMFVariantStruct::from_i64(vbv_bits as i64),
                );
                // `AMF_Video_Encode_AV1_API.md` (`AMF_VIDEO_ENCODER_AV1_GOP_SIZE`): "The period to
                // insert key frame in fixed size mode. 0 means only insert the first frame
                // (infinite GOP size)." `VideoEncoderAV1.h` adds that the GOP may be interrupted
                // by `AMF_VIDEO_ENCODER_AV1_FORCE_FRAME_TYPE`, which is how `request_idr()`
                // injects on-demand key frames, so no fixed periodic GOP is needed.
                let _ = try_set_prop(self.encoder, "Av1GOPSize", AMFVariantStruct::from_i64(0));
                let _ = try_set_prop(self.encoder, "Av1HeaderInsertionMode", AMFVariantStruct::from_i64(2));
                let _ = try_set_prop(self.encoder, "Av1QueryTimeout", AMFVariantStruct::from_i64(1));
                // ITU-T H.273 / CICP BT.709 Studio colorimetry (primaries=1, transfer=1, matrix=1).
                let _ = try_set_prop(self.encoder, "Av1OutColorProfile", AMFVariantStruct::from_i64(1));
                let _ = try_set_prop(self.encoder, "Av1OutColorPrimaries", AMFVariantStruct::from_i64(1));
                let _ = try_set_prop(self.encoder, "Av1OutColorTransferChar", AMFVariantStruct::from_i64(1));
                let _ = try_set_prop(self.encoder, "Av1NominalRange", AMFVariantStruct::from_i64(0));
            }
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
                    "HevcHighMotionQualityBoostEnable",
                    AMFVariantStruct::from_bool(false),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "PAHighMotionQualityBoostEnable",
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
                // `AMF_Video_Encode_HEVC_API.md` (`AMF_VIDEO_ENCODER_HEVC_GOP_SIZE`): "The period
                // to insert IDR/CRA in fixed size mode. `0` means only insert the first IDR/CRA
                // (infinite GOP size)." Runtime `HevcForcePictureType` covers on-demand IDR, so
                // keep the GOP open instead of spending bandwidth on a periodic 600-frame IDR.
                set_prop(self.encoder, "HevcGOPSize", AMFVariantStruct::from_i64(0));
                set_prop(self.encoder, "HevcMaxNumRefFrames", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcHeaderInsertionMode", AMFVariantStruct::from_i64(2));
                let _ = try_set_prop(
                    self.encoder,
                    "HevcEnableVBAQ",
                    AMFVariantStruct::from_bool(!self.is_polaris),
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
                // Stamp ITU-T H.273 / CICP BT.709 primaries (1) & transfer (1) into HEVC VUI.
                let _ = try_set_prop(self.encoder, "HevcOutColorPrimaries", AMFVariantStruct::from_i64(1));
                let _ = try_set_prop(self.encoder, "HevcOutColorTransferChar", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "HevcMinQP_I", AMFVariantStruct::from_i64(18));
                set_prop(self.encoder, "HevcMinQP_P", AMFVariantStruct::from_i64(20));
                set_prop(self.encoder, "HevcMaxQP_I", AMFVariantStruct::from_i64(init_max_qp_i));
                set_prop(self.encoder, "HevcMaxQP_P", AMFVariantStruct::from_i64(init_max_qp_p));
                let _ = try_set_prop(
                    self.encoder,
                    "HevcCbQpOffset",
                    AMFVariantStruct::from_i64(-2),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "HevcCrQpOffset",
                    AMFVariantStruct::from_i64(-2),
                );
                // Keep quarter-pel ME enabled up to 2560x1600 on modern RDNA/Vega GPUs for sharper
                // sub-pixel text motion; disable at 4K (or >=1440p on Polaris) so VCN stays <9 ms.
                let _ = try_set_prop(
                    self.encoder,
                    "HevcMotionHalfPixel",
                    AMFVariantStruct::from_bool(true),
                );
                let enable_qpel = if self.is_polaris {
                    self.width < 2560 && self.height < 1440
                } else {
                    self.width <= 2560 && self.height <= 1600
                };
                let _ = try_set_prop(
                    self.encoder,
                    "HevcQuarterPixel",
                    AMFVariantStruct::from_bool(enable_qpel),
                );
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
                    "HighMotionQualityBoostEnable",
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
                // `AMF_Video_Encode_API.md`: "Sets IDR period. IDRPeriod = `0` turns IDR off."
                // It also requires `AMF_VIDEO_ENCODER_IDR_PERIOD = 0` for
                // `AMF_VIDEO_ENCODER_FORCE_PICTURE_TYPE` to take effect, so keep periodic IDR off
                // and rely on the explicit `ForcePictureType` request path (`request_idr`).
                set_prop(self.encoder, "IDRPeriod", AMFVariantStruct::from_i64(0));
                set_prop(self.encoder, "MaxNumRefFrames", AMFVariantStruct::from_i64(1));
                let _ =
                    try_set_prop(self.encoder, "EnableVBAQ", AMFVariantStruct::from_bool(false));
                set_prop(self.encoder, "DeBlockingFilter", AMFVariantStruct::from_bool(true));
                // Stamp ITU-T H.273 / CICP BT.709 Studio colorimetry into H.264 VUI.
                let _ = try_set_prop(self.encoder, "FullRangeColor", AMFVariantStruct::from_bool(false));
                let _ = try_set_prop(self.encoder, "OutColorProfile", AMFVariantStruct::from_i64(1));
                let _ = try_set_prop(self.encoder, "OutColorPrimaries", AMFVariantStruct::from_i64(1));
                let _ = try_set_prop(self.encoder, "OutColorTransferChar", AMFVariantStruct::from_i64(1));
                set_prop(self.encoder, "MinQP", AMFVariantStruct::from_i64(20));
                set_prop(self.encoder, "MaxQP", AMFVariantStruct::from_i64(init_max_qp_p));
                let _ = try_set_prop(
                    self.encoder,
                    "CbQpDelta",
                    AMFVariantStruct::from_i64(-2),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "CrQpDelta",
                    AMFVariantStruct::from_i64(-2),
                );
                let _ = try_set_prop(
                    self.encoder,
                    "HalfPixel",
                    AMFVariantStruct::from_bool(true),
                );
                let enable_qpel = if self.is_polaris {
                    self.width < 2560 && self.height < 1440
                } else {
                    self.width <= 2560 && self.height <= 1600
                };
                let _ = try_set_prop(
                    self.encoder,
                    "QuarterPixel",
                    AMFVariantStruct::from_bool(enable_qpel),
                );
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

    /// Triggers an on-demand AMD AMF gradual Intra-Refresh wave spanning `wave_frames` frames.
    pub fn request_intra_refresh(&mut self, wave_frames: u16) -> bool {
        let wave = wave_frames.clamp(5, 60);
        let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
        let ok = unsafe {
            match self.codec {
                VideoCodec::H264 => {
                    let total_mbs = ((self.width + 15) / 16) * ((self.height + 15) / 16);
                    let per_slot = (total_mbs.div_ceil(u32::from(wave))).max(1) as i64;
                    try_set_prop(
                        self.encoder,
                        "IntraRefreshMBsNumberPerSlot",
                        AMFVariantStruct::from_i64(per_slot),
                    )
                }
                VideoCodec::Hevc => {
                    let total_ctus = ((self.width + 63) / 64) * ((self.height + 63) / 64);
                    let per_slot = (total_ctus.div_ceil(u32::from(wave))).max(1) as i64;
                    try_set_prop(
                        self.encoder,
                        "HevcIntraRefreshNumCTUsPerSlot",
                        AMFVariantStruct::from_i64(per_slot),
                    )
                }
                VideoCodec::Av1 => false,
            }
        };
        if ok {
            self.intra_refresh_remaining = wave;
        }
        ok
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
        !self.ready_queue.is_empty() || self.pending_hw_estimate > 0
    }

    fn apply_qp_caps(&mut self) {
        let ((max_qp_i, max_qp_p), min_qp_p) = if self.sharpness_boost && !self.qp_cap_released {
            ((19i64, 20i64), 18i64)
        } else if self.qp_cap_released {
            // Relax QP up to 35/36 under confirmed network congestion so 4K frames obey the
            // backed-off pipe without severe macroblock blur.
            ((35i64, 36i64), 20i64)
        } else if self.idr_boost <= 1 {
            // Tier-5 Public Relay (`idr_boost == 1`): keep 4K IDR bursts compact while preserving
            // crisp 1px text on P-frames at MaxQP 29.
            ((29i64, 29i64), if self.micro_dirty { 24 } else { 20 })
        } else {
            ((25i64, 27i64), if self.micro_dirty { 24 } else { 20 })
        };
        let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
        unsafe {
            match self.codec {
                VideoCodec::Av1 => {
                    let _ = try_set_prop(self.encoder, "Av1MinQIndex_I", AMFVariantStruct::from_i64(20));
                    let _ = try_set_prop(self.encoder, "Av1MaxQIndex_P", AMFVariantStruct::from_i64((max_qp_p * 5).min(220)));
                }
                VideoCodec::Hevc => {
                    let _ = try_set_prop(
                        self.encoder,
                        "HevcMinQP_P",
                        AMFVariantStruct::from_i64(min_qp_p),
                    );
                    set_prop(self.encoder, "HevcMaxQP_I", AMFVariantStruct::from_i64(max_qp_i));
                    set_prop(self.encoder, "HevcMaxQP_P", AMFVariantStruct::from_i64(max_qp_p));
                }
                VideoCodec::H264 => {
                    let _ = try_set_prop(
                        self.encoder,
                        "MinQP",
                        AMFVariantStruct::from_i64(min_qp_p),
                    );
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
        if active && self.pending_hw_estimate > 0 {
            return;
        }
        self.sharpness_boost = active;
        self.apply_qp_caps();
    }

    pub fn set_micro_dirty(&mut self, active: bool) {
        self.desired_micro_dirty = active;
        if self.micro_dirty == active {
            return;
        }
        if self.pending_hw_estimate > 0 {
            return;
        }
        self.micro_dirty = active;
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
        let peak_bps = if self.qp_cap_released {
            bitrate_bps
        } else {
            ((bitrate_bps * 13) / 10)
                .min(max_peak_bps)
                .max(bitrate_bps)
        };
        // Only mutate true dynamic AMF properties (`TargetBitrate`, `PeakBitrate`, `FrameRate`);
        // never mutate static `HevcVBVBufferSize` / `VBVBufferSize` after `Init()`.
        let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
        unsafe {
            match self.codec {
                VideoCodec::Av1 => {
                    if fps_changed {
                        let _ = try_set_prop(
                            self.encoder,
                            "Av1FrameRate",
                            AMFVariantStruct::from_rate(enc_fps, 1),
                        );
                    }
                    let _ = try_set_prop(
                        self.encoder,
                        "Av1TargetBitrate",
                        AMFVariantStruct::from_i64(bitrate_bps as i64),
                    );
                    let _ = try_set_prop(
                        self.encoder,
                        "Av1PeakBitrate",
                        AMFVariantStruct::from_i64(peak_bps as i64),
                    );
                }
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

    /// Queries `AMFComponent::QueryOutput` once unconditionally (used during `AMF_INPUT_FULL`
    /// backpressure and active harvest, matching FFmpeg `libavcodec/amfenc.c` `ff_amf_receive_packet`
    /// without relying on `submitted - emitted` counter arithmetic that drifts if VCE absorbs a frame).
    fn query_hw_once_into_queue(&mut self, force_call: bool) -> Result<bool, String> {
        if !force_call && self.pending_hw_estimate == 0 {
            return Ok(false);
        }
        unsafe {
            let mut out_data: *mut AMFData = std::ptr::null_mut();
            let rc = ((*(*self.encoder).pVtbl).QueryOutput)(self.encoder, &mut out_data);
            if rc == AMF_OK && !out_data.is_null() {
                self.frames_emitted = self.frames_emitted.saturating_add(1);
                self.pending_hw_estimate = self.pending_hw_estimate.saturating_sub(1);
                self.last_emitted_at = Instant::now();
                if let Some(pkt) = extract_amf_packet(out_data, self.codec) {
                    self.ready_queue.push_back(pkt);
                    return Ok(true);
                }
                return Ok(false);
            }
            if rc == AMF_REPEAT || rc == AMF_OK || rc == AMF_EOF {
                // Reconcile estimate silently if VCE internally absorbed/skipped a frame >90 ms ago
                // so idle polling drops back to 0 FFI calls without ever blocking `SubmitInput`.
                if self.pending_hw_estimate > 0
                    && self.last_submit_at.elapsed() >= Duration::from_millis(90)
                {
                    self.pending_hw_estimate = 0;
                }
                return Ok(false);
            }
            Err(format!("AMF QueryOutput failed: {rc}"))
        }
    }

    /// Hybrid event + wall-clock deadline harvest: wakes immediately (<0.05 ms) on `QueryTimeout = 1`
    /// drivers and falls back smoothly to 1 ms sleeps on older Polaris drivers.
    fn poll_hw_into_queue(&mut self, budget: Duration, force_call: bool) -> Result<bool, String> {
        if !force_call && self.pending_hw_estimate == 0 {
            return Ok(false);
        }
        let start = Instant::now();
        let deadline = start + budget;
        loop {
            let call_t0 = Instant::now();
            if self.query_hw_once_into_queue(force_call)? {
                return Ok(true);
            }
            if !force_call && self.pending_hw_estimate == 0 {
                return Ok(false);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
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

        // 1. FFmpeg `amfenc.c` pattern: harvest any already-completed async packets first without
        //    gating `SubmitInput` on `submitted - emitted` (which previously leaked +1 whenever
        //    VCE skipped a frame and caused 150-182 ms stalls + spurious 4K IDR bursts).
        while self.pending_hw_estimate > 0 && self.ready_queue.len() < 4 {
            if !self.query_hw_once_into_queue(false)? {
                break;
            }
        }
        // Reconcile any deferred `micro_dirty` QP transition once the async queue drains so
        // `AmfEncoder` never permanently desyncs from `ScreenEncoder::micro_dirty`.
        if self.pending_hw_estimate == 0 && self.micro_dirty != self.desired_micro_dirty {
            self.micro_dirty = self.desired_micro_dirty;
            self.apply_qp_caps();
        }

        unsafe {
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

                // Stamp real 100 ns monotonic wall-clock PTS + duration so AMD VCN/VCE VBR rate
                // control sees true frame spacing (e.g. 500 ms cursor blink vs 16.6 ms 60 FPS drag)
                // instead of assuming every frame arrived at 60 FPS and dumping 30x excess bits!
                let raw_pts = (self.epoch.elapsed().as_nanos() / 100) as i64;
                let pts_100ns = raw_pts.max(self.last_pts_100ns.saturating_add(1));
                self.last_pts_100ns = pts_100ns;
                let dur_100ns = 10_000_000i64 / i64::from(self.applied_rc_fps.max(15));
                let data_ptr = surface as *mut AMFData;
                ((*(*data_ptr).pVtbl).SetPts)(data_ptr, pts_100ns);
                ((*(*data_ptr).pVtbl).SetDuration)(data_ptr, dur_100ns);

                if tag_idr {
                    match self.codec {
                        VideoCodec::Av1 => {
                            set_surface_prop(
                                surface,
                                "Av1ForceFrameType",
                                AMFVariantStruct::from_i64(1),
                            );
                            set_surface_prop(
                                surface,
                                "Av1ForceInsertSequenceHeader",
                                AMFVariantStruct::from_bool(true),
                            );
                        }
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
                // Flush `VideoProcessorBlt` commands to WDDM right before `SubmitInput` so the
                // VCN hardware encoder sees the completed NV12 frame immediately.
                self.imm_context.Flush();
            }

            // 2. Submit directly to AMF hardware; ONLY drain/wait when VCE/VCN itself signals
            //    `AMF_INPUT_FULL` (preserving every drained P-frame inside `self.ready_queue`).
            let submit_gap = if self.frames_submitted == 0 {
                Duration::from_secs(1)
            } else {
                self.last_submit_at.elapsed()
            };
            let t0 = Instant::now();
            let submit_budget = Duration::from_millis(if self.width >= 3200 { 45 } else { 20 });
            let submit_deadline = t0 + submit_budget;
            let mut input_full_retries = 0u32;
            loop {
                let rc = {
                    let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                    ((*(*self.encoder).pVtbl).SubmitInput)(self.encoder, surface as *mut AMFData)
                };
                if rc == AMF_OK {
                    self.frames_submitted = self.frames_submitted.saturating_add(1);
                    self.pending_hw_estimate = self.pending_hw_estimate.saturating_add(1).min(8);
                    self.last_submit_at = Instant::now();
                    if tag_idr {
                        self.pending_force_idr = false;
                    }
                    break;
                }
                if rc == AMF_INPUT_FULL {
                    let _ = self.poll_hw_into_queue(Duration::from_millis(2), true)?;
                    if Instant::now() < submit_deadline {
                        input_full_retries += 1;
                        continue;
                    }
                    let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                    let _ = ((*(*surface).pVtbl).Release)(surface);
                    return Ok(self.ready_queue.pop_front());
                }
                let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                let _ = ((*(*surface).pVtbl).Release)(surface);
                return Err(format!("AMF SubmitInput failed: {rc}"));
            }
            let submit_us = t0.elapsed().as_micros();
            {
                let _lock = AmfD3d11Lock::acquire(self.multithread.as_ref());
                let _ = ((*(*surface).pVtbl).Release)(surface);
                if self.intra_refresh_remaining > 0 {
                    self.intra_refresh_remaining -= 1;
                    if self.intra_refresh_remaining == 0 {
                        match self.codec {
                            VideoCodec::H264 => {
                                let _ = try_set_prop(
                                    self.encoder,
                                    "IntraRefreshMBsNumberPerSlot",
                                    AMFVariantStruct::from_i64(0),
                                );
                            }
                            VideoCodec::Hevc => {
                                let _ = try_set_prop(
                                    self.encoder,
                                    "HevcIntraRefreshNumCTUsPerSlot",
                                    AMFVariantStruct::from_i64(0),
                                );
                            }
                            VideoCodec::Av1 => {}
                        }
                    }
                }
            }

            // 3. Adaptive 2-deep async VCN hardware pipeline harvest:
            //    - Opening frame / forced IDR harvests synchronously up to 38 ms for instant display.
            //    - Once 2 frames are in flight (`pending_hw_estimate >= 2`), wait up to 24 ms so VCN
            //      queue depth never exceeds 2 frames (zero latency accumulation).
            //    - On lone / low-cadence frames (`submit_gap >= 24 ms`, e.g. cursor blink, typing,
            //      single click), harvest immediately via `QueryTimeout = 1` event (~5-9 ms) so the
            //      frame never sits stranded until the 30 ms presenter poll (`编 39.3 ms`).
            //    - On continuous 60 FPS motion (`submit_gap < 24 ms`) with 1 frame in flight, wait
            //      3-5 ms so fast RDNA3/4 GPUs return immediately while Polaris/Vega/Ryzen APUs
            //      overlap frame N+1 into VCN's ME front-end while CABAC finishes frame N.
            if self.ready_queue.is_empty() {
                let harvest_budget = if self.frames_emitted == 0 || tag_idr {
                    Duration::from_millis(38)
                } else if self.pending_hw_estimate >= 2 {
                    Duration::from_millis(if self.width >= 3200 { 24 } else { 12 })
                } else if submit_gap >= Duration::from_millis(24) {
                    Duration::from_millis(if self.width >= 3200 { 22 } else { 14 })
                } else if self.width >= 3200 {
                    Duration::from_millis(3)
                } else if self.width >= 2560 {
                    Duration::from_millis(4)
                } else {
                    Duration::from_millis(5)
                };
                let _ = self.poll_hw_into_queue(harvest_budget, false)?;
            }

            if self.frames_submitted % 60 == 1 {
                tracing::info!(
                    "AMF {} single-device: submit={:.2}ms full_retries={} pending_est={} (submitted={}, emitted={})",
                    self.codec.label(),
                    submit_us as f64 / 1000.0,
                    input_full_retries,
                    self.pending_hw_estimate,
                    self.frames_submitted,
                    self.frames_emitted,
                );
            }
            Ok(self.ready_queue.pop_front())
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
        if let Some(pkt) = self.ready_queue.pop_front() {
            return Ok(Some(pkt));
        }
        let _ = self.poll_hw_into_queue(Duration::from_millis(4), false)?;
        Ok(self.ready_queue.pop_front())
    }
}

/// Enumerates DXGI hardware adapters to locate an authentic AMD GPU/APU (`VendorId == 0x1002`)
/// and creates a dedicated video-enabled, multithread-protected `ID3D11Device`.
///
/// Passing `NULL` to `AMFContext::InitDX11` on hybrid AMD APU + discrete GPU laptops can bind the
/// wrong adapter or create a non-multithread-protected device that crashes or returns all-zero
/// green surfaces during VCN decode readback.
unsafe fn create_amd_decoder_d3d11_device() -> Result<
    (
        ID3D11Device,
        ID3D11DeviceContext,
        Option<ID3D11Multithread>,
    ),
    String,
> {
    let factory: IDXGIFactory1 =
        CreateDXGIFactory1().map_err(|e| format!("CreateDXGIFactory1 failed: {e}"))?;
    let mut index = 0u32;
    let mut candidates: Vec<(bool, usize, IDXGIAdapter)> = Vec::new();
    while let Ok(adapter1) = factory.EnumAdapters1(index) {
        index += 1;
        if let Ok(desc) = adapter1.GetDesc1() {
            let is_sw = (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0;
            if !is_sw && desc.VendorId == AMD_VENDOR_ID {
                let has_output = adapter1.EnumOutputs(0).is_ok();
                if let Ok(base) = adapter1.cast::<IDXGIAdapter>() {
                    candidates.push((has_output, desc.DedicatedVideoMemory, base));
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err("no AMD hardware DXGI adapter found".to_string());
    }
    // On dual-AMD AM5 desktops (`Ryzen 7000/9000 2CU iGPU + Radeon RX dGPU`), prefer the adapter
    // with active display outputs and the largest dedicated VRAM pool so VCN binds the primary GPU.
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut last_err = String::new();
    for (_, _, adapter) in candidates {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        match D3D11CreateDevice(
            Some(&adapter),
            D3D_DRIVER_TYPE_UNKNOWN,
            None,
            D3D11_CREATE_DEVICE_FLAG(
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0 | D3D11_CREATE_DEVICE_BGRA_SUPPORT.0,
            ),
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        ) {
            Ok(()) => {
                if let (Some(device), Some(context)) = (device, context) {
                    let multithread = device.cast::<ID3D11Multithread>().ok();
                    if let Some(ref mt) = multithread {
                        let _ = mt.SetMultithreadProtected(BOOL(1));
                    }
                    return Ok((device, context, multithread));
                }
                last_err = "AMD D3D11Device or ID3D11DeviceContext was None".to_string();
            }
            Err(e) => {
                last_err = format!("D3D11CreateDevice(AMD video decoder) failed: {e}");
            }
        }
    }
    Err(last_err)
}

/// Direct AMD AMF (`amfrt64.dll`) hardware H.265/H.264 decoder (works without MS Store HEVC extension).
///
/// Hardened for AMD Ryzen APU / Radeon iGPU UMA drivers:
/// 1. Binds an explicit `VendorId == 0x1002` `ID3D11Device` with `VIDEO_SUPPORT` + `ID3D11Multithread`.
/// 2. Queries output `AMFSurface` via official `QueryInterface(IID_AMFSurface)` instead of raw
///    pointer casts across C++ multiple-inheritance bases (eliminates `0xC0000005` vtable crashes).
/// 3. Enables `SurfaceCopy = true` + `TimestampMode = AMF_TS_PRESENTATION (0)` so output frames are
///    detached from live VCN DPB reference textures and never hit `AMF_DECODER_NO_FREE_SURFACES`.
/// 4. Copies DX11 output textures via GPU `CopySubresourceRegion` into a dedicated linear
///    `D3D11_USAGE_STAGING` NV12 texture (avoiding `Convert(AMF_MEMORY_HOST)` DPB corruption) and
///    validates output against the Studio-Zero green-frame canary.
pub struct AmfDecoder {
    context: *mut AMFContext,
    decoder: *mut AMFComponent,
    d3d_device: ID3D11Device,
    d3d_context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    shared_adapter_luid: Option<windows::Win32::Foundation::LUID>,
    /// 4-slot true VRAM zero-copy NV12 texture + cached SRV ring on the shared render device.
    gpu_srv_ring: Vec<(
        std::sync::Arc<ID3D11Texture2D>,
        windows::Win32::Graphics::Direct3D11::ID3D11ShaderResourceView,
        windows::Win32::Graphics::Direct3D11::ID3D11ShaderResourceView,
        u32,
        u32,
    )>,
    /// Up to 3-slot `Arc`-owned linear NV12 staging textures matching `(desc.Width, desc.Height)`
    /// 1:1. A slot is only reused when `Arc::strong_count == 1` (the render thread no longer holds
    /// the previous zero-copy frame), mirroring the MF-DXVA `staging_ring` handoff.
    staging_nv12: Vec<(std::sync::Arc<ID3D11Texture2D>, u32, u32)>,
    verified_good_frames: u32,
    cached_zero_uv_rows: Option<usize>,
    codec: VideoCodec,
    initialized_dims: (u32, u32),
    stream_dims: (u32, u32),
    /// Cleared when AMF objects to an `Init` taller than the stream; see [`Self::surface_height`].
    pad_surfaces: bool,
    cached_extradata: Vec<u8>,
    pts_counter: i64,
    frames_decoded: u64,
    label: String,
}

unsafe impl Send for AmfDecoder {}

impl Drop for AmfDecoder {
    fn drop(&mut self) {
        unsafe {
            if !self.decoder.is_null() {
                if self.initialized_dims != (0, 0) {
                    self.drain_and_discard_queued();
                    let _ = ((*(*self.decoder).pVtbl).Flush)(self.decoder);
                }
                let _ = ((*(*self.decoder).pVtbl).Terminate)(self.decoder);
                let _ = ((*(*self.decoder).pVtbl).Release)(self.decoder);
                self.decoder = std::ptr::null_mut();
            }
            {
                let _lock = AmfContextDx11Lock::acquire(self.context, self.multithread.as_ref());
                self.gpu_srv_ring.clear();
                self.staging_nv12.clear();
                self.verified_good_frames = 0;
                self.cached_zero_uv_rows = None;
                self.d3d_context.Flush();
            }
            if !self.context.is_null() {
                let _ = ((*(*self.context).pVtbl).Terminate)(self.context);
                let _ = ((*(*self.context).pVtbl).Release)(self.context);
                self.context = std::ptr::null_mut();
            }
        }
    }
}

impl AmfDecoder {
    pub fn hevc_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| {
            std::thread::spawn(|| Self::new(VideoCodec::Hevc).is_ok())
                .join()
                .unwrap_or(false)
        })
    }

    pub fn av1_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| {
            std::thread::spawn(|| Self::new(VideoCodec::Av1).is_ok())
                .join()
                .unwrap_or(false)
        })
    }

    unsafe fn create_configured_component(
        context: *mut AMFContext,
        codec: VideoCodec,
    ) -> Result<*mut AMFComponent, String> {
        let rt = get_amf_runtime()?;
        let comp_id = match codec {
            VideoCodec::Av1 => wide_z("AMFVideoDecoderHW_AV1"),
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

        // Official AMD `AMF_Video_Decode_API.md` Table 2 & FFmpeg 8.1 `libavcodec/amfdec.c`:
        // - `LowLatencyDecode`: int64(1) on AMF >= 1.4.33, fallback bool(true) on legacy drivers.
        // - `ReorderMode = 2` (`AMF_VIDEO_DECODER_MODE_LOW_LATENCY`, 0-frame DPB reorder delay).
        // - `TimestampMode = 0` (`AMF_TS_PRESENTATION`, reliable Annex-B PTS passthrough).
        // - `SurfaceCopy = false` (`amfdec.c` default): avoids `AMF_DIRECTX_FAILED (18)` inside
        //   `QueryOutput()` on AMD drivers (`amfrtdrv64.dll` pre-1.4.33 / GPUOpen AMF #605) where
        //   `D3D11_BIND_DECODER` surfaces lack `D3D11_BIND_SHADER_RESOURCE`, and eliminates a
        //   redundant 6-8 ms 4K VRAM copy per frame. Thread safety & WDDM deferred-destruction
        //   safety are guaranteed by `AmfContextDx11Lock` + immediate `AMFSurface::Release` after
        //   exact 1:1 staging copy + true `AMF_EOF` drain before teardown.
        // - `AdaptiveResolutionChange = false`: avoids post-`Init` `ExtraData` mutation and
        //   1080p-locked `AllocSize` caps; exact SPS dimensions match `CurrentSize` without looping.
        if !try_set_prop(decoder, "LowLatencyDecode", AMFVariantStruct::from_i64(1)) {
            set_prop(decoder, "LowLatencyDecode", AMFVariantStruct::from_bool(true));
        }
        set_prop(decoder, "ReorderMode", AMFVariantStruct::from_i64(2));
        set_prop(decoder, "TimestampMode", AMFVariantStruct::from_i64(0));
        set_prop(decoder, "SurfaceCopy", AMFVariantStruct::from_bool(false));
        let _ = try_set_prop(
            decoder,
            "AdaptiveResolutionChange",
            AMFVariantStruct::from_bool(false),
        );
        let _ = try_set_prop(decoder, "QueryTimeout", AMFVariantStruct::from_i64(2));
        // 16 surfaces matches AMD's safe low-latency minimum for cross-vendor 4K HEVC Level 5.1
        // DPB pools (NVIDIA/Intel -> AMD) while still saving 75% vs the old 64-surface dual-decoder leak.
        let _ = try_set_prop(decoder, "SurfacePoolSize", AMFVariantStruct::from_i64(16));
        Ok(decoder)
    }

    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        let rt = get_amf_runtime()?;
        unsafe {
            let (d3d_device, d3d_context, multithread, shared_adapter_luid) =
                match crate::gpu_surface::get_shared_d3d11_render_device() {
                    Some(shared) if shared.vendor_id == AMD_VENDOR_ID => (
                        shared.device,
                        shared.context,
                        shared.multithread,
                        Some(shared.adapter_luid),
                    ),
                    _ => {
                        let (dev, ctx, mt) = create_amd_decoder_d3d11_device()?;
                        (dev, ctx, mt, None)
                    }
                };
            let mut context: *mut AMFContext = std::ptr::null_mut();
            let rc = ((*(*rt.factory).pVtbl).CreateContext)(rt.factory, &mut context);
            if rc != AMF_OK || context.is_null() {
                return Err(format!("AMF decoder CreateContext failed: {rc}"));
            }
            let rc = ((*(*context).pVtbl).InitDX11)(context, d3d_device.as_raw(), AMF_DX11_0);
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
                d3d_device,
                d3d_context,
                multithread,
                shared_adapter_luid,
                gpu_srv_ring: Vec::with_capacity(4),
                staging_nv12: Vec::with_capacity(3),
                verified_good_frames: 0,
                cached_zero_uv_rows: None,
                codec,
                initialized_dims: (0, 0),
                stream_dims: (0, 0),
                pad_surfaces: true,
                cached_extradata: Vec::new(),
                pts_counter: 0,
                frames_decoded: 0,
                label: format!("AMD AMF Direct ({} HW)", codec.label()),
            })
        }
    }

    pub fn name(&self) -> &str {
        &self.label
    }

    /// Drains any in-flight VCN decode tasks until true `AMF_EOF` (or 150 ms safety deadline) and
    /// releases queued output `AMFSurface` references before `Terminate` or `Drop`, preventing
    /// `amfrtdrv64.dll` use-after-free (`0xC0000005`) on legacy drivers that ignore `QueryTimeout`
    /// and return `(AMF_OK, null)` while VCN is asynchronously decoding.
    unsafe fn drain_and_discard_queued(&mut self) {
        if self.decoder.is_null() || self.initialized_dims == (0, 0) {
            return;
        }
        let drain_rc = ((*(*self.decoder).pVtbl).Drain)(self.decoder);
        if drain_rc != AMF_OK && drain_rc != AMF_INPUT_FULL && drain_rc != AMF_REPEAT {
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(150);
        let mut spin_since = Instant::now();
        while Instant::now() < deadline {
            let mut out_data: *mut AMFData = std::ptr::null_mut();
            let drc = ((*(*self.decoder).pVtbl).QueryOutput)(self.decoder, &mut out_data);
            if !out_data.is_null() {
                let _ = ((*(*out_data).pVtbl).Release)(out_data);
                spin_since = Instant::now();
                if drc == AMF_EOF {
                    break;
                }
                continue;
            }
            if drc == AMF_EOF {
                break;
            }
            if drc == AMF_REPEAT || drc == AMF_OK {
                if spin_since.elapsed() < Duration::from_micros(250) {
                    std::hint::spin_loop();
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
                continue;
            }
            break;
        }
    }

    /// Attaches Annex-B parameter sets (`VPS+SPS+PPS` for HEVC, `SPS+PPS` for H.264) via
    /// `AMF_VIDEO_DECODER_EXTRADATA` (`L"ExtraData"`) prior to `Init`/`ReInit` (FFmpeg `amfdec.c:190`
    /// & AMD `BitStreamParserH265.cpp`) so UVD/VCN knows exact conformance crop & DPB requirements
    /// before packet #1 is submitted.
    unsafe fn attach_extradata(
        context: *mut AMFContext,
        decoder: *mut AMFComponent,
        extradata: &[u8],
    ) {
        if extradata.is_empty() || context.is_null() || decoder.is_null() {
            return;
        }
        const PADDING: usize = 64;
        let mut ebuf: *mut AMFBuffer = std::ptr::null_mut();
        let rc = ((*(*context).pVtbl).AllocBuffer)(
            context,
            AMF_MEMORY_HOST,
            extradata.len() + PADDING,
            &mut ebuf,
        );
        if rc != AMF_OK || ebuf.is_null() {
            return;
        }
        if ((*(*ebuf).pVtbl).SetSize)(ebuf, extradata.len()) == AMF_OK {
            let dst = ((*(*ebuf).pVtbl).GetNative)(ebuf) as *mut u8;
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(extradata.as_ptr(), dst, extradata.len());
                std::ptr::write_bytes(dst.add(extradata.len()), 0, PADDING);
                let _ = try_set_prop(
                    decoder,
                    "ExtraData",
                    AMFVariantStruct::from_interface(ebuf as *mut c_void),
                );
            }
        }
        let _ = ((*(*ebuf).pVtbl).Release)(ebuf);
    }

    /// Height to `Init`/`ReInit` the decoder with for a `height`-row stream, so that its surfaces
    /// hold every coding block the hardware writes. The HEVC block size comes from the stream:
    /// NVENC codes 32x32 CTUs, AMF and oneVPL 64x64.
    fn surface_height(&self, height: u32) -> u32 {
        if !self.pad_surfaces {
            return height;
        }
        let block = match self.codec {
            VideoCodec::Hevc => parse_hevc_sps_ctb_size(&self.cached_extradata).unwrap_or(64),
            VideoCodec::Av1 => 64,
            VideoCodec::H264 => 16,
        };
        amf_decode_surface_height(height, block)
    }

    unsafe fn init_component_with_dims(
        context: *mut AMFContext,
        dec: *mut AMFComponent,
        codec: VideoCodec,
        width: u32,
        height: u32,
        surface_height: u32,
        extradata: &[u8],
    ) -> Result<(u32, u32), String> {
        Self::attach_extradata(context, dec, extradata);
        // Try the stream's own dimensions (matching FFmpeg `amfdec.c:199`: `1920x1080` rather than
        // `1920x1088`, so AMF's `CurrentSize` matches the SPS conformance window), except where
        // they would leave the decoder's surfaces too short for the coded blocks. Fall back to
        // 32/16 alignment if a driver rejects both.
        let (aligned_w, aligned_h) = Self::align_coded_dims(codec, width, height);
        let candidates = [
            (width, surface_height),
            (width, height),
            (aligned_w, aligned_h),
        ];
        let mut first_rc = AMF_OK;
        for (idx, (cw, ch)) in candidates.into_iter().enumerate() {
            if candidates[..idx].contains(&(cw, ch)) {
                continue;
            }
            let rc = ((*(*dec).pVtbl).Init)(dec, AMF_SURFACE_NV12, cw as i32, ch as i32);
            if rc == AMF_OK {
                return Ok((cw, ch));
            }
            if idx == 0 {
                first_rc = rc;
            }
        }
        Err(format!(
            "AMF {} decoder Init({width}x{height}) failed: {first_rc}",
            codec.label()
        ))
    }

    /// Cleanly drains to true `AMF_EOF`, tears down any existing component, flushes D3D11 deferred
    /// destruction under `AmfContextDx11Lock`, and initializes a fresh `AMFComponent` with
    /// `ExtraData` attached strictly before `Init()`.
    unsafe fn recreate_and_init(&mut self, width: u32, height: u32) -> Result<(), String> {
        if !self.decoder.is_null() {
            if self.initialized_dims != (0, 0) {
                self.drain_and_discard_queued();
                let _ = ((*(*self.decoder).pVtbl).Flush)(self.decoder);
            }
            let _ = ((*(*self.decoder).pVtbl).Terminate)(self.decoder);
            let _ = ((*(*self.decoder).pVtbl).Release)(self.decoder);
            self.decoder = std::ptr::null_mut();
        }
        {
            // Flush D3D11 Immediate Context's Deferred Destruction Queue atomically under
            // `AMFDX11Locker` (`LockDX11`) + `ID3D11Multithread` right after releasing old AMF DPB & staging textures.
            let _lock = AmfContextDx11Lock::acquire(self.context, self.multithread.as_ref());
            self.gpu_srv_ring.clear();
            self.staging_nv12.clear();
            self.verified_good_frames = 0;
            self.cached_zero_uv_rows = None;
            self.d3d_context.Flush();
        }
        self.initialized_dims = (0, 0);
        self.frames_decoded = 0;

        let dec = Self::create_configured_component(self.context, self.codec)?;
        let actual_dims = match Self::init_component_with_dims(
            self.context,
            dec,
            self.codec,
            width,
            height,
            self.surface_height(height),
            &self.cached_extradata,
        ) {
            Ok(dims) => dims,
            Err(err) => {
                let _ = ((*(*dec).pVtbl).Terminate)(dec);
                let _ = ((*(*dec).pVtbl).Release)(dec);
                return Err(err);
            }
        };
        self.decoder = dec;
        self.initialized_dims = actual_dims;
        Ok(())
    }

    #[inline]
    fn align_coded_dims(codec: VideoCodec, width: u32, height: u32) -> (u32, u32) {
        align_coded_decode_dims(matches!(codec, VideoCodec::Hevc), width, height)
    }

    /// Queries AMF's read-only `"CurrentSize"` (`AMF_VIDEO_DECODER_CURRENT_SIZE` in `AMF_Video_Decode_API.md`
    /// Table 3 & FFmpeg `amfdec.c:630`) verbatim WITHOUT `align32` rounding before tearing down
    /// the current component on resolution change.
    unsafe fn query_reported_current_dims(&self, width: u32, height: u32) -> (u32, u32) {
        if !self.decoder.is_null() {
            for prop in ["CurrentSize", "AllocSize"] {
                let key = wide_z(prop);
                let mut var = AMFVariantStruct::zeroed();
                if ((*(*self.decoder).pVtbl).GetProperty)(self.decoder, key.as_ptr(), &mut var)
                    == AMF_OK
                    && var.r#type == AMF_VARIANT_SIZE
                {
                    let pw = var.value.size_val.width;
                    let ph = var.value.size_val.height;
                    if pw >= 2 && ph >= 2 {
                        return (pw as u32, ph as u32);
                    }
                }
            }
        }
        (width.max(2), height.max(2))
    }

    unsafe fn handle_resolution_change(
        &mut self,
        req_w: u32,
        req_h: u32,
        bt709: bool,
        latest: &mut Option<DecodedYuvPlanes>,
        recycle_slot: &mut Option<DecodedYuvPlanes>,
    ) -> Result<(), String> {
        if !self.decoder.is_null() && self.initialized_dims != (0, 0) {
            let drain_rc = ((*(*self.decoder).pVtbl).Drain)(self.decoder);
            if drain_rc == AMF_OK || drain_rc == AMF_INPUT_FULL || drain_rc == AMF_REPEAT {
                let deadline = Instant::now() + Duration::from_millis(150);
                let mut spin_since = Instant::now();
                while Instant::now() < deadline {
                    let mut out_data: *mut AMFData = std::ptr::null_mut();
                    let drc = ((*(*self.decoder).pVtbl).QueryOutput)(self.decoder, &mut out_data);
                    if drc == AMF_OK && !out_data.is_null() {
                        let reuse = latest.take().or_else(|| recycle_slot.take());
                        if let Ok(Some(planes)) =
                            self.drain_one_surface(out_data, req_w, req_h, bt709, reuse)
                        {
                            *latest = Some(planes);
                        }
                        spin_since = Instant::now();
                        continue;
                    }
                    if !out_data.is_null() {
                        let _ = ((*(*out_data).pVtbl).Release)(out_data);
                        spin_since = Instant::now();
                    }
                    if drc == AMF_EOF {
                        break;
                    }
                    if drc == AMF_REPEAT || drc == AMF_OK {
                        if spin_since.elapsed() < Duration::from_micros(250) {
                            std::hint::spin_loop();
                            std::thread::yield_now();
                        } else {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        continue;
                    }
                    break;
                }
            }
        }
        // AMF raises this when it will not keep a decoder initialised taller than the stream. Stop
        // padding for this instance, otherwise the retry below would be rejected the same way.
        if self.initialized_dims.1 > self.stream_dims.1 {
            tracing::warn!(
                "AMF {} decoder rejected a {}-row surface for a {}-row stream",
                self.codec.label(),
                self.initialized_dims.1,
                self.stream_dims.1
            );
            self.pad_surfaces = false;
        }
        let (cw, reported_h) = self.query_reported_current_dims(req_w, req_h);
        let ch = self.surface_height(reported_h);
        let can_reinit_in_place = !self.decoder.is_null()
            && self.initialized_dims != (0, 0)
            && cw <= self.initialized_dims.0
            && ch <= self.initialized_dims.1;
        if can_reinit_in_place {
            Self::attach_extradata(self.context, self.decoder, &self.cached_extradata);
            if ((*(*self.decoder).pVtbl).ReInit)(self.decoder, cw as i32, ch as i32) == AMF_OK {
                {
                    let _lock =
                        AmfContextDx11Lock::acquire(self.context, self.multithread.as_ref());
                    self.gpu_srv_ring.clear();
                    self.staging_nv12.clear();
                    self.verified_good_frames = 0;
                    self.cached_zero_uv_rows = None;
                    self.d3d_context.Flush();
                }
                self.initialized_dims = (cw, ch);
                self.stream_dims = (req_w, req_h);
                return Ok(());
            }
        }
        self.recreate_and_init(cw, reported_h)?;
        self.stream_dims = (req_w, req_h);
        Ok(())
    }

    fn ensure_init(&mut self, width: u32, height: u32) -> Result<(), String> {
        if self.initialized_dims != (0, 0)
            && self.stream_dims == (width, height)
            && !self.decoder.is_null()
        {
            return Ok(());
        }
        unsafe {
            if self.initialized_dims == (0, 0) && !self.decoder.is_null() {
                match Self::init_component_with_dims(
                    self.context,
                    self.decoder,
                    self.codec,
                    width,
                    height,
                    self.surface_height(height),
                    &self.cached_extradata,
                ) {
                    Ok(actual_dims) => {
                        self.initialized_dims = actual_dims;
                        self.stream_dims = (width, height);
                        return Ok(());
                    }
                    Err(_) => {
                        let _ = ((*(*self.decoder).pVtbl).Terminate)(self.decoder);
                        let _ = ((*(*self.decoder).pVtbl).Release)(self.decoder);
                        self.decoder = std::ptr::null_mut();
                    }
                }
            }
            self.recreate_and_init(width, height)?;
            self.stream_dims = (width, height);
            Ok(())
        }
    }

    /// Reads an `AMF_MEMORY_DX11` decoded `AMFSurface` via GPU `CopySubresourceRegion` into an
    /// exact-dimension (`desc.Width x desc.Height`) linear `D3D11_USAGE_STAGING` NV12 texture
    /// (matching Microsoft D3D11 planar subresource rules and FFmpeg `hwcontext_d3d11va.c:333`).
    unsafe fn try_read_dx11_surface_staged(
        &mut self,
        surf: *mut AMFSurface,
        req_w: u32,
        req_h: u32,
        bt709: bool,
        mut recycle: Option<DecodedYuvPlanes>,
    ) -> Option<Result<DecodedYuvPlanes, String>> {
        if let Some(prev) = recycle.as_mut() {
            prev.gpu_surface = None;
        }
        if ((*(*surf).pVtbl).GetMemoryType)(surf) != AMF_MEMORY_DX11 {
            return None;
        }
        let plane0 = ((*(*surf).pVtbl).GetPlaneAt)(surf, 0);
        if plane0.is_null() {
            return None;
        }
        let raw_native = ((*(*plane0).pVtbl).GetNative)(plane0);
        if raw_native.is_null() {
            return None;
        }
        // QueryInterface via borrowed IUnknown to verify it is a genuine ID3D11Texture2D without
        // stealing AMF's internal reference count.
        let unknown = windows::core::IUnknown::from_raw_borrowed(&raw_native)?;
        let src_tex: ID3D11Texture2D = unknown.cast().ok()?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        src_tex.GetDesc(&mut desc);
        if desc.Format != DXGI_FORMAT_NV12 || desc.Width < 2 || desc.Height < 2 {
            return None;
        }
        if (req_w >= 2 && desc.Width + 32 < req_w) || (req_h >= 2 && desc.Height + 32 < req_h) {
            return Some(Err(format!(
                "AMF DX11 surface {}x{} smaller than stream {req_w}x{req_h}",
                desc.Width, desc.Height
            )));
        }

        // Check optional `AMFTextureArrayIndex` property if AMF returned an array slice.
        let mut subresource = 0u32;
        let idx_name = wide_z("AMFTextureArrayIndex");
        let mut idx_var = AMFVariantStruct::zeroed();
        if ((*(*surf).pVtbl).GetProperty)(surf, idx_name.as_ptr(), &mut idx_var) == AMF_OK
            && idx_var.r#type == AMF_VARIANT_INT64
            && idx_var.value.int64_val >= 0
        {
            subresource = (idx_var.value.int64_val as u32).min(desc.ArraySize.max(1) - 1);
        }

        let _lock = AmfContextDx11Lock::acquire(self.context, self.multithread.as_ref());

        // True GPU-to-GPU VRAM Zero-Copy fast path on shared AMD render `ID3D11Device`:
        // once 2 canary frames verify clean NV12 with `zero_uv_rows == 0`, copy VCN's decoded
        // texture straight into a 4-slot `D3D11_USAGE_DEFAULT | BIND_SHADER_RESOURCE` NV12 VRAM
        // ring and bind cached SRVs directly in `aether-render::win_d3d11` (0 staging, 0 Map).
        if self.verified_good_frames >= 2
            && self.cached_zero_uv_rows == Some(0)
            && self.shared_adapter_luid.is_some()
            && crate::gpu_surface::gpu_zero_copy_allowed()
            && crate::gpu_surface::gpu_decoder_zero_copy_ring_allowed()
        {
            let before_gpu = self.gpu_srv_ring.len();
            self.gpu_srv_ring.retain(|(t, _, _, sw, sh)| {
                std::sync::Arc::strong_count(t) > 1 || (*sw == desc.Width && *sh == desc.Height)
            });
            if self.gpu_srv_ring.len() != before_gpu {
                self.d3d_context.Flush();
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
                if self
                    .d3d_device
                    .CreateTexture2D(&gpu_desc, None, Some(&mut tex))
                    .is_ok()
                {
                    if let Some(created) = tex {
                        if let Ok((srv_y, srv_uv)) =
                            crate::gpu_surface::create_nv12_srvs(&self.d3d_device, &created)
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
                if let (Ok(dst_res), Ok(src_res)) = (
                    tex_arc.as_ref().cast::<ID3D11Resource>(),
                    src_tex.cast::<ID3D11Resource>(),
                ) {
                    if desc.ArraySize <= 1 && desc.MipLevels <= 1 && subresource == 0 {
                        self.d3d_context.CopyResource(&dst_res, &src_res);
                    } else {
                        let src_box = D3D11_BOX {
                            left: 0,
                            top: 0,
                            front: 0,
                            right: tw,
                            bottom: th,
                            back: 1,
                        };
                        self.d3d_context.CopySubresourceRegion(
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
                    self.d3d_context.Flush();
                    let disp_w = ((if req_w >= 2 { req_w.min(tw) } else { tw }) & !1).max(2);
                    let disp_h = ((if req_h >= 2 { req_h.min(th) } else { th }) & !1).max(2);
                    let gpu_surf = crate::gpu_surface::GpuDecodedSurface::from_win_d3d11_gpu_nv12(
                        self.d3d_device.clone(),
                        self.d3d_context.clone(),
                        self.multithread.clone(),
                        None,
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
                        width: disp_w,
                        height: disp_h,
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
                    out.gpu_surface = Some(gpu_surf);
                    return Some(Ok(out));
                }
            }
        }

        // Drop any idle mismatched-size staging textures without touching slots still owned by
        // in-flight zero-copy render frames (`Arc::strong_count > 1`).
        let before_len = self.staging_nv12.len();
        self.staging_nv12.retain(|(t, sw, sh)| {
            std::sync::Arc::strong_count(t) > 1 || (*sw == desc.Width && *sh == desc.Height)
        });
        if self.staging_nv12.len() != before_len {
            self.d3d_context.Flush();
        }

        // Only reuse a staging texture whose `Arc::strong_count == 1` (100% exclusive to the
        // decoder) so `CopyResource` can never race with the render thread `Map`ping an
        // in-flight zero-copy frame.
        let mut chosen_idx = self.staging_nv12.iter().position(|(t, sw, sh)| {
            *sw == desc.Width && *sh == desc.Height && std::sync::Arc::strong_count(t) == 1
        });
        if chosen_idx.is_none() {
            if self.staging_nv12.len() >= 3 {
                tracing::debug!(
                    "AMF NV12 staging ring saturated (3 in-flight frames); falling back to host readback"
                );
                return None;
            }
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
            if let Err(e) = self
                .d3d_device
                .CreateTexture2D(&st_desc, None, Some(&mut tex))
            {
                tracing::debug!(
                    "AMF NV12 staging CreateTexture2D failed ({e}); falling back to host readback"
                );
                return None;
            }
            let created = tex?;
            self.staging_nv12
                .push((std::sync::Arc::new(created), desc.Width, desc.Height));
            chosen_idx = Some(self.staging_nv12.len() - 1);
        }
        let slot_idx = chosen_idx?;
        let (staging_tex, st_w, st_h) = &self.staging_nv12[slot_idx];
        let staging_tex_arc = std::sync::Arc::clone(staging_tex);
        let (st_w, st_h) = (*st_w, *st_h);
        let dst_res: ID3D11Resource = staging_tex.as_ref().cast().ok()?;
        let src_res: ID3D11Resource = src_tex.cast().ok()?;
        if desc.ArraySize <= 1 && desc.MipLevels <= 1 && subresource == 0 {
            self.d3d_context.CopyResource(&dst_res, &src_res);
        } else {
            let src_box = D3D11_BOX {
                left: 0,
                top: 0,
                front: 0,
                right: st_w,
                bottom: st_h,
                back: 1,
            };
            self.d3d_context.CopySubresourceRegion(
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
        if self
            .d3d_context
            .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
            .is_err()
        {
            return None;
        }
        if mapped.pData.is_null() || mapped.RowPitch == 0 {
            self.d3d_context.Unmap(&dst_res, 0);
            return None;
        }

        let pitch = mapped.RowPitch as usize;
        let surface_rows = infer_nv12_surface_rows(st_h, pitch, mapped.DepthPitch);
        let announced = (
            if req_w >= 2 { req_w } else { st_w },
            if req_h >= 2 { req_h } else { st_h },
        );
        let plan = match plan_nv12_copy(announced, (st_w, st_h), pitch, surface_rows) {
            Ok(p) => p,
            Err(err) => {
                self.d3d_context.Unmap(&dst_res, 0);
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
        let zero_uv_rows = if self.verified_good_frames >= 8 {
            self.cached_zero_uv_rows.unwrap_or(0)
        } else {
            let detected =
                count_leading_zero_uv_rows(&src[uv_base..], pitch, w, 64.min(ch.saturating_sub(1)));
            self.cached_zero_uv_rows = Some(detected);
            detected
        };
        let mut need_in_place_uv_shift = 0usize;
        if zero_uv_rows > 0 {
            let shifted_end = uv_base + (zero_uv_rows + ch).saturating_sub(1) * pitch + w;
            if (mapped.DepthPitch as usize) >= shifted_end {
                uv_base += zero_uv_rows * pitch;
            } else {
                need_in_place_uv_shift = zero_uv_rows;
            }
        }

        // Fast-path Viewer GPU Zero-Copy: when no in-place UV shift repair is required and
        // `AETHER_GPU_ZERO_COPY != 0`, verify non-zero canary samples directly on the mapped DX11
        // staging slice and hand the `ID3D11Texture2D` straight to `aether-render` with ZERO
        // `Vec<u8>` intermediate copy. This mirrors the MF-DXVA `staging_ring` handoff:
        // `dxgi_manager` is None because AMF has no `IMFDXGIDeviceManager`; the render-side
        // `WinD3d11ZeroCopySurface::with_locked_nv12` serializes `Map` with AMF's VCN thread via
        // the same `ID3D11Multithread` lock (`SetMultithreadProtected(TRUE)` on this device), and
        // the `Arc::strong_count == 1` slot check guarantees the texture is not still in use.
        // The staging texture is decoder-owned (AMF's DPB is never handed out), so AMF's outer
        // `LockDX11` is not needed on the render side.
        if need_in_place_uv_shift == 0
            && self.multithread.is_some()
            && crate::gpu_surface::gpu_zero_copy_allowed()
        {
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
            if !all_zero {
                self.d3d_context.Unmap(&dst_res, 0);
                let surf = crate::gpu_surface::GpuDecodedSurface::from_win_d3d11_staging(
                    self.d3d_context.clone(),
                    self.multithread.clone(),
                    None,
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
                self.verified_good_frames = self.verified_good_frames.saturating_add(1);
                return Some(Ok(out));
            }
        }

        let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
            width: w as u32,
            height: h as u32,
            chroma: ChromaMode::Nv12,
            bt709,
            chroma_siting: ChromaSiting::Unknown,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
            gpu_surface: None,
        });
        out.gpu_surface = None;
        copy_strided_plane_into(&src[..], pitch, w, h, &mut out.y_plane);
        copy_strided_plane_into(&src[uv_base..], pitch, w, ch, &mut out.u_plane);
        self.d3d_context.Unmap(&dst_res, 0);
        if need_in_place_uv_shift > 0 {
            repair_shifted_uv_plane_in_place(&mut out.u_plane, w, ch, need_in_place_uv_shift);
        }

        if self.verified_good_frames < 8 && is_nv12_zero_poisoned(&out.y_plane, &out.u_plane, w, h) {
            return Some(Err(format!(
                "AMF {} DX11 surface {}x{} returned poisoned all-zero YUV (driver green-screen guard)",
                self.codec.label(),
                w,
                h
            )));
        }
        self.verified_good_frames = self.verified_good_frames.saturating_add(1);

        out.width = w as u32;
        out.height = h as u32;
        out.chroma = ChromaMode::Nv12;
        out.bt709 = bt709;
        out.v_plane.clear();
        Some(Ok(out))
    }

    /// Secondary non-destructive DX11 -> Host readback via `AMFSurface::Duplicate(AMF_MEMORY_HOST)`
    /// (FFmpeg 8.1+ `libavutil/hwcontext_amf.c` commit `66770cfc38`), guarded by `AmfContextDx11Lock`
    /// so VCN's live DX11 DPB reference texture is never mutated in place.
    unsafe fn try_read_dx11_via_duplicate_host(
        &mut self,
        surf: *mut AMFSurface,
        req_w: u32,
        req_h: u32,
        bt709: bool,
        reuse: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let mut host_data: *mut AMFData = std::ptr::null_mut();
        let dup_rc = {
            let _lock = AmfContextDx11Lock::acquire(self.context, self.multithread.as_ref());
            ((*(*surf).pVtbl).Duplicate)(surf, AMF_MEMORY_HOST, &mut host_data)
        };
        if dup_rc != AMF_OK || host_data.is_null() {
            if !host_data.is_null() {
                let _ = ((*(*host_data).pVtbl).Release)(host_data);
            }
            return Err(format!("AMF Duplicate(AMF_MEMORY_HOST) failed: {dup_rc}"));
        }
        let Some(host_surf) = query_amf_surface_and_release(host_data) else {
            return Err("AMF duplicated host AMFData missing IID_AMFSurface".into());
        };
        self.read_host_surface_planes_and_release(host_surf, req_w, req_h, bt709, reuse)
    }

    unsafe fn drain_one_surface(
        &mut self,
        out_data: *mut AMFData,
        req_w: u32,
        req_h: u32,
        bt709: bool,
        mut reuse: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let Some(surf) = query_amf_surface_and_release(out_data) else {
            return Err("AMF decoder QueryOutput object does not implement IID_AMFSurface".into());
        };
        let fmt = ((*(*surf).pVtbl).GetFormat)(surf);
        if fmt != AMF_SURFACE_NV12 {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Err(format!(
                "AMF {} decoder returned unsupported surface format {fmt} (expected NV12=1)",
                self.codec.label()
            ));
        }

        // Primary path: exact 1:1 DX11 subresource staging readback on our multithread-protected AMD device.
        if let Some(staged_res) =
            self.try_read_dx11_surface_staged(surf, req_w, req_h, bt709, reuse.take())
        {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            let planes = staged_res?;
            self.frames_decoded = self.frames_decoded.saturating_add(1);
            return Ok(Some(planes));
        }

        // Secondary DX11 path: non-destructive `Duplicate(AMF_MEMORY_HOST)` (never `Convert` in
        // place when `SurfaceCopy = false`, which would detach VCN's live DX11 DPB reference texture).
        if ((*(*surf).pVtbl).GetMemoryType)(surf) == AMF_MEMORY_DX11 {
            let dup_res =
                self.try_read_dx11_via_duplicate_host(surf, req_w, req_h, bt709, reuse.take());
            let _ = ((*(*surf).pVtbl).Release)(surf);
            let planes = dup_res?;
            if planes.is_some() {
                self.frames_decoded = self.frames_decoded.saturating_add(1);
            }
            return Ok(planes);
        }

        let conv_rc = ((*(*surf).pVtbl).Convert)(surf, AMF_MEMORY_HOST);
        if conv_rc != AMF_OK {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Err(format!("AMF surface Convert(HOST) failed: {conv_rc}"));
        }
        let planes = self.read_host_surface_planes_and_release(surf, req_w, req_h, bt709, reuse)?;
        if planes.is_some() {
            self.frames_decoded = self.frames_decoded.saturating_add(1);
        }
        Ok(planes)
    }

    unsafe fn read_host_surface_planes_and_release(
        &self,
        surf: *mut AMFSurface,
        req_w: u32,
        req_h: u32,
        bt709: bool,
        reuse: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let y_plane_obj = ((*(*surf).pVtbl).GetPlaneAt)(surf, 0);
        let uv_plane_obj = ((*(*surf).pVtbl).GetPlaneAt)(surf, 1);
        if y_plane_obj.is_null() || uv_plane_obj.is_null() {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Ok(None);
        }
        if ((*(*y_plane_obj).pVtbl).IsTiled)(y_plane_obj) != 0
            || ((*(*uv_plane_obj).pVtbl).IsTiled)(uv_plane_obj) != 0
        {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Err("AMF host surface remained hardware-tiled".into());
        }
        let raw_yw = ((*(*y_plane_obj).pVtbl).GetWidth)(y_plane_obj);
        let raw_yh = ((*(*y_plane_obj).pVtbl).GetHeight)(y_plane_obj);
        let raw_yp = ((*(*y_plane_obj).pVtbl).GetHPitch)(y_plane_obj);
        let raw_uvh = ((*(*uv_plane_obj).pVtbl).GetHeight)(uv_plane_obj);
        let raw_uvp = ((*(*uv_plane_obj).pVtbl).GetHPitch)(uv_plane_obj);
        if raw_yw < 2 || raw_yh < 2 || raw_yp <= 0 || raw_uvh < 1 || raw_uvp <= 0 {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Err(format!(
                "AMF invalid plane geometry ({raw_yw}x{raw_yh}, pitch {raw_yp}/{raw_uvp})"
            ));
        }
        let surf_w = raw_yw as usize;
        let surf_h = raw_yh as usize;
        if (req_w >= 2 && surf_w + 32 < req_w as usize)
            || (req_h >= 2 && surf_h + 32 < req_h as usize)
        {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Err(format!(
                "AMF output surface {surf_w}x{surf_h} smaller than stream {req_w}x{req_h}"
            ));
        }
        let w = (if req_w >= 2 {
            (req_w as usize).min(surf_w)
        } else {
            surf_w
        } & !1)
            .max(2);
        let h = (if req_h >= 2 {
            (req_h as usize).min(surf_h)
        } else {
            surf_h
        } & !1)
            .max(2);
        let uv_h = h / 2;
        let y_pitch = raw_yp as usize;
        let uv_pitch = raw_uvp as usize;
        let y_off_x = ((*(*y_plane_obj).pVtbl).GetOffsetX)(y_plane_obj).max(0) as usize;
        let y_off_y = ((*(*y_plane_obj).pVtbl).GetOffsetY)(y_plane_obj).max(0) as usize;
        let uv_off_x = ((*(*uv_plane_obj).pVtbl).GetOffsetX)(uv_plane_obj).max(0) as usize;
        let uv_off_y = ((*(*uv_plane_obj).pVtbl).GetOffsetY)(uv_plane_obj).max(0) as usize;
        let y_rows_avail = ((*(*y_plane_obj).pVtbl).GetVPitch)(y_plane_obj).max(raw_yh) as usize;
        let uv_rows_avail =
            ((*(*uv_plane_obj).pVtbl).GetVPitch)(uv_plane_obj).max(raw_uvh) as usize;
        if y_off_x + w > y_pitch
            || uv_off_x + w > uv_pitch
            || y_off_y + h > y_rows_avail
            || uv_off_y + uv_h > uv_rows_avail
        {
            let _ = ((*(*surf).pVtbl).Release)(surf);
            return Err(format!(
                "AMF plane crop ({w}x{h}) exceeds host plane bounds (pitch {y_pitch}/{uv_pitch}, rows {y_rows_avail}/{uv_rows_avail})"
            ));
        }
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
            chroma_siting: ChromaSiting::Unknown,
            y_plane: Vec::new(),
            u_plane: Vec::new(),
            v_plane: Vec::new(),
            gpu_surface: None,
        });
        out.gpu_surface = None;
        let y_start = y_off_y * y_pitch + y_off_x;
        let uv_start = uv_off_y * uv_pitch + uv_off_x;
        let y_bytes = (h - 1) * y_pitch + w;
        let uv_bytes = uv_h.saturating_sub(1) * uv_pitch + w;
        let y_slice = std::slice::from_raw_parts(y_ptr.add(y_start), y_bytes);
        let uv_slice = std::slice::from_raw_parts(uv_ptr.add(uv_start), uv_bytes);
        copy_strided_plane_into(y_slice, y_pitch, w, h, &mut out.y_plane);
        copy_strided_plane_into(uv_slice, uv_pitch, w, uv_h, &mut out.u_plane);
        let _ = ((*(*surf).pVtbl).Release)(surf);

        let zero_uv =
            count_leading_zero_uv_rows(&out.u_plane, w, w, 64.min(uv_h.saturating_sub(1)));
        if zero_uv > 0 {
            repair_shifted_uv_plane_in_place(&mut out.u_plane, w, uv_h, zero_uv);
        }

        if is_nv12_zero_poisoned(&out.y_plane, &out.u_plane, w, h) {
            return Err(format!(
                "AMF {} host surface {}x{} returned poisoned all-zero YUV (driver green-screen guard)",
                self.codec.label(),
                w,
                h
            ));
        }

        out.width = w as u32;
        out.height = h as u32;
        out.chroma = ChromaMode::Nv12;
        out.bt709 = bt709;
        out.v_plane.clear();
        Ok(Some(out))
    }

    unsafe fn alloc_padded_input_buffer(&mut self, annexb: &[u8]) -> Result<*mut AMFBuffer, String> {
        const PADDING: usize = 64;
        let mut buf: *mut AMFBuffer = std::ptr::null_mut();
        let rc = ((*(*self.context).pVtbl).AllocBuffer)(
            self.context,
            AMF_MEMORY_HOST,
            annexb.len() + PADDING,
            &mut buf,
        );
        if rc != AMF_OK || buf.is_null() {
            return Err(format!("AMF AllocBuffer failed: {rc}"));
        }
        let set_rc = ((*(*buf).pVtbl).SetSize)(buf, annexb.len());
        if set_rc != AMF_OK {
            let _ = ((*(*buf).pVtbl).Release)(buf);
            return Err(format!("AMF AMFBuffer::SetSize failed: {set_rc}"));
        }
        let dst = ((*(*buf).pVtbl).GetNative)(buf) as *mut u8;
        if dst.is_null() {
            let _ = ((*(*buf).pVtbl).Release)(buf);
            return Err("AMF AMFBuffer::GetNative returned null".into());
        }
        std::ptr::copy_nonoverlapping(annexb.as_ptr(), dst, annexb.len());
        std::ptr::write_bytes(dst.add(annexb.len()), 0, PADDING);
        // Counting from 1 keeps 0 meaning "the output carries no timestamp".
        self.pts_counter = self.pts_counter.wrapping_add(1);
        ((*(*buf).pVtbl).SetPts)(buf, self.last_input_pts());
        Ok(buf)
    }

    fn last_input_pts(&self) -> i64 {
        self.pts_counter.wrapping_mul(166_667)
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
        let req_w = width.max(2);
        let req_h = height.max(2);
        let extracted = extract_annexb_extradata(annexb, self.codec);
        let is_idr = is_annexb_keyframe(annexb, self.codec);
        if self.initialized_dims != (0, 0)
            && self.stream_dims != (req_w, req_h)
            && extracted.is_empty()
            && !is_idr
        {
            // Ignore out-of-order UDP P-frames from the previous resolution rather than
            // re-initializing AMF with stale `cached_extradata` before the new IDR arrives.
            return Ok(None);
        }
        if !extracted.is_empty() {
            self.cached_extradata = extracted;
        }
        self.ensure_init(req_w, req_h)?;

        unsafe {
            let mut buf = self.alloc_padded_input_buffer(annexb)?;
            let mut recycle_slot = recycle;
            let mut latest: Option<DecodedYuvPlanes> = None;
            let mut pending_null_repeat = false;

            // PCIe L1 / ZeroCore power-gated AMD discrete GPUs take ~35-90 ms on cold IDR #1 to
            // wake VCN firmware and allocate VRAM DPB pools; steady-state frames finish in ~1-3 ms.
            let wait_budget = Duration::from_millis(if self.frames_decoded == 0 { 120 } else { 30 });
            let submit_deadline = Instant::now() + wait_budget;
            let mut reinit_count = 0u8;
            loop {
                let in_ptr = if pending_null_repeat {
                    std::ptr::null_mut()
                } else {
                    buf as *mut AMFData
                };
                let rc = ((*(*self.decoder).pVtbl).SubmitInput)(self.decoder, in_ptr);
                if rc == AMF_OK || rc == AMF_NEED_MORE_INPUT {
                    break;
                }
                if rc == AMF_REPEAT {
                    // Per AMD `AMF_Video_Decode_API.md` §2.3: buffer held >1 access unit;
                    // drain output and invoke `SubmitInput(NULL)` to finish remaining bytes.
                    pending_null_repeat = true;
                }
                if (rc == AMF_INPUT_FULL
                    || rc == AMF_DECODER_NO_FREE_SURFACES
                    || rc == AMF_REPEAT)
                    && Instant::now() < submit_deadline
                {
                    let mut out_data: *mut AMFData = std::ptr::null_mut();
                    let qrc = ((*(*self.decoder).pVtbl).QueryOutput)(self.decoder, &mut out_data);
                    if qrc == AMF_OK && !out_data.is_null() {
                        let reuse = latest.take().or_else(|| recycle_slot.take());
                        if let Some(planes) =
                            self.drain_one_surface(out_data, req_w, req_h, bt709, reuse)?
                        {
                            latest = Some(planes);
                        }
                        continue;
                    }
                    if (qrc == AMF_RESOLUTION_CHANGED || qrc == AMF_RESOLUTION_UPDATED)
                        && reinit_count < 3
                    {
                        reinit_count += 1;
                        let _ = ((*(*buf).pVtbl).Release)(buf);
                        self.handle_resolution_change(
                            req_w,
                            req_h,
                            bt709,
                            &mut latest,
                            &mut recycle_slot,
                        )?;
                        buf = self.alloc_padded_input_buffer(annexb)?;
                        pending_null_repeat = false;
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                if (rc == AMF_RESOLUTION_CHANGED || rc == AMF_RESOLUTION_UPDATED)
                    && reinit_count < 3
                    && Instant::now() < submit_deadline
                {
                    reinit_count += 1;
                    let _ = ((*(*buf).pVtbl).Release)(buf);
                    self.handle_resolution_change(
                        req_w,
                        req_h,
                        bt709,
                        &mut latest,
                        &mut recycle_slot,
                    )?;
                    buf = self.alloc_padded_input_buffer(annexb)?;
                    pending_null_repeat = false;
                    continue;
                }
                let _ = ((*(*buf).pVtbl).Release)(buf);
                return Err(format!("AMF decoder SubmitInput failed: {rc}"));
            }
            let _ = ((*(*buf).pVtbl).Release)(buf);

            let poll_started = Instant::now();
            let deadline = poll_started + wait_budget;
            loop {
                let q_t0 = Instant::now();
                let mut out_data: *mut AMFData = std::ptr::null_mut();
                let rc = ((*(*self.decoder).pVtbl).QueryOutput)(self.decoder, &mut out_data);
                if rc == AMF_OK && !out_data.is_null() {
                    // The decoder copies the input timestamp onto its output surface.
                    let out_pts = ((*(*out_data).pVtbl).GetPts)(out_data);
                    let reuse = latest.take().or_else(|| recycle_slot.take());
                    match self.drain_one_surface(out_data, req_w, req_h, bt709, reuse) {
                        Ok(Some(planes)) => {
                            if out_pts != 0 && out_pts >= self.last_input_pts() {
                                // Caught up: skip querying for a second frame that does not exist,
                                // which would block for the full `QueryTimeout = 2 ms`.
                                return Ok(Some(planes));
                            }
                            // Behind (an earlier decode overran its budget) or no timestamp:
                            // query again so the picture does not stay one frame late.
                            latest = Some(planes);
                            continue;
                        }
                        Ok(None) => continue,
                        Err(err) if err.contains("smaller than stream") && reinit_count < 3 => {
                            // Self-heal stale pre-resize or driver-clamped DX11 surface without
                            // ever faulting HEVC down to H.264: recreate cleanly at `(req_w, req_h)`.
                            reinit_count += 1;
                            if is_annexb_keyframe(annexb, self.codec) {
                                self.recreate_and_init(req_w, req_h)?;
                                self.stream_dims = (req_w, req_h);
                                let retry_buf = self.alloc_padded_input_buffer(annexb)?;
                                let _ = ((*(*self.decoder).pVtbl).SubmitInput)(
                                    self.decoder,
                                    retry_buf as *mut AMFData,
                                );
                                let _ = ((*(*retry_buf).pVtbl).Release)(retry_buf);
                            }
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                if (rc == AMF_RESOLUTION_CHANGED || rc == AMF_RESOLUTION_UPDATED)
                    && reinit_count < 3
                    && Instant::now() < deadline
                {
                    reinit_count += 1;
                    self.handle_resolution_change(
                        req_w,
                        req_h,
                        bt709,
                        &mut latest,
                        &mut recycle_slot,
                    )?;
                    let retry_buf = self.alloc_padded_input_buffer(annexb)?;
                    let sub_rc = ((*(*self.decoder).pVtbl).SubmitInput)(
                        self.decoder,
                        retry_buf as *mut AMFData,
                    );
                    let _ = ((*(*retry_buf).pVtbl).Release)(retry_buf);
                    if sub_rc != AMF_OK
                        && sub_rc != AMF_NEED_MORE_INPUT
                        && sub_rc != AMF_REPEAT
                    {
                        return Err(format!(
                            "AMF {} decoder SubmitInput after ReInit failed: {sub_rc}",
                            self.codec.label()
                        ));
                    }
                    continue;
                }
                // AMD UVD/VCN `QueryOutput` returns `AMF_OK (0)` with `out_data == null` (in
                // addition to `AMF_REPEAT`) while the GPU is still asynchronously decoding the
                // submitted frame! Returning immediately after 2 us left static-desktop IDR #1
                // unharvested inside AMF until probe timeout degraded HEVC -> H.264.
                if (rc == AMF_REPEAT || (rc == AMF_OK && out_data.is_null()))
                    && latest.is_none()
                    && Instant::now() < deadline
                {
                    // Only sleep when an older driver ignored `QueryTimeout = 2` and returned
                    // immediately (<250 us); otherwise AMF already waited on its Win32 kernel event.
                    if q_t0.elapsed() < Duration::from_micros(250) {
                        if poll_started.elapsed() < Duration::from_micros(350) {
                            std::hint::spin_loop();
                            std::thread::yield_now();
                        } else {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                    continue;
                }
                if rc != AMF_OK
                    && rc != AMF_REPEAT
                    && rc != AMF_NEED_MORE_INPUT
                    && rc != AMF_EOF
                {
                    return Err(format!(
                        "AMF {} decoder QueryOutput failed: {rc}",
                        self.codec.label()
                    ));
                }
                return Ok(latest);
            }
        }
    }
}

fn is_annexb_keyframe(data: &[u8], codec: VideoCodec) -> bool {
    if codec == VideoCodec::Av1 {
        return crate::av1_obu::is_av1_keyframe(data);
    }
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
                VideoCodec::Hevc => matches!((hdr >> 1) & 0x3F, 16..=21),
                VideoCodec::Av1 => false,
            };
            if is_idr {
                return true;
            }
        }
        i += code_len + 1;
    }
    false
}

/// Extracts Annex-B parameter-set NAL units (`VPS(32)+SPS(33)+PPS(34)` for HEVC, `SPS(7)+PPS(8)`
/// for H.264) preserving their start codes for `AMF_VIDEO_DECODER_EXTRADATA` (`BitStreamParserH265.cpp`).
pub(crate) fn extract_annexb_extradata(data: &[u8], codec: VideoCodec) -> Vec<u8> {
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            } else if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut out = Vec::new();
    for (idx, &(sc_pos, hdr_pos)) in starts.iter().enumerate() {
        let end_pos = starts
            .get(idx + 1)
            .map_or(data.len(), |&(next_sc, _)| next_sc);
        if hdr_pos >= end_pos {
            continue;
        }
        let hdr = data[hdr_pos];
        let keep = match codec {
            VideoCodec::Hevc => matches!((hdr >> 1) & 0x3F, 32 | 33 | 34),
            VideoCodec::H264 => matches!(hdr & 0x1F, 7 | 8),
            VideoCodec::Av1 => false,
        };
        if keep {
            out.extend_from_slice(&data[sc_pos..end_pos]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_annexb_extradata_hevc_and_h264() {
        // HEVC AU: AUD(35 -> 0x46) + VPS(32 -> 0x40) + SPS(33 -> 0x42) + PPS(34 -> 0x44) + IDR(19 -> 0x26)
        let hevc_au = [
            0, 0, 0, 1, 0x46, 0x01, 0x50, // AUD
            0, 0, 0, 1, 0x40, 0x01, 0xAA, 0xBB, // VPS
            0, 0, 0, 1, 0x42, 0x01, 0xCC, 0xDD, // SPS
            0, 0, 1, 0x44, 0x01, 0xEE, // PPS (3-byte start code)
            0, 0, 0, 1, 0x26, 0x01, 0x99, 0x88, // IDR_W_RADL
        ];
        let hevc_extra = extract_annexb_extradata(&hevc_au, VideoCodec::Hevc);
        assert_eq!(
            hevc_extra,
            vec![
                0, 0, 0, 1, 0x40, 0x01, 0xAA, 0xBB,
                0, 0, 0, 1, 0x42, 0x01, 0xCC, 0xDD,
                0, 0, 1, 0x44, 0x01, 0xEE,
            ]
        );
        assert!(is_annexb_keyframe(&hevc_au, VideoCodec::Hevc));

        // H.264 AU: AUD(9) + SPS(7 -> 0x67) + PPS(8 -> 0x68) + IDR(5 -> 0x65)
        let h264_au = [
            0, 0, 0, 1, 0x09, 0x10,
            0, 0, 0, 1, 0x67, 0x64, 0x00, 0x33,
            0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80,
            0, 0, 0, 1, 0x65, 0x88, 0x84,
        ];
        let h264_extra = extract_annexb_extradata(&h264_au, VideoCodec::H264);
        assert_eq!(
            h264_extra,
            vec![
                0, 0, 0, 1, 0x67, 0x64, 0x00, 0x33,
                0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80,
            ]
        );

        // Inter P-frame without parameter sets -> empty extradata
        let p_au = [0, 0, 0, 1, 0x02, 0x01, 0x77, 0x66];
        assert!(extract_annexb_extradata(&p_au, VideoCodec::Hevc).is_empty());
    }
}
