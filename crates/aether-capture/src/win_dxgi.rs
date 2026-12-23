use crate::{
    cursor_icon::{
        compute_cursor_shape_hash, decode_win32_icon_planes_to_rgba, draw_inverting_pixels,
        has_visible_rgba_pixels, recover_rgba_from_black_white_dibs,
    },
    cursor_vis::CursorVisibilityTracker,
    CaptureTick, CapturedDesktopFrame, CursorShapeData, CursorUpdate,
};
use anyhow::Context;
use bytes::{Bytes, BytesMut};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use windows::{
    core::{Interface, HRESULT},
    Win32::{
        Foundation::{BOOL, LUID, RECT},
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0},
            Direct3D11::{
                D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Multithread,
                ID3D11Resource, ID3D11Texture2D, D3D11_BIND_RENDER_TARGET,
                D3D11_BIND_SHADER_RESOURCE, D3D11_BOX, D3D11_CPU_ACCESS_READ,
                D3D11_CPU_ACCESS_WRITE, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
                D3D11_MAP_WRITE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
                D3D11_USAGE_STAGING,
            },
            Dxgi::{
                Common::{
                    DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_R10G10B10A2_UNORM,
                    DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_FORMAT_R8G8B8A8_UNORM,
                    DXGI_FORMAT_R8G8B8A8_UNORM_SRGB, DXGI_SAMPLE_DESC,
                },
                CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIDevice, IDXGIFactory1,
                IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
                DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_NOT_FOUND,
                DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
                DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
                DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR,
                DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
            },
        },
    },
};

/// Number of VRAM textures in the capture ring. Using 4 reference-counted (`Arc`) slots allocated
/// lazily keeps integrated-GPU unified memory low (~42 MB steady-state at 2.8K) while preventing
/// `CopyResource` from overwriting a texture still held in `LatestFrameSlot` or `VideoProcessorBlt`.
const GPU_RING_SLOTS: usize = 5;

const DXGI_ERROR_INVALID_CALL_HR: HRESULT = HRESULT(0x887A0001u32 as i32);
const DXGI_ERROR_UNSUPPORTED_HR: HRESULT = HRESULT(0x887A0004u32 as i32);
const DXGI_ERROR_NOT_CURRENTLY_AVAILABLE_HR: HRESULT = HRESULT(0x887A0022u32 as i32);
const DXGI_ERROR_SESSION_DISCONNECTED_HR: HRESULT = HRESULT(0x887A0028u32 as i32);
const E_ACCESSDENIED_HR: HRESULT = HRESULT(0x80070005u32 as i32);
const E_INVALIDARG_HR: HRESULT = HRESULT(0x80070057u32 as i32);

const GDI_FALLBACK_MIN_INTERVAL: Duration = Duration::from_millis(16);
const GDI_DXGI_RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(2);
const GDI_DESKTOP_RECHECK_INTERVAL: Duration = Duration::from_millis(250);
const GDI_SRCCOPY_CAPTUREBLT: u32 = 0x00CC_0020 | 0x4000_0000;

const MONITOR_OFF_WAKE_PULSE_DELAY: Duration = Duration::from_millis(600);
const MONITOR_OFF_PROBE_DELAY: Duration = Duration::from_millis(1600);
const MONITOR_OFF_GDI_HOLD_LIMIT: Duration = Duration::from_millis(2400);
const ZERO_OUTPUTS_OFF_GRACE: Duration = Duration::from_millis(500);

const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
const ES_CONTINUOUS: u32 = 0x8000_0000;
const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;
const POWER_REQUEST_CONTEXT_SIMPLE_STRING: u32 = 0x0000_0001;
const POWER_REQUEST_DISPLAY_REQUIRED: i32 = 0;
const POWER_REQUEST_SYSTEM_REQUIRED: i32 = 1;

#[repr(C)]
#[derive(Copy, Clone)]
struct PowerReasonDetailed {
    localized_reason_module: isize,
    localized_reason_id: u32,
    reason_string_count: u32,
    reason_strings: *const *const u16,
}

#[repr(C)]
union PowerReasonUnion {
    detailed: PowerReasonDetailed,
    simple_reason_string: *const u16,
}

#[repr(C)]
struct PowerReasonContext {
    version: u32,
    flags: u32,
    reason: PowerReasonUnion,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct WinMouseInput {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct WinInput {
    r#type: u32,
    mi: WinMouseInput,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<WinInput>() == 40);

/// Re-attaches the calling thread to the active Windows input desktop (`Default` or `Winlogon`
/// for Lock Screen / UAC Secure Desktop) and returns its name when access is permitted.
/// Returns `None` when `OpenInputDesktop` is denied (e.g., non-SYSTEM process while `Winlogon`
/// Secure Desktop is active).
pub fn rebind_thread_to_input_desktop() -> Option<String> {
    #[link(name = "user32")]
    extern "system" {
        fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> isize;
        fn SetThreadDesktop(h_desktop: isize) -> i32;
        fn CloseDesktop(h_desktop: isize) -> i32;
        fn GetUserObjectInformationW(
            h_obj: isize,
            n_index: i32,
            pv_info: *mut std::ffi::c_void,
            n_length: u32,
            lpn_length_needed: *mut u32,
        ) -> i32;
    }
    const DF_ALLOWOTHERACCOUNTHOOK: u32 = 0x0001;
    const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
    const DESKTOP_SWITCH_AND_IO: u32 = 0x01FF;
    const DESKTOP_READ_SWITCH: u32 = 0x0101;
    const UOI_NAME: i32 = 2;
    unsafe {
        let mut hdesk = OpenInputDesktop(DF_ALLOWOTHERACCOUNTHOOK, 0, GENERIC_ALL_ACCESS);
        if hdesk == 0 {
            hdesk = OpenInputDesktop(0, 0, DESKTOP_SWITCH_AND_IO);
        }
        if hdesk == 0 {
            hdesk = OpenInputDesktop(0, 0, DESKTOP_READ_SWITCH);
        }
        if hdesk == 0 {
            return None;
        }
        let mut buf = [0u16; 128];
        let mut needed: u32 = 0;
        let name = if GetUserObjectInformationW(
            hdesk,
            UOI_NAME,
            buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            (buf.len() * 2) as u32,
            &mut needed,
        ) != 0
        {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        } else {
            String::new()
        };
        let _ = SetThreadDesktop(hdesk);
        let _ = CloseDesktop(hdesk);
        Some(name)
    }
}

/// Refreshes Windows display power state and sends a paired zero-net-displacement (`+1, -1`)
/// relative mouse wake pulse on the active input desktop (`Default` or `Winlogon`). Windows 10/11
/// `Console lock display off timeout` ignores `(0, 0)` mouse moves, whereas a paired `+1/-1` move
/// exits DPMS standby reliably without shifting the user's cursor.
pub fn pulse_display_wake() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetThreadExecutionState(es_flags: u32) -> u32;
    }
    #[link(name = "user32")]
    extern "system" {
        fn SendInput(c_inputs: u32, p_inputs: *const WinInput, cb_size: i32) -> u32;
    }
    const INPUT_MOUSE: u32 = 0;
    const MOUSEEVENTF_MOVE: u32 = 0x0001;
    let _ = rebind_thread_to_input_desktop();
    unsafe {
        let _ = SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
        let inputs = [
            WinInput {
                r#type: INPUT_MOUSE,
                mi: WinMouseInput {
                    dx: 1,
                    dy: 0,
                    mouse_data: 0,
                    dw_flags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
            WinInput {
                r#type: INPUT_MOUSE,
                mi: WinMouseInput {
                    dx: -1,
                    dy: 0,
                    mouse_data: 0,
                    dw_flags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        ];
        let _ = SendInput(2, inputs.as_ptr(), std::mem::size_of::<WinInput>() as i32);
    }
}

/// RAII Windows display/system power request guard held for the lifetime of an active remote
/// desktop capture session. Wakes monitors out of DPMS sleep on connect and prevents Windows from
/// turning off the display or entering standby mid-session; automatically releases on disconnect.
pub struct DisplayWakeGuard {
    power_req: isize,
    display_held: bool,
    system_held: bool,
}

// The underlying kernel handle is released once on Drop and never mutated concurrently.
unsafe impl Send for DisplayWakeGuard {}

impl DisplayWakeGuard {
    pub fn activate() -> Self {
        #[link(name = "kernel32")]
        extern "system" {
            fn PowerCreateRequest(context: *const PowerReasonContext) -> isize;
            fn PowerSetRequest(power_request: isize, request_type: i32) -> i32;
            fn SetThreadExecutionState(es_flags: u32) -> u32;
        }
        let reason_w: Vec<u16> = "AetherDesk remote desktop session active\0"
            .encode_utf16()
            .collect();
        let ctx = PowerReasonContext {
            version: POWER_REQUEST_CONTEXT_VERSION,
            flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
            reason: PowerReasonUnion {
                simple_reason_string: reason_w.as_ptr(),
            },
        };
        let mut power_req = 0isize;
        let mut display_held = false;
        let mut system_held = false;
        unsafe {
            let h = PowerCreateRequest(&ctx);
            if h != 0 && h != -1 {
                power_req = h;
                display_held = PowerSetRequest(h, POWER_REQUEST_DISPLAY_REQUIRED) != 0;
                system_held = PowerSetRequest(h, POWER_REQUEST_SYSTEM_REQUIRED) != 0;
            }
            let _ = SetThreadExecutionState(
                ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED,
            );
        }
        pulse_display_wake();
        tracing::info!(
            "Windows DisplayWakeGuard activated (power_req={}, display={}, system={})",
            power_req != 0,
            display_held,
            system_held
        );
        Self {
            power_req,
            display_held,
            system_held,
        }
    }
}

impl Drop for DisplayWakeGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn PowerClearRequest(power_request: isize, request_type: i32) -> i32;
            fn CloseHandle(h_object: isize) -> i32;
            fn SetThreadExecutionState(es_flags: u32) -> u32;
        }
        unsafe {
            let _ = SetThreadExecutionState(ES_CONTINUOUS);
            if self.power_req != 0 && self.power_req != -1 {
                if self.display_held {
                    let _ = PowerClearRequest(self.power_req, POWER_REQUEST_DISPLAY_REQUIRED);
                }
                if self.system_held {
                    let _ = PowerClearRequest(self.power_req, POWER_REQUEST_SYSTEM_REQUIRED);
                }
                let _ = CloseHandle(self.power_req);
            }
        }
        tracing::debug!("Windows DisplayWakeGuard released");
    }
}

/// Fast vectorized check for whether a 32-bpp BGRA frame contains any non-black RGB pixel.
/// Used to distinguish a real motionless desktop (GDI captures wallpaper/taskbar) from a
/// physically powered-off HDMI monitor where DWM has no active scanout surface (all-zero RGB).
fn has_non_black_rgb_pixels(bgra: &[u8]) -> bool {
    const RGB_MASK_TWO_PIXELS: u64 = 0x00FF_FFFF_00FF_FFFF;
    let chunks = bgra.chunks_exact(8);
    let rem = chunks.remainder();
    for c in chunks {
        let word = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        if (word & RGB_MASK_TWO_PIXELS) != 0 {
            return true;
        }
    }
    for px in rem.chunks_exact(4) {
        if (px[0] | px[1] | px[2]) != 0 {
            return true;
        }
    }
    false
}

/// Persistent zero-allocation GDI `BitBlt` -> `D3D11_USAGE_STAGING` fallback surface used
/// seamlessly whenever Windows DWM's 4-process `IDXGIOutputDuplication` cap or a third-party
/// remote desktop app (`UU远程` / `ToDesk` / `RustDesk` / `Parsec` / `Sunshine` / `OBS`) makes
/// `DuplicateOutput` temporarily unavailable (`0x887A0022` / `0x887A0004` / `E_ACCESSDENIED`).
struct GdiFallbackResources {
    mem_dc: isize,
    dib_bitmap: isize,
    old_obj: isize,
    bits_ptr: *mut u8,
    dims: (u32, u32),
    upload_staging: Option<ID3D11Texture2D>,
    last_digest: Option<[u8; 32]>,
    last_capture_at: Instant,
    last_dupl_probe_at: Instant,
    last_desktop_check_at: Instant,
    active_logged: bool,
    consecutive_blt_failures: u32,
    dupl_probe_attempts: u32,
}

// `DxgiCapturer` is exclusively owned by a single capture thread (`bits_ptr` is never shared).
unsafe impl Send for GdiFallbackResources {}

impl GdiFallbackResources {
    fn new(now: Instant) -> Self {
        Self {
            mem_dc: 0,
            dib_bitmap: 0,
            old_obj: 0,
            bits_ptr: std::ptr::null_mut(),
            dims: (0, 0),
            upload_staging: None,
            last_digest: None,
            last_capture_at: now
                .checked_sub(GDI_FALLBACK_MIN_INTERVAL)
                .unwrap_or(now),
            last_dupl_probe_at: now,
            last_desktop_check_at: now,
            active_logged: false,
            consecutive_blt_failures: 0,
            dupl_probe_attempts: 0,
        }
    }

    fn release_gdi_surface(&mut self) {
        #[link(name = "gdi32")]
        extern "system" {
            fn SelectObject(hdc: isize, h: isize) -> isize;
            fn DeleteObject(ho: isize) -> i32;
            fn DeleteDC(hdc: isize) -> i32;
        }
        unsafe {
            if self.mem_dc != 0 && self.old_obj != 0 {
                let _ = SelectObject(self.mem_dc, self.old_obj);
                self.old_obj = 0;
            }
            if self.dib_bitmap != 0 {
                let _ = DeleteObject(self.dib_bitmap);
                self.dib_bitmap = 0;
            }
            if self.mem_dc != 0 {
                let _ = DeleteDC(self.mem_dc);
                self.mem_dc = 0;
            }
        }
        self.bits_ptr = std::ptr::null_mut();
        self.dims = (0, 0);
    }

    fn reset_device_resources(&mut self) {
        self.upload_staging = None;
        self.last_digest = None;
        self.active_logged = false;
    }

    fn ensure_dib(&mut self, w: u32, h: u32) -> bool {
        if w == 0 || h == 0 {
            return false;
        }
        if self.dims == (w, h)
            && self.mem_dc != 0
            && self.dib_bitmap != 0
            && !self.bits_ptr.is_null()
        {
            return true;
        }
        self.release_gdi_surface();

        #[repr(C)]
        struct RawBmiHeader {
            bi_size: u32,
            bi_width: i32,
            bi_height: i32,
            bi_planes: u16,
            bi_bit_count: u16,
            bi_compression: u32,
            bi_size_image: u32,
            bi_x_pels_per_meter: i32,
            bi_y_pels_per_meter: i32,
            bi_clr_used: u32,
            bi_clr_important: u32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(h_wnd: isize) -> isize;
            fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn CreateCompatibleDC(hdc: isize) -> isize;
            fn DeleteDC(hdc: isize) -> i32;
            fn CreateDIBSection(
                hdc: isize,
                pbmi: *const std::ffi::c_void,
                usage: u32,
                ppv_bits: *mut *mut u8,
                h_section: isize,
                offset: u32,
            ) -> isize;
            fn SelectObject(hdc: isize, h: isize) -> isize;
            fn DeleteObject(ho: isize) -> i32;
        }

        unsafe {
            let screen_dc = GetDC(0);
            if screen_dc == 0 {
                return false;
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            let _ = ReleaseDC(0, screen_dc);
            if mem_dc == 0 {
                return false;
            }
            let bmi = RawBmiHeader {
                bi_size: std::mem::size_of::<RawBmiHeader>() as u32,
                bi_width: w as i32,
                bi_height: -(h as i32), // top-down BGRA
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: 0, // BI_RGB
                bi_size_image: (w.saturating_mul(h).saturating_mul(4)),
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            };
            let mut bits_ptr: *mut u8 = std::ptr::null_mut();
            let dib = CreateDIBSection(
                mem_dc,
                (&bmi as *const RawBmiHeader).cast::<std::ffi::c_void>(),
                0, // DIB_RGB_COLORS
                &mut bits_ptr,
                0,
                0,
            );
            if dib == 0 || bits_ptr.is_null() {
                if dib != 0 {
                    let _ = DeleteObject(dib);
                }
                let _ = DeleteDC(mem_dc);
                return false;
            }
            let old_obj = SelectObject(mem_dc, dib);
            self.mem_dc = mem_dc;
            self.dib_bitmap = dib;
            self.old_obj = old_obj;
            self.bits_ptr = bits_ptr;
            self.dims = (w, h);
            self.last_digest = None;
            true
        }
    }
}

impl Drop for GdiFallbackResources {
    fn drop(&mut self) {
        self.release_gdi_surface();
    }
}

static NEXT_DEVICE_GEN: AtomicU64 = AtomicU64::new(1);

/// RAII guard ensuring `IDXGIOutputDuplication::ReleaseFrame` is always invoked under the
/// shared `ID3D11Multithread` lock once `AcquireNextFrame` succeeds, preventing WDDM/UMD
/// (`atidxx64.dll`) surface-unmap races against `VideoProcessorBlt` and `AMF::SubmitInput`.
struct FrameReleaseGuard(Option<IDXGIOutputDuplication>, Option<ID3D11Multithread>);

impl FrameReleaseGuard {
    fn release_explicit(&mut self) -> windows::core::Result<()> {
        if let Some(dupl) = self.0.take() {
            let _lock = D3d11LockGuard::acquire_cached(self.1.as_ref());
            unsafe { dupl.ReleaseFrame() }
        } else {
            Ok(())
        }
    }
}

impl Drop for FrameReleaseGuard {
    fn drop(&mut self) {
        if let Some(dupl) = self.0.take() {
            let _lock = D3d11LockGuard::acquire_cached(self.1.as_ref());
            unsafe {
                let _ = dupl.ReleaseFrame();
            }
        }
    }
}

struct D3d11LockGuard(Option<ID3D11Multithread>);

impl D3d11LockGuard {
    #[inline]
    fn acquire_cached(mt: Option<&ID3D11Multithread>) -> Self {
        let cloned = mt.cloned();
        if let Some(ref lock) = cloned {
            unsafe {
                lock.Enter();
            }
        }
        Self(cloned)
    }
}

impl Drop for D3d11LockGuard {
    fn drop(&mut self) {
        if let Some(ref lock) = self.0 {
            unsafe {
                lock.Leave();
            }
        }
    }
}

/// Queries the active Windows 11/10 HDR SDR-content white level scale (`W = sdr_white_nits / 80.0`)
/// for the display output identified by GDI name (`\\.\DISPLAYn`). Returns `1.0` (80 nits) when
/// SDR mode is active or the OS query is unavailable.
fn query_monitor_sdr_white_scale(device_name: &str) -> f32 {
    use windows::Win32::Devices::Display::{
        DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QueryDisplayConfig,
        DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, DISPLAYCONFIG_DEVICE_INFO_HEADER,
        DISPLAYCONFIG_DEVICE_INFO_TYPE, DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_PATH_INFO,
        DISPLAYCONFIG_SOURCE_DEVICE_NAME, QDC_ONLY_ACTIVE_PATHS,
    };
    use windows::Win32::Foundation::ERROR_SUCCESS;

    const DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL_RAW: i32 = 11;

    #[repr(C)]
    struct DisplayConfigSdrWhiteLevel {
        header: DISPLAYCONFIG_DEVICE_INFO_HEADER,
        sdr_white_level: u32,
    }

    if device_name.is_empty() {
        return 1.0;
    }
    unsafe {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        if GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut path_count, &mut mode_count)
            != ERROR_SUCCESS
            || path_count == 0
        {
            return 1.0;
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        if QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut path_count,
            paths.as_mut_ptr(),
            &mut mode_count,
            modes.as_mut_ptr(),
            None,
        ) != ERROR_SUCCESS
        {
            return 1.0;
        }
        paths.truncate(path_count as usize);
        for path in &paths {
            let mut src_name = DISPLAYCONFIG_SOURCE_DEVICE_NAME {
                header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                    r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
                    size: std::mem::size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>() as u32,
                    adapterId: path.sourceInfo.adapterId,
                    id: path.sourceInfo.id,
                },
                ..Default::default()
            };
            if DisplayConfigGetDeviceInfo(&mut src_name.header) == 0 {
                let len = src_name
                    .viewGdiDeviceName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(src_name.viewGdiDeviceName.len());
                let gdi = String::from_utf16_lossy(&src_name.viewGdiDeviceName[..len]);
                if gdi.eq_ignore_ascii_case(device_name) {
                    let mut req = DisplayConfigSdrWhiteLevel {
                        header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                            r#type: DISPLAYCONFIG_DEVICE_INFO_TYPE(
                                DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL_RAW,
                            ),
                            size: std::mem::size_of::<DisplayConfigSdrWhiteLevel>() as u32,
                            adapterId: path.targetInfo.adapterId,
                            id: path.targetInfo.id,
                        },
                        sdr_white_level: 1000,
                    };
                    if DisplayConfigGetDeviceInfo(&mut req.header) == 0 && req.sdr_white_level > 0 {
                        return (req.sdr_white_level as f32 / 1000.0).clamp(1.0, 12.5);
                    }
                    break;
                }
            }
        }
    }
    1.0
}

/// Handle to a VRAM-resident desktop `BGRA` (or HDR FP16) texture on the display adapter's `ID3D11Device`.
#[derive(Debug, Clone)]
pub struct GpuDesktopTexture {
    pub device: ID3D11Device,
    pub context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    pub texture: Arc<ID3D11Texture2D>,
    pub adapter_luid: LUID,
    pub device_generation: u64,
    /// Active monitor's Windows SDR white-level scale (`W = sdr_white_nits / 80.0`, default `1.0`).
    pub sdr_white_scale: f32,
    staging_cache: Arc<Mutex<Option<ID3D11Texture2D>>>,
}

impl GpuDesktopTexture {
    /// Lazily copies the VRAM texture into a reusable staging surface and maps it to CPU memory.
    pub fn read_bgra_bytes(&self, width: u32, height: u32) -> anyhow::Result<Bytes> {
        let _lock = D3d11LockGuard::acquire_cached(self.multithread.as_ref());
        let mut cache = self
            .staging_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        unsafe {
            read_texture_to_cpu(
                &self.device,
                &self.context,
                &self.texture,
                &mut cache,
                width,
                height,
                self.sdr_white_scale,
            )
        }
    }
}

/// Returns the true count of active DXGI display outputs (may be `0` on a headless host).
pub fn enumerate_physical_monitor_count() -> u8 {
    unsafe {
        let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() else {
            return 0;
        };
        let mut total: u8 = 0;
        let mut a_idx = 0u32;
        while let Ok(adapter) = factory.EnumAdapters1(a_idx) {
            let mut o_idx = 0u32;
            while adapter.EnumOutputs(o_idx).is_ok() {
                total = total.saturating_add(1);
                o_idx += 1;
            }
            a_idx += 1;
        }
        total
    }
}

pub fn enumerate_monitor_count() -> u8 {
    enumerate_physical_monitor_count().max(1)
}

/// Queries primary DXGI output pixel dimensions (`DesktopCoordinates`), used as a reliable fallback
/// when `GetSystemMetrics` returns `0` during a Lock Screen / `WinSta0\Winlogon` desktop switch.
pub fn primary_output_dimensions() -> Option<(u32, u32)> {
    unsafe {
        let factory = CreateDXGIFactory1::<IDXGIFactory1>().ok()?;
        let adapter = factory.EnumAdapters1(0).ok()?;
        let output = adapter.EnumOutputs(0).ok()?;
        let desc = output.GetDesc().ok()?;
        let w = desc.DesktopCoordinates.right - desc.DesktopCoordinates.left;
        let h = desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top;
        if w >= 320 && h >= 200 {
            Some((w as u32, h as u32))
        } else {
            None
        }
    }
}

/// Finds the flat DXGI monitor index whose `DXGI_OUTPUT_DESC.DeviceName` matches `device_name`
/// (e.g. `\\.\DISPLAY2`).
pub fn find_monitor_index_by_device_name(device_name: &str) -> Option<u32> {
    find_output_by(|_, name| name.eq_ignore_ascii_case(device_name)).map(|(idx, _)| idx)
}

/// Non-blocking out-of-band DXGI scanout probe for a pre-existing "fake-online" physical monitor
/// (`\\.\DISPLAYn`). Uses an isolated temporary `ID3D11Device` (zero lock contention with the live
/// capture/encoder pipeline) and checks whether DWM is actively presenting frames onto
/// `device_name`, distinguishing a physically powered-ON HDMI monitor from a powered-OFF
/// fake-online monitor that stays attached in GDI with 0 frames.
pub fn probe_output_is_actively_presenting(device_name: &str) -> bool {
    let _ = rebind_thread_to_input_desktop();
    unsafe {
        let Ok(ordered) = enumerate_ordered_dxgi_outputs() else {
            return false;
        };
        let Some((adapter1, output1, _)) = ordered
            .into_iter()
            .find(|(_, _, name)| name.eq_ignore_ascii_case(device_name))
        else {
            return false;
        };
        let Ok(base_adapter) = adapter1.cast::<IDXGIAdapter>() else {
            return false;
        };
        let mut device_opt: Option<ID3D11Device> = None;
        let mut context_opt: Option<ID3D11DeviceContext> = None;
        if D3D11CreateDevice(
            Some(&base_adapter),
            D3D_DRIVER_TYPE_UNKNOWN,
            None,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device_opt),
            None,
            Some(&mut context_opt),
        )
        .is_err()
        {
            return false;
        }
        let Some(device) = device_opt else {
            return false;
        };
        let Ok(dupl) = output1.DuplicateOutput(&device) else {
            return false;
        };
        let mut presented = false;
        for _ in 0..2 {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut res_opt: Option<IDXGIResource> = None;
            match dupl.AcquireNextFrame(45, &mut info, &mut res_opt) {
                Ok(()) => {
                    let has_frame = info.LastPresentTime != 0 || info.AccumulatedFrames > 0;
                    let _ = dupl.ReleaseFrame();
                    if has_frame {
                        presented = true;
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        presented
    }
}

/// GDI device name of the output at flat DXGI index `index`.
pub fn device_name_at_index(index: u32) -> Option<String> {
    find_output_by(|idx, _| idx == index).map(|(_, name)| name)
}

/// Enumerates all active DXGI display outputs across every adapter in deterministic desktop order:
/// Primary display (`DesktopCoordinates == (0, 0)`) is ALWAYS index `0` (`屏幕 1`), followed by
/// extended secondary displays ordered left-to-right (`left`, `top`, adapter enumeration order).
/// Prevents newly attached virtual displays on another adapter from shifting Screen 1 away from `0`.
unsafe fn enumerate_ordered_dxgi_outputs(
) -> anyhow::Result<Vec<(IDXGIAdapter1, IDXGIOutput1, String)>> {
    let factory: IDXGIFactory1 = CreateDXGIFactory1().context("CreateDXGIFactory1 failed")?;
    let mut entries: Vec<(bool, i32, i32, usize, IDXGIAdapter1, IDXGIOutput1, String)> =
        Vec::new();
    let mut raw_order = 0usize;
    let mut a_idx = 0u32;
    while let Ok(adapter) = factory.EnumAdapters1(a_idx) {
        let mut o_idx = 0u32;
        while let Ok(output) = adapter.EnumOutputs(o_idx) {
            if let Ok(out1) = output.cast::<IDXGIOutput1>() {
                let (name, left, top) = if let Ok(desc) = out1.GetDesc() {
                    let len = desc
                        .DeviceName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.DeviceName.len());
                    (
                        String::from_utf16_lossy(&desc.DeviceName[..len]),
                        desc.DesktopCoordinates.left,
                        desc.DesktopCoordinates.top,
                    )
                } else {
                    (String::new(), 0, 0)
                };
                let not_primary_origin = !(left == 0 && top == 0);
                entries.push((
                    not_primary_origin,
                    left,
                    top,
                    raw_order,
                    adapter.clone(),
                    out1,
                    name,
                ));
                raw_order += 1;
            }
            o_idx += 1;
        }
        a_idx += 1;
    }
    entries.sort_by_key(|e| (e.0, e.1, e.2, e.3));
    Ok(entries
        .into_iter()
        .map(|(_, _, _, _, adp, out1, name)| (adp, out1, name))
        .collect())
}

fn find_output_by(pred: impl Fn(u32, &str) -> bool) -> Option<(u32, String)> {
    unsafe {
        let ordered = enumerate_ordered_dxgi_outputs().ok()?;
        for (idx, (_, _, name)) in ordered.into_iter().enumerate() {
            let flat_idx = idx as u32;
            if pred(flat_idx, &name) {
                return Some((flat_idx, name));
            }
        }
        None
    }
}

/// How long a name-bound capture tolerates its output being absent (IddCx mode switch, monitor
/// re-arrival) before falling back to index-based selection.
const BOUND_OUTPUT_GRACE: Duration = Duration::from_millis(450);

pub struct DxgiCapturer {
    monitor_index: u32,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    multithread: Option<ID3D11Multithread>,
    device_generation: u64,
    output: IDXGIOutput1,
    dupl: Option<IDXGIOutputDuplication>,
    adapter_luid: LUID,
    gpu_ring: [Option<Arc<ID3D11Texture2D>>; GPU_RING_SLOTS],
    ring_cursor: usize,
    ring_dims: (u32, u32),
    ring_format: DXGI_FORMAT,
    canvas_tex: Option<Arc<ID3D11Texture2D>>,
    canvas_dims: (u32, u32),
    canvas_format: DXGI_FORMAT,
    canvas_valid: bool,
    dirty_rects_buf: Vec<RECT>,
    move_rects_buf: Vec<DXGI_OUTDUPL_MOVE_RECT>,
    gdi_fallback: GdiFallbackResources,
    staging_cache: Arc<Mutex<Option<ID3D11Texture2D>>>,
    has_captured_initial: bool,
    needs_static_refresh: bool,
    dupl_opened_at: Instant,
    width: u32,
    height: u32,
    desktop_rect: (i32, i32, i32, i32),
    epoch: Instant,
    pointer_buf: Vec<u8>,
    last_hotspot: (i32, i32),
    last_cursor_pos: (i32, i32),
    last_cursor_visible: bool,
    logged_emitted_vis: Option<bool>,
    cursor_vis: CursorVisibilityTracker,
    last_win32_hcursor: isize,
    pending_hcursor_change: Option<(isize, Instant)>,
    force_hcursor_refresh: bool,
    last_win32_shape_poll_at: Instant,
    consecutive_reacquires: u32,
    reacquire_generation: u64,
    desktop_switch_generation: u64,
    attached_desktop_name: String,
    quiet_same_device_reacquires: u64,
    last_reacquire_summary_at: Instant,
    /// GDI name (`\\.\DISPLAYn`) this capture is pinned to. Flat DXGI indices float whenever any
    /// app hot-plugs a virtual screen, so every re-acquire re-resolves the index by name.
    bound_name: Option<String>,
    bound_missing_since: Option<Instant>,
    initial_wake_pulsed: bool,
    initial_gdi_probed: bool,
    zero_outputs_since: Option<Instant>,
    display_appears_powered_off: bool,
    /// Number of real DWM frames delivered by `IDXGIOutputDuplication::AcquireNextFrame` on the
    /// current output / Windows desktop (strictly excludes one-shot GDI BitBlt probe frames so a
    /// stale Lock Screen wallpaper on a powered-off fake-online monitor cannot silence takeover).
    dxgi_presented_frames: u64,
    /// Timestamp of the first remote user input observed while `dxgi_presented_frames == 0`.
    remote_input_since_no_dxgi: Option<Instant>,
    input_wake_pulsed: bool,
    /// `true` when `OpenInputDesktop` is denied AND `DuplicateOutput` fails with `E_ACCESSDENIED`
    /// (non-SYSTEM GUI host while Windows Lock Screen / UAC Secure Desktop is active).
    secure_desktop_blocked: bool,
    /// Cached Windows HDR SDR-content white level scale (`W = sdr_white_nits / 80.0`).
    sdr_white_scale: f32,
    last_sdr_white_poll_at: Instant,
}

fn output_desc_device_name(
    desc: &windows::Win32::Graphics::Dxgi::DXGI_OUTPUT_DESC,
) -> String {
    let len = desc
        .DeviceName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(desc.DeviceName.len());
    String::from_utf16_lossy(&desc.DeviceName[..len])
}

impl DxgiCapturer {
    pub fn new(target_monitor_index: u32) -> anyhow::Result<Self> {
        Self::new_bound(target_monitor_index, device_name_at_index(target_monitor_index))
    }

    /// Opens the output whose `DXGI_OUTPUT_DESC.DeviceName` equals `device_name` and keeps the
    /// capture pinned to it across re-acquires.
    pub fn open_device(device_name: &str) -> anyhow::Result<Self> {
        let idx = find_monitor_index_by_device_name(device_name)
            .with_context(|| format!("display output {device_name} not found in DXGI"))?;
        Self::new_bound(idx, Some(device_name.to_string()))
    }

    pub fn device_name(&self) -> Option<&str> {
        self.bound_name.as_deref()
    }

    pub fn monitor_index(&self) -> u32 {
        if let Some(ref name) = self.bound_name {
            if let Some(live_idx) = find_monitor_index_by_device_name(name) {
                return live_idx;
            }
        }
        self.monitor_index
    }

    pub fn desktop_switch_generation(&self) -> u64 {
        self.desktop_switch_generation
    }

    pub fn display_appears_powered_off(&self) -> bool {
        self.display_appears_powered_off
    }

    pub fn clear_display_powered_off_flag(&mut self) {
        self.display_appears_powered_off = false;
        self.remote_input_since_no_dxgi = None;
        self.input_wake_pulsed = false;
    }

    pub fn note_remote_input(&mut self) {
        if self.dxgi_presented_frames == 0 && !self.secure_desktop_blocked {
            self.remote_input_since_no_dxgi
                .get_or_insert_with(Instant::now);
        }
    }

    pub fn is_secure_desktop_blocked(&self) -> bool {
        self.secure_desktop_blocked
    }

    /// Switches capture to `target_monitor_index`, reusing the existing `ID3D11Device` whenever
    /// the target display lives on the same physical GPU adapter (`adapter_luid`). Avoids bumping
    /// `device_generation` so NVENC/AMF/oneVPL encoders stay hot across Screen 1 <-> Screen 2
    /// switches instead of spending 300-1,000 ms tearing down and reopening hardware sessions.
    pub fn switch_monitor_in_place(&mut self, target_monitor_index: u32) -> anyhow::Result<()> {
        let name = device_name_at_index(target_monitor_index);
        self.switch_bound_in_place(target_monitor_index, name)
    }

    /// Switches capture directly to `device_name` (`\\.\DISPLAYn`), reusing the existing
    /// `ID3D11Device` when the output is on the same GPU adapter.
    pub fn switch_device_in_place(&mut self, device_name: &str) -> anyhow::Result<()> {
        let idx = find_monitor_index_by_device_name(device_name)
            .with_context(|| format!("display output {device_name} not found in DXGI"))?;
        self.switch_bound_in_place(idx, Some(device_name.to_string()))
    }

    fn switch_bound_in_place(
        &mut self,
        target_monitor_index: u32,
        new_bound_name: Option<String>,
    ) -> anyhow::Result<()> {
        ensure_capture_thread_per_monitor_dpi_v2();
        let live_desk = Self::rebind_thread_to_input_desktop();
        if let Some(d) = live_desk {
            self.secure_desktop_blocked = false;
            if !d.is_empty() && d != self.attached_desktop_name {
                self.gdi_fallback.release_gdi_surface();
                self.attached_desktop_name = d;
            }
        }
        unsafe {
            if self.device.GetDeviceRemovedReason().is_ok() {
                if let Ok((adapter1, output1)) = Self::find_monitor_output(target_monitor_index) {
                    let new_luid = adapter1
                        .GetDesc1()
                        .map(|d| d.AdapterLuid)
                        .unwrap_or_default();
                    if new_luid.LowPart == self.adapter_luid.LowPart
                        && new_luid.HighPart == self.adapter_luid.HighPart
                    {
                        self.dupl = None;
                        // `DuplicateOutput` is free-threaded and performs synchronous ALPC to DWM
                        // (500–4000 ms during Lock Screen / DPMS / VDD switches); NEVER hold
                        // `ID3D11Multithread` across it or the hardware encoder thread freezes.
                        let new_dupl = output1.DuplicateOutput(&self.device);
                        match new_dupl {
                            Ok(dupl) => {
                                self.monitor_index = target_monitor_index;
                                self.bound_name = new_bound_name;
                                self.bound_missing_since = None;
                                self.has_captured_initial = false;
                                self.initial_wake_pulsed = false;
                                self.initial_gdi_probed = false;
                                self.zero_outputs_since = None;
                                self.display_appears_powered_off = false;
                                self.dxgi_presented_frames = 0;
                                self.remote_input_since_no_dxgi = None;
                                self.input_wake_pulsed = false;
                                self.secure_desktop_blocked = false;
                                self.canvas_tex = None;
                                self.canvas_dims = (0, 0);
                                self.canvas_valid = false;
                                self.consecutive_reacquires = 0;
                                self.gdi_fallback.last_digest = None;
                                self.gdi_fallback.active_logged = false;
                                self.gdi_fallback.dupl_probe_attempts = 0;
                                self.install_reacquired_dupl(output1, dupl, false);
                                let (_, init_pos, _, init_flags) = query_global_win32_cursor_full();
                                let (can_bake, is_virtual, trails, gdi_name, adapter_id) =
                                    classify_output_software_bake(&self.output);
                                self.cursor_vis.reset_for_output_change_with_capability(
                                    init_pos,
                                    Instant::now(),
                                    can_bake,
                                );
                                self.logged_emitted_vis = None;
                                self.force_hcursor_refresh = true;
                                self.sdr_white_scale = query_monitor_sdr_white_scale(&gdi_name);
                                self.last_sdr_white_poll_at = Instant::now();
                                tracing::info!(
                                    "DXGI switched output in-place on existing D3D11Device ({}x{}, zero encoder teardown); cursor policy on '{}': adapter='{}', virtual_output={}, pointer_trails={}, can_software_bake={}, mouse_present={}, cursor_flags=0x{:x}",
                                    self.width,
                                    self.height,
                                    gdi_name,
                                    adapter_id,
                                    is_virtual,
                                    trails,
                                    can_bake,
                                    is_physical_mouse_present(),
                                    init_flags
                                );
                                return Ok(());
                            }
                            Err(e) if Self::is_transient_dupl_error(e.code()) => {
                                let (w, h, rect) = Self::query_output_desc_geometry(&output1);
                                self.monitor_index = target_monitor_index;
                                self.bound_name = new_bound_name;
                                self.bound_missing_since = None;
                                self.output = output1;
                                self.dupl = None;
                                self.width = w;
                                self.height = h;
                                self.desktop_rect = rect;
                                self.has_captured_initial = false;
                                self.initial_wake_pulsed = false;
                                self.initial_gdi_probed = false;
                                self.zero_outputs_since = None;
                                self.display_appears_powered_off = false;
                                self.dxgi_presented_frames = 0;
                                self.remote_input_since_no_dxgi = None;
                                self.input_wake_pulsed = false;
                                self.dupl_opened_at = Instant::now();
                                self.canvas_tex = None;
                                self.canvas_dims = (0, 0);
                                self.canvas_valid = false;
                                self.needs_static_refresh = true;
                                self.force_hcursor_refresh = true;
                                self.gdi_fallback.last_digest = None;
                                self.gdi_fallback.last_dupl_probe_at = Instant::now();
                                self.gdi_fallback.dupl_probe_attempts = 0;
                                self.reacquire_generation =
                                    self.reacquire_generation.saturating_add(1);
                                tracing::warn!(
                                    "DXGI switch output hit transient contention ({e}); switched in-place via GDI BitBlt fallback ({w}x{h})"
                                );
                                return Ok(());
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        }
        *self = Self::new_bound(target_monitor_index, new_bound_name)?;
        Ok(())
    }

    fn new_bound(target_monitor_index: u32, bound_name: Option<String>) -> anyhow::Result<Self> {
        ensure_capture_thread_per_monitor_dpi_v2();
        let attached_desktop_name = Self::rebind_thread_to_input_desktop().unwrap_or_default();
        let (
            device,
            context,
            output,
            dupl,
            adapter_luid,
            width,
            height,
            desktop_rect,
            secure_desktop_blocked,
        ) = Self::init_pipeline(target_monitor_index)?;
        let device_generation = NEXT_DEVICE_GEN.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let (_, init_global_pos, _, init_flags) = query_global_win32_cursor_full();
        let (can_bake, is_virtual, trails, gdi_name, adapter_id) =
            classify_output_software_bake(&output);
        let sdr_white_scale = query_monitor_sdr_white_scale(&gdi_name);
        tracing::info!(
            "DXGI cursor policy on '{}': adapter='{}', virtual_output={}, pointer_trails={}, can_software_bake={}, mouse_present={}, cursor_flags=0x{:x}, sdr_white_scale={:.2}x",
            gdi_name,
            adapter_id,
            is_virtual,
            trails,
            can_bake,
            is_physical_mouse_present(),
            init_flags,
            sdr_white_scale
        );
        let multithread = device.cast::<ID3D11Multithread>().ok();
        Ok(Self {
            monitor_index: target_monitor_index,
            device,
            context,
            multithread,
            device_generation,
            output,
            dupl,
            adapter_luid,
            gpu_ring: Default::default(),
            ring_cursor: 0,
            ring_dims: (0, 0),
            ring_format: DXGI_FORMAT_B8G8R8A8_UNORM,
            canvas_tex: None,
            canvas_dims: (0, 0),
            canvas_format: DXGI_FORMAT_B8G8R8A8_UNORM,
            canvas_valid: false,
            dirty_rects_buf: Vec::with_capacity(64),
            move_rects_buf: Vec::with_capacity(16),
            gdi_fallback: GdiFallbackResources::new(now),
            staging_cache: Arc::new(Mutex::new(None)),
            has_captured_initial: false,
            needs_static_refresh: true,
            dupl_opened_at: now,
            width,
            height,
            desktop_rect,
            epoch: now,
            pointer_buf: Vec::with_capacity(16 * 1024),
            last_hotspot: (0, 0),
            last_cursor_pos: (0, 0),
            last_cursor_visible: true,
            logged_emitted_vis: None,
            cursor_vis: CursorVisibilityTracker::with_bake_capability(
                init_global_pos,
                now,
                can_bake,
            ),
            last_win32_hcursor: 0,
            pending_hcursor_change: None,
            force_hcursor_refresh: true,
            last_win32_shape_poll_at: now.checked_sub(Duration::from_millis(16)).unwrap_or(now),
            consecutive_reacquires: 0,
            reacquire_generation: 0,
            desktop_switch_generation: 0,
            attached_desktop_name,
            quiet_same_device_reacquires: 0,
            last_reacquire_summary_at: Instant::now(),
            bound_name,
            bound_missing_since: None,
            initial_wake_pulsed: false,
            initial_gdi_probed: false,
            zero_outputs_since: None,
            display_appears_powered_off: false,
            dxgi_presented_frames: 0,
            remote_input_since_no_dxgi: None,
            input_wake_pulsed: false,
            secure_desktop_blocked,
            sdr_white_scale,
            last_sdr_white_poll_at: now,
        })
    }

    /// Returns the current flat index of the bound output, `None` while it is transiently absent
    /// (caller retries), or the last known index once [`BOUND_OUTPUT_GRACE`] expires.
    fn resolve_target_index(&mut self) -> Option<u32> {
        let Some(name) = self.bound_name.as_deref() else {
            return Some(self.monitor_index);
        };
        if let Some(idx) = find_monitor_index_by_device_name(name) {
            self.monitor_index = idx;
            self.bound_missing_since = None;
            return Some(idx);
        }
        let since = *self.bound_missing_since.get_or_insert_with(Instant::now);
        if since.elapsed() < BOUND_OUTPUT_GRACE {
            return None;
        }
        tracing::warn!(
            "bound display {name} absent for {:?}; falling back to DXGI output index {}",
            since.elapsed(),
            self.monitor_index
        );
        self.bound_name = device_name_at_index(self.monitor_index);
        self.bound_missing_since = None;
        Some(self.monitor_index)
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn desktop_rect(&self) -> (i32, i32, i32, i32) {
        self.desktop_rect
    }

    pub fn reacquire_generation(&self) -> u64 {
        self.reacquire_generation
    }

    unsafe fn find_monitor_output(
        target_monitor_index: u32,
    ) -> anyhow::Result<(IDXGIAdapter1, IDXGIOutput1)> {
        let ordered = enumerate_ordered_dxgi_outputs()?;
        if ordered.is_empty() {
            anyhow::bail!("no active display output found on any DXGI adapter");
        }
        let chosen_idx = (target_monitor_index as usize).min(ordered.len() - 1);
        let (adp, out1, _) = &ordered[chosen_idx];
        Ok((adp.clone(), out1.clone()))
    }

    fn query_output_geometry(
        output1: &IDXGIOutput1,
        dupl: &IDXGIOutputDuplication,
    ) -> (u32, u32, (i32, i32, i32, i32)) {
        unsafe {
            let dupl_desc = dupl.GetDesc();
            let desktop_rect = output1
                .GetDesc()
                .map(|d| {
                    (
                        d.DesktopCoordinates.left,
                        d.DesktopCoordinates.top,
                        d.DesktopCoordinates.right,
                        d.DesktopCoordinates.bottom,
                    )
                })
                .unwrap_or((
                    0,
                    0,
                    dupl_desc.ModeDesc.Width as i32,
                    dupl_desc.ModeDesc.Height as i32,
                ));
            (
                dupl_desc.ModeDesc.Width,
                dupl_desc.ModeDesc.Height,
                desktop_rect,
            )
        }
    }

    fn query_output_desc_geometry(output1: &IDXGIOutput1) -> (u32, u32, (i32, i32, i32, i32)) {
        #[link(name = "user32")]
        extern "system" {
            fn GetSystemMetrics(n_index: i32) -> i32;
        }
        unsafe {
            if let Ok(d) = output1.GetDesc() {
                let l = d.DesktopCoordinates.left;
                let t = d.DesktopCoordinates.top;
                let r = d.DesktopCoordinates.right;
                let b = d.DesktopCoordinates.bottom;
                if r > l && b > t {
                    return ((r - l) as u32, (b - t) as u32, (l, t, r, b));
                }
            }
            let sw = GetSystemMetrics(0).max(64) as u32;
            let sh = GetSystemMetrics(1).max(64) as u32;
            (sw, sh, (0, 0, sw as i32, sh as i32))
        }
    }

    fn init_pipeline(
        target_monitor_index: u32,
    ) -> anyhow::Result<(
        ID3D11Device,
        ID3D11DeviceContext,
        IDXGIOutput1,
        Option<IDXGIOutputDuplication>,
        LUID,
        u32,
        u32,
        (i32, i32, i32, i32),
        bool,
    )> {
        unsafe {
            // Bind this thread to the live Windows input desktop (`Default` or `Winlogon` when
            // connecting while the PC is already locked or showing a UAC prompt) BEFORE calling
            // `DuplicateOutput`, which otherwise fails immediately with `E_ACCESSDENIED`.
            let live_desk = Self::rebind_thread_to_input_desktop();
            let (adapter1, output1) = Self::find_monitor_output(target_monitor_index)?;
            let adapter_luid = adapter1
                .GetDesc1()
                .map(|d| d.AdapterLuid)
                .unwrap_or_default();
            let base_adapter: IDXGIAdapter = adapter1.cast()?;

            // Bind D3D11Device to the exact physical adapter driving this output, with VIDEO_SUPPORT
            // so D3D11VideoProcessor and hardware encoder MFTs share VRAM textures without copies.
            let mut device_opt: Option<ID3D11Device> = None;
            let mut context_opt: Option<ID3D11DeviceContext> = None;
            let video_flags = D3D11_CREATE_DEVICE_FLAG(
                D3D11_CREATE_DEVICE_BGRA_SUPPORT.0 | D3D11_CREATE_DEVICE_VIDEO_SUPPORT.0,
            );
            let create_res = D3D11CreateDevice(
                Some(&base_adapter),
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                video_flags,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut device_opt),
                None,
                Some(&mut context_opt),
            );
            if create_res.is_err() {
                D3D11CreateDevice(
                    Some(&base_adapter),
                    D3D_DRIVER_TYPE_UNKNOWN,
                    None,
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    Some(&[D3D_FEATURE_LEVEL_11_0]),
                    D3D11_SDK_VERSION,
                    Some(&mut device_opt),
                    None,
                    Some(&mut context_opt),
                )
                .context("D3D11CreateDevice on display adapter failed")?;
            }

            let device = device_opt.context("D3D11Device is None")?;
            let context = context_opt.context("ID3D11DeviceContext is None")?;
            if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(BOOL(1));
            }
            // Raise GPU scheduling priority so capture/CSC work is not queued behind a
            // fullscreen game's 3D workload. Range is -7..7; 7 is the highest user-mode value.
            if let Ok(dxgi_device) = device.cast::<IDXGIDevice>() {
                let _ = dxgi_device.SetGPUThreadPriority(7);
            }

            let (dupl_opt, w, h, desktop_rect, secure_desktop_blocked) =
                match output1.DuplicateOutput(&device) {
                    Ok(dupl) => {
                        let (w, h, rect) = Self::query_output_geometry(&output1, &dupl);
                        (Some(dupl), w, h, rect, false)
                    }
                    Err(e) if Self::is_transient_dupl_error(e.code()) => {
                        let (w, h, rect) = Self::query_output_desc_geometry(&output1);
                        let blocked = live_desk.is_none()
                            && (e.code() == E_ACCESSDENIED_HR
                                || e.code() == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE_HR);
                        if blocked {
                            tracing::warn!(
                                "DXGI DuplicateOutput blocked by Windows Secure Desktop / Lock Screen ({e}); process lacks SYSTEM access to WinSta0\\Winlogon"
                            );
                        } else {
                            tracing::warn!(
                                "DXGI DuplicateOutput unavailable ({e}); activating GDI BitBlt -> D3D11 GPU fallback ({w}x{h}) so session connects seamlessly"
                            );
                        }
                        (None, w, h, rect, blocked)
                    }
                    Err(e) => return Err(e).context("IDXGIOutput1::DuplicateOutput failed"),
                };

            Ok((
                device,
                context,
                output1,
                dupl_opt,
                adapter_luid,
                w,
                h,
                desktop_rect,
                secure_desktop_blocked,
            ))
        }
    }

    fn rebind_thread_to_input_desktop() -> Option<String> {
        rebind_thread_to_input_desktop()
    }

    fn is_transient_dupl_error(code: HRESULT) -> bool {
        code == E_ACCESSDENIED_HR
            || code == E_INVALIDARG_HR
            || code == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE_HR
            || code == DXGI_ERROR_UNSUPPORTED_HR
            || code == DXGI_ERROR_SESSION_DISCONNECTED_HR
            || code == DXGI_ERROR_ACCESS_LOST
            || code == DXGI_ERROR_INVALID_CALL_HR
    }

    /// Re-acquires `IDXGIOutputDuplication` on the *existing* `ID3D11Device` (`ACCESS_LOST` /
    /// dynamic refresh rate switch / UAC prompt / fullscreen transition). Preserving `self.device`
    /// keeps downstream Intel QSV / AMD AMF / NVENC hardware encoders bound to the same device so
    /// zero-copy VRAM textures never become cross-device invalid.
    fn install_reacquired_dupl(
        &mut self,
        output1: IDXGIOutput1,
        dupl: IDXGIOutputDuplication,
        desktop_switched: bool,
    ) {
        let (w, h, desktop_rect) = Self::query_output_geometry(&output1, &dupl);
        let geometry_changed =
            (w, h) != (self.width, self.height) || desktop_rect != self.desktop_rect;
        if self.ring_dims != (w, h) {
            self.gpu_ring = Default::default();
            self.ring_cursor = 0;
            self.ring_dims = (0, 0);
        }
        if geometry_changed || desktop_switched || self.canvas_dims != (w, h) {
            self.canvas_tex = None;
            self.canvas_dims = (0, 0);
            self.canvas_valid = false;
        }
        self.width = w;
        self.height = h;
        self.desktop_rect = desktop_rect;
        if geometry_changed || desktop_switched {
            let (_, init_pos, _, init_flags) = query_global_win32_cursor_full();
            let (can_bake, is_virtual, trails, gdi_name, adapter_id) =
                classify_output_software_bake(&output1);
            self.cursor_vis
                .reset_for_output_change_with_capability(init_pos, Instant::now(), can_bake);
            self.logged_emitted_vis = None;
            tracing::info!(
                "DXGI cursor policy refreshed on '{}': adapter='{}', virtual_output={}, pointer_trails={}, can_software_bake={}, mouse_present={}, cursor_flags=0x{:x}",
                gdi_name,
                adapter_id,
                is_virtual,
                trails,
                can_bake,
                is_physical_mouse_present(),
                init_flags
            );
        }
        self.output = output1;
        self.dupl = Some(dupl);
        // Force a 16 ms static VBlank refresh on initial capture, geometry changes, OR Windows
        // desktop transitions (`Default <-> Winlogon` for UAC / Lock Screen, which keep identical
        // resolution!), while skipping it on periodic 5s same-desktop virtual-display refreshes.
        self.needs_static_refresh = !self.has_captured_initial || geometry_changed || desktop_switched;
        self.dupl_opened_at = Instant::now();
        self.zero_outputs_since = None;
        self.secure_desktop_blocked = false;
        self.gdi_fallback.dupl_probe_attempts = 0;
        if !self.has_captured_initial || desktop_switched {
            self.initial_wake_pulsed = false;
            self.initial_gdi_probed = false;
        }
        if desktop_switched {
            self.dxgi_presented_frames = 0;
            self.remote_input_since_no_dxgi = None;
            self.input_wake_pulsed = false;
        }
        self.reacquire_generation = self.reacquire_generation.saturating_add(1);
        if desktop_switched {
            self.desktop_switch_generation = self.desktop_switch_generation.saturating_add(1);
        }
        if geometry_changed || desktop_switched {
            self.force_hcursor_refresh = true;
        }

        if desktop_switched {
            tracing::info!(
                "DXGI capture switched to Windows desktop '{}' on existing D3D11Device ({w}x{h})",
                self.attached_desktop_name
            );
        } else if !self.has_captured_initial || geometry_changed || self.consecutive_reacquires >= 2 {
            tracing::info!(
                "DXGI output duplication re-acquired on existing D3D11Device ({w}x{h})"
            );
        } else {
            self.quiet_same_device_reacquires =
                self.quiet_same_device_reacquires.saturating_add(1);
            if self.quiet_same_device_reacquires == 1 {
                tracing::info!(
                    "DXGI output duplication fast-refreshed on existing D3D11Device ({w}x{h}); coalescing periodic virtual-display refresh logs"
                );
            } else if self.last_reacquire_summary_at.elapsed() >= Duration::from_secs(300) {
                self.last_reacquire_summary_at = Instant::now();
                tracing::info!(
                    "DXGI output duplication fast-refreshed {} times on existing D3D11Device ({w}x{h}) with 0 stalls",
                    self.quiet_same_device_reacquires
                );
            } else {
                tracing::debug!(
                    "DXGI output duplication fast-refreshed on existing D3D11Device ({w}x{h}, count={})",
                    self.quiet_same_device_reacquires
                );
            }
        }
    }

    fn reacquire_duplication_same_device(&mut self) -> anyhow::Result<()> {
        self.dupl = None;

        unsafe {
            if self.device.GetDeviceRemovedReason().is_err() {
                return self.rebuild_device_pipeline();
            }

            // Always bind to the live Windows input desktop FIRST (costs <10 us, only called on
            // `ACCESS_LOST`) so `Default <-> Winlogon` UAC / Lock Screen switches succeed on the
            // very first `cached_out.DuplicateOutput` attempt without encoder teardown!
            // Release any stale GDI DC from the previous desktop before switching.
            self.gdi_fallback.release_gdi_surface();
            let live_desk = Self::rebind_thread_to_input_desktop();
            let desktop_switched = live_desk
                .as_ref()
                .is_some_and(|d| !d.is_empty() && *d != self.attached_desktop_name);
            let has_input_desk = live_desk.is_some();
            if let Some(d) = live_desk {
                self.secure_desktop_blocked = false;
                if !d.is_empty() {
                    self.attached_desktop_name = d;
                }
            }

            // Fast cached-output path (<1 ms, OBS / Sunshine pattern): skip full WDDM
            // `CreateDXGIFactory1` adapter/output bus scans (~20 ms) when our cached `IDXGIOutput1`
            // is still attached with the same GDI name.
            if self.consecutive_reacquires <= 2 {
                if let Ok(desc) = self.output.GetDesc() {
                    let name_matches = self
                        .bound_name
                        .as_deref()
                        .is_none_or(|b| output_desc_device_name(&desc).eq_ignore_ascii_case(b));
                    if desc.AttachedToDesktop.as_bool() && name_matches {
                        let cached_out = self.output.clone();
                        // Never hold `ID3D11Multithread` across blocking DWM `DuplicateOutput` ALPC.
                        let fast_dupl = cached_out.DuplicateOutput(&self.device);
                        match fast_dupl {
                            Ok(dupl) => {
                                self.install_reacquired_dupl(cached_out, dupl, desktop_switched);
                                return Ok(());
                            }
                            Err(e)
                                if e.code() == DXGI_ERROR_DEVICE_REMOVED
                                    || e.code() == DXGI_ERROR_DEVICE_RESET =>
                            {
                                return self.rebuild_device_pipeline();
                            }
                            Err(_) => {
                                // Fall through to full DXGI output enumeration.
                            }
                        }
                    }
                }
            }

            let Some(target_idx) = self.resolve_target_index() else {
                self.check_zero_outputs_powered_off();
                std::thread::sleep(Duration::from_millis(25));
                return Ok(());
            };
            let (adapter1, output1) = match Self::find_monitor_output(target_idx) {
                Ok(pair) => {
                    self.zero_outputs_since = None;
                    pair
                }
                Err(err) => {
                    self.check_zero_outputs_powered_off();
                    tracing::debug!(
                        "display output temporarily unavailable during mode switch: {err:#}"
                    );
                    std::thread::sleep(Duration::from_millis(25));
                    return Ok(());
                }
            };
            let new_luid = adapter1
                .GetDesc1()
                .map(|d| d.AdapterLuid)
                .unwrap_or_default();
            if new_luid.LowPart != self.adapter_luid.LowPart
                || new_luid.HighPart != self.adapter_luid.HighPart
            {
                tracing::info!("monitor moved to a different GPU adapter; rebuilding D3D11 device");
                return self.rebuild_device_pipeline();
            }

            let new_dupl = output1.DuplicateOutput(&self.device);
            match new_dupl {
                Ok(dupl) => {
                    self.install_reacquired_dupl(output1, dupl, desktop_switched);
                    Ok(())
                }
                Err(e)
                    if e.code() == DXGI_ERROR_DEVICE_REMOVED
                        || e.code() == DXGI_ERROR_DEVICE_RESET =>
                {
                    self.rebuild_device_pipeline()
                }
                Err(e) if Self::is_transient_dupl_error(e.code()) => {
                    self.gdi_fallback.dupl_probe_attempts = 0;
                    if !has_input_desk
                        && (e.code() == E_ACCESSDENIED_HR
                            || e.code() == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE_HR)
                    {
                        self.secure_desktop_blocked = true;
                        self.display_appears_powered_off = false;
                        tracing::warn!(
                            "DuplicateOutput denied on Windows Secure Desktop / Lock Screen ({e}); waiting for unlock or SYSTEM service"
                        );
                    } else {
                        tracing::debug!(
                            "DuplicateOutput transiently unavailable ({e}); switching to GDI BitBlt fallback"
                        );
                    }
                    Ok(())
                }
                Err(e) => Err(e).context("IDXGIOutput1::DuplicateOutput on existing device failed"),
            }
        }
    }

    /// Single non-blocking probe (0 ms sleep) to recover native `IDXGIOutputDuplication` from GDI
    /// fallback as soon as another remote desktop app releases its DXGI duplication slot.
    fn try_probe_dxgi_duplication_nonblocking(&mut self) {
        self.gdi_fallback.last_dupl_probe_at = Instant::now();
        self.gdi_fallback.dupl_probe_attempts =
            self.gdi_fallback.dupl_probe_attempts.saturating_add(1);
        unsafe {
            if self.device.GetDeviceRemovedReason().is_err() {
                let _ = self.rebuild_device_pipeline();
                return;
            }
            let live_desk = Self::rebind_thread_to_input_desktop();
            let desktop_switched = live_desk
                .as_ref()
                .is_some_and(|d| !d.is_empty() && *d != self.attached_desktop_name);
            let has_input_desk = live_desk.is_some();
            if let Some(d) = live_desk {
                self.secure_desktop_blocked = false;
                if desktop_switched {
                    self.gdi_fallback.release_gdi_surface();
                }
                if !d.is_empty() {
                    self.attached_desktop_name = d;
                }
            }

            let Some(target_idx) = self.resolve_target_index() else {
                return;
            };
            let Ok((adapter1, output1)) = Self::find_monitor_output(target_idx) else {
                return;
            };
            let new_luid = adapter1
                .GetDesc1()
                .map(|d| d.AdapterLuid)
                .unwrap_or_default();
            if new_luid.LowPart != self.adapter_luid.LowPart
                || new_luid.HighPart != self.adapter_luid.HighPart
            {
                let _ = self.rebuild_device_pipeline();
                return;
            }
            // Never hold `ID3D11Multithread` across blocking DWM `DuplicateOutput` ALPC.
            let new_dupl = output1.DuplicateOutput(&self.device);
            match new_dupl {
                Ok(dupl) => {
                    let was_gdi = self.gdi_fallback.active_logged;
                    self.gdi_fallback.last_digest = None;
                    self.gdi_fallback.active_logged = false;
                    self.gdi_fallback.dupl_probe_attempts = 0;
                    self.consecutive_reacquires = 0;
                    self.secure_desktop_blocked = false;
                    self.install_reacquired_dupl(output1, dupl, desktop_switched);
                    if was_gdi {
                        tracing::info!(
                            "DXGI output duplication recovered from GDI fallback ({}x{})",
                            self.width,
                            self.height
                        );
                    }
                }
                Err(e)
                    if !has_input_desk
                        && (e.code() == E_ACCESSDENIED_HR
                            || e.code() == DXGI_ERROR_NOT_CURRENTLY_AVAILABLE_HR) =>
                {
                    self.secure_desktop_blocked = true;
                    self.display_appears_powered_off = false;
                }
                Err(_) => {}
            }
        }
    }

    fn check_zero_outputs_powered_off(&mut self) {
        if enumerate_physical_monitor_count() == 0 {
            let since = *self.zero_outputs_since.get_or_insert_with(Instant::now);
            if !self.display_appears_powered_off && since.elapsed() >= ZERO_OUTPUTS_OFF_GRACE {
                self.display_appears_powered_off = true;
                tracing::warn!(
                    "0 active DXGI display outputs for {:?} (monitor powered off or unplugged); flagging virtual display takeover",
                    since.elapsed()
                );
            }
        } else {
            self.zero_outputs_since = None;
        }
    }

    /// Performs a single non-destructive GDI `BitBlt` probe when DXGI has emitted 0 frames for
    /// >1.6s after connect. If GDI captures a real non-black desktop (static screen on a live
    /// monitor), returns that frame so we never trigger a false-positive virtual display switch;
    /// if GDI fails or returns an all-black image, returns `None` to confirm monitor-off.
    fn try_probe_initial_gdi_frame(&mut self) -> Option<CapturedDesktopFrame> {
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(h_wnd: isize) -> isize;
            fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn BitBlt(
                hdc: isize,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                hdc_src: isize,
                x1: i32,
                y1: i32,
                rop: u32,
            ) -> i32;
        }
        let w = self.width;
        let h = self.height;
        if w == 0 || h == 0 || !self.gdi_fallback.ensure_dib(w, h) {
            return None;
        }
        let blt_ok = unsafe {
            let screen_dc = GetDC(0);
            if screen_dc == 0 {
                false
            } else {
                let ok = BitBlt(
                    self.gdi_fallback.mem_dc,
                    0,
                    0,
                    w as i32,
                    h as i32,
                    screen_dc,
                    self.desktop_rect.0,
                    self.desktop_rect.1,
                    GDI_SRCCOPY_CAPTUREBLT,
                ) != 0;
                let _ = ReleaseDC(0, screen_dc);
                ok
            }
        };
        if !blt_ok {
            self.gdi_fallback.release_gdi_surface();
            return None;
        }
        let stride = (w as usize) * 4;
        let byte_len = stride * (h as usize);
        let dib_slice =
            unsafe { std::slice::from_raw_parts(self.gdi_fallback.bits_ptr, byte_len) };
        if !has_non_black_rgb_pixels(dib_slice) {
            self.gdi_fallback.release_gdi_surface();
            return None;
        }
        let digest = *blake3::hash(dib_slice).as_bytes();
        self.gdi_fallback.last_digest = Some(digest);
        let captured_at = Instant::now();
        let timestamp_us = captured_at.duration_since(self.epoch).as_micros() as u64;
        let frame = unsafe { self.upload_gdi_dib_to_gpu_frame(w, h, captured_at, timestamp_us) };
        self.gdi_fallback.release_gdi_surface();
        self.has_captured_initial = true;
        self.needs_static_refresh = false;
        self.display_appears_powered_off = false;
        self.zero_outputs_since = None;
        tracing::info!(
            "DXGI initial static desktop recovered via one-shot GDI BitBlt probe ({w}x{h})"
        );
        Some(frame)
    }

    /// Captures the active monitor via GDI `BitBlt(SRCCOPY | CAPTUREBLT)` into a persistent
    /// 32-bpp DIBSection and uploads changed frames into `self.gpu_ring` (`B8G8R8A8_UNORM`) so
    /// downstream NVENC / AMF / oneVPL hardware encoders keep running at up to 60 FPS with near-0
    /// stationary bandwidth and responsive out-of-band Win32 cursor streaming.
    fn poll_next_gdi_fallback(&mut self) -> anyhow::Result<CaptureTick> {
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(h_wnd: isize) -> isize;
            fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn BitBlt(
                hdc: isize,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                hdc_src: isize,
                x1: i32,
                y1: i32,
                rop: u32,
            ) -> i32;
        }

        let now = Instant::now();
        if !self.gdi_fallback.active_logged {
            self.gdi_fallback.active_logged = true;
            tracing::warn!(
                "Capture active in GDI BitBlt -> D3D11 GPU fallback ({}x{}) while DXGI slot is busy; auto-probing DXGI every 2s",
                self.width,
                self.height
            );
        }

        if self.gdi_fallback.last_desktop_check_at.elapsed() >= GDI_DESKTOP_RECHECK_INTERVAL {
            self.gdi_fallback.last_desktop_check_at = now;
            self.check_zero_outputs_powered_off();
            if let Some(d) = Self::rebind_thread_to_input_desktop() {
                self.secure_desktop_blocked = false;
                if !d.is_empty() && d != self.attached_desktop_name {
                    self.gdi_fallback.release_gdi_surface();
                    self.attached_desktop_name = d;
                    self.desktop_switch_generation =
                        self.desktop_switch_generation.saturating_add(1);
                    self.needs_static_refresh = true;
                    self.gdi_fallback.last_digest = None;
                    self.gdi_fallback.dupl_probe_attempts = 0;
                    self.force_hcursor_refresh = true;
                }
            }
            if let Some(target_idx) = self.resolve_target_index() {
                if let Ok((_, fresh_out)) = unsafe { Self::find_monitor_output(target_idx) } {
                    let (nw, nh, nrect) = Self::query_output_desc_geometry(&fresh_out);
                    self.output = fresh_out;
                    if (nw, nh) != (self.width, self.height) || nrect != self.desktop_rect {
                        self.width = nw;
                        self.height = nh;
                        self.desktop_rect = nrect;
                        self.reacquire_generation = self.reacquire_generation.saturating_add(1);
                        self.needs_static_refresh = true;
                        self.gdi_fallback.last_digest = None;
                        self.force_hcursor_refresh = true;
                    }
                }
            } else {
                let (nw, nh, nrect) = Self::query_output_desc_geometry(&self.output);
                if (nw, nh) != (self.width, self.height) || nrect != self.desktop_rect {
                    self.width = nw;
                    self.height = nh;
                    self.desktop_rect = nrect;
                    self.reacquire_generation = self.reacquire_generation.saturating_add(1);
                    self.needs_static_refresh = true;
                    self.gdi_fallback.last_digest = None;
                }
            }
        }

        // GDI `BitBlt(screen_dc)` never bakes the mouse pointer into the screen bitmap, so always
        // emit live out-of-band Win32 cursor position + `HCURSOR` shape updates.
        let (g_show, g_pos, g_hcur, _g_flags) = query_global_win32_cursor_full();
        let in_rect = g_pos.0 >= self.desktop_rect.0
            && g_pos.0 < self.desktop_rect.2
            && g_pos.1 >= self.desktop_rect.1
            && g_pos.1 < self.desktop_rect.3;
        let vis = g_show && in_rect;
        let rel_x = g_pos.0.saturating_sub(self.desktop_rect.0);
        let rel_y = g_pos.1.saturating_sub(self.desktop_rect.1);
        let shape = if vis
            && g_hcur != 0
            && (self.force_hcursor_refresh
                || now.saturating_duration_since(self.last_win32_shape_poll_at)
                    >= Duration::from_millis(16))
        {
            self.last_win32_shape_poll_at = now;
            self.resolve_fallback_win32_shape(now, g_hcur, false)
        } else {
            None
        };
        let cursor = if (rel_x, rel_y) != self.last_cursor_pos
            || vis != self.last_cursor_visible
            || shape.is_some()
        {
            self.last_cursor_pos = (rel_x, rel_y);
            self.last_cursor_visible = vis;
            Some(CursorUpdate {
                x: rel_x,
                y: rel_y,
                visible: vis,
                shape: if vis { shape } else { None },
            })
        } else {
            None
        };

        if self.has_captured_initial
            && !self.needs_static_refresh
            && self.gdi_fallback.last_capture_at.elapsed() < GDI_FALLBACK_MIN_INTERVAL
        {
            return Ok(CaptureTick {
                frame: None,
                cursor,
            });
        }
        self.gdi_fallback.last_capture_at = now;

        let w = self.width;
        let h = self.height;
        if w == 0 || h == 0 || !self.gdi_fallback.ensure_dib(w, h) {
            return Ok(CaptureTick {
                frame: None,
                cursor,
            });
        }

        let blt_ok = unsafe {
            let screen_dc = GetDC(0);
            if screen_dc == 0 {
                false
            } else {
                let ok = BitBlt(
                    self.gdi_fallback.mem_dc,
                    0,
                    0,
                    w as i32,
                    h as i32,
                    screen_dc,
                    self.desktop_rect.0,
                    self.desktop_rect.1,
                    GDI_SRCCOPY_CAPTUREBLT,
                ) != 0;
                let _ = ReleaseDC(0, screen_dc);
                ok
            }
        };
        if !blt_ok {
            if !self.has_captured_initial
                && !self.secure_desktop_blocked
                && !self.display_appears_powered_off
                && self.dupl_opened_at.elapsed() >= MONITOR_OFF_PROBE_DELAY
            {
                if Self::rebind_thread_to_input_desktop().is_none() {
                    self.secure_desktop_blocked = true;
                } else {
                    self.display_appears_powered_off = true;
                    tracing::warn!(
                        "GDI fallback BitBlt failed for {:?} on initial connect (monitor powered off / no signal); flagging virtual display takeover",
                        self.dupl_opened_at.elapsed()
                    );
                }
            }
            self.gdi_fallback.consecutive_blt_failures =
                self.gdi_fallback.consecutive_blt_failures.saturating_add(1);
            if self.gdi_fallback.consecutive_blt_failures >= 15 {
                self.gdi_fallback.consecutive_blt_failures = 0;
                self.gdi_fallback.release_gdi_surface();
                self.gdi_fallback.last_digest = None;
                self.gdi_fallback.last_desktop_check_at =
                    now.checked_sub(GDI_DESKTOP_RECHECK_INTERVAL).unwrap_or(now);
                self.gdi_fallback.last_dupl_probe_at =
                    now.checked_sub(GDI_DXGI_RECOVERY_PROBE_INTERVAL).unwrap_or(now);
                if Self::rebind_thread_to_input_desktop().is_none() {
                    self.secure_desktop_blocked = true;
                } else {
                    self.secure_desktop_blocked = false;
                    self.gdi_fallback.dupl_probe_attempts = 0;
                }
                tracing::warn!(
                    "GDI BitBlt failed 15 consecutive frames (desktop switch or third-party remote app); resetting GDI surface & re-probing DXGI"
                );
            }
            return Ok(CaptureTick {
                frame: None,
                cursor,
            });
        }
        self.gdi_fallback.consecutive_blt_failures = 0;

        let stride = (w as usize) * 4;
        let byte_len = stride * (h as usize);
        let (digest, has_live_pixels) = {
            let dib_slice =
                unsafe { std::slice::from_raw_parts(self.gdi_fallback.bits_ptr, byte_len) };
            (
                *blake3::hash(dib_slice).as_bytes(),
                has_non_black_rgb_pixels(dib_slice),
            )
        };
        if !self.has_captured_initial && !has_live_pixels && !self.secure_desktop_blocked {
            let elapsed = self.dupl_opened_at.elapsed();
            if !self.initial_wake_pulsed && elapsed >= MONITOR_OFF_WAKE_PULSE_DELAY {
                self.initial_wake_pulsed = true;
                pulse_display_wake();
            }
            if !self.display_appears_powered_off && elapsed >= MONITOR_OFF_PROBE_DELAY {
                self.display_appears_powered_off = true;
                tracing::warn!(
                    "GDI fallback captured only black pixels for {:?} (monitor powered off / no signal); flagging virtual display takeover",
                    elapsed
                );
            }
            if elapsed < MONITOR_OFF_GDI_HOLD_LIMIT {
                return Ok(CaptureTick {
                    frame: None,
                    cursor,
                });
            }
        }
        if self.has_captured_initial
            && !self.needs_static_refresh
            && self.gdi_fallback.last_digest == Some(digest)
        {
            return Ok(CaptureTick {
                frame: None,
                cursor,
            });
        }
        self.gdi_fallback.last_digest = Some(digest);

        let captured_at = Instant::now();
        let timestamp_us = captured_at.duration_since(self.epoch).as_micros() as u64;

        let frame = unsafe { self.upload_gdi_dib_to_gpu_frame(w, h, captured_at, timestamp_us) };
        self.has_captured_initial = true;
        self.needs_static_refresh = false;
        if has_live_pixels {
            self.display_appears_powered_off = false;
            self.zero_outputs_since = None;
        }
        Ok(CaptureTick {
            frame: Some(frame),
            cursor,
        })
    }

    unsafe fn upload_gdi_dib_to_gpu_frame(
        &mut self,
        w: u32,
        h: u32,
        captured_at: Instant,
        timestamp_us: u64,
    ) -> CapturedDesktopFrame {
        let stride = (w as usize) * 4;
        let byte_len = stride * (h as usize);
        let src_ptr = self.gdi_fallback.bits_ptr;
        let ring_desc = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };

        let recreate_staging = match self.gdi_fallback.upload_staging.as_ref() {
            Some(existing) => {
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                existing.GetDesc(&mut desc);
                desc.Width != w || desc.Height != h || desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
            }
            None => true,
        };
        if recreate_staging {
            let mut st_desc = ring_desc;
            st_desc.Usage = D3D11_USAGE_STAGING;
            st_desc.BindFlags = 0;
            st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE.0 as u32;
            let mut new_st: Option<ID3D11Texture2D> = None;
            let _lock = D3d11LockGuard::acquire_cached(self.multithread.as_ref());
            if self
                .device
                .CreateTexture2D(&st_desc, None, Some(&mut new_st))
                .is_ok()
            {
                self.gdi_fallback.upload_staging = new_st;
            } else {
                self.gdi_fallback.upload_staging = None;
            }
        }

        if let (Some(staging), Some(ring_tex)) = (
            self.gdi_fallback.upload_staging.clone(),
            self.ensure_gpu_ring_slot(&ring_desc),
        ) {
            let uploaded = (|| -> anyhow::Result<()> {
                let _lock = D3d11LockGuard::acquire_cached(self.multithread.as_ref());
                let staging_res: ID3D11Resource = staging.cast()?;
                let dst_res: ID3D11Resource = ring_tex.as_ref().cast()?;
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                self.context
                    .Map(&staging_res, 0, D3D11_MAP_WRITE, 0, Some(&mut mapped))?;
                let dst_base = mapped.pData as *mut u8;
                let dst_pitch = mapped.RowPitch as usize;
                let src_base = src_ptr as *const u8;
                if dst_pitch == stride {
                    std::ptr::copy_nonoverlapping(src_base, dst_base, stride * (h as usize));
                } else {
                    for row in 0..(h as usize) {
                        std::ptr::copy_nonoverlapping(
                            src_base.add(row * stride),
                            dst_base.add(row * dst_pitch),
                            stride,
                        );
                    }
                }
                self.context.Unmap(&staging_res, 0);
                self.context.CopyResource(&dst_res, &staging_res);
                Ok(())
            })();

            if uploaded.is_ok() {
                let gpu_handle = GpuDesktopTexture {
                    device: self.device.clone(),
                    context: self.context.clone(),
                    multithread: self.multithread.clone(),
                    texture: ring_tex,
                    adapter_luid: self.adapter_luid,
                    device_generation: self.device_generation,
                    sdr_white_scale: 1.0,
                    staging_cache: self.staging_cache.clone(),
                };
                return CapturedDesktopFrame {
                    width: w,
                    height: h,
                    stride,
                    bgra_bytes: Bytes::new(),
                    gpu_texture: Some(gpu_handle),
                    captured_at,
                    timestamp_us,
                    dirty_area_permille: 1000,
                };
            }
        }

        CapturedDesktopFrame {
            width: w,
            height: h,
            stride,
            bgra_bytes: Bytes::copy_from_slice(std::slice::from_raw_parts(src_ptr, byte_len)),
            gpu_texture: None,
            captured_at,
            timestamp_us,
            dirty_area_permille: 1000,
        }
    }

    /// Rebuilds the entire `ID3D11Device` + `IDXGIOutputDuplication` pipeline after a genuine GPU
    /// TDR (`DXGI_ERROR_DEVICE_REMOVED` / `DXGI_ERROR_DEVICE_RESET`), bumping `device_generation`
    /// so downstream hardware encoders cleanly rebind to the new device.
    fn rebuild_device_pipeline(&mut self) -> anyhow::Result<()> {
        tracing::warn!("D3D11 device removed/reset (TDR); rebuilding full capture D3D11Device...");
        self.dupl = None;
        self.gpu_ring = Default::default();
        self.ring_cursor = 0;
        self.ring_dims = (0, 0);
        self.ring_format = DXGI_FORMAT_B8G8R8A8_UNORM;
        self.canvas_tex = None;
        self.canvas_dims = (0, 0);
        self.canvas_format = DXGI_FORMAT_B8G8R8A8_UNORM;
        self.canvas_valid = false;
        self.gdi_fallback.reset_device_resources();
        self.staging_cache = Arc::new(Mutex::new(None));
        self.has_captured_initial = false;

        let live_desk = Self::rebind_thread_to_input_desktop();
        if let Some(d) = live_desk {
            if !d.is_empty() && d != self.attached_desktop_name {
                self.attached_desktop_name = d;
                self.desktop_switch_generation = self.desktop_switch_generation.saturating_add(1);
            }
        }
        let Some(target_idx) = self.resolve_target_index() else {
            std::thread::sleep(Duration::from_millis(40));
            return Ok(());
        };
        match Self::init_pipeline(target_idx) {
            Ok((
                device,
                context,
                output,
                dupl,
                adapter_luid,
                width,
                height,
                desktop_rect,
                secure_desktop_blocked,
            )) => {
                self.multithread = device.cast::<ID3D11Multithread>().ok();
                self.device = device;
                self.context = context;
                self.device_generation = NEXT_DEVICE_GEN.fetch_add(1, Ordering::Relaxed);
                self.output = output;
                self.dupl = dupl;
                self.needs_static_refresh = true;
                self.dupl_opened_at = Instant::now();
                self.dxgi_presented_frames = 0;
                self.remote_input_since_no_dxgi = None;
                self.input_wake_pulsed = false;
                self.secure_desktop_blocked = secure_desktop_blocked;
                self.gdi_fallback.last_dupl_probe_at = Instant::now();
                self.gdi_fallback.dupl_probe_attempts = 0;
                self.adapter_luid = adapter_luid;
                self.width = width;
                self.height = height;
                self.desktop_rect = desktop_rect;
                let (_, init_pos, _, init_flags) = query_global_win32_cursor_full();
                let (can_bake, is_virtual, trails, gdi_name, adapter_id) =
                    classify_output_software_bake(&self.output);
                self.cursor_vis.reset_for_output_change_with_capability(
                    init_pos,
                    Instant::now(),
                    can_bake,
                );
                self.logged_emitted_vis = None;
                tracing::info!(
                    "DXGI cursor policy after TDR rebuild on '{}': adapter='{}', virtual_output={}, pointer_trails={}, can_software_bake={}, mouse_present={}, cursor_flags=0x{:x}",
                    gdi_name,
                    adapter_id,
                    is_virtual,
                    trails,
                    can_bake,
                    is_physical_mouse_present(),
                    init_flags
                );
                self.force_hcursor_refresh = true;
                self.reacquire_generation = self.reacquire_generation.saturating_add(1);
                Ok(())
            }
            Err(err) => {
                tracing::warn!("D3D11 pipeline rebuild deferred ({err:#}); retrying shortly");
                std::thread::sleep(Duration::from_millis(40));
                Ok(())
            }
        }
    }

    fn check_input_without_dxgi_present(&mut self) {
        if self.dxgi_presented_frames > 0
            || self.secure_desktop_blocked
            || self.display_appears_powered_off
        {
            return;
        }
        let Some(since) = self.remote_input_since_no_dxgi else {
            return;
        };
        let elapsed = since.elapsed();
        if !self.input_wake_pulsed && elapsed >= Duration::from_millis(450) {
            self.input_wake_pulsed = true;
            tracing::info!(
                "DXGI still has 0 presented frames {:?} after remote input; pulsing Windows display wake",
                elapsed
            );
            pulse_display_wake();
        } else if elapsed >= Duration::from_millis(1600) {
            self.display_appears_powered_off = true;
            tracing::warn!(
                "DXGI produced 0 presented frames for {:?} despite remote user input (monitor powered off with stale GDI bitmap or halted scanout); flagging virtual display takeover",
                elapsed
            );
        }
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        if self.dupl.is_none() {
            let probe_interval = if self.secure_desktop_blocked {
                Duration::from_millis(1500)
            } else if self.gdi_fallback.dupl_probe_attempts < 4 {
                Duration::from_millis(250)
            } else {
                GDI_DXGI_RECOVERY_PROBE_INTERVAL
            };
            if !self.gdi_fallback.active_logged
                || self.gdi_fallback.last_dupl_probe_at.elapsed() >= probe_interval
            {
                self.try_probe_dxgi_duplication_nonblocking();
            }
            if self.dupl.is_none() {
                return self.poll_next_gdi_fallback();
            }
        }

        unsafe {
            let dupl = self.dupl.as_ref().expect("dupl checked Some").clone();
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource_opt: Option<IDXGIResource> = None;

            // When a new session connects or DXGI re-acquires after `DXGI_ERROR_ACCESS_LOST`
            // (`0x887A0026` every 5s on third-party virtual displays) while the desktop is
            // motionless, `AcquireNextFrame(0)` can return `WAIT_TIMEOUT` before `has_captured_initial`
            // ever becomes true. Once 50 ms (~3 VBlanks) have elapsed since opening `dupl`, allow a
            // single 16 ms VBlank wait so static desktops never stay stuck at 0 FPS on connect/reconnect.
            let effective_timeout = if (!self.has_captured_initial || self.needs_static_refresh)
                && timeout_ms == 0
                && self.dupl_opened_at.elapsed() >= Duration::from_millis(20)
            {
                16
            } else {
                timeout_ms
            };

            match dupl.AcquireNextFrame(effective_timeout, &mut frame_info, &mut resource_opt) {
                Ok(()) => {
                    self.consecutive_reacquires = 0;
                }
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    self.consecutive_reacquires = 0;
                    let now = Instant::now();
                    let mut polled_full: Option<(bool, (i32, i32), isize, u32)> = None;
                    let vis_tick = self.cursor_vis.on_wait_timeout(now, self.desktop_rect, || {
                        let full = query_global_win32_cursor_full();
                        polled_full = Some(full);
                        (full.0, full.1)
                    });
                    if let Some((vis, gpos)) = vis_tick {
                        self.last_cursor_visible = vis;
                        if self.logged_emitted_vis != Some(vis) {
                            self.logged_emitted_vis = Some(vis);
                            let raw_flags = polled_full.map_or(0, |f| f.3);
                            tracing::info!(
                                "Host cursor visibility -> visible={} (reason={:?}, cursor_flags=0x{:x}, pos={:?}, rect={:?})",
                                vis,
                                self.cursor_vis.reason(),
                                raw_flags,
                                gpos,
                                self.desktop_rect
                            );
                        }
                    }
                    let mut fb_shape = None;
                    let mut latest_gpos = polled_full.map(|(_, pos, _, _)| pos);
                    if self.cursor_vis.is_software_cursor_baked() {
                        if let Some((_, _, g_hcur, _)) = polled_full {
                            if g_hcur != 0 {
                                self.last_win32_hcursor = g_hcur;
                            }
                        }
                        self.pending_hcursor_change = None;
                        self.force_hcursor_refresh = false;
                    } else if self.last_cursor_visible
                        && (self.force_hcursor_refresh
                            || now.saturating_duration_since(self.last_win32_shape_poll_at)
                                >= Duration::from_millis(16))
                    {
                        self.last_win32_shape_poll_at = now;
                        let (_g_show, g_pos, g_hcur, _g_flags) =
                            polled_full.unwrap_or_else(query_global_win32_cursor_full);
                        latest_gpos = Some(g_pos);
                        if g_hcur != 0 {
                            fb_shape = self.resolve_fallback_win32_shape(now, g_hcur, false);
                        }
                    }
                    let cursor = match (vis_tick, fb_shape) {
                        (Some((vis, gpos)), shape) => Some(CursorUpdate {
                            x: gpos.0.saturating_sub(self.desktop_rect.0),
                            y: gpos.1.saturating_sub(self.desktop_rect.1),
                            visible: vis,
                            shape: if vis { shape } else { None },
                        }),
                        (None, Some(shape)) if self.last_cursor_visible => {
                            let gpos =
                                latest_gpos.unwrap_or_else(|| query_global_win32_cursor_info().1);
                            Some(CursorUpdate {
                                x: gpos.0.saturating_sub(self.desktop_rect.0),
                                y: gpos.1.saturating_sub(self.desktop_rect.1),
                                visible: true,
                                shape: Some(shape),
                            })
                        }
                        _ => None,
                    };
                    if !self.has_captured_initial && !self.secure_desktop_blocked {
                        let elapsed = self.dupl_opened_at.elapsed();
                        if !self.initial_wake_pulsed && elapsed >= MONITOR_OFF_WAKE_PULSE_DELAY {
                            self.initial_wake_pulsed = true;
                            tracing::info!(
                                "DXGI initial frame still waiting after {:?}; pulsing Windows display wake",
                                elapsed
                            );
                            pulse_display_wake();
                        } else if !self.initial_gdi_probed && elapsed >= MONITOR_OFF_PROBE_DELAY {
                            self.initial_gdi_probed = true;
                            if let Some(probe_frame) = self.try_probe_initial_gdi_frame() {
                                return Ok(CaptureTick {
                                    frame: Some(probe_frame),
                                    cursor,
                                });
                            }
                            self.display_appears_powered_off = true;
                            tracing::warn!(
                                "DXGI produced 0 frames after {:?} and GDI probe saw no live pixels (monitor powered off / disconnected); flagging virtual display takeover",
                                elapsed
                            );
                        }
                    } else {
                        self.check_input_without_dxgi_present();
                    }
                    return Ok(CaptureTick {
                        frame: None,
                        cursor,
                    });
                }
                Err(e)
                    if e.code() == DXGI_ERROR_ACCESS_LOST
                        || e.code() == DXGI_ERROR_INVALID_CALL_HR
                        || e.code() == DXGI_ERROR_UNSUPPORTED_HR =>
                {
                    self.consecutive_reacquires = self.consecutive_reacquires.saturating_add(1);
                    let attempt = self.consecutive_reacquires;
                    if attempt == 1 && self.has_captured_initial {
                        tracing::debug!(
                            "DXGI AcquireNextFrame transient refresh ({:?}); fast-reacquiring...",
                            e.code()
                        );
                    } else if attempt <= 3 || attempt % 20 == 0 {
                        tracing::warn!(
                            "DXGI AcquireNextFrame failed ({:?}, consecutive={attempt}); recovering...",
                            e.code()
                        );
                    }
                    // Drop the stale duplication handle BEFORE re-acquiring or falling back.
                    drop(dupl);
                    self.reacquire_duplication_same_device()?;
                    if self.dupl.is_none() {
                        self.gdi_fallback.last_dupl_probe_at = Instant::now();
                        return self.poll_next_gdi_fallback();
                    }
                    return Ok(CaptureTick {
                        frame: None,
                        cursor: None,
                    });
                }
                Err(e)
                    if e.code() == DXGI_ERROR_DEVICE_REMOVED
                        || e.code() == DXGI_ERROR_DEVICE_RESET =>
                {
                    self.rebuild_device_pipeline()?;
                    return Ok(CaptureTick {
                        frame: None,
                        cursor: None,
                    });
                }
                Err(e) => return Err(e.into()),
            }

            // Guarantee `ReleaseFrame()` runs on every exit path under `ID3D11Multithread`,
            // preventing `DXGI_ERROR_INVALID_CALL` deadlocks and shared-device UMD races.
            let mut release_guard = FrameReleaseGuard(Some(dupl.clone()), self.multithread.clone());

            let captured_at = Instant::now();
            let timestamp_us = captured_at.duration_since(self.epoch).as_micros() as u64;

            // 1. Extract hardware mouse cursor shape and position independently.
            //    On Windows DXGI, WM_SETCURSOR (e.g. hovering a link, textbox, or window edge)
            //    frequently delivers PointerShapeBufferSize > 0 with LastMouseUpdateTime == 0
            //    when the pointer did not move; gating shape reads on LastMouseUpdateTime != 0
            //    drops the one-shot shape notification and freezes the viewer on the old icon.
            let mut shape = if frame_info.PointerShapeBufferSize > 0 {
                self.read_pointer_shape(frame_info.PointerShapeBufferSize as usize)
            } else {
                None
            };
            // IMPORTANT: `dxgi_has_hw_shape` MUST reflect ONLY an actual WDDM/DXGI hardware
            // pointer shape (`PointerShapeBufferSize > 0`), NEVER the Win32 `HCURSOR` fallback.
            // Passing fallback `shape.is_some()` into `cursor_vis` latches `dxgi_hw_visible = true`
            // on 4K virtual displays whose cursor is already software-baked by DWM, causing two
            // superimposed cursors!
            let dxgi_has_hw_shape = shape.is_some();

            let mouse_updated = frame_info.LastMouseUpdateTime != 0;
            if mouse_updated {
                self.last_cursor_pos = (
                    frame_info.PointerPosition.Position.x,
                    frame_info.PointerPosition.Position.y,
                );
            }
            let desktop_presented =
                frame_info.LastPresentTime != 0 || frame_info.AccumulatedFrames > 0;
            let (global_showing, global_pos, global_hcursor, global_flags) =
                query_global_win32_cursor_full();
            self.last_win32_shape_poll_at = captured_at;
            let (vis, should_emit_vis) = self.cursor_vis.on_acquired_frame(
                captured_at,
                self.desktop_rect,
                desktop_presented,
                mouse_updated,
                frame_info.PointerPosition.Visible.as_bool(),
                dxgi_has_hw_shape,
                global_showing,
                global_pos,
            );
            self.last_cursor_visible = vis;
            if should_emit_vis && self.logged_emitted_vis != Some(vis) {
                self.logged_emitted_vis = Some(vis);
                tracing::info!(
                    "Host cursor visibility -> visible={} (reason={:?}, cursor_flags=0x{:x}, mouse_updated={}, dxgi_ptr_vis={}, pos={:?}, rect={:?})",
                    vis,
                    self.cursor_vis.reason(),
                    global_flags,
                    mouse_updated,
                    frame_info.PointerPosition.Visible.as_bool(),
                    global_pos,
                    self.desktop_rect
                );
            }

            if dxgi_has_hw_shape {
                let _ = self.resolve_fallback_win32_shape(captured_at, global_hcursor, true);
            } else if self.cursor_vis.is_software_cursor_baked() {
                if global_hcursor != 0 {
                    self.last_win32_hcursor = global_hcursor;
                }
                self.pending_hcursor_change = None;
                self.force_hcursor_refresh = false;
            } else if vis && global_hcursor != 0 {
                shape = self.resolve_fallback_win32_shape(captured_at, global_hcursor, false);
            }

            let cursor = if should_emit_vis || (vis && shape.is_some()) {
                let (cx, cy) = if mouse_updated {
                    (
                        self.last_cursor_pos.0.saturating_add(self.last_hotspot.0),
                        self.last_cursor_pos.1.saturating_add(self.last_hotspot.1),
                    )
                } else {
                    (
                        global_pos.0.saturating_sub(self.desktop_rect.0),
                        global_pos.1.saturating_sub(self.desktop_rect.1),
                    )
                };
                Some(CursorUpdate {
                    x: cx,
                    y: cy,
                    visible: self.last_cursor_visible,
                    shape: if self.last_cursor_visible { shape } else { None },
                })
            } else {
                None
            };

            // 2. Only copy desktop pixels when DWM actually presented a frame.
            //    Right after DuplicateOutput() / ACCESS_LOST re-acquire, the first AcquireNextFrame
            //    often returns LastPresentTime == 0 (cursor-only init) with an all-zero BLACK texture;
            //    capturing it causes a black flash on the viewer.
            // Allow static desktop capture after 50 ms (~3 VBlanks, avoiding DWM's all-black
            // frame 0) on initial open AND after any `0x887A0026` reacquire (`reacquire_generation > 0`
            // previously disabled `allow_initial_static` forever if `ACCESS_LOST` fired within 80 ms!).
            let allow_static_refresh = (!self.has_captured_initial || self.needs_static_refresh)
                && self.dupl_opened_at.elapsed() >= Duration::from_millis(20);
            let damage_plan = if frame_info.LastPresentTime != 0
                || frame_info.AccumulatedFrames > 0
                || allow_static_refresh
            {
                self.extract_frame_damage(&dupl, &frame_info, allow_static_refresh)
            } else {
                None
            };
            let frame = if let Some((dirty_area_permille, use_partial_dirty_copy)) = damage_plan {
                if let Some(res) = resource_opt {
                    match res
                        .cast::<ID3D11Texture2D>()
                        .map_err(anyhow::Error::from)
                        .and_then(|src_tex| {
                            self.capture_desktop_texture(
                                &src_tex,
                                captured_at,
                                timestamp_us,
                                dirty_area_permille,
                                use_partial_dirty_copy,
                            )
                        }) {
                        Ok(captured) => {
                            self.has_captured_initial = true;
                            self.needs_static_refresh = false;
                            self.display_appears_powered_off = false;
                            self.zero_outputs_since = None;
                            self.initial_wake_pulsed = false;
                            self.initial_gdi_probed = false;
                            self.dxgi_presented_frames =
                                self.dxgi_presented_frames.saturating_add(1);
                            self.remote_input_since_no_dxgi = None;
                            self.input_wake_pulsed = false;
                            self.secure_desktop_blocked = false;
                            if captured.width != self.width || captured.height != self.height {
                                self.width = captured.width;
                                self.height = captured.height;
                                self.desktop_rect = self
                                    .output
                                    .GetDesc()
                                    .map(|d| {
                                        (
                                            d.DesktopCoordinates.left,
                                            d.DesktopCoordinates.top,
                                            d.DesktopCoordinates.right,
                                            d.DesktopCoordinates.bottom,
                                        )
                                    })
                                    .unwrap_or_else(|_| {
                                        let (l, t, _, _) = self.desktop_rect;
                                        (
                                            l,
                                            t,
                                            l.saturating_add(captured.width as i32),
                                            t.saturating_add(captured.height as i32),
                                        )
                                    });
                            } else if let Ok(d) = self.output.GetDesc() {
                                let live_rect = (
                                    d.DesktopCoordinates.left,
                                    d.DesktopCoordinates.top,
                                    d.DesktopCoordinates.right,
                                    d.DesktopCoordinates.bottom,
                                );
                                if live_rect.2 > live_rect.0 && live_rect.3 > live_rect.1 {
                                    self.desktop_rect = live_rect;
                                }
                            }
                            Some(captured)
                        }
                        Err(err) => {
                            tracing::debug!("transient desktop texture capture error: {err:#}");
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Err(rel_err) = release_guard.release_explicit() {
                let code = rel_err.code();
                if code == DXGI_ERROR_ACCESS_LOST || code == DXGI_ERROR_INVALID_CALL_HR {
                    // Third-party IddCx 5s heartbeat or DWM invalidated the duplication while
                    // releasing the frame; clear `self.dupl` proactively so the next tick
                    // fast-reacquires cleanly without tripping `0x887A0001` (`INVALID_CALL`).
                    self.dupl = None;
                }
            }

            if frame.is_none() {
                self.check_input_without_dxgi_present();
            }

            Ok(CaptureTick { frame, cursor })
        }
    }

    unsafe fn create_ring_texture(&self, src_desc: &D3D11_TEXTURE2D_DESC) -> Option<Arc<ID3D11Texture2D>> {
        let _lock = D3d11LockGuard::acquire_cached(self.multithread.as_ref());
        let mut desc = *src_desc;
        desc.MipLevels = 1;
        desc.ArraySize = 1;
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.BindFlags = (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32;
        desc.CPUAccessFlags = 0;
        desc.MiscFlags = 0;

        let mut tex: Option<ID3D11Texture2D> = None;
        if self
            .device
            .CreateTexture2D(&desc, None, Some(&mut tex))
            .is_err()
        {
            desc.BindFlags = 0;
            if self
                .device
                .CreateTexture2D(&desc, None, Some(&mut tex))
                .is_err()
            {
                return None;
            }
        }
        tex.map(Arc::new)
    }

    unsafe fn ensure_gpu_ring_slot(
        &mut self,
        src_desc: &D3D11_TEXTURE2D_DESC,
    ) -> Option<Arc<ID3D11Texture2D>> {
        if self.ring_dims != (src_desc.Width, src_desc.Height)
            || self.ring_format != src_desc.Format
        {
            self.gpu_ring = Default::default();
            self.ring_cursor = 0;
            self.ring_dims = (src_desc.Width, src_desc.Height);
            self.ring_format = src_desc.Format;
        }

        // Scan the ring for a slot not currently held by `LatestFrameSlot` or the encoder thread
        // (`Arc::strong_count == 1`), or an uninitialized slot (`None`).
        for offset in 0..GPU_RING_SLOTS {
            let slot_idx = self.ring_cursor.wrapping_add(offset) % GPU_RING_SLOTS;
            match &self.gpu_ring[slot_idx] {
                Some(existing) if Arc::strong_count(existing) == 1 => {
                    self.ring_cursor = slot_idx.wrapping_add(1);
                    return Some(existing.clone());
                }
                Some(_) => continue,
                None => {
                    let allocated = self.create_ring_texture(src_desc)?;
                    self.gpu_ring[slot_idx] = Some(allocated.clone());
                    self.ring_cursor = slot_idx.wrapping_add(1);
                    return Some(allocated);
                }
            }
        }

        // All ring slots are still referenced downstream; allocate an overflow texture rather than
        // overwriting an in-flight surface and causing tearing/macroblock corruption.
        self.ring_cursor = self.ring_cursor.wrapping_add(1);
        self.create_ring_texture(src_desc)
    }

    /// Inspects `DXGI_OUTDUPL_FRAME_INFO` metadata (`GetFrameMoveRects` + `GetFrameDirtyRects`)
    /// to skip zero-pixel DWM composition wakes (`0 kbps`) and isolate micro-dirty updates
    /// (blinking terminal cursor, clock ticks, single keystrokes) so unchanged swapchain regions
    /// never leak 1-LSB backbuffer dither into AMD AMF, Intel oneVPL, or NVIDIA NVENC.
    unsafe fn extract_frame_damage(
        &mut self,
        dupl: &IDXGIOutputDuplication,
        frame_info: &DXGI_OUTDUPL_FRAME_INFO,
        allow_static_refresh: bool,
    ) -> Option<(u16, bool)> {
        if allow_static_refresh || !self.has_captured_initial {
            return Some((1000, false));
        }
        let meta_bytes = frame_info.TotalMetadataBufferSize as usize;
        if meta_bytes == 0 {
            return None;
        }

        let move_elem = std::mem::size_of::<DXGI_OUTDUPL_MOVE_RECT>();
        let max_moves = (meta_bytes / move_elem).max(1);
        if self.move_rects_buf.len() < max_moves {
            self.move_rects_buf
                .resize(max_moves, DXGI_OUTDUPL_MOVE_RECT::default());
        }
        let mut move_req = 0u32;
        let move_ok = dupl
            .GetFrameMoveRects(
                (self.move_rects_buf.len() * move_elem) as u32,
                self.move_rects_buf.as_mut_ptr(),
                &mut move_req,
            )
            .is_ok();
        let move_count = if move_ok {
            (move_req as usize / move_elem).min(self.move_rects_buf.len())
        } else {
            0
        };

        let dirty_elem = std::mem::size_of::<RECT>();
        let max_dirty = (meta_bytes / dirty_elem).max(1);
        if self.dirty_rects_buf.len() < max_dirty {
            self.dirty_rects_buf.resize(max_dirty, RECT::default());
        }
        let mut dirty_req = 0u32;
        let dirty_ok = dupl
            .GetFrameDirtyRects(
                (self.dirty_rects_buf.len() * dirty_elem) as u32,
                self.dirty_rects_buf.as_mut_ptr(),
                &mut dirty_req,
            )
            .is_ok();
        let dirty_count = if dirty_ok {
            (dirty_req as usize / dirty_elem).min(self.dirty_rects_buf.len())
        } else {
            0
        };

        if !move_ok || !dirty_ok {
            return Some((1000, false));
        }
        if move_count == 0 && dirty_count == 0 {
            return None;
        }

        let w = self.width.max(1) as i64;
        let h = self.height.max(1) as i64;
        let total_px = (w * h).max(1) as u64;
        let mut changed_px: u64 = 0;

        for mv in &self.move_rects_buf[..move_count] {
            let r = mv.DestinationRect;
            let l = i64::from(r.left).clamp(0, w);
            let t = i64::from(r.top).clamp(0, h);
            let rr = i64::from(r.right).clamp(l, w);
            let bb = i64::from(r.bottom).clamp(t, h);
            changed_px = changed_px.saturating_add(((rr - l) * (bb - t)) as u64);
        }
        for r in &self.dirty_rects_buf[..dirty_count] {
            let l = i64::from(r.left).clamp(0, w);
            let t = i64::from(r.top).clamp(0, h);
            let rr = i64::from(r.right).clamp(l, w);
            let bb = i64::from(r.bottom).clamp(t, h);
            changed_px = changed_px.saturating_add(((rr - l) * (bb - t)) as u64);
        }
        if changed_px == 0 {
            return None;
        }
        let clamped_px = changed_px.min(total_px);
        let permille = ((clamped_px.saturating_mul(1000) + total_px - 1) / total_px)
            .clamp(1, 1000) as u16;
        // Truncate `dirty_rects_buf` to the live count so `capture_desktop_texture` can iterate it directly.
        self.dirty_rects_buf.truncate(dirty_count);
        let use_partial = move_count == 0 && dirty_count > 0 && dirty_count <= 48 && permille <= 250;
        Some((permille, use_partial))
    }

    unsafe fn capture_desktop_texture(
        &mut self,
        src_tex: &ID3D11Texture2D,
        captured_at: Instant,
        timestamp_us: u64,
        dirty_area_permille: u16,
        use_partial_dirty_copy: bool,
    ) -> anyhow::Result<CapturedDesktopFrame> {
        let mut src_desc = D3D11_TEXTURE2D_DESC::default();
        src_tex.GetDesc(&mut src_desc);
        self.width = src_desc.Width;
        self.height = src_desc.Height;

        if self.canvas_dims != (src_desc.Width, src_desc.Height)
            || self.canvas_format != src_desc.Format
        {
            self.canvas_tex = None;
            self.canvas_dims = (src_desc.Width, src_desc.Height);
            self.canvas_format = src_desc.Format;
            self.canvas_valid = false;
        }

        if let Some(ring_tex) = self.ensure_gpu_ring_slot(&src_desc) {
            if use_partial_dirty_copy && self.canvas_tex.is_none() {
                self.canvas_tex = self.create_ring_texture(&src_desc);
                self.canvas_valid = false;
            }
            {
                let _lock = D3d11LockGuard::acquire_cached(self.multithread.as_ref());
                let dst_res: ID3D11Resource = ring_tex.as_ref().cast()?;
                let src_res: ID3D11Resource = src_tex.cast()?;
                if use_partial_dirty_copy {
                    if let Some(ref canvas) = self.canvas_tex {
                        let canvas_res: ID3D11Resource = canvas.as_ref().cast()?;
                        if !self.canvas_valid {
                            self.context.CopyResource(&canvas_res, &src_res);
                            self.canvas_valid = true;
                        } else {
                            let max_w = src_desc.Width;
                            let max_h = src_desc.Height;
                            for r in &self.dirty_rects_buf {
                                // Align box edges to even 2px boundaries so 4:2:0 UV chroma pairs
                                // never straddle a stale/fresh texel boundary during GPU CSC.
                                let left = ((r.left.max(0) as u32) & !1).min(max_w);
                                let top = ((r.top.max(0) as u32) & !1).min(max_h);
                                let right = (((r.right.max(0) as u32).saturating_add(1)) & !1)
                                    .min(max_w);
                                let bottom = (((r.bottom.max(0) as u32).saturating_add(1)) & !1)
                                    .min(max_h);
                                if right > left && bottom > top {
                                    let src_box = D3D11_BOX {
                                        left,
                                        top,
                                        front: 0,
                                        right,
                                        bottom,
                                        back: 1,
                                    };
                                    self.context.CopySubresourceRegion(
                                        &canvas_res,
                                        0,
                                        left,
                                        top,
                                        0,
                                        &src_res,
                                        0,
                                        Some(&src_box),
                                    );
                                }
                            }
                        }
                        self.context.CopyResource(&dst_res, &canvas_res);
                    } else {
                        self.canvas_valid = false;
                        self.context.CopyResource(&dst_res, &src_res);
                    }
                } else {
                    // Full-motion drag/scroll path: single zero-overhead DMA copy without touching
                    // `canvas_tex` (avoids doubling 4K VRAM bandwidth on integrated GPUs).
                    self.canvas_valid = false;
                    self.context.CopyResource(&dst_res, &src_res);
                }
            }
            if src_desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT
                && self.last_sdr_white_poll_at.elapsed() >= Duration::from_secs(5)
            {
                if let Ok(desc) = self.output.GetDesc() {
                    let gdi_name = output_desc_device_name(&desc);
                    self.sdr_white_scale = query_monitor_sdr_white_scale(&gdi_name);
                }
                self.last_sdr_white_poll_at = Instant::now();
            }
            let gpu_handle = GpuDesktopTexture {
                device: self.device.clone(),
                context: self.context.clone(),
                multithread: self.multithread.clone(),
                texture: ring_tex,
                adapter_luid: self.adapter_luid,
                device_generation: self.device_generation,
                sdr_white_scale: self.sdr_white_scale,
                staging_cache: self.staging_cache.clone(),
            };
            return Ok(CapturedDesktopFrame {
                width: src_desc.Width,
                height: src_desc.Height,
                stride: (src_desc.Width as usize) * 4,
                bgra_bytes: Bytes::new(),
                gpu_texture: Some(gpu_handle),
                captured_at,
                timestamp_us,
                dirty_area_permille,
            });
        }

        // Fallback if VRAM ring surface creation was refused by a software adapter.
        let _lock = D3d11LockGuard::acquire_cached(self.multithread.as_ref());
        let mut cache = self
            .staging_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bgra_bytes = read_texture_to_cpu(
            &self.device,
            &self.context,
            src_tex,
            &mut cache,
            src_desc.Width,
            src_desc.Height,
            self.sdr_white_scale,
        )?;
        Ok(CapturedDesktopFrame {
            width: src_desc.Width,
            height: src_desc.Height,
            stride: (src_desc.Width as usize) * 4,
            bgra_bytes,
            gpu_texture: None,
            captured_at,
            timestamp_us,
            dirty_area_permille,
        })
    }

    pub fn request_cursor_shape_refresh(&mut self) {
        self.force_hcursor_refresh = true;
    }

    pub fn notify_cursor_warped(&mut self) {
        let (_, pos) = query_global_win32_cursor_info();
        if CursorVisibilityTracker::is_inside_output(pos, self.desktop_rect) {
            self.cursor_vis.notify_warped_inside(pos, Instant::now());
        }
    }

    /// Ground-truth Win32 `HCURSOR` fallback when Windows reverts an async busy cursor
    /// (`IDC_WAIT` / `IDC_APPSTARTING` -> `IDC_ARROW` / `IDC_IBEAM`) on a static desktop or across
    /// a coalesced VBlank without emitting DXGI `PointerShapeBufferSize > 0`.
    fn resolve_fallback_win32_shape(
        &mut self,
        now: Instant,
        h_cursor: isize,
        dxgi_delivered_shape: bool,
    ) -> Option<CursorShapeData> {
        if dxgi_delivered_shape {
            if h_cursor != 0 {
                self.last_win32_hcursor = h_cursor;
            }
            self.pending_hcursor_change = None;
            self.force_hcursor_refresh = false;
            return None;
        }
        if h_cursor == 0 {
            self.pending_hcursor_change = None;
            return None;
        }
        if self.force_hcursor_refresh {
            self.force_hcursor_refresh = false;
            self.pending_hcursor_change = None;
            self.last_win32_hcursor = h_cursor;
            if let Some(shape) = extract_win32_hcursor_shape(h_cursor) {
                self.last_hotspot = (i32::from(shape.hotspot_x), i32::from(shape.hotspot_y));
                return Some(shape);
            }
            return None;
        }
        if h_cursor == self.last_win32_hcursor {
            self.pending_hcursor_change = None;
            return None;
        }
        match self.pending_hcursor_change {
            Some((cand, since)) if cand == h_cursor => {
                // Give DXGI ~1 VBlank (20 ms) first; if DXGI dropped the cursor transition, pull
                // the live Win32 `HCURSOR` bitmap directly so the remote cursor never freezes!
                if now.saturating_duration_since(since) >= Duration::from_millis(20) {
                    self.pending_hcursor_change = None;
                    self.last_win32_hcursor = h_cursor;
                    if let Some(shape) = extract_win32_hcursor_shape(h_cursor) {
                        self.last_hotspot =
                            (i32::from(shape.hotspot_x), i32::from(shape.hotspot_y));
                        return Some(shape);
                    }
                }
            }
            _ => {
                self.pending_hcursor_change = Some((h_cursor, now));
            }
        }
        None
    }

    unsafe fn read_pointer_shape(&mut self, required_bytes: usize) -> Option<CursorShapeData> {
        let dupl = self.dupl.as_ref()?;
        self.pointer_buf.resize(required_bytes, 0);
        let mut actual_size = 0u32;
        let mut shape_info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();

        if dupl
            .GetFramePointerShape(
                required_bytes as u32,
                self.pointer_buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut actual_size,
                &mut shape_info,
            )
            .is_err()
        {
            if actual_size as usize > self.pointer_buf.len() && actual_size <= 1024 * 1024 {
                self.pointer_buf.resize(actual_size as usize, 0);
                if dupl
                    .GetFramePointerShape(
                        actual_size,
                        self.pointer_buf.as_mut_ptr() as *mut std::ffi::c_void,
                        &mut actual_size,
                        &mut shape_info,
                    )
                    .is_err()
                {
                    return None;
                }
            } else {
                return None;
            }
        }
        self.last_hotspot = (shape_info.HotSpot.x as i32, shape_info.HotSpot.y as i32);

        let w = shape_info.Width as usize;
        let pos_h = shape_info.Height as usize;
        let pitch = shape_info.Pitch as usize;
        if w == 0 || pos_h == 0 {
            return None;
        }

        let (real_h, rgba) = match shape_info.Type as i32 {
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 => {
                let mut out = vec![0u8; w * pos_h * 4];
                let mut any_alpha = false;
                let mut any_rgb = false;
                for y in 0..pos_h {
                    for x in 0..w {
                        let s = y * pitch + x * 4;
                        let d = (y * w + x) * 4;
                        if s + 3 < self.pointer_buf.len() {
                            let b = self.pointer_buf[s];
                            let g = self.pointer_buf[s + 1];
                            let r = self.pointer_buf[s + 2];
                            let a = self.pointer_buf[s + 3];
                            any_alpha |= a != 0;
                            any_rgb |= (r | g | b) != 0;
                            out[d] = r;
                            out[d + 1] = g;
                            out[d + 2] = b;
                            out[d + 3] = a;
                        }
                    }
                }
                if !any_alpha {
                    // Legacy 32-bpp BGRX custom `.cur`/`.ani` cursors report `alpha == 0` on every
                    // pixel in DXGI `COLOR` mode while keeping transparency in Win32 `hbmMask`.
                    // Recover the exact alpha/mask via Win32 `HCURSOR` (or mark non-black RGB opaque)
                    // so custom cursor themes never turn 100% transparent on the Viewer.
                    let (_, _, g_hcur, _) = query_global_win32_cursor_full();
                    if let Some(win32_shape) = extract_win32_hcursor_shape(g_hcur) {
                        self.last_hotspot = (
                            i32::from(win32_shape.hotspot_x),
                            i32::from(win32_shape.hotspot_y),
                        );
                        return Some(win32_shape);
                    }
                    if any_rgb {
                        for px in out.chunks_exact_mut(4) {
                            if (px[0] | px[1] | px[2]) != 0 {
                                px[3] = 255;
                            }
                        }
                    } else {
                        return None;
                    }
                }
                (pos_h, out)
            }
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 => {
                // Alpha byte is a mask: 0 = draw the colour, 0xFF = XOR the colour with the screen
                // (XOR with black leaves the screen unchanged, i.e. transparent).
                let mut out = vec![0u8; w * pos_h * 4];
                let mut invert = vec![false; w * pos_h];
                for y in 0..pos_h {
                    for x in 0..w {
                        let s = y * pitch + x * 4;
                        let d = (y * w + x) * 4;
                        if s + 3 >= self.pointer_buf.len() {
                            continue;
                        }
                        let (b, g, r) = (
                            self.pointer_buf[s],
                            self.pointer_buf[s + 1],
                            self.pointer_buf[s + 2],
                        );
                        if self.pointer_buf[s + 3] == 0 {
                            out[d..d + 4].copy_from_slice(&[r, g, b, 255]);
                        } else if (r, g, b) != (0, 0, 0) {
                            invert[y * w + x] = true;
                        }
                    }
                }
                draw_inverting_pixels(&mut out, &invert, w, pos_h);
                (pos_h, out)
            }
            t if t == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 => {
                let half_h = pos_h / 2;
                if half_h == 0 {
                    return None;
                }
                let mut out = vec![0u8; w * half_h * 4];
                let mut invert = vec![false; w * half_h];
                let xor_offset = half_h * pitch;
                for y in 0..half_h {
                    for x in 0..w {
                        let byte_idx = x / 8;
                        let bit_mask = 0x80u8 >> (x % 8);
                        let and_bit =
                            (self.pointer_buf.get(y * pitch + byte_idx).copied().unwrap_or(0xFF)
                                & bit_mask)
                                != 0;
                        let xor_bit = (self
                            .pointer_buf
                            .get(xor_offset + y * pitch + byte_idx)
                            .copied()
                            .unwrap_or(0)
                            & bit_mask)
                            != 0;
                        let d = (y * w + x) * 4;
                        match (and_bit, xor_bit) {
                            (false, false) => {
                                out[d..d + 4].copy_from_slice(&[0, 0, 0, 255]);
                            }
                            (false, true) => {
                                out[d..d + 4].copy_from_slice(&[255, 255, 255, 255]);
                            }
                            (true, true) => {
                                invert[y * w + x] = true;
                            }
                            (true, false) => {
                                out[d..d + 4].copy_from_slice(&[0, 0, 0, 0]);
                            }
                        }
                    }
                }
                draw_inverting_pixels(&mut out, &invert, w, half_h);
                (half_h, out)
            }
            _ => return None,
        };

        if !has_visible_rgba_pixels(&rgba) {
            return None;
        }
        let (_, _, g_hcur, _) = query_global_win32_cursor_full();
        let shape_hash = aether_proto::tag_cursor_shape_hash(
            compute_cursor_shape_hash(
                w as u16,
                real_h as u16,
                shape_info.HotSpot.x as u16,
                shape_info.HotSpot.y as u16,
                &rgba,
            ),
            classify_win32_system_cursor(g_hcur),
        );
        Some(CursorShapeData {
            shape_hash,
            hotspot_x: shape_info.HotSpot.x as u16,
            hotspot_y: shape_info.HotSpot.y as u16,
            width: w as u16,
            height: real_h as u16,
            rgba_pixels: rgba,
        })
    }
}

unsafe fn read_texture_to_cpu(
    device: &ID3D11Device,
    context: &ID3D11DeviceContext,
    src_tex: &ID3D11Texture2D,
    staging_slot: &mut Option<ID3D11Texture2D>,
    width: u32,
    height: u32,
    sdr_white_scale: f32,
) -> anyhow::Result<Bytes> {
    let mut src_desc = D3D11_TEXTURE2D_DESC::default();
    src_tex.GetDesc(&mut src_desc);

    let recreate_staging = match staging_slot {
        Some(existing) => {
            let mut st_desc = D3D11_TEXTURE2D_DESC::default();
            existing.GetDesc(&mut st_desc);
            st_desc.Width != src_desc.Width
                || st_desc.Height != src_desc.Height
                || st_desc.Format != src_desc.Format
        }
        None => true,
    };

    if recreate_staging {
        tracing::info!(
            "DXGI desktop surface format={:?} ({}x{})",
            src_desc.Format,
            src_desc.Width,
            src_desc.Height,
        );
        let mut st_desc = src_desc;
        st_desc.MipLevels = 1;
        st_desc.ArraySize = 1;
        st_desc.Usage = D3D11_USAGE_STAGING;
        st_desc.BindFlags = 0;
        st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        st_desc.MiscFlags = 0;

        let mut new_staging: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&st_desc, None, Some(&mut new_staging))
            .context("failed to allocate reusable D3D11 staging surface")?;
        *staging_slot = new_staging;
    }

    let staging = staging_slot.as_ref().expect("staging texture initialized");
    let dst_res: ID3D11Resource = staging.cast()?;
    let src_res: ID3D11Resource = src_tex.cast()?;
    context.CopyResource(&dst_res, &src_res);

    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
    context
        .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        .context("ID3D11DeviceContext::Map failed")?;

    let w = width.min(src_desc.Width) as usize;
    let h = height.min(src_desc.Height) as usize;
    let tight_stride = w * 4;
    let row_pitch = mapped.RowPitch as usize;
    let mut tight_buf = BytesMut::with_capacity(tight_stride * h);

    let base_ptr = mapped.pData as *const u8;
    if src_desc.Format == DXGI_FORMAT_R8G8B8A8_UNORM
        || src_desc.Format == DXGI_FORMAT_R8G8B8A8_UNORM_SRGB
    {
        for row in 0..h {
            let row_bytes =
                std::slice::from_raw_parts(base_ptr.add(row * row_pitch), tight_stride);
            for px in row_bytes.chunks_exact(4) {
                tight_buf.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
            }
        }
    } else if src_desc.Format == DXGI_FORMAT_R10G10B10A2_UNORM {
        for row in 0..h {
            let row_u32 = std::slice::from_raw_parts(base_ptr.add(row * row_pitch).cast::<u32>(), w);
            for &px in row_u32 {
                let r = ((px & 0x3FF) >> 2) as u8;
                let g = (((px >> 10) & 0x3FF) >> 2) as u8;
                let b = (((px >> 20) & 0x3FF) >> 2) as u8;
                tight_buf.extend_from_slice(&[b, g, r, 255]);
            }
        }
    } else if src_desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
        let f16_to_f32 = |bits: u16| -> f32 {
            let sign = (bits >> 15) & 1;
            if sign != 0 {
                return 0.0;
            }
            let exp = ((bits >> 10) & 0x1F) as i32;
            let frac = (bits & 0x3FF) as f32;
            if exp == 0 {
                (frac / 1024.0) * 2f32.powi(-14)
            } else if exp == 31 {
                if frac == 0.0 { 16.0 } else { 0.0 }
            } else {
                (1.0 + frac / 1024.0) * 2f32.powi(exp - 15)
            }
        };
        let linear_to_srgb8 = |v: f32| -> u8 {
            let x = v.clamp(0.0, 1.0);
            let srgb = if x <= 0.0031308 {
                12.92 * x
            } else {
                1.055 * x.powf(1.0 / 2.4) - 0.055
            };
            (srgb * 255.0 + 0.5).clamp(0.0, 255.0) as u8
        };
        let inv_w = 1.0 / sdr_white_scale.clamp(1.0, 12.5);
        const KNEE: f32 = 0.96;
        const HEADROOM: f32 = 1.0 - KNEE;
        for row in 0..h {
            let row_u16 =
                std::slice::from_raw_parts(base_ptr.add(row * row_pitch).cast::<u16>(), w * 4);
            for px in row_u16.chunks_exact(4) {
                let xr = f16_to_f32(px[0]) * inv_w;
                let xg = f16_to_f32(px[1]) * inv_w;
                let xb = f16_to_f32(px[2]) * inv_w;
                let peak = xr.max(xg).max(xb);
                let scale = if peak <= KNEE {
                    1.0
                } else {
                    let excess = peak - KNEE;
                    let mapped_peak = KNEE + HEADROOM * (excess / (excess + HEADROOM));
                    mapped_peak / peak
                };
                tight_buf.extend_from_slice(&[
                    linear_to_srgb8(xb * scale),
                    linear_to_srgb8(xg * scale),
                    linear_to_srgb8(xr * scale),
                    255,
                ]);
            }
        }
    } else if row_pitch == tight_stride {
        let total_slice = std::slice::from_raw_parts(base_ptr, tight_stride * h);
        tight_buf.extend_from_slice(total_slice);
    } else {
        for row in 0..h {
            let row_slice =
                std::slice::from_raw_parts(base_ptr.add(row * row_pitch), tight_stride);
            tight_buf.extend_from_slice(row_slice);
        }
    }

    context.Unmap(&dst_res, 0);
    Ok(tight_buf.freeze())
}

fn ensure_capture_thread_per_monitor_dpi_v2() {
    unsafe {
        use windows::Win32::UI::HiDpi::{
            SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

fn classify_win32_system_cursor(h_cursor: isize) -> Option<aether_proto::SystemCursorKind> {
    use aether_proto::SystemCursorKind as K;
    #[link(name = "user32")]
    extern "system" {
        fn LoadCursorW(h_instance: isize, lp_cursor_name: usize) -> isize;
    }
    if h_cursor == 0 {
        return None;
    }
    const MAP: [(usize, K); 14] = [
        (32512, K::Default),    // IDC_ARROW
        (32513, K::Text),       // IDC_IBEAM
        (32649, K::Pointer),    // IDC_HAND
        (32514, K::Wait),       // IDC_WAIT
        (32650, K::Progress),   // IDC_APPSTARTING
        (32515, K::Crosshair),  // IDC_CROSS
        (32645, K::NsResize),   // IDC_SIZENS
        (32644, K::EwResize),   // IDC_SIZEWE
        (32642, K::NwseResize), // IDC_SIZENWSE
        (32643, K::NeswResize), // IDC_SIZENESW
        (32646, K::Move),       // IDC_SIZEALL
        (32648, K::NotAllowed), // IDC_NO
        (32651, K::Help),       // IDC_HELP
        (32516, K::UpArrow),    // IDC_UPARROW
    ];
    unsafe {
        for (idc, kind) in MAP {
            let sys_h = LoadCursorW(0, idc);
            if sys_h != 0 && sys_h == h_cursor {
                return Some(kind);
            }
        }
    }
    None
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn is_virtual_display_adapter(adapter_device_id: &str, device_string: &str) -> bool {
    let id = adapter_device_id.to_ascii_lowercase();
    let desc = device_string.to_ascii_lowercase();
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "mttvdd",
        "vdd by mtt",
        "virtual display",
        "gameviewer",
        "oray",
        "sunlogin",
        "todesk",
        "parsec",
        "sudovda",
        "sudomaker",
        "usbmmidd",
        "amyuni",
        "usbmobilemonitor",
        "usb mobile monitor",
        "spacedesk",
        "iddsample",
        "indirect display",
    ];
    if VIRTUAL_KEYWORDS
        .iter()
        .any(|k| id.contains(k) || desc.contains(k))
    {
        return true;
    }
    id.starts_with(r"root\") && !id.starts_with(r"root\basicdisplay")
}

/// Determines whether Windows DWM can software-bake the mouse cursor directly into
/// `IDXGIOutputDuplication` textures on `output1` (true ONLY for virtual display drivers such as
/// `MttVDD` / `IddCx` / `GameViewerIddDriver` / `usbmmidd` or when Windows Pointer Trails are
/// enabled; false for real physical PCI GPU outputs such as Nvidia / AMD / Intel).
fn classify_output_software_bake(output1: &IDXGIOutput1) -> (bool, bool, bool, String, String) {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{EnumDisplayDevicesW, DISPLAY_DEVICEW};

    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut std::ffi::c_void,
            f_win_ini: u32,
        ) -> i32;
    }
    const SPI_GETMOUSETRAILS: u32 = 0x005E;

    let gdi_name = unsafe { output1.GetDesc() }
        .map(|d| output_desc_device_name(&d))
        .unwrap_or_default();

    let mut is_virtual = false;
    let mut matched_adapter_id = String::new();
    let mut dev_idx = 0u32;
    loop {
        let mut dd = DISPLAY_DEVICEW {
            cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
            ..Default::default()
        };
        let ok = unsafe { EnumDisplayDevicesW(PCWSTR::null(), dev_idx, &mut dd, 0) }.as_bool();
        if !ok {
            break;
        }
        dev_idx += 1;
        let name = utf16_slice_to_string(&dd.DeviceName);
        if name.eq_ignore_ascii_case(&gdi_name) {
            let adapter_id = utf16_slice_to_string(&dd.DeviceID);
            let dev_string = utf16_slice_to_string(&dd.DeviceString);
            is_virtual = is_virtual_display_adapter(&adapter_id, &dev_string);
            matched_adapter_id = if adapter_id.is_empty() {
                dev_string
            } else {
                adapter_id
            };
            break;
        }
    }

    let mut trails: u32 = 0;
    let pointer_trails = unsafe {
        SystemParametersInfoW(
            SPI_GETMOUSETRAILS,
            0,
            (&mut trails as *mut u32).cast::<std::ffi::c_void>(),
            0,
        ) != 0
            && trails > 1
    };

    (
        is_virtual || pointer_trails,
        is_virtual,
        pointer_trails,
        gdi_name,
        matched_adapter_id,
    )
}

fn is_physical_mouse_present() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
    }
    const SM_MOUSEPRESENT: i32 = 19;
    unsafe { GetSystemMetrics(SM_MOUSEPRESENT) != 0 }
}

fn query_global_win32_cursor_full() -> (bool, (i32, i32), isize, u32) {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RawPoint {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct RawCursorInfo {
        cb_size: u32,
        flags: u32,
        h_cursor: isize,
        pt_screen_pos: RawPoint,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetCursorInfo(pci: *mut RawCursorInfo) -> i32;
        fn LoadCursorW(h_instance: isize, lp_cursor_name: usize) -> isize;
        fn GetClassLongPtrW(hwnd: isize, n_index: i32) -> isize;
    }
    const CURSOR_SHOWING: u32 = 0x0000_0001;
    const GCLP_HCURSOR: i32 = -12;
    const IDC_ARROW: usize = 32512;
    unsafe {
        let mut ci = RawCursorInfo {
            cb_size: std::mem::size_of::<RawCursorInfo>() as u32,
            flags: 0,
            h_cursor: 0,
            pt_screen_pos: RawPoint { x: 0, y: 0 },
        };
        if GetCursorInfo(&mut ci) != 0 {
            let mut hcur = ci.h_cursor;
            if hcur == 0 {
                // On headless / mouseless / post-RDP / touch-suppressed hosts, `GetCursorInfo`
                // leaves `h_cursor == 0`; synthesize a non-blocking class cursor or `IDC_ARROW`
                // so the Viewer still receives crisp system cursor shapes!
                let hwnd = windows::Win32::UI::WindowsAndMessaging::WindowFromPoint(
                    windows::Win32::Foundation::POINT {
                        x: ci.pt_screen_pos.x,
                        y: ci.pt_screen_pos.y,
                    },
                );
                if !hwnd.0.is_null() {
                    hcur = GetClassLongPtrW(hwnd.0 as isize, GCLP_HCURSOR);
                }
                if hcur == 0 {
                    hcur = LoadCursorW(0, IDC_ARROW);
                }
            }
            (
                (ci.flags & CURSOR_SHOWING) != 0,
                (ci.pt_screen_pos.x, ci.pt_screen_pos.y),
                hcur,
                ci.flags,
            )
        } else {
            (false, (0, 0), LoadCursorW(0, IDC_ARROW), 0)
        }
    }
}

fn query_global_win32_cursor_info() -> (bool, (i32, i32)) {
    let (showing, pos, _, _) = query_global_win32_cursor_full();
    (showing, pos)
}

struct GdiBitmapGuard(windows::Win32::Graphics::Gdi::HBITMAP);

impl Drop for GdiBitmapGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = windows::Win32::Graphics::Gdi::DeleteObject(
                    windows::Win32::Graphics::Gdi::HGDIOBJ(self.0.0),
                );
            }
        }
    }
}

unsafe fn read_hbitmap_top_down_bgra(
    hbm: windows::Win32::Graphics::Gdi::HBITMAP,
) -> Option<(usize, usize, Vec<u8>)> {
    use std::ffi::c_void;
    use windows::Win32::Graphics::Gdi::{
        GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS, HGDIOBJ,
    };

    if hbm.0.is_null() {
        return None;
    }
    let mut bm = BITMAP::default();
    if GetObjectW(
        HGDIOBJ(hbm.0),
        std::mem::size_of::<BITMAP>() as i32,
        Some((&mut bm as *mut BITMAP).cast::<c_void>()),
    ) == 0
    {
        return None;
    }
    let w = bm.bmWidth;
    let h = bm.bmHeight.abs();
    if w <= 0 || h <= 0 || w > 512 || h > 1024 {
        return None;
    }
    let (wu, hu) = (w as usize, h as usize);
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: w,
        biHeight: -h, // top-down
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        biSizeImage: (wu * hu * 4) as u32,
        ..Default::default()
    };
    let mut buf = vec![0u8; wu * hu * 4];
    let hdc = GetDC(None);
    let lines = GetDIBits(
        hdc,
        hbm,
        0,
        hu as u32,
        Some(buf.as_mut_ptr().cast::<c_void>()),
        &mut bmi,
        DIB_RGB_COLORS,
    );
    let _ = ReleaseDC(None, hdc);
    if lines == 0 {
        return None;
    }
    Some((wu, hu, buf))
}

/// Fallback Win32 `DrawIconEx(..., DI_NORMAL)` dual-pass (black + white background) cursor
/// extractor for animated `.ani` custom cursors and custom themes where `GetIconInfo` fails or
/// returns empty/zero-alpha planes.
fn extract_hcursor_via_draw_icon_ex(
    h_cursor: isize,
    preferred_dims: Option<(usize, usize)>,
    hotspot: (u16, u16),
) -> Option<CursorShapeData> {
    use std::ffi::c_void;

    #[repr(C)]
    struct RawBitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(h_wnd: isize) -> isize;
        fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
        fn DrawIconEx(
            hdc: isize,
            x_left: i32,
            y_top: i32,
            h_icon: isize,
            cx_width: i32,
            cy_width: i32,
            istep_if_ani_cur: u32,
            hbr_flicker_free_draw: isize,
            di_flags: u32,
        ) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn CreateDIBSection(
            hdc: isize,
            pbmi: *const c_void,
            usage: u32,
            ppv_bits: *mut *mut u8,
            h_section: isize,
            offset: u32,
        ) -> isize;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
    }

    const DI_NORMAL: u32 = 0x0003;
    const SM_CXCURSOR: i32 = 13;
    const SM_CYCURSOR: i32 = 14;
    const DIB_RGB_COLORS_RAW: u32 = 0;

    if h_cursor == 0 {
        return None;
    }

    unsafe {
        let (w, h) = match preferred_dims {
            Some((pw, ph)) if pw > 0 && ph > 0 => (pw.clamp(16, 128), ph.clamp(16, 128)),
            _ => {
                let sw = GetSystemMetrics(SM_CXCURSOR).clamp(32, 128) as usize;
                let sh = GetSystemMetrics(SM_CYCURSOR).clamp(32, 128) as usize;
                (sw, sh)
            }
        };

        let screen_dc = GetDC(0);
        if screen_dc == 0 {
            return None;
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc == 0 {
            let _ = ReleaseDC(0, screen_dc);
            return None;
        }

        let bmi = RawBitmapInfoHeader {
            bi_size: std::mem::size_of::<RawBitmapInfoHeader>() as u32,
            bi_width: w as i32,
            bi_height: -(h as i32), // top-down
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0, // BI_RGB
            bi_size_image: (w * h * 4) as u32,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };

        let mut bits_ptr: *mut u8 = std::ptr::null_mut();
        let dib = CreateDIBSection(
            mem_dc,
            (&bmi as *const RawBitmapInfoHeader).cast::<c_void>(),
            DIB_RGB_COLORS_RAW,
            &mut bits_ptr,
            0,
            0,
        );
        if dib == 0 || bits_ptr.is_null() {
            if dib != 0 {
                let _ = DeleteObject(dib);
            }
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(0, screen_dc);
            return None;
        }

        let old_bm = SelectObject(mem_dc, dib);
        let byte_len = w * h * 4;
        let dib_slice = std::slice::from_raw_parts_mut(bits_ptr, byte_len);

        // Pass 1: draw onto opaque black
        for px in dib_slice.chunks_exact_mut(4) {
            px.copy_from_slice(&[0, 0, 0, 255]);
        }
        let ok_black = DrawIconEx(
            mem_dc,
            0,
            0,
            h_cursor,
            w as i32,
            h as i32,
            0,
            0,
            DI_NORMAL,
        ) != 0;
        let bgra_black = dib_slice.to_vec();

        // Pass 2: draw onto opaque white
        for px in dib_slice.chunks_exact_mut(4) {
            px.copy_from_slice(&[255, 255, 255, 255]);
        }
        let ok_white = ok_black
            && DrawIconEx(
                mem_dc,
                0,
                0,
                h_cursor,
                w as i32,
                h as i32,
                0,
                0,
                DI_NORMAL,
            ) != 0;
        let bgra_white = dib_slice.to_vec();

        if old_bm != 0 {
            let _ = SelectObject(mem_dc, old_bm);
        }
        let _ = DeleteObject(dib);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(0, screen_dc);

        if !ok_white {
            return None;
        }

        let rgba = recover_rgba_from_black_white_dibs(w, h, &bgra_black, &bgra_white)?;
        let hx = hotspot.0.min((w.saturating_sub(1)) as u16);
        let hy = hotspot.1.min((h.saturating_sub(1)) as u16);
        let shape_hash = aether_proto::tag_cursor_shape_hash(
            compute_cursor_shape_hash(w as u16, h as u16, hx, hy, &rgba),
            classify_win32_system_cursor(h_cursor),
        );
        Some(CursorShapeData {
            shape_hash,
            hotspot_x: hx,
            hotspot_y: hy,
            width: w as u16,
            height: h as u16,
            rgba_pixels: rgba,
        })
    }
}

/// Extracts `CursorShapeData` directly from a live Win32 `HCURSOR` handle via `GetIconInfo` +
/// `GetDIBits`, falling back to dual-pass `DrawIconEx` for animated `.ani` or custom cursors.
fn extract_win32_hcursor_shape(h_cursor: isize) -> Option<CursorShapeData> {
    use windows::Win32::UI::WindowsAndMessaging::{GetIconInfo, HICON, ICONINFO};

    if h_cursor == 0 {
        return None;
    }
    unsafe {
        let mut ii = ICONINFO::default();
        if GetIconInfo(HICON(h_cursor as *mut std::ffi::c_void), &mut ii).is_err() {
            return extract_hcursor_via_draw_icon_ex(h_cursor, None, (0, 0));
        }
        let _mask_guard = GdiBitmapGuard(ii.hbmMask);
        let _color_guard = GdiBitmapGuard(ii.hbmColor);

        let (mw, mh, mask_bgra) = if !ii.hbmMask.0.is_null() {
            read_hbitmap_top_down_bgra(ii.hbmMask).unwrap_or((0, 0, Vec::new()))
        } else {
            (0, 0, Vec::new())
        };
        let color_tuple = if !ii.hbmColor.0.is_null() {
            read_hbitmap_top_down_bgra(ii.hbmColor)
        } else {
            None
        };
        let color_ref = color_tuple
            .as_ref()
            .map(|(cw, ch, cbuf)| (*cw, *ch, cbuf.as_slice()));

        if let Some((real_w, real_h, rgba)) =
            decode_win32_icon_planes_to_rgba(mw, mh, &mask_bgra, color_ref)
        {
            if has_visible_rgba_pixels(&rgba) {
                let hx = (ii.xHotspot as usize).min(real_w.saturating_sub(1)) as u16;
                let hy = (ii.yHotspot as usize).min(real_h.saturating_sub(1)) as u16;
                let shape_hash = aether_proto::tag_cursor_shape_hash(
                    compute_cursor_shape_hash(real_w as u16, real_h as u16, hx, hy, &rgba),
                    classify_win32_system_cursor(h_cursor),
                );
                return Some(CursorShapeData {
                    shape_hash,
                    hotspot_x: hx,
                    hotspot_y: hy,
                    width: real_w as u16,
                    height: real_h as u16,
                    rgba_pixels: rgba,
                });
            }
        }

        let pref_dims = color_tuple.map(|(cw, ch, _)| (cw, ch)).or_else(|| {
            if mw > 0 && mh >= 2 {
                let eff_h = if mh == mw.saturating_mul(2) { mh / 2 } else { mh };
                Some((mw, eff_h))
            } else {
                None
            }
        });
        let hotspot = (
            ii.xHotspot.min(u32::from(u16::MAX)) as u16,
            ii.yHotspot.min(u32::from(u16::MAX)) as u16,
        );
        extract_hcursor_via_draw_icon_ex(h_cursor, pref_dims, hotspot)
    }
}
