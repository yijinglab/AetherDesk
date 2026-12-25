//! Native macOS 12.3+ screen, cursor, and system audio loopback capture via `ScreenCaptureKit`
//! (`SCStream`), `CoreGraphics`, and `AppKit` (`NSCursor`). Supports both Intel (`x86_64`) and
//! Apple Silicon (`aarch64`) Macs with Retina physical pixel capture and independent cursor streaming.

#![allow(non_camel_case_types, non_snake_case, dead_code, unexpected_cfgs)]

use crate::{CaptureTick, CapturedDesktopFrame, CursorShapeData, CursorUpdate};
use anyhow::Context;
use block::ConcreteBlock;
use bytes::Bytes;
use objc::declare::ClassDecl;
use objc::runtime::{Class, Object, Protocol, Sel, BOOL, NO, YES};
use objc::{class, msg_send, sel, sel_impl};
use std::ffi::{c_char, c_void, CStr};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

type CGDirectDisplayID = u32;
type CGError = i32;
type CFTypeRef = *const c_void;
type CVPixelBufferRef = *mut c_void;
type CMSampleBufferRef = *mut c_void;
type CMFormatDescriptionRef = *const c_void;
type CMBlockBufferRef = *mut c_void;
type CGDisplayModeRef = *mut c_void;
type CGEventRef = *mut c_void;
type DispatchQueueRef = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

unsafe impl objc::Encode for CMTime {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{?=qiIq}") }
    }
}

unsafe impl objc::Encode for CGPoint {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGPoint=dd}") }
    }
}

unsafe impl objc::Encode for CGSize {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGSize=dd}") }
    }
}

unsafe impl objc::Encode for CGRect {
    fn encode() -> objc::Encoding {
        unsafe { objc::Encoding::from_str("{CGRect={CGPoint=dd}{CGSize=dd}}") }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AudioStreamBasicDescription {
    m_sample_rate: f64,
    m_format_id: u32,
    m_format_flags: u32,
    m_bytes_per_packet: u32,
    m_frames_per_packet: u32,
    m_bytes_per_frame: u32,
    m_channels_per_frame: u32,
    m_bits_per_channel: u32,
    m_reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AudioBuffer {
    m_number_channels: u32,
    m_data_byte_size: u32,
    m_data: *mut c_void,
}

#[repr(C)]
struct AudioBufferListHeader {
    m_number_buffers: u32,
    m_buffers: [AudioBuffer; 1],
}

const K_CM_SAMPLE_BUFFER_FLAG_ABL_ASSURE_16BYTE_ALIGN: u32 = 1 << 0;

#[link(name = "Foundation", kind = "framework")]
extern "C" {}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFEqual(cf1: CFTypeRef, cf2: CFTypeRef) -> u8;
    fn CFArrayGetCount(the_array: CFTypeRef) -> isize;
    fn CFArrayGetValueAtIndex(the_array: CFTypeRef, idx: isize) -> CFTypeRef;
    fn CFDictionaryGetValue(the_dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithCString(
        alloc: CFTypeRef,
        c_str: *const c_char,
        encoding: u32,
    ) -> CFTypeRef;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CGDisplayModeRef;
    fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeRelease(mode: CGDisplayModeRef);
    fn CGEventCreate(source: *const c_void) -> CGEventRef;
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
    fn CGColorSpaceRelease(space: *mut c_void);
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits_per_component: usize,
        bytes_per_row: usize,
        space: *mut c_void,
        bitmap_info: u32,
    ) -> *mut c_void;
    fn CGContextDrawImage(ctx: *mut c_void, rect: CGRect, image: *mut c_void);
    fn CGContextRelease(ctx: *mut c_void);
    fn CGImageGetWidth(image: *mut c_void) -> usize;
    fn CGImageGetHeight(image: *mut c_void) -> usize;
    fn CGImageRelease(image: *mut c_void);
    fn CGRectMakeWithDictionaryRepresentation(dict: CFTypeRef, rect: *mut CGRect) -> bool;
}

#[link(name = "CoreVideo", kind = "framework")]
extern "C" {
    static kCVImageBufferYCbCrMatrix_ITU_R_709_2: CFTypeRef;
    static kCVImageBufferColorPrimariesKey: CFTypeRef;
    static kCVImageBufferColorPrimaries_P3_D65: CFTypeRef;
    fn CVBufferGetAttachment(
        buffer: CVPixelBufferRef,
        key: CFTypeRef,
        attachment_mode: *mut u32,
    ) -> CFTypeRef;
    fn CVPixelBufferRetain(pb: CVPixelBufferRef) -> CVPixelBufferRef;
    fn CVPixelBufferRelease(pb: CVPixelBufferRef);
    fn CVPixelBufferLockBaseAddress(pb: CVPixelBufferRef, lock_flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pb: CVPixelBufferRef, unlock_flags: u64) -> i32;
    fn CVPixelBufferGetWidth(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetHeight(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetBytesPerRow(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetBaseAddress(pb: CVPixelBufferRef) -> *mut c_void;
    fn CVPixelBufferGetPixelFormatType(pb: CVPixelBufferRef) -> u32;
    fn CVPixelBufferGetPlaneCount(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> *mut c_void;
    fn CVPixelBufferGetBytesPerRowOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
}

const K_CV_PIXEL_FORMAT_420V: u32 = 0x3432_3076; // '420v' NV12 video range
const K_CV_PIXEL_FORMAT_420F: u32 = 0x3432_3066; // '420f' NV12 full range
const K_CV_PIXEL_FORMAT_BGRA: u32 = 0x4247_5241; // 'BGRA'

/// Zero-copy, ref-counted handle to a GPU-resident macOS `CVPixelBufferRef` (IOSurface-backed
/// NV12 `'420v'` or `'BGRA'` frame emitted directly by `ScreenCaptureKit`), enabling direct
/// `SCStream -> VTCompressionSessionEncodeFrame` hardware encoding with zero CPU pixel copies.
pub struct MacPixelBuffer {
    raw: CVPixelBufferRef,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub bt709: bool,
    pub color_primaries_p3: bool,
}

unsafe impl Send for MacPixelBuffer {}
unsafe impl Sync for MacPixelBuffer {}

impl std::fmt::Debug for MacPixelBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacPixelBuffer")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("pixel_format", &format_args!("0x{:08X}", self.pixel_format))
            .field("bt709", &self.bt709)
            .field("color_primaries_p3", &self.color_primaries_p3)
            .finish()
    }
}

impl Clone for MacPixelBuffer {
    fn clone(&self) -> Self {
        unsafe {
            let retained = if !self.raw.is_null() {
                CVPixelBufferRetain(self.raw)
            } else {
                ptr::null_mut()
            };
            Self {
                raw: retained,
                width: self.width,
                height: self.height,
                pixel_format: self.pixel_format,
                bt709: self.bt709,
                color_primaries_p3: self.color_primaries_p3,
            }
        }
    }
}

impl Drop for MacPixelBuffer {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                CVPixelBufferRelease(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

impl MacPixelBuffer {
    /// Returns the underlying `CVPixelBufferRef` for zero-copy VideoToolbox hardware encoding.
    pub fn as_cv_pixel_buffer(&self) -> *mut c_void {
        self.raw
    }

    /// Lazy CPU readback to tightly packed BGRA bytes (only invoked if a software fallback encoder
    /// like `OpenH264` or CPU `YUV 4:4:4` tiles needs CPU pixels).
    pub fn read_bgra_bytes(&self) -> anyhow::Result<Bytes> {
        if self.raw.is_null() {
            anyhow::bail!("null MacPixelBuffer");
        }
        unsafe {
            let rc = CVPixelBufferLockBaseAddress(self.raw, 1);
            if rc != 0 {
                anyhow::bail!("CVPixelBufferLockBaseAddress failed (rc={rc})");
            }
            let w = CVPixelBufferGetWidth(self.raw);
            let h = CVPixelBufferGetHeight(self.raw);
            let planes = CVPixelBufferGetPlaneCount(self.raw);
            let fourcc = CVPixelBufferGetPixelFormatType(self.raw);
            let res = if planes == 0 {
                let stride = CVPixelBufferGetBytesPerRow(self.raw);
                let base = CVPixelBufferGetBaseAddress(self.raw) as *const u8;
                if !base.is_null() && w >= 2 && h >= 2 && stride >= w * 4 {
                    let row_bytes = w * 4;
                    let mut tight = vec![0u8; row_bytes * h];
                    for row in 0..h {
                        ptr::copy_nonoverlapping(
                            base.add(row * stride),
                            tight.as_mut_ptr().add(row * row_bytes),
                            row_bytes,
                        );
                    }
                    Ok(Bytes::from(tight))
                } else {
                    Err(anyhow::anyhow!(
                        "unsupported non-planar CVPixelBuffer ({}x{}, fourcc=0x{:08X})",
                        w,
                        h,
                        fourcc
                    ))
                }
            } else if planes >= 2
                && w >= 2
                && h >= 2
                && (fourcc == K_CV_PIXEL_FORMAT_420V || fourcc == K_CV_PIXEL_FORMAT_420F)
            {
                let full_range = fourcc == K_CV_PIXEL_FORMAT_420F;
                extract_nv12_pixel_buffer_to_bgra(self.raw, w, h, full_range)
                    .map(Bytes::from)
                    .ok_or_else(|| anyhow::anyhow!("failed to convert NV12 CVPixelBuffer to BGRA"))
            } else {
                Err(anyhow::anyhow!(
                    "unsupported planar CVPixelBuffer ({}x{}, fourcc=0x{:08X}, planes={})",
                    w,
                    h,
                    fourcc,
                    planes
                ))
            };
            let _ = CVPixelBufferUnlockBaseAddress(self.raw, 1);
            res
        }
    }
}

#[link(name = "CoreMedia", kind = "framework")]
extern "C" {
    fn CMTimeMake(value: i64, timescale: i32) -> CMTime;
    fn CMSampleBufferGetNumSamples(sbuf: CMSampleBufferRef) -> isize;
    fn CMSampleBufferGetImageBuffer(sbuf: CMSampleBufferRef) -> CVPixelBufferRef;
    fn CMSampleBufferGetSampleAttachmentsArray(
        sbuf: CMSampleBufferRef,
        create_if_necessary: u8,
    ) -> CFTypeRef;
    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
    fn CMAudioFormatDescriptionGetStreamBasicDescription(
        desc: CMFormatDescriptionRef,
    ) -> *const AudioStreamBasicDescription;
    fn CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
        sbuf: CMSampleBufferRef,
        buffer_list_size_needed_out: *mut usize,
        buffer_list_out: *mut c_void,
        buffer_list_size: usize,
        block_buffer_structure_allocator: CFTypeRef,
        block_buffer_memory_allocator: CFTypeRef,
        flags: u32,
        block_buffer_out: *mut CMBlockBufferRef,
    ) -> i32;
}

#[link(name = "System")]
extern "C" {
    fn dispatch_queue_attr_make_with_qos_class(
        attr: *const c_void,
        qos_class: u32,
        relative_priority: i32,
    ) -> *const c_void;
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueueRef;
    fn dispatch_sync_f(
        queue: DispatchQueueRef,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
    fn dispatch_release(obj: DispatchQueueRef);
}

extern "C" fn dispatch_clear_delegate_slot(ctx: *mut c_void) {
    if !ctx.is_null() {
        unsafe {
            let delegate = ctx as *mut Object;
            (*delegate).set_ivar::<*mut c_void>("_slot", ptr::null_mut());
        }
    }
}

extern "C" fn dispatch_barrier_noop(_ctx: *mut c_void) {}

unsafe fn stop_sc_stream_and_wait(stream: *mut Object) {
    let sync_state = Arc::new((Mutex::new(false), Condvar::new()));
    let sync_cb = sync_state.clone();
    let stop_block = ConcreteBlock::new(move |_err: *mut Object| {
        let (lock, cv) = &*sync_cb;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cv.notify_all();
        }
    })
    .copy();
    let _: () = msg_send![stream, stopCaptureWithCompletionHandler: &*stop_block];
    {
        let (lock, cv) = &*sync_state;
        let guard_res = lock.lock();
        if let Ok(guard) = guard_res {
            if !*guard {
                let _ = cv.wait_timeout_while(guard, Duration::from_secs(2), |done| !*done);
            }
        }
    }
    drop(sync_state);
}

const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
const QOS_CLASS_UTILITY: u32 = 0x11;

fn ensure_screencapturekit_loaded() -> bool {
    static LOADED: OnceLock<bool> = OnceLock::new();
    *LOADED.get_or_init(|| unsafe {
        let h = libc::dlopen(
            b"/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit\0".as_ptr()
                as *const c_char,
            libc::RTLD_LAZY | libc::RTLD_GLOBAL,
        );
        !h.is_null() && Class::get("SCShareableContent").is_some()
    })
}

#[derive(Debug, Clone)]
pub struct MacDisplayInfo {
    pub id: CGDirectDisplayID,
    pub index: u32,
    pub name: String,
    pub pixel_w: u32,
    pub pixel_h: u32,
    pub bounds: CGRect,
}

/// Hardware-safe stream output ceiling matching `aether_codec::MAX_STREAM_DIMS` (H.264 L5.1 / HEVC
/// hardware compatibility across Intel & Apple Silicon VideoToolbox and cross-platform decoders).
const MAX_MAC_CAPTURE_DIMS: (u32, u32) = (4096, 2304);
/// Frame interval of the CoreGraphics fallback (30 FPS).
const CG_FALLBACK_INTERVAL: Duration = Duration::from_millis(33);

unsafe fn query_display_geometry(id: CGDirectDisplayID) -> (u32, u32, CGRect) {
    let bounds = CGDisplayBounds(id);
    let mode = CGDisplayCopyDisplayMode(id);
    let (pw, ph) = if !mode.is_null() {
        let w = CGDisplayModeGetPixelWidth(mode) as u32;
        let h = CGDisplayModeGetPixelHeight(mode) as u32;
        CGDisplayModeRelease(mode);
        (w, h)
    } else {
        (
            CGDisplayPixelsWide(id) as u32,
            CGDisplayPixelsHigh(id) as u32,
        )
    };
    let pixel_w = pw.max(bounds.size.width.round().max(640.0) as u32) & !1;
    let pixel_h = ph.max(bounds.size.height.round().max(480.0) as u32) & !1;
    (pixel_w, pixel_h, bounds)
}

pub fn list_displays() -> Vec<MacDisplayInfo> {
    unsafe {
        let mut ids = [0u32; 16];
        let mut count: u32 = 0;
        let rc = CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count);
        if rc != 0 || count == 0 {
            let main = CGMainDisplayID();
            ids[0] = main;
            count = 1;
        }
        let mut out = Vec::with_capacity(count as usize);
        for (i, &id) in ids[..count as usize].iter().enumerate() {
            let (pixel_w, pixel_h, bounds) = query_display_geometry(id);
            out.push(MacDisplayInfo {
                id,
                index: i as u32,
                name: format!("DISPLAY-{id}"),
                pixel_w,
                pixel_h,
                bounds,
            });
        }
        out
    }
}

pub fn monitor_count() -> u8 {
    list_displays().len().clamp(1, u8::MAX as usize) as u8
}

pub fn primary_dimensions() -> (u32, u32) {
    list_displays()
        .first()
        .map(|d| (d.pixel_w, d.pixel_h))
        .unwrap_or((1920, 1080))
}

pub fn find_monitor_index_by_name(name: &str) -> Option<u32> {
    list_displays()
        .into_iter()
        .find(|d| d.name.eq_ignore_ascii_case(name))
        .map(|d| d.index)
}

struct SharedFrameSlot {
    mutex: Mutex<Option<CapturedDesktopFrame>>,
    cv: Condvar,
    epoch: Instant,
    frames_received: AtomicU64,
    last_frame_ms: AtomicU64,
    video_callbacks: AtomicU64,
    stream_stopped: AtomicBool,
    logged_first_frame: AtomicBool,
    stop_error: Mutex<Option<String>>,
}

impl SharedFrameSlot {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            mutex: Mutex::new(None),
            cv: Condvar::new(),
            epoch: Instant::now(),
            frames_received: AtomicU64::new(0),
            last_frame_ms: AtomicU64::new(0),
            video_callbacks: AtomicU64::new(0),
            stream_stopped: AtomicBool::new(false),
            logged_first_frame: AtomicBool::new(false),
            stop_error: Mutex::new(None),
        })
    }

    fn push(&self, frame: CapturedDesktopFrame) {
        self.frames_received.fetch_add(1, Ordering::Release);
        let now_ms = (self.epoch.elapsed().as_millis() as u64).max(1);
        self.last_frame_ms.store(now_ms, Ordering::Release);
        let mut g = self.mutex.lock().unwrap_or_else(|p| p.into_inner());
        *g = Some(frame);
        self.cv.notify_one();
    }

    fn last_frame_age(&self) -> Option<Duration> {
        let last_ms = self.last_frame_ms.load(Ordering::Acquire);
        if last_ms == 0 {
            return None;
        }
        Some(
            self.epoch
                .elapsed()
                .saturating_sub(Duration::from_millis(last_ms)),
        )
    }

    fn mark_stopped(&self, err_desc: String) {
        *self.stop_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(err_desc);
        self.stream_stopped.store(true, Ordering::Release);
        self.cv.notify_all();
    }

    fn try_take(&self) -> Option<CapturedDesktopFrame> {
        self.mutex.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    fn take_wait(&self, timeout: Duration) -> Option<CapturedDesktopFrame> {
        let mut g = self.mutex.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(f) = g.take() {
            return Some(f);
        }
        let (mut g2, _) = self
            .cv
            .wait_timeout(g, timeout)
            .unwrap_or_else(|p| p.into_inner());
        g2.take()
    }
}

unsafe fn nserror_description(err: *mut Object) -> String {
    if err.is_null() {
        return "unknown".into();
    }
    let code: isize = msg_send![err, code];
    let desc: *mut Object = msg_send![err, localizedDescription];
    if !desc.is_null() {
        let cstr: *const c_char = msg_send![desc, UTF8String];
        if !cstr.is_null() {
            let s = CStr::from_ptr(cstr).to_string_lossy();
            return format!("{s} (code={code})");
        }
    }
    format!("NSError code={code}")
}

/// Samples 1 pixel in 256, for the SCStream silent-freeze probe only. It misses most small edits
/// (a typed character, a caret), so never use it to decide that a frame can be dropped.
fn fast_bgra_hash(bgra: &[u8]) -> u64 {
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in bgra.chunks_exact(256).step_by(8) {
        let v = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[128], chunk[129], chunk[130], chunk[131],
        ]);
        h = h.rotate_left(7) ^ v;
    }
    h
}

/// Logs a CoreGraphics / WindowServer call that blocked: they run on the Host's capture thread and
/// have no timeout of their own.
fn warn_if_blocked(call: &str, started: Instant) {
    let blocked = started.elapsed();
    if blocked >= Duration::from_secs(1) {
        tracing::warn!("macOS {call} blocked for {} ms", blocked.as_millis());
    }
}

/// Runtime-resolved `CGDisplayCreateImage` fallback/initial-frame seeder. Using `dlsym` avoids
/// SDK-15 deprecation link errors while remaining available across Intel & Apple Silicon macOS.
fn capture_display_cg_image(
    display_id: CGDirectDisplayID,
    max_w: u32,
    max_h: u32,
) -> Option<CapturedDesktopFrame> {
    type CgDisplayCreateImageFn = unsafe extern "C" fn(CGDirectDisplayID) -> *mut c_void;
    static CG_CREATE_IMG: OnceLock<Option<CgDisplayCreateImageFn>> = OnceLock::new();
    let func = *CG_CREATE_IMG.get_or_init(|| unsafe {
        let sym = libc::dlsym(
            libc::RTLD_DEFAULT,
            b"CGDisplayCreateImage\0".as_ptr() as *const c_char,
        );
        if sym.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*mut c_void, CgDisplayCreateImageFn>(
                sym,
            ))
        }
    });
    let create_fn = func?;

    unsafe {
        let started = Instant::now();
        let img = create_fn(display_id);
        warn_if_blocked("CGDisplayCreateImage", started);
        if img.is_null() {
            return None;
        }
        let raw_w = (CGImageGetWidth(img) as u32 & !1).max(2);
        let raw_h = (CGImageGetHeight(img) as u32 & !1).max(2);
        let (tw, th) = compute_scaled_capture_dims(raw_w, raw_h, max_w, max_h);
        let w = tw as usize;
        let h = th as usize;
        let row_bytes = w * 4;
        let mut bgra = vec![0u8; row_bytes * h];
        let cs = CGColorSpaceCreateDeviceRGB();
        if cs.is_null() {
            CGImageRelease(img);
            return None;
        }
        // kCGBitmapByteOrder32Little (0x2000) | kCGImageAlphaPremultipliedFirst (0x0002)
        // writes exact [B, G, R, A] bytes in little-endian memory.
        const BGRA_BITMAP_INFO: u32 = 0x2000 | 0x0002;
        let ctx = CGBitmapContextCreate(
            bgra.as_mut_ptr() as *mut c_void,
            w,
            h,
            8,
            row_bytes,
            cs,
            BGRA_BITMAP_INFO,
        );
        CGColorSpaceRelease(cs);
        if ctx.is_null() {
            CGImageRelease(img);
            return None;
        }
        let started = Instant::now();
        CGContextDrawImage(
            ctx,
            CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: w as f64,
                    height: h as f64,
                },
            },
            img,
        );
        warn_if_blocked("CGContextDrawImage", started);
        CGContextRelease(ctx);
        CGImageRelease(img);
        Some(CapturedDesktopFrame {
            width: w as u32,
            height: h as u32,
            stride: row_bytes,
            bgra_bytes: Bytes::from(bgra),
            mac_pixel_buffer: None,
            captured_at: Instant::now(),
            timestamp_us: 0,
            dirty_area_permille: 1000,
        })
    }
}

fn sc_output_delegate_class() -> &'static Class {
    static CLS: OnceLock<&'static Class> = OnceLock::new();
    CLS.get_or_init(|| {
        if let Some(existing) = Class::get("AetherScStreamOutput") {
            return existing;
        }
        let mut decl = ClassDecl::new("AetherScStreamOutput", class!(NSObject))
            .expect("register AetherScStreamOutput");
        if let Some(proto) = Protocol::get("SCStreamOutput") {
            let _ = decl.add_protocol(proto);
        }
        if let Some(proto) = Protocol::get("SCStreamDelegate") {
            let _ = decl.add_protocol(proto);
        }
        decl.add_ivar::<*mut c_void>("_slot");
        unsafe {
            decl.add_method(
                sel!(stream:didOutputSampleBuffer:ofType:),
                handle_sc_sample_buffer
                    as extern "C" fn(&Object, Sel, *mut Object, CMSampleBufferRef, isize),
            );
            decl.add_method(
                sel!(stream:didStopWithError:),
                handle_sc_did_stop_with_error
                    as extern "C" fn(&Object, Sel, *mut Object, *mut Object),
            );
        }
        decl.register()
    })
}

extern "C" fn handle_sc_did_stop_with_error(
    this: &Object,
    _cmd: Sel,
    _stream: *mut Object,
    error: *mut Object,
) {
    unsafe {
        let desc = nserror_description(error);
        tracing::warn!("macOS ScreenCaptureKit stream stopped with error: {desc}");
        let slot_ptr: *mut c_void = *this.get_ivar("_slot");
        if !slot_ptr.is_null() {
            let slot = &*(slot_ptr as *const SharedFrameSlot);
            slot.mark_stopped(desc);
        }
    }
}

unsafe fn extract_nv12_pixel_buffer_to_bgra(
    pb: CVPixelBufferRef,
    w: usize,
    h: usize,
    full_range: bool,
) -> Option<Vec<u8>> {
    let y_ptr = CVPixelBufferGetBaseAddressOfPlane(pb, 0) as *const u8;
    let uv_ptr = CVPixelBufferGetBaseAddressOfPlane(pb, 1) as *const u8;
    let y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
    let uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
    if y_ptr.is_null() || uv_ptr.is_null() || y_stride < w || uv_stride < w {
        return None;
    }
    let mut bgra = vec![0u8; w * h * 4];
    for row in 0..h {
        let y_row = std::slice::from_raw_parts(y_ptr.add(row * y_stride), w);
        let uv_row = std::slice::from_raw_parts(uv_ptr.add((row / 2) * uv_stride), w);
        let dst_row = &mut bgra[row * w * 4..(row + 1) * w * 4];
        for col in 0..w {
            let y_val = i32::from(y_row[col]);
            let uv_idx = (col & !1).min(w.saturating_sub(2));
            let u_val = i32::from(uv_row[uv_idx]) - 128;
            let v_val = i32::from(uv_row[uv_idx + 1]) - 128;
            let (r, g, b) = if full_range {
                let y = y_val * 256;
                (
                    ((y + 359 * v_val) >> 8).clamp(0, 255) as u8,
                    ((y - 88 * u_val - 183 * v_val) >> 8).clamp(0, 255) as u8,
                    ((y + 454 * u_val) >> 8).clamp(0, 255) as u8,
                )
            } else {
                let c = (y_val - 16).max(0) * 298;
                (
                    ((c + 409 * v_val + 128) >> 8).clamp(0, 255) as u8,
                    ((c - 100 * u_val - 208 * v_val + 128) >> 8).clamp(0, 255) as u8,
                    ((c + 516 * u_val + 128) >> 8).clamp(0, 255) as u8,
                )
            };
            let o = col * 4;
            dst_row[o] = b;
            dst_row[o + 1] = g;
            dst_row[o + 2] = r;
            dst_row[o + 3] = 255;
        }
    }
    Some(bgra)
}

unsafe fn extract_sc_dirty_area_permille(
    sample_buf: CMSampleBufferRef,
    surface_w: u32,
    surface_h: u32,
) -> u16 {
    static DIRTY_RECTS_KEY: OnceLock<usize> = OnceLock::new();
    let key = *DIRTY_RECTS_KEY.get_or_init(|| {
        let sym = libc::dlsym(
            libc::RTLD_DEFAULT,
            b"SCStreamFrameInfoDirtyRects\0".as_ptr() as *const c_char,
        );
        if !sym.is_null() {
            let cf_ptr = *(sym as *const CFTypeRef);
            if !cf_ptr.is_null() {
                return cf_ptr as usize;
            }
        }
        // Fallback CFString (UTF-8 = 0x0800_0100) retained for process lifetime.
        let cf = CFStringCreateWithCString(
            ptr::null(),
            b"SCStreamFrameInfoDirtyRects\0".as_ptr() as *const c_char,
            0x0800_0100,
        );
        cf as usize
    }) as CFTypeRef;
    if key.is_null() {
        return 1000;
    }
    let attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buf, 0);
    if attachments.is_null() || CFArrayGetCount(attachments) <= 0 {
        return 1000;
    }
    let dict = CFArrayGetValueAtIndex(attachments, 0);
    if dict.is_null() {
        return 1000;
    }
    let arr = CFDictionaryGetValue(dict, key);
    if arr.is_null() {
        return 1000;
    }
    let count = CFArrayGetCount(arr).clamp(0, 512);
    if count == 0 {
        return 1;
    }
    let mut rects = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let entry = CFArrayGetValueAtIndex(arr, idx);
        if entry.is_null() {
            continue;
        }
        let mut rect = CGRect::default();
        if CGRectMakeWithDictionaryRepresentation(entry, &mut rect)
            && rect.size.width > 0.0
            && rect.size.height > 0.0
        {
            rects.push((
                rect.origin.x.floor() as i32,
                rect.origin.y.floor() as i32,
                rect.size.width.ceil() as i32,
                rect.size.height.ceil() as i32,
            ));
        }
    }
    if rects.is_empty() {
        1
    } else {
        crate::dirty_area::rects_area_permille(&rects, surface_w, surface_h).max(1)
    }
}

extern "C" fn handle_sc_sample_buffer(
    this: &Object,
    _cmd: Sel,
    _stream: *mut Object,
    sample_buf: CMSampleBufferRef,
    output_type: isize,
) {
    if sample_buf.is_null() {
        return;
    }
    unsafe {
        if output_type == 1 {
            // SCStreamOutputTypeAudio (macOS 13+): extract planar or interleaved 48kHz stereo f32.
            handle_sc_audio_sample(sample_buf);
            return;
        }
        if output_type != 0 {
            return;
        }
        let slot_ptr: *mut c_void = *this.get_ivar("_slot");
        if slot_ptr.is_null() {
            return;
        }
        let slot = &*(slot_ptr as *const SharedFrameSlot);
        slot.video_callbacks.fetch_add(1, Ordering::Relaxed);

        let pb = CMSampleBufferGetImageBuffer(sample_buf);
        if pb.is_null() {
            // Idle status tick (SCFrameStatusIdle) with no pixel buffer -> emit nothing (0 kbps static!).
            return;
        }
        // True zero-copy GPU handoff: retain the IOSurface-backed CVPixelBuffer directly on the
        // ScreenCaptureKit callback thread (0 bytes copied to CPU!) so VideoToolbox can ingest the
        // GPU surface directly without stalling SCStream's dispatch queue.
        let w = CVPixelBufferGetWidth(pb);
        let h = CVPixelBufferGetHeight(pb);
        let fourcc = CVPixelBufferGetPixelFormatType(pb);
        let planes = CVPixelBufferGetPlaneCount(pb);
        if w < 2 || h < 2 {
            return;
        }
        let supported = (planes == 0 && fourcc == K_CV_PIXEL_FORMAT_BGRA)
            || (planes >= 2
                && (fourcc == K_CV_PIXEL_FORMAT_420V || fourcc == K_CV_PIXEL_FORMAT_420F));
        if !supported {
            if !slot.logged_first_frame.swap(true, Ordering::AcqRel) {
                tracing::warn!(
                    "macOS SCStream unsupported buffer: {}x{} fourcc=0x{:08X} planes={}",
                    w,
                    h,
                    fourcc,
                    planes
                );
            }
            return;
        }
        let retained = CVPixelBufferRetain(pb);
        if retained.is_null() {
            return;
        }
        let bt709 = fourcc == K_CV_PIXEL_FORMAT_420V;
        let prim_att = CVBufferGetAttachment(retained, kCVImageBufferColorPrimariesKey, ptr::null_mut());
        let color_primaries_p3 = !prim_att.is_null()
            && !kCVImageBufferColorPrimaries_P3_D65.is_null()
            && CFEqual(prim_att, kCVImageBufferColorPrimaries_P3_D65) != 0;
        if !slot.logged_first_frame.swap(true, Ordering::AcqRel) {
            tracing::info!(
                "macOS SCStream first zero-copy GPU frame: {}x{} (fourcc=0x{:08X}, planes={}, bt709={}, p3={})",
                w,
                h,
                fourcc,
                planes,
                bt709,
                color_primaries_p3
            );
        }
        let mac_pb = MacPixelBuffer {
            raw: retained,
            width: w as u32,
            height: h as u32,
            pixel_format: fourcc,
            bt709,
            color_primaries_p3,
        };
        let dirty_area_permille = extract_sc_dirty_area_permille(sample_buf, w as u32, h as u32);
        slot.push(CapturedDesktopFrame {
            width: w as u32,
            height: h as u32,
            stride: 0,
            bgra_bytes: Bytes::new(),
            mac_pixel_buffer: Some(mac_pb),
            captured_at: Instant::now(),
            timestamp_us: 0,
            dirty_area_permille,
        });
    }
}

unsafe fn handle_sc_audio_sample(sample_buf: CMSampleBufferRef) {
    static LOGGED_FIRST_AUDIO: AtomicBool = AtomicBool::new(false);
    static LOGGED_AUDIO_ERR: AtomicBool = AtomicBool::new(false);

    if CMSampleBufferGetNumSamples(sample_buf) <= 0 {
        return;
    }
    let fdesc = CMSampleBufferGetFormatDescription(sample_buf);
    if fdesc.is_null() {
        return;
    }
    let asbd_ptr = CMAudioFormatDescriptionGetStreamBasicDescription(fdesc);
    if asbd_ptr.is_null() {
        return;
    }
    let asbd = *asbd_ptr;
    const K_AUDIO_FORMAT_FLAG_IS_FLOAT: u32 = 1 << 0;
    const K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER: u32 = 1 << 2;
    const K_AUDIO_FORMAT_FLAG_IS_NON_INTERLEAVED: u32 = 1 << 5;
    let is_float = (asbd.m_format_flags & K_AUDIO_FORMAT_FLAG_IS_FLOAT) != 0;
    let is_signed_int = (asbd.m_format_flags & K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER) != 0;
    let non_interleaved = (asbd.m_format_flags & K_AUDIO_FORMAT_FLAG_IS_NON_INTERLEAVED) != 0;
    let src_rate = if asbd.m_sample_rate >= 8_000.0 && asbd.m_sample_rate <= 192_000.0 {
        asbd.m_sample_rate.round() as u32
    } else {
        48_000
    };
    let bits = asbd.m_bits_per_channel;
    let channels = asbd.m_channels_per_frame.clamp(1, 8) as usize;
    if !((is_float && bits == 32) || (is_signed_int && (bits == 16 || bits == 32))) {
        if !LOGGED_AUDIO_ERR.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                "macOS SCStream unsupported audio ASBD: rate={} ch={} bits={} flags=0x{:X}",
                src_rate,
                channels,
                bits,
                asbd.m_format_flags
            );
        }
        return;
    }

    // Two-pass dynamic `AudioBufferList` sizing: MacBook Pro 4/6-speaker, HDMI, and aggregate
    // devices can deliver >2 buffers; a hardcoded 2-buffer struct fails with `-12737` (ArrayTooSmall).
    let mut needed_bytes: usize = 0;
    let sz_st = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
        sample_buf,
        &mut needed_bytes,
        ptr::null_mut(),
        0,
        ptr::null(),
        ptr::null(),
        K_CM_SAMPLE_BUFFER_FLAG_ABL_ASSURE_16BYTE_ALIGN,
        ptr::null_mut(),
    );
    if sz_st != 0 || needed_bytes < std::mem::size_of::<AudioBufferListHeader>() {
        if !LOGGED_AUDIO_ERR.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                "macOS SCStream audio buffer size query failed (OSStatus={sz_st}, needed={needed_bytes})"
            );
        }
        return;
    }

    let words = (needed_bytes + 7) / 8;
    let mut abl_storage = vec![0u64; words];
    let mut block_buf: CMBlockBufferRef = ptr::null_mut();
    let st = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
        sample_buf,
        ptr::null_mut(),
        abl_storage.as_mut_ptr() as *mut c_void,
        words * 8,
        ptr::null(),
        ptr::null(),
        K_CM_SAMPLE_BUFFER_FLAG_ABL_ASSURE_16BYTE_ALIGN,
        &mut block_buf,
    );
    if st != 0 {
        if !LOGGED_AUDIO_ERR.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                "macOS SCStream CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer failed (OSStatus={st}, needed={needed_bytes})"
            );
        }
        if !block_buf.is_null() {
            CFRelease(block_buf as CFTypeRef);
        }
        return;
    }

    let hdr = &*(abl_storage.as_ptr() as *const AudioBufferListHeader);
    let num_bufs = hdr.m_number_buffers as usize;
    let max_possible_bufs = (words * 8)
        .saturating_sub(std::mem::offset_of!(AudioBufferListHeader, m_buffers))
        / std::mem::size_of::<AudioBuffer>();
    let usable_bufs = num_bufs.min(max_possible_bufs);
    if usable_bufs == 0 {
        if !block_buf.is_null() {
            CFRelease(block_buf as CFTypeRef);
        }
        return;
    }
    let buffers = std::slice::from_raw_parts(hdr.m_buffers.as_ptr(), usable_bufs);

    let read_sample_f32 = |data: *const u8, idx: usize| -> f32 {
        if is_float {
            let p = (data as *const f32).add(idx);
            ptr::read_unaligned(p)
        } else if bits == 16 {
            let p = (data as *const i16).add(idx);
            f32::from(ptr::read_unaligned(p)) / 32768.0
        } else {
            let p = (data as *const i32).add(idx);
            (ptr::read_unaligned(p) as f64 / 2147483648.0) as f32
        }
    };
    let bytes_per_sample = (bits as usize) / 8;

    let mut interleaved_f32: Vec<f32> = Vec::new();
    let effective_channels: u16;
    if non_interleaved && usable_bufs >= 2 {
        let ch_count = usable_bufs.min(8);
        effective_channels = ch_count as u16;
        let frames = buffers[..ch_count]
            .iter()
            .filter(|b| !b.m_data.is_null())
            .map(|b| (b.m_data_byte_size as usize) / bytes_per_sample)
            .min()
            .unwrap_or(0);
        if frames > 0 && buffers[..ch_count].iter().all(|b| !b.m_data.is_null()) {
            interleaved_f32.reserve(frames * ch_count);
            for f in 0..frames {
                for b in &buffers[..ch_count] {
                    interleaved_f32.push(read_sample_f32(b.m_data as *const u8, f));
                }
            }
        }
    } else {
        let b0 = buffers[0];
        let b_ch = (b0.m_number_channels as usize).max(channels).min(8);
        effective_channels = b_ch as u16;
        if !b0.m_data.is_null() && b0.m_data_byte_size >= (bytes_per_sample * b_ch) as u32 {
            let total_samples = (b0.m_data_byte_size as usize) / bytes_per_sample;
            let aligned_samples = (total_samples / b_ch) * b_ch;
            interleaved_f32.reserve(aligned_samples);
            for i in 0..aligned_samples {
                interleaved_f32.push(read_sample_f32(b0.m_data as *const u8, i));
            }
        }
    }

    if !block_buf.is_null() {
        CFRelease(block_buf as CFTypeRef);
    }

    if interleaved_f32.is_empty() {
        return;
    }

    if !LOGGED_FIRST_AUDIO.swap(true, Ordering::AcqRel) {
        let frames = interleaved_f32.len() / usize::from(effective_channels.max(1));
        tracing::info!(
            "macOS SCStream first audio buffer: {} Hz, {} ch ({}-bit {}, planar={}, frames={})",
            src_rate,
            effective_channels,
            bits,
            if is_float { "f32" } else { "pcm" },
            non_interleaved,
            frames
        );
    }

    if src_rate == aether_audio::AUDIO_SAMPLE_RATE && effective_channels == 2 {
        aether_audio::push_macos_loopback_f32(&interleaved_f32);
    } else {
        let mut stereo_48k = Vec::with_capacity(interleaved_f32.len());
        aether_audio::convert_interleaved_to_stereo_48k(
            &interleaved_f32,
            src_rate,
            effective_channels,
            &mut stereo_48k,
        );
        if !stereo_48k.is_empty() {
            aether_audio::push_macos_loopback_f32(&stereo_48k);
        }
    }
}

struct ActiveScStream {
    stream: *mut Object,
    delegate: *mut Object,
    video_queue: DispatchQueueRef,
    use_nv12: bool,
    cap_w: u32,
    cap_h: u32,
    slot_raw: *const SharedFrameSlot,
    _slot_arc: Arc<SharedFrameSlot>,
}

unsafe impl Send for ActiveScStream {}

impl Drop for ActiveScStream {
    fn drop(&mut self) {
        unsafe {
            if !self.stream.is_null() {
                stop_sc_stream_and_wait(self.stream);
                let _: () = msg_send![self.stream, release];
                self.stream = ptr::null_mut();
            }
            // Drain all queued callbacks on the serial `video_queue` and clear `_slot` on that
            // exact queue BEFORE releasing `delegate` and `_slot_arc`, eliminating any UAF race.
            if !self.video_queue.is_null() {
                dispatch_sync_f(
                    self.video_queue,
                    self.delegate as *mut c_void,
                    dispatch_clear_delegate_slot,
                );
            } else if !self.delegate.is_null() {
                (*self.delegate).set_ivar::<*mut c_void>("_slot", ptr::null_mut());
            }
            if !self.delegate.is_null() {
                let _: () = msg_send![self.delegate, release];
                self.delegate = ptr::null_mut();
            }
            if !self.video_queue.is_null() {
                dispatch_release(self.video_queue);
                self.video_queue = ptr::null_mut();
            }
            let _ = self.slot_raw;
        }
    }
}

/// Independent best-effort macOS 13+ ScreenCaptureKit system audio stream.
/// Decoupled from the primary video `SCStream` so Intel CoreAudio tap clock stalls,
/// audio TCC issues, or `updateConfiguration:` resolution switches can NEVER freeze video at 0 FPS!
struct ActiveScAudioStream {
    stream: *mut Object,
    delegate: *mut Object,
    audio_queue: DispatchQueueRef,
}

unsafe impl Send for ActiveScAudioStream {}

impl Drop for ActiveScAudioStream {
    fn drop(&mut self) {
        unsafe {
            if !self.stream.is_null() {
                stop_sc_stream_and_wait(self.stream);
                let _: () = msg_send![self.stream, release];
                self.stream = ptr::null_mut();
            }
            if !self.audio_queue.is_null() {
                dispatch_sync_f(self.audio_queue, ptr::null_mut(), dispatch_barrier_noop);
            }
            if !self.delegate.is_null() {
                let _: () = msg_send![self.delegate, release];
                self.delegate = ptr::null_mut();
            }
            if !self.audio_queue.is_null() {
                dispatch_release(self.audio_queue);
                self.audio_queue = ptr::null_mut();
            }
        }
    }
}

fn compute_scaled_capture_dims(
    native_w: u32,
    native_h: u32,
    max_w: u32,
    max_h: u32,
) -> (u32, u32) {
    let nw = native_w.max(320) & !1;
    let nh = native_h.max(200) & !1;
    let lim_w = if max_w == 0 {
        MAX_MAC_CAPTURE_DIMS.0
    } else {
        max_w.min(MAX_MAC_CAPTURE_DIMS.0)
    };
    let lim_h = if max_h == 0 {
        MAX_MAC_CAPTURE_DIMS.1
    } else {
        max_h.min(MAX_MAC_CAPTURE_DIMS.1)
    };
    if nw <= lim_w && nh <= lim_h {
        return (nw, nh);
    }
    let scale = (f64::from(lim_w) / f64::from(nw)).min(f64::from(lim_h) / f64::from(nh));
    let raw_w = ((f64::from(nw) * scale + 1e-6).floor() as u32).clamp(320, lim_w);
    let raw_h = ((f64::from(nh) * scale + 1e-6).floor() as u32).clamp(200, lim_h);
    // Preserve exact standard & Retina aspect dimensions (e.g. 1920x1200, 2560x1600, 2880x1800,
    // 3024x1964, 3456x2234, 4096x2304) without cutting 1200 -> 1184; align arbitrary downscaled
    // widths/heights cleanly to 16px macroblocks (matching VideoToolbox H.264/HEVC cleanly).
    let w = if matches!(
        raw_w,
        1280 | 1440 | 1680 | 1728 | 1920 | 2560 | 2880 | 3024 | 3360 | 3456 | 3840 | 4096
    ) {
        raw_w
    } else if raw_w >= 64 {
        raw_w & !15
    } else {
        raw_w & !1
    };
    let h = if matches!(
        raw_h,
        720 | 800
            | 900
            | 1050
            | 1080
            | 1116
            | 1200
            | 1440
            | 1600
            | 1800
            | 1964
            | 2100
            | 2160
            | 2234
            | 2304
    ) {
        raw_h
    } else if raw_h >= 64 {
        raw_h & !15
    } else {
        raw_h & !1
    };
    (w.max(320) & !1, h.max(200) & !1)
}

unsafe fn build_sc_stream_configuration(
    cap_w: u32,
    cap_h: u32,
    use_nv12: bool,
    request_audio: bool,
) -> anyhow::Result<(*mut Object, bool)> {
    let cfg_cls = Class::get("SCStreamConfiguration").context("SCStreamConfiguration missing")?;
    let cfg_alloc: *mut Object = msg_send![cfg_cls, alloc];
    let cfg: *mut Object = msg_send![cfg_alloc, init];
    if cfg.is_null() {
        anyhow::bail!("SCStreamConfiguration init failed");
    }
    let _: () = msg_send![cfg, setWidth: cap_w as usize];
    let _: () = msg_send![cfg, setHeight: cap_h as usize];
    // Explicitly request crisp Retina full-pixel sampling (SCCaptureResolutionBest = 1 on macOS 14+)
    // and clean aspect-preserving GPU scaling so WindowServer never falls back to blurry 1x points.
    let has_scales: BOOL = msg_send![cfg, respondsToSelector: sel!(setScalesToFit:)];
    if has_scales == YES {
        let _: () = msg_send![cfg, setScalesToFit: YES];
    }
    let has_aspect: BOOL = msg_send![cfg, respondsToSelector: sel!(setPreservesAspectRatio:)];
    if has_aspect == YES {
        let _: () = msg_send![cfg, setPreservesAspectRatio: YES];
    }
    let has_cap_res: BOOL = msg_send![cfg, respondsToSelector: sel!(setCaptureResolution:)];
    if has_cap_res == YES {
        const SC_CAPTURE_RESOLUTION_BEST: isize = 1;
        let _: () = msg_send![cfg, setCaptureResolution: SC_CAPTURE_RESOLUTION_BEST];
    }
    if use_nv12 {
        let _: () = msg_send![cfg, setPixelFormat: K_CV_PIXEL_FORMAT_420V];
        let has_cm: BOOL = msg_send![cfg, respondsToSelector: sel!(setColorMatrix:)];
        if has_cm == YES {
            let _: () = msg_send![cfg, setColorMatrix: kCVImageBufferYCbCrMatrix_ITU_R_709_2];
        }
    } else {
        let _: () = msg_send![cfg, setPixelFormat: K_CV_PIXEL_FORMAT_BGRA];
    }
    // Preserve native display color primaries (Display P3 on Retina Macs / sRGB on standard displays)
    // so downstream VideoToolbox CICP signaling accurately tags Display P3 vs BT.709.
    let _: () = msg_send![cfg, setShowsCursor: NO];
    // Queue depth 6 on Intel Macs avoids saturating WindowServer's compositor pool while keeping
    // headroom for up to 2 in-flight VideoToolbox frames; Apple Silicon uses 8.
    let q_depth: isize = if cfg!(target_arch = "aarch64") { 8 } else { 6 };
    let _: () = msg_send![cfg, setQueueDepth: q_depth];
    let min_interval = CMTimeMake(1, 60);
    let _: () = msg_send![cfg, setMinimumFrameInterval: min_interval];

    let has_audio_capture: BOOL = if request_audio {
        msg_send![cfg, respondsToSelector: sel!(setCapturesAudio:)]
    } else {
        NO
    };
    if has_audio_capture == YES {
        let _: () = msg_send![cfg, setCapturesAudio: YES];
        let _: () = msg_send![cfg, setSampleRate: 48_000isize];
        let _: () = msg_send![cfg, setChannelCount: 2isize];
        let has_excl: BOOL = msg_send![cfg, respondsToSelector: sel!(setExcludesCurrentProcessAudio:)];
        if has_excl == YES {
            let _: () = msg_send![cfg, setExcludesCurrentProcessAudio: YES];
        }
    }
    Ok((cfg, has_audio_capture == YES))
}

unsafe fn fetch_sc_display_retained(target_id: CGDirectDisplayID) -> anyhow::Result<*mut Object> {
    let sync_state = Arc::new((Mutex::new(None::<Result<usize, String>>), Condvar::new()));
    let sync_cb = sync_state.clone();
    let handler = ConcreteBlock::new(move |content: *mut Object, err: *mut Object| {
        let res = if !err.is_null() || content.is_null() {
            let msg = if !err.is_null() {
                nserror_description(err)
            } else {
                "null content".into()
            };
            Err(format!(
                "SCShareableContent query failed ({msg}; check Screen Recording permission)"
            ))
        } else {
            let displays_arr: *mut Object = msg_send![content, displays];
            let count: usize = if displays_arr.is_null() {
                0
            } else {
                msg_send![displays_arr, count]
            };
            let mut matched: *mut Object = ptr::null_mut();
            let mut fallback_first: *mut Object = ptr::null_mut();
            for i in 0..count {
                let d: *mut Object = msg_send![displays_arr, objectAtIndex: i];
                if !d.is_null() {
                    let did: u32 = msg_send![d, displayID];
                    if did == target_id {
                        matched = d;
                        break;
                    }
                    if fallback_first.is_null() {
                        fallback_first = d;
                    }
                }
            }
            if matched.is_null() && (target_id == 0 || target_id == CGMainDisplayID()) {
                matched = fallback_first;
            }
            if matched.is_null() {
                Err(format!(
                    "SCDisplay for displayID={target_id} not registered in ScreenCaptureKit yet"
                ))
            } else {
                let _: *mut Object = msg_send![matched, retain];
                Ok(matched as usize)
            }
        };
        let (ref lock, ref cv) = *sync_cb;
        let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
        *g = Some(res);
        cv.notify_one();
    })
    .copy();

    let cls = Class::get("SCShareableContent").context("SCShareableContent class missing")?;
    let _: () = msg_send![cls, getShareableContentWithCompletionHandler: &*handler];

    let (ref lock, ref cv) = *sync_state;
    let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
    let deadline = Instant::now() + Duration::from_secs(4);
    while g.is_none() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            anyhow::bail!("timed out waiting for SCShareableContent");
        }
        let (g2, _) = cv.wait_timeout(g, rem).unwrap_or_else(|p| p.into_inner());
        g = g2;
    }
    match g.take().unwrap() {
        Ok(p) => Ok(p as *mut Object),
        Err(e) => anyhow::bail!("{e}"),
    }
}

fn start_sc_video_stream_for_display(
    display: &MacDisplayInfo,
    cap_w: u32,
    cap_h: u32,
    slot: Arc<SharedFrameSlot>,
    use_nv12: bool,
) -> anyhow::Result<ActiveScStream> {
    if !ensure_screencapturekit_loaded() {
        anyhow::bail!("ScreenCaptureKit.framework unavailable (requires macOS 12.3+)");
    }
    unsafe {
        if !CGPreflightScreenCaptureAccess() {
            let _ = CGRequestScreenCaptureAccess();
            anyhow::bail!("macOS Screen Recording permission not granted yet");
        }

        let sc_display_ptr = fetch_sc_display_retained(display.id)?;

        let empty_arr: *mut Object = msg_send![class!(NSArray), array];
        let filter_cls = Class::get("SCContentFilter").context("SCContentFilter missing")?;
        let filter_alloc: *mut Object = msg_send![filter_cls, alloc];
        let filter: *mut Object =
            msg_send![filter_alloc, initWithDisplay: sc_display_ptr excludingWindows: empty_arr];
        let _: () = msg_send![sc_display_ptr, release];
        if filter.is_null() {
            anyhow::bail!("SCContentFilter initWithDisplay failed");
        }

        let has_pps: BOOL = msg_send![filter, respondsToSelector: sel!(pointPixelScale)];
        let has_cr: BOOL = msg_send![filter, respondsToSelector: sel!(contentRect)];
        let point_pixel_scale: f32 = if has_pps == YES {
            msg_send![filter, pointPixelScale]
        } else {
            1.0
        };
        let (eff_cap_w, eff_cap_h) = if has_pps == YES && has_cr == YES && point_pixel_scale >= 1.5
        {
            let cr: CGRect = msg_send![filter, contentRect];
            let logical_w = cr.size.width.round().max(0.0) as u32;
            let logical_h = cr.size.height.round().max(0.0) as u32;
            let retina_w = (cr.size.width * f64::from(point_pixel_scale)).round() as u32 & !1;
            let retina_h = (cr.size.height * f64::from(point_pixel_scale)).round() as u32 & !1;
            // Guard against older/virtual CoreGraphics display modes reporting 1x logical points:
            // if caller requested full native (`cap_w == display.pixel_w`) and `display.pixel_w`
            // only matched 1x logical points, upgrade capture to true Retina backing pixels.
            if cap_w == display.pixel_w
                && cap_h == display.pixel_h
                && logical_w > 0
                && logical_h > 0
                && cap_w.abs_diff(logical_w) <= 2
                && cap_h.abs_diff(logical_h) <= 2
                && retina_w > cap_w
                && retina_h > cap_h
            {
                compute_scaled_capture_dims(
                    retina_w,
                    retina_h,
                    MAX_MAC_CAPTURE_DIMS.0,
                    MAX_MAC_CAPTURE_DIMS.1,
                )
            } else {
                (cap_w, cap_h)
            }
        } else {
            (cap_w, cap_h)
        };

        // Primary video stream ALWAYS runs with `capturesAudio = NO` so Intel CoreAudio tap clock
        // stalls or dynamic `updateConfiguration:` resizes can NEVER wedge video delivery at 0 FPS.
        let (cfg, _) = build_sc_stream_configuration(eff_cap_w, eff_cap_h, use_nv12, false)?;

        let del_cls = sc_output_delegate_class();
        let del_alloc: *mut Object = msg_send![del_cls, alloc];
        let delegate: *mut Object = msg_send![del_alloc, init];
        let slot_raw = Arc::as_ptr(&slot);
        (*delegate).set_ivar::<*mut c_void>("_slot", slot_raw as *mut c_void);

        let stream_cls = Class::get("SCStream").context("SCStream missing")?;
        let stream_alloc: *mut Object = msg_send![stream_cls, alloc];
        let stream: *mut Object = msg_send![
            stream_alloc,
            initWithFilter: filter
            configuration: cfg
            delegate: delegate
        ];
        let _: () = msg_send![filter, release];
        let _: () = msg_send![cfg, release];
        if stream.is_null() {
            (*delegate).set_ivar::<*mut c_void>("_slot", ptr::null_mut());
            let _: () = msg_send![delegate, release];
            anyhow::bail!("SCStream initWithFilter failed");
        }

        let video_attr =
            dispatch_queue_attr_make_with_qos_class(ptr::null(), QOS_CLASS_USER_INTERACTIVE, 0);
        let video_queue = dispatch_queue_create(
            b"com.yijinglab.aetherdesk.scvideo\0".as_ptr() as *const c_char,
            video_attr,
        );
        let mut add_err: *mut Object = ptr::null_mut();
        let added_screen: BOOL = msg_send![
            stream,
            addStreamOutput: delegate
            type: 0isize
            sampleHandlerQueue: video_queue
            error: &mut add_err
        ];
        if added_screen != YES {
            let err_str = nserror_description(add_err);
            let _: () = msg_send![stream, release];
            (*delegate).set_ivar::<*mut c_void>("_slot", ptr::null_mut());
            let _: () = msg_send![delegate, release];
            dispatch_release(video_queue);
            anyhow::bail!("SCStream addStreamOutput(screen) failed: {err_str}");
        }

        let start_sync = Arc::new((Mutex::new(None::<Result<(), String>>), Condvar::new()));
        let start_cb = start_sync.clone();
        let start_block = ConcreteBlock::new(move |err: *mut Object| {
            let res = if err.is_null() {
                Ok(())
            } else {
                Err(nserror_description(err))
            };
            let (ref lock, ref cv) = *start_cb;
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            *g = Some(res);
            cv.notify_one();
        })
        .copy();
        let _: () = msg_send![stream, startCaptureWithCompletionHandler: &*start_block];
        {
            let (ref lock, ref cv) = *start_sync;
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            let deadline = Instant::now() + Duration::from_secs(4);
            while g.is_none() {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (g2, _) = cv.wait_timeout(g, rem).unwrap_or_else(|p| p.into_inner());
                g = g2;
            }
            match g.take() {
                Some(Ok(())) => {}
                other => {
                    let msg = match other {
                        Some(Err(e)) => e,
                        None => "timed out after 4s".into(),
                        Some(Ok(())) => unreachable!(),
                    };
                    let _: () = msg_send![stream, release];
                    (*delegate).set_ivar::<*mut c_void>("_slot", ptr::null_mut());
                    let _: () = msg_send![delegate, release];
                    dispatch_release(video_queue);
                    anyhow::bail!("SCStream startCaptureWithCompletionHandler failed: {msg}");
                }
            }
        }

        let disp_name = &display.name;
        let native_px_w = display.pixel_w;
        let native_px_h = display.pixel_h;
        tracing::info!(
            "macOS ScreenCaptureKit video stream active on {} ({}x{} px, native {}x{}, pointPixelScale={:.2}, fmt={})",
            disp_name,
            eff_cap_w,
            eff_cap_h,
            native_px_w,
            native_px_h,
            point_pixel_scale,
            if use_nv12 { "420v-NV12" } else { "BGRA" },
        );

        Ok(ActiveScStream {
            stream,
            delegate,
            video_queue,
            use_nv12,
            cap_w: eff_cap_w,
            cap_h: eff_cap_h,
            slot_raw,
            _slot_arc: slot,
        })
    }
}

/// Starts a lightweight, isolated macOS 13+ system-audio `SCStream` (`64x64 @ 1 fps` minimal
/// dummy video with ONLY `SCStreamOutputTypeAudio` attached) so audio faults never impact video.
fn start_sc_audio_only_stream(display: &MacDisplayInfo) -> anyhow::Result<ActiveScAudioStream> {
    if !ensure_screencapturekit_loaded() {
        anyhow::bail!("ScreenCaptureKit unavailable");
    }
    unsafe {
        if !CGPreflightScreenCaptureAccess() {
            anyhow::bail!("Screen Recording permission not granted");
        }
        let cfg_cls = Class::get("SCStreamConfiguration").context("SCStreamConfiguration missing")?;
        let cfg_alloc: *mut Object = msg_send![cfg_cls, alloc];
        let cfg: *mut Object = msg_send![cfg_alloc, init];
        if cfg.is_null() {
            anyhow::bail!("SCStreamConfiguration init failed");
        }
        let has_audio: BOOL = msg_send![cfg, respondsToSelector: sel!(setCapturesAudio:)];
        if has_audio != YES {
            let _: () = msg_send![cfg, release];
            anyhow::bail!("ScreenCaptureKit audio capture requires macOS 13+");
        }
        let _: () = msg_send![cfg, setWidth: 64usize];
        let _: () = msg_send![cfg, setHeight: 64usize];
        let _: () = msg_send![cfg, setPixelFormat: K_CV_PIXEL_FORMAT_BGRA];
        let _: () = msg_send![cfg, setShowsCursor: NO];
        let _: () = msg_send![cfg, setQueueDepth: 1isize];
        let min_interval = CMTimeMake(1, 1);
        let _: () = msg_send![cfg, setMinimumFrameInterval: min_interval];
        let _: () = msg_send![cfg, setCapturesAudio: YES];
        let _: () = msg_send![cfg, setSampleRate: 48_000isize];
        let _: () = msg_send![cfg, setChannelCount: 2isize];
        let has_excl: BOOL =
            msg_send![cfg, respondsToSelector: sel!(setExcludesCurrentProcessAudio:)];
        if has_excl == YES {
            let _: () = msg_send![cfg, setExcludesCurrentProcessAudio: YES];
        }

        let sc_display_ptr = match fetch_sc_display_retained(display.id) {
            Ok(d) => d,
            Err(e) => {
                let _: () = msg_send![cfg, release];
                return Err(e);
            }
        };
        let empty_arr: *mut Object = msg_send![class!(NSArray), array];
        let filter_cls = Class::get("SCContentFilter").context("SCContentFilter missing")?;
        let filter_alloc: *mut Object = msg_send![filter_cls, alloc];
        let filter: *mut Object =
            msg_send![filter_alloc, initWithDisplay: sc_display_ptr excludingWindows: empty_arr];
        let _: () = msg_send![sc_display_ptr, release];
        if filter.is_null() {
            let _: () = msg_send![cfg, release];
            anyhow::bail!("SCContentFilter initWithDisplay failed for audio stream");
        }

        let del_cls = sc_output_delegate_class();
        let del_alloc: *mut Object = msg_send![del_cls, alloc];
        let delegate: *mut Object = msg_send![del_alloc, init];
        (*delegate).set_ivar::<*mut c_void>("_slot", ptr::null_mut());

        let stream_cls = Class::get("SCStream").context("SCStream missing")?;
        let stream_alloc: *mut Object = msg_send![stream_cls, alloc];
        let stream: *mut Object = msg_send![
            stream_alloc,
            initWithFilter: filter
            configuration: cfg
            delegate: delegate
        ];
        let _: () = msg_send![filter, release];
        let _: () = msg_send![cfg, release];
        if stream.is_null() {
            let _: () = msg_send![delegate, release];
            anyhow::bail!("audio SCStream initWithFilter failed");
        }

        let audio_attr = dispatch_queue_attr_make_with_qos_class(ptr::null(), QOS_CLASS_UTILITY, 0);
        let audio_queue = dispatch_queue_create(
            b"com.yijinglab.aetherdesk.scaudio\0".as_ptr() as *const c_char,
            audio_attr,
        );
        let mut aud_err: *mut Object = ptr::null_mut();
        let added_aud: BOOL = msg_send![
            stream,
            addStreamOutput: delegate
            type: 1isize
            sampleHandlerQueue: audio_queue
            error: &mut aud_err
        ];
        if added_aud != YES {
            let err_str = nserror_description(aud_err);
            let _: () = msg_send![stream, release];
            let _: () = msg_send![delegate, release];
            dispatch_release(audio_queue);
            anyhow::bail!("audio SCStream addStreamOutput(audio) failed: {err_str}");
        }

        let start_sync = Arc::new((Mutex::new(None::<Result<(), String>>), Condvar::new()));
        let start_cb = start_sync.clone();
        let start_block = ConcreteBlock::new(move |err: *mut Object| {
            let res = if err.is_null() {
                Ok(())
            } else {
                Err(nserror_description(err))
            };
            let (ref lock, ref cv) = *start_cb;
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            *g = Some(res);
            cv.notify_one();
        })
        .copy();
        let _: () = msg_send![stream, startCaptureWithCompletionHandler: &*start_block];
        {
            let (ref lock, ref cv) = *start_sync;
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            let deadline = Instant::now() + Duration::from_secs(3);
            while g.is_none() {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (g2, _) = cv.wait_timeout(g, rem).unwrap_or_else(|p| p.into_inner());
                g = g2;
            }
            match g.take() {
                Some(Ok(())) => {}
                other => {
                    let msg = match other {
                        Some(Err(e)) => e,
                        None => "timed out after 3s".into(),
                        Some(Ok(())) => unreachable!(),
                    };
                    let _: () = msg_send![stream, release];
                    let _: () = msg_send![delegate, release];
                    dispatch_release(audio_queue);
                    anyhow::bail!("audio SCStream startCapture failed: {msg}");
                }
            }
        }

        tracing::info!("macOS ScreenCaptureKit isolated system-audio stream active (48 kHz stereo)");
        Ok(ActiveScAudioStream {
            stream,
            delegate,
            audio_queue,
        })
    }
}

fn open_sc_video_only(
    display: &MacDisplayInfo,
    cap_w: u32,
    cap_h: u32,
    slot: Arc<SharedFrameSlot>,
) -> anyhow::Result<ActiveScStream> {
    start_sc_video_stream_for_display(display, cap_w, cap_h, slot.clone(), true).or_else(|err| {
        tracing::warn!(
            "macOS SCStream (420v-NV12 video-only) failed ({err:#}); retrying BGRA video-only"
        );
        start_sc_video_stream_for_display(display, cap_w, cap_h, slot, false)
    })
}

pub struct MacCapturer {
    display: MacDisplayInfo,
    native_w: u32,
    native_h: u32,
    target_max: (u32, u32),
    slot: Arc<SharedFrameSlot>,
    stream: Option<ActiveScStream>,
    audio_stream: Option<ActiveScAudioStream>,
    stream_started_at: Instant,
    seeded_initial_frame: bool,
    sc_recoveries: u32,
    last_stall_probe_at: Instant,
    last_stall_probe_hash: Option<u64>,
    last_stall_probe_frame_count: u64,
    cg_fallback_active: bool,
    last_cg_poll_at: Instant,
    /// Last frame the CoreGraphics fallback delivered. Compared byte for byte: a sampled hash only
    /// ever read every 32nd column, so typing and caret blinks often never reached the Viewer.
    last_cg_frame: Option<Bytes>,
    reacquire_gen: u64,
    started_at: Instant,
    last_mode_check_at: Instant,
    last_cursor_pos: Option<(i32, i32)>,
    last_cursor_sample_at: Instant,
}

impl MacCapturer {
    pub fn open_monitor(monitor_index: u32) -> anyhow::Result<Self> {
        let displays = list_displays();
        let idx = (monitor_index as usize).min(displays.len().saturating_sub(1));
        let display = displays
            .into_iter()
            .nth(idx)
            .context("no active macOS display found")?;
        Self::open_display(display)
    }

    pub fn open_device(device_name: &str) -> anyhow::Result<Self> {
        let displays = list_displays();
        let display = displays
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(device_name))
            .cloned()
            .or_else(|| displays.into_iter().next())
            .context("no active macOS display found")?;
        Self::open_display(display)
    }

    fn open_display(display: MacDisplayInfo) -> anyhow::Result<Self> {
        let native_w = display.pixel_w;
        let native_h = display.pixel_h;
        let target_max = MAX_MAC_CAPTURE_DIMS;
        let (init_cap_w, init_cap_h) =
            compute_scaled_capture_dims(native_w, native_h, target_max.0, target_max.1);
        let slot = SharedFrameSlot::new();
        let (stream, cg_fallback_active) =
            match open_sc_video_only(&display, init_cap_w, init_cap_h, slot.clone()) {
                Ok(s) => (Some(s), false),
                Err(sc_err) => {
                    // Fall back to CoreGraphics display snapshot polling when ScreenCaptureKit fails
                    // on older/hybrid Intel GPUs instead of killing the entire remote session.
                    if let Some(seed) =
                        capture_display_cg_image(display.id, target_max.0, target_max.1)
                    {
                        tracing::warn!(
                            "macOS ScreenCaptureKit failed ({sc_err:#}); falling back to CoreGraphics display capture ({}x{}, native {}x{})",
                            seed.width,
                            seed.height,
                            native_w,
                            native_h
                        );
                        slot.push(seed);
                        (None, true)
                    } else {
                        return Err(sc_err);
                    }
                }
            };
        let audio_stream = match start_sc_audio_only_stream(&display) {
            Ok(a) => Some(a),
            Err(err) => {
                tracing::warn!(
                    "macOS isolated SCStream system audio unavailable ({err:#}); continuing video-only"
                );
                None
            }
        };
        let now = Instant::now();
        Ok(Self {
            display,
            native_w,
            native_h,
            target_max,
            slot,
            stream,
            audio_stream,
            stream_started_at: now,
            seeded_initial_frame: cg_fallback_active,
            sc_recoveries: 0,
            last_stall_probe_at: now,
            last_stall_probe_hash: None,
            last_stall_probe_frame_count: 0,
            cg_fallback_active,
            last_cg_poll_at: now - Duration::from_secs(1),
            last_cg_frame: None,
            reacquire_gen: 1,
            started_at: now,
            last_mode_check_at: now,
            last_cursor_pos: None,
            last_cursor_sample_at: now - Duration::from_secs(1),
        })
    }

    fn apply_sc_capture_dimensions(&mut self) {
        let (want_w, want_h) = compute_scaled_capture_dims(
            self.native_w,
            self.native_h,
            self.target_max.0,
            self.target_max.1,
        );
        let Some(active) = self.stream.as_mut() else {
            return;
        };
        if active.cap_w == want_w && active.cap_h == want_h {
            return;
        }
        let slot_upd = self.slot.clone();
        unsafe {
            let Ok((cfg, _)) = build_sc_stream_configuration(want_w, want_h, active.use_nv12, false)
            else {
                return;
            };
            let upd_block = ConcreteBlock::new(move |err: *mut Object| {
                if !err.is_null() {
                    let desc = nserror_description(err);
                    tracing::warn!(
                        "macOS SCStream updateConfiguration({}x{}) failed: {desc}; scheduling stream recovery",
                        want_w,
                        want_h,
                    );
                    slot_upd.mark_stopped(format!("updateConfiguration({want_w}x{want_h}): {desc}"));
                }
            })
            .copy();
            let _: () = msg_send![
                active.stream,
                updateConfiguration: cfg
                completionHandler: &*upd_block
            ];
            let _: () = msg_send![cfg, release];
        }
        active.cap_w = want_w;
        active.cap_h = want_h;
        tracing::info!(
            "macOS SCStream GPU hardware capture set to {}x{} (native Retina {}x{}, limit {}x{})",
            want_w,
            want_h,
            self.native_w,
            self.native_h,
            self.target_max.0,
            self.target_max.1
        );
    }

    /// Dynamically updates `SCStreamConfiguration` output width/height so macOS WindowServer/GPU
    /// performs scaling in hardware (0 ms CPU) without ever mutating the display's true Retina
    /// `native_w x native_h` topology dimensions.
    pub fn set_target_max_dimensions(&mut self, max_w: u32, max_h: u32) {
        self.target_max = (
            if max_w == 0 {
                MAX_MAC_CAPTURE_DIMS.0
            } else {
                max_w.min(MAX_MAC_CAPTURE_DIMS.0)
            },
            if max_h == 0 {
                MAX_MAC_CAPTURE_DIMS.1
            } else {
                max_h.min(MAX_MAC_CAPTURE_DIMS.1)
            },
        );
        self.apply_sc_capture_dimensions();
    }

    /// Detects live macOS Display Settings Retina scaling / resolution changes (`CGDisplayMode`
    /// pixel dimensions or logical bounds) so `dimensions()` and `SCStream` follow seamlessly.
    fn poll_display_mode_change(&mut self) {
        if self.last_mode_check_at.elapsed() < Duration::from_millis(1500) {
            return;
        }
        self.last_mode_check_at = Instant::now();
        let started = Instant::now();
        let (new_w, new_h, new_bounds) = unsafe { query_display_geometry(self.display.id) };
        warn_if_blocked("display geometry query", started);
        let bounds_changed = (new_bounds.origin.x - self.display.bounds.origin.x).abs() > 0.5
            || (new_bounds.origin.y - self.display.bounds.origin.y).abs() > 0.5
            || (new_bounds.size.width - self.display.bounds.size.width).abs() > 0.5
            || (new_bounds.size.height - self.display.bounds.size.height).abs() > 0.5;
        if new_w != self.native_w || new_h != self.native_h || bounds_changed {
            tracing::info!(
                "macOS display {} mode changed: {}x{} -> {}x{} (bounds {:.0}x{:.0})",
                self.display.name,
                self.native_w,
                self.native_h,
                new_w,
                new_h,
                new_bounds.size.width,
                new_bounds.size.height
            );
            self.native_w = new_w;
            self.native_h = new_h;
            self.display.pixel_w = new_w;
            self.display.pixel_h = new_h;
            self.display.bounds = new_bounds;
            self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
            self.apply_sc_capture_dimensions();
        }
    }

    /// Always returns the display's true native/Retina backing pixel dimensions (never polluted by
    /// temporary stream downscaling or CoreGraphics fallback frames).
    pub fn dimensions(&self) -> (u32, u32) {
        (self.native_w, self.native_h)
    }

    pub fn device_name(&self) -> Option<&str> {
        Some(self.display.name.as_str())
    }

    pub fn monitor_index(&self) -> u32 {
        self.display.index
    }

    pub fn desktop_rect(&self) -> (i32, i32, i32, i32) {
        let b = self.display.bounds;
        (
            b.origin.x.round() as i32,
            b.origin.y.round() as i32,
            (b.origin.x + b.size.width).round() as i32,
            (b.origin.y + b.size.height).round() as i32,
        )
    }

    pub fn reacquire_generation(&self) -> u64 {
        self.reacquire_gen
    }

    pub fn switch_monitor_in_place(&mut self, monitor_index: u32) -> anyhow::Result<()> {
        let displays = list_displays();
        let idx = (monitor_index as usize).min(displays.len().saturating_sub(1));
        let next = displays
            .into_iter()
            .nth(idx)
            .context("target macOS display missing")?;
        if next.id == self.display.id {
            return Ok(());
        }
        let (cap_w, cap_h) =
            compute_scaled_capture_dims(next.pixel_w, next.pixel_h, self.target_max.0, self.target_max.1);
        let slot = SharedFrameSlot::new();
        let (stream, cg_fb) = match open_sc_video_only(&next, cap_w, cap_h, slot.clone()) {
            Ok(s) => (Some(s), false),
            Err(sc_err) => {
                if let Some(seed) =
                    capture_display_cg_image(next.id, self.target_max.0, self.target_max.1)
                {
                    tracing::warn!(
                        "macOS SCStream switch failed ({sc_err:#}); using CoreGraphics fallback"
                    );
                    slot.push(seed);
                    (None, true)
                } else {
                    return Err(sc_err);
                }
            }
        };
        self.stream = stream;
        self.slot = slot;
        self.native_w = next.pixel_w;
        self.native_h = next.pixel_h;
        self.display = next;
        self.stream_started_at = Instant::now();
        self.last_mode_check_at = Instant::now();
        self.seeded_initial_frame = cg_fb;
        self.sc_recoveries = 0;
        self.last_stall_probe_at = Instant::now();
        self.last_stall_probe_hash = None;
        self.last_stall_probe_frame_count = 0;
        self.cg_fallback_active = cg_fb;
        self.last_cg_frame = None;
        self.reacquire_gen = self.reacquire_gen.wrapping_add(1);
        Ok(())
    }

    pub fn switch_device_in_place(&mut self, device_name: &str) -> anyhow::Result<()> {
        if let Some(idx) = find_monitor_index_by_name(device_name) {
            return self.switch_monitor_in_place(idx);
        }
        anyhow::bail!("macOS display {device_name} not active yet")
    }

    fn restart_sc_video_or_fallback(&mut self, reason: &str) {
        self.stream = None;
        if self.sc_recoveries < 2 {
            self.sc_recoveries += 1;
            let (cap_w, cap_h) = compute_scaled_capture_dims(
                self.native_w,
                self.native_h,
                self.target_max.0,
                self.target_max.1,
            );
            let fresh_slot = SharedFrameSlot::new();
            tracing::warn!(
                "macOS SCStream recovery #{}/2 ({reason}); reopening video-only stream ({cap_w}x{cap_h})",
                self.sc_recoveries
            );
            match open_sc_video_only(&self.display, cap_w, cap_h, fresh_slot.clone()) {
                Ok(s) => {
                    self.slot = fresh_slot;
                    self.stream = Some(s);
                    self.stream_started_at = Instant::now();
                    self.last_stall_probe_at = Instant::now();
                    self.last_stall_probe_hash = None;
                    self.last_stall_probe_frame_count = 0;
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        "macOS SCStream restart failed ({err:#}); activating CoreGraphics live fallback"
                    );
                }
            }
        } else {
            tracing::warn!(
                "macOS SCStream stalled repeatedly ({reason}); activating CoreGraphics 30 FPS live capture"
            );
        }
        self.cg_fallback_active = true;
    }

    pub fn poll_next(&mut self, timeout_ms: u32) -> anyhow::Result<CaptureTick> {
        self.poll_display_mode_change();

        // Self-heal if ScreenCaptureKit stalls or stops on Intel Macs (even mid-session after
        // initial frames!):
        // 1) After 250 ms with 0 SCStream frames, seed frame #1 via CoreGraphics immediately.
        // 2) On explicit `didStopWithError:` / `updateConfiguration:` failure / 3s 0-callback start,
        //    reopen video-only SCStream (up to 2x) then promote CoreGraphics 30 FPS live capture.
        // 3) Silent mid-session freeze watchdog: if SCStream emits 0 frames for >=2.0 s, take a
        //    lightweight CoreGraphics hash probe; if 1.6 s later SCStream STILL emitted 0 frames
        //    while desktop pixels CHANGED, deliver the fresh frame immediately and recover SCStream
        //    (0 false positives on truly static desktops, guaranteed escape from 0 FPS freezes!).
        if !self.cg_fallback_active {
            let sc_frames = self.slot.frames_received.load(Ordering::Acquire);
            let cb_count = self.slot.video_callbacks.load(Ordering::Acquire);
            let sc_stopped = self.slot.stream_stopped.load(Ordering::Acquire);
            let elapsed = self.stream_started_at.elapsed();
            let since_last_frame = self.slot.last_frame_age().unwrap_or(elapsed);

            if !self.seeded_initial_frame && sc_frames == 0 && elapsed >= Duration::from_millis(250)
            {
                self.seeded_initial_frame = true;
                if let Some(mut seed) =
                    capture_display_cg_image(self.display.id, self.target_max.0, self.target_max.1)
                {
                    seed.timestamp_us = self.started_at.elapsed().as_micros() as u64;
                    tracing::info!(
                        "macOS seeded initial frame via CoreGraphics ({}x{}, native {}x{}) while SCStream warms up",
                        seed.width,
                        seed.height,
                        self.native_w,
                        self.native_h
                    );
                    let cursor = self.sample_cursor();
                    return Ok(CaptureTick {
                        frame: Some(seed),
                        cursor,
                    });
                }
            }

            if sc_stopped || (sc_frames == 0 && cb_count == 0 && elapsed >= Duration::from_secs(3)) {
                let stop_err = self
                    .slot
                    .stop_error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                self.restart_sc_video_or_fallback(&format!(
                    "stopped={sc_stopped}, frames={sc_frames}, callbacks={cb_count}, err={stop_err:?}"
                ));
            } else if since_last_frame >= Duration::from_secs(2)
                && self.last_stall_probe_at.elapsed() >= Duration::from_millis(1600)
            {
                self.last_stall_probe_at = Instant::now();
                let probe_max_w = self.target_max.0.min(MAX_MAC_CAPTURE_DIMS.0);
                let probe_max_h = self.target_max.1.min(MAX_MAC_CAPTURE_DIMS.1);
                if let Some(mut img) =
                    capture_display_cg_image(self.display.id, probe_max_w, probe_max_h)
                {
                    let h = fast_bgra_hash(&img.bgra_bytes);
                    if self.last_stall_probe_frame_count != sc_frames
                        || self.last_stall_probe_hash.is_none()
                    {
                        self.last_stall_probe_frame_count = sc_frames;
                        self.last_stall_probe_hash = Some(h);
                    } else if self.last_stall_probe_hash != Some(h) {
                        self.last_stall_probe_hash = Some(h);
                        self.restart_sc_video_or_fallback(
                            "silent 0 FPS freeze detected (desktop changed while SCStream emitted 0 frames)",
                        );
                        img.timestamp_us = self.started_at.elapsed().as_micros() as u64;
                        let cursor = self.sample_cursor();
                        return Ok(CaptureTick {
                            frame: Some(img),
                            cursor,
                        });
                    }
                }
            }
        }

        let mut frame = if self.cg_fallback_active {
            if let Some(queued) = self.slot.try_take() {
                self.last_cg_poll_at = Instant::now();
                self.last_cg_frame = Some(queued.bgra_bytes.clone());
                Some(queued)
            } else {
                // Nothing signals a new CoreGraphics frame, so wait for the next 30 FPS slot here
                // (within `timeout_ms`); returning at once made the caller spin a whole core.
                let until_due = CG_FALLBACK_INTERVAL.saturating_sub(self.last_cg_poll_at.elapsed());
                let wait = until_due.min(Duration::from_millis(u64::from(timeout_ms)));
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
                if self.last_cg_poll_at.elapsed() >= CG_FALLBACK_INTERVAL {
                    self.last_cg_poll_at = Instant::now();
                    let cg_max_w = self.target_max.0.min(MAX_MAC_CAPTURE_DIMS.0);
                    let cg_max_h = self.target_max.1.min(MAX_MAC_CAPTURE_DIMS.1);
                    match capture_display_cg_image(self.display.id, cg_max_w, cg_max_h) {
                        Some(img) if self.last_cg_frame.as_ref() != Some(&img.bgra_bytes) => {
                            self.last_cg_frame = Some(img.bgra_bytes.clone());
                            Some(img)
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
        } else if timeout_ms == 0 {
            self.slot.try_take()
        } else {
            self.slot
                .take_wait(Duration::from_millis(u64::from(timeout_ms.min(50))))
        };

        if let Some(ref mut f) = frame {
            f.timestamp_us = self.started_at.elapsed().as_micros() as u64;
        }
        let cursor = if frame.is_some()
            || self.last_cursor_sample_at.elapsed() >= Duration::from_millis(16)
        {
            self.last_cursor_sample_at = Instant::now();
            self.sample_cursor()
        } else {
            None
        };
        Ok(CaptureTick { frame, cursor })
    }

    fn sample_cursor(&mut self) -> Option<CursorUpdate> {
        unsafe {
            let started = Instant::now();
            let ev = CGEventCreate(ptr::null());
            warn_if_blocked("CGEventCreate", started);
            if ev.is_null() {
                return None;
            }
            let pt = CGEventGetLocation(ev);
            CFRelease(ev as CFTypeRef);

            let b = self.display.bounds;
            if b.size.width <= 1.0 || b.size.height <= 1.0 {
                return None;
            }
            let inside = pt.x >= b.origin.x
                && pt.x < b.origin.x + b.size.width
                && pt.y >= b.origin.y
                && pt.y < b.origin.y + b.size.height;
            let rel_x = ((pt.x - b.origin.x) / b.size.width).clamp(0.0, 1.0);
            let rel_y = ((pt.y - b.origin.y) / b.size.height).clamp(0.0, 1.0);
            let px_x = (rel_x * f64::from(self.native_w.saturating_sub(1))).round() as i32;
            let px_y = (rel_y * f64::from(self.native_h.saturating_sub(1))).round() as i32;

            if self.last_cursor_pos == Some((px_x, px_y)) {
                return None;
            }
            self.last_cursor_pos = Some((px_x, px_y));
            let shape: Option<CursorShapeData> = None;
            Some(CursorUpdate {
                x: px_x,
                y: px_y,
                visible: inside,
                shape,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retina_capture_dims_preserve_native_and_never_cut_1200_to_1184() {
        // Native Retina displays pass through 1:1 under 4K ceiling.
        assert_eq!(compute_scaled_capture_dims(2560, 1600, 4096, 2304), (2560, 1600));
        assert_eq!(compute_scaled_capture_dims(2880, 1800, 4096, 2304), (2880, 1800));
        assert_eq!(compute_scaled_capture_dims(3024, 1964, 4096, 2304), (3024, 1964));
        assert_eq!(compute_scaled_capture_dims(3360, 2100, 4096, 2304), (3360, 2100));
        assert_eq!(compute_scaled_capture_dims(3456, 2234, 4096, 2304), (3456, 2234));
        assert_eq!(compute_scaled_capture_dims(3840, 2160, 4096, 2304), (3840, 2160));
        // 5K Studio Display scales proportionally to 4096x2304.
        assert_eq!(compute_scaled_capture_dims(5120, 2880, 4096, 2304), (4096, 2304));
        // Explicit 1920x1200 downscale on 16:10 Retina preserves exact 1920x1200 (never 1920x1184!).
        assert_eq!(compute_scaled_capture_dims(2560, 1600, 1920, 1200), (1920, 1200));
        assert_eq!(compute_scaled_capture_dims(2880, 1800, 1920, 1200), (1920, 1200));
        // Explicit 1080p preset keeps exact 16:10 ratio.
        assert_eq!(compute_scaled_capture_dims(2560, 1600, 1920, 1080), (1728, 1080));
    }
}
