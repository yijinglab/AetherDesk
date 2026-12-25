//! Linux hardware video decode & low-latency encode via runtime-`dlopen`ed GStreamer 1.0
//! (`libgstreamer-1.0.so.0` + `libgstapp-1.0.so.0`), driving Intel/AMD VAAPI (`vah265*` /
//! `vaapih265*` / `vah264*` / `vaapih264*`) and NVIDIA NVDEC/NVENC (`nvh265*` / `nvh264*`)
//! across Ubuntu 22.04/24.04 and Arch Linux (Wayland + Niri) with zero compile-time C headers
//! and zero SONAME breakage.

#![allow(non_camel_case_types, dead_code)]

use crate::{ChromaMode, ChromaSiting, DecodedYuvPlanes, VideoCodec};
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;

const GST_STATE_NULL: c_int = 1;
const GST_STATE_PLAYING: c_int = 4;
const GST_BUFFER_FLAG_DELTA_UNIT: c_uint = 1 << 13; // GST_BUFFER_FLAG_DELTA_UNIT (8192)
const GST_EVENT_CUSTOM_DOWNSTREAM: c_int = (290 << 8) | 1 | 2; // downstream + serialized
const GST_CLOCK_TIME_NONE: u64 = u64::MAX;
const GST_MAP_READ: c_int = 1;
const GST_MAP_WRITE: c_int = 2;

#[repr(C)]
struct GstMapInfo {
    memory: *mut c_void,
    flags: c_int,
    data: *mut u8,
    size: usize,
    maxsize: usize,
    user_data: [*mut c_void; 4],
    _gst_reserved: [*mut c_void; 4],
}

impl Default for GstMapInfo {
    fn default() -> Self {
        Self {
            memory: ptr::null_mut(),
            flags: 0,
            data: ptr::null_mut(),
            size: 0,
            maxsize: 0,
            user_data: [ptr::null_mut(); 4],
            _gst_reserved: [ptr::null_mut(); 4],
        }
    }
}

#[repr(C)]
struct GstMeta {
    flags: u32,
    info: *const c_void,
}

#[repr(C)]
struct GstVideoMeta {
    meta: GstMeta,
    buffer: *mut c_void,
    flags: u32,
    format: c_int,
    id: c_int,
    width: c_uint,
    height: c_uint,
    n_planes: c_uint,
    offset: [usize; 4],
    stride: [c_int; 4],
}

type GstBufferMapFn =
    unsafe extern "C" fn(buffer: *mut c_void, info: *mut GstMapInfo, flags: c_int) -> c_int;
type GstBufferUnmapFn = unsafe extern "C" fn(buffer: *mut c_void, info: *mut GstMapInfo);
type GstBufferGetVideoMetaFn = unsafe extern "C" fn(buffer: *mut c_void) -> *mut GstVideoMeta;
type GstBufferNMemoryFn = unsafe extern "C" fn(buffer: *mut c_void) -> c_uint;
type GstBufferPeekMemoryFn = unsafe extern "C" fn(buffer: *mut c_void, idx: c_uint) -> *mut c_void;
type GstMemoryGetSizesFn =
    unsafe extern "C" fn(mem: *mut c_void, offset: *mut usize, maxsize: *mut usize) -> usize;
type GstIsDmabufMemoryFn = unsafe extern "C" fn(mem: *mut c_void) -> c_int;
type GstDmabufMemoryGetFdFn = unsafe extern "C" fn(mem: *mut c_void) -> c_int;

type GstInitCheckFn =
    unsafe extern "C" fn(argc: *mut c_int, argv: *mut *mut *mut c_char, err: *mut *mut c_void) -> c_int;
type GstParseLaunchFn =
    unsafe extern "C" fn(pipeline_desc: *const c_char, err: *mut *mut c_void) -> *mut c_void;
type GstElementFactoryFindFn = unsafe extern "C" fn(name: *const c_char) -> *mut c_void;
type GstBinGetByNameFn =
    unsafe extern "C" fn(bin: *mut c_void, name: *const c_char) -> *mut c_void;
type GstElementSetStateFn = unsafe extern "C" fn(element: *mut c_void, state: c_int) -> c_int;
type GstElementGetStateFn = unsafe extern "C" fn(
    element: *mut c_void,
    state: *mut c_int,
    pending: *mut c_int,
    timeout: u64,
) -> c_int;
type GstElementSendEventFn = unsafe extern "C" fn(element: *mut c_void, event: *mut c_void) -> c_int;
type GstStructureNewEmptyFn = unsafe extern "C" fn(name: *const c_char) -> *mut c_void;
type GstEventNewCustomFn = unsafe extern "C" fn(ev_type: c_int, structure: *mut c_void) -> *mut c_void;
type GstBufferNewAllocateFn =
    unsafe extern "C" fn(allocator: *mut c_void, size: usize, params: *mut c_void) -> *mut c_void;
type GstBufferFillFn = unsafe extern "C" fn(
    buffer: *mut c_void,
    offset: usize,
    src: *const c_void,
    size: usize,
) -> usize;
type GstBufferGetSizeFn = unsafe extern "C" fn(buffer: *mut c_void) -> usize;
type GstBufferExtractFn = unsafe extern "C" fn(
    buffer: *mut c_void,
    offset: usize,
    dest: *mut c_void,
    size: usize,
) -> usize;
type GstSampleGetBufferFn = unsafe extern "C" fn(sample: *mut c_void) -> *mut c_void;
type GstAppSrcPushBufferFn =
    unsafe extern "C" fn(appsrc: *mut c_void, buffer: *mut c_void) -> c_int;
type GstAppSinkTryPullSampleFn =
    unsafe extern "C" fn(appsink: *mut c_void, timeout_ns: u64) -> *mut c_void;
type GstObjectUnrefFn = unsafe extern "C" fn(obj: *mut c_void);
type GstMiniObjectUnrefFn = unsafe extern "C" fn(mini_obj: *mut c_void);
type GErrorFreeFn = unsafe extern "C" fn(err: *mut c_void);
type GstUtilSetObjectArgFn =
    unsafe extern "C" fn(object: *mut c_void, name: *const c_char, value: *const c_char);
type GstVideoEventNewDownstreamForceKeyUnitFn = unsafe extern "C" fn(
    timestamp: u64,
    stream_time: u64,
    running_time: u64,
    all_headers: c_int,
    count: c_uint,
) -> *mut c_void;

#[repr(C)]
struct GError {
    domain: u32,
    code: c_int,
    message: *const c_char,
}

struct GstApi {
    _gst_lib: *mut c_void,
    _app_lib: *mut c_void,
    _video_lib: *mut c_void,
    _alloc_lib: *mut c_void,
    gst_init_check: GstInitCheckFn,
    gst_parse_launch: GstParseLaunchFn,
    gst_element_factory_find: GstElementFactoryFindFn,
    gst_bin_get_by_name: GstBinGetByNameFn,
    gst_element_set_state: GstElementSetStateFn,
    gst_element_get_state: GstElementGetStateFn,
    gst_element_send_event: GstElementSendEventFn,
    gst_structure_new_empty: GstStructureNewEmptyFn,
    gst_event_new_custom: GstEventNewCustomFn,
    gst_buffer_new_allocate: GstBufferNewAllocateFn,
    gst_buffer_fill: GstBufferFillFn,
    gst_buffer_get_size: GstBufferGetSizeFn,
    gst_buffer_extract: GstBufferExtractFn,
    gst_buffer_map: GstBufferMapFn,
    gst_buffer_unmap: GstBufferUnmapFn,
    gst_sample_get_buffer: GstSampleGetBufferFn,
    gst_app_src_push_buffer: GstAppSrcPushBufferFn,
    gst_app_sink_try_pull_sample: GstAppSinkTryPullSampleFn,
    gst_object_unref: GstObjectUnrefFn,
    gst_mini_object_unref: GstMiniObjectUnrefFn,
    g_error_free: Option<GErrorFreeFn>,
    gst_util_set_object_arg: Option<GstUtilSetObjectArgFn>,
    gst_video_event_new_downstream_force_key_unit:
        Option<GstVideoEventNewDownstreamForceKeyUnitFn>,
    gst_buffer_get_video_meta: Option<GstBufferGetVideoMetaFn>,
    gst_buffer_n_memory: Option<GstBufferNMemoryFn>,
    gst_buffer_peek_memory: Option<GstBufferPeekMemoryFn>,
    gst_memory_get_sizes: Option<GstMemoryGetSizesFn>,
    gst_is_dmabuf_memory: Option<GstIsDmabufMemoryFn>,
    gst_dmabuf_memory_get_fd: Option<GstDmabufMemoryGetFdFn>,
}

unsafe impl Send for GstApi {}
unsafe impl Sync for GstApi {}

impl GstApi {
    fn load() -> Option<&'static Self> {
        static API: OnceLock<Option<GstApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let gst_lib = libc::dlopen(
                b"libgstreamer-1.0.so.0\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_GLOBAL,
            );
            if gst_lib.is_null() {
                return None;
            }
            let app_lib = libc::dlopen(
                b"libgstapp-1.0.so.0\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if app_lib.is_null() {
                return None;
            }
            let video_lib = libc::dlopen(
                b"libgstvideo-1.0.so.0\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            let alloc_lib = libc::dlopen(
                b"libgstallocators-1.0.so.0\0".as_ptr() as *const c_char,
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            let gst_video_event_new_downstream_force_key_unit = if video_lib.is_null() {
                None
            } else {
                let p = libc::dlsym(
                    video_lib,
                    b"gst_video_event_new_downstream_force_key_unit\0".as_ptr() as *const c_char,
                );
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<
                        *mut c_void,
                        GstVideoEventNewDownstreamForceKeyUnitFn,
                    >(p))
                }
            };
            let gst_buffer_get_video_meta = if video_lib.is_null() {
                None
            } else {
                let p = libc::dlsym(
                    video_lib,
                    b"gst_buffer_get_video_meta\0".as_ptr() as *const c_char,
                );
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut c_void, GstBufferGetVideoMetaFn>(
                        p,
                    ))
                }
            };
            let opt_sym_n_mem = libc::dlsym(
                gst_lib,
                b"gst_buffer_n_memory\0".as_ptr() as *const c_char,
            );
            let gst_buffer_n_memory = if opt_sym_n_mem.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, GstBufferNMemoryFn>(
                    opt_sym_n_mem,
                ))
            };
            let opt_sym_peek = libc::dlsym(
                gst_lib,
                b"gst_buffer_peek_memory\0".as_ptr() as *const c_char,
            );
            let gst_buffer_peek_memory = if opt_sym_peek.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, GstBufferPeekMemoryFn>(
                    opt_sym_peek,
                ))
            };
            let opt_sym_sizes = libc::dlsym(
                gst_lib,
                b"gst_memory_get_sizes\0".as_ptr() as *const c_char,
            );
            let gst_memory_get_sizes = if opt_sym_sizes.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, GstMemoryGetSizesFn>(
                    opt_sym_sizes,
                ))
            };
            let (gst_is_dmabuf_memory, gst_dmabuf_memory_get_fd) = if alloc_lib.is_null() {
                (None, None)
            } else {
                let p1 = libc::dlsym(
                    alloc_lib,
                    b"gst_is_dmabuf_memory\0".as_ptr() as *const c_char,
                );
                let p2 = libc::dlsym(
                    alloc_lib,
                    b"gst_dmabuf_memory_get_fd\0".as_ptr() as *const c_char,
                );
                (
                    if p1.is_null() {
                        None
                    } else {
                        Some(std::mem::transmute::<*mut c_void, GstIsDmabufMemoryFn>(p1))
                    },
                    if p2.is_null() {
                        None
                    } else {
                        Some(std::mem::transmute::<*mut c_void, GstDmabufMemoryGetFdFn>(p2))
                    },
                )
            };

            macro_rules! sym {
                ($lib:expr, $name:literal, $ty:ty) => {{
                    let p = libc::dlsym($lib, concat!($name, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute::<*mut c_void, $ty>(p)
                }};
            }

            let gst_init_check = sym!(gst_lib, "gst_init_check", GstInitCheckFn);
            let mut err: *mut c_void = ptr::null_mut();
            let ok = gst_init_check(ptr::null_mut(), ptr::null_mut(), &mut err);
            let g_error_free_ptr =
                libc::dlsym(gst_lib, b"g_error_free\0".as_ptr() as *const c_char);
            let g_error_free = if g_error_free_ptr.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, GErrorFreeFn>(g_error_free_ptr))
            };
            let set_arg_ptr = libc::dlsym(
                gst_lib,
                b"gst_util_set_object_arg\0".as_ptr() as *const c_char,
            );
            let gst_util_set_object_arg = if set_arg_ptr.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, GstUtilSetObjectArgFn>(
                    set_arg_ptr,
                ))
            };
            if !err.is_null() {
                if let Some(free_fn) = g_error_free {
                    free_fn(err);
                }
            }
            if ok == 0 {
                return None;
            }

            Some(GstApi {
                _gst_lib: gst_lib,
                _app_lib: app_lib,
                _video_lib: video_lib,
                _alloc_lib: alloc_lib,
                gst_init_check,
                gst_parse_launch: sym!(gst_lib, "gst_parse_launch", GstParseLaunchFn),
                gst_element_factory_find: sym!(
                    gst_lib,
                    "gst_element_factory_find",
                    GstElementFactoryFindFn
                ),
                gst_bin_get_by_name: sym!(gst_lib, "gst_bin_get_by_name", GstBinGetByNameFn),
                gst_element_set_state: sym!(gst_lib, "gst_element_set_state", GstElementSetStateFn),
                gst_element_get_state: sym!(gst_lib, "gst_element_get_state", GstElementGetStateFn),
                gst_element_send_event: sym!(
                    gst_lib,
                    "gst_element_send_event",
                    GstElementSendEventFn
                ),
                gst_structure_new_empty: sym!(
                    gst_lib,
                    "gst_structure_new_empty",
                    GstStructureNewEmptyFn
                ),
                gst_event_new_custom: sym!(gst_lib, "gst_event_new_custom", GstEventNewCustomFn),
                gst_buffer_new_allocate: sym!(
                    gst_lib,
                    "gst_buffer_new_allocate",
                    GstBufferNewAllocateFn
                ),
                gst_buffer_fill: sym!(gst_lib, "gst_buffer_fill", GstBufferFillFn),
                gst_buffer_get_size: sym!(gst_lib, "gst_buffer_get_size", GstBufferGetSizeFn),
                gst_buffer_extract: sym!(gst_lib, "gst_buffer_extract", GstBufferExtractFn),
                gst_buffer_map: sym!(gst_lib, "gst_buffer_map", GstBufferMapFn),
                gst_buffer_unmap: sym!(gst_lib, "gst_buffer_unmap", GstBufferUnmapFn),
                gst_sample_get_buffer: sym!(gst_lib, "gst_sample_get_buffer", GstSampleGetBufferFn),
                gst_app_src_push_buffer: sym!(
                    app_lib,
                    "gst_app_src_push_buffer",
                    GstAppSrcPushBufferFn
                ),
                gst_app_sink_try_pull_sample: sym!(
                    app_lib,
                    "gst_app_sink_try_pull_sample",
                    GstAppSinkTryPullSampleFn
                ),
                gst_object_unref: sym!(gst_lib, "gst_object_unref", GstObjectUnrefFn),
                gst_mini_object_unref: sym!(
                    gst_lib,
                    "gst_mini_object_unref",
                    GstMiniObjectUnrefFn
                ),
                g_error_free,
                gst_util_set_object_arg,
                gst_video_event_new_downstream_force_key_unit,
                gst_buffer_get_video_meta,
                gst_buffer_n_memory,
                gst_buffer_peek_memory,
                gst_memory_get_sizes,
                gst_is_dmabuf_memory,
                gst_dmabuf_memory_get_fd,
            })
        })
        .as_ref()
    }

    fn has_dmabuf_support(&self) -> bool {
        self.gst_buffer_n_memory.is_some()
            && self.gst_buffer_peek_memory.is_some()
            && self.gst_is_dmabuf_memory.is_some()
            && self.gst_dmabuf_memory_get_fd.is_some()
            && self.gst_buffer_get_video_meta.is_some()
    }

    fn has_factory(&self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe {
            let f = (self.gst_element_factory_find)(c_name.as_ptr());
            if f.is_null() {
                false
            } else {
                (self.gst_object_unref)(f);
                true
            }
        }
    }
}

fn has_dri_render_node() -> bool {
    Path::new("/dev/dri/renderD128").exists() || Path::new("/dev/dri/renderD129").exists()
}

fn select_hw_decoder_element(api: &GstApi, codec: VideoCodec) -> Option<(&'static str, &'static str)> {
    let candidates: &[(&'static str, &'static str)] = match codec {
        VideoCodec::Av1 => &[
            ("nvav1dec", "NVDEC GStreamer (AV1)"),
            ("vaav1dec", "VAAPI Hardware (AV1)"),
            ("v4l2slav1dec", "V4L2 Hardware (AV1)"),
        ],
        VideoCodec::Hevc => &[
            ("nvh265dec", "NVDEC GStreamer (HEVC)"),
            ("vah265dec", "VAAPI Hardware (HEVC)"),
            ("vaapih265dec", "VAAPI Hardware (HEVC)"),
            ("v4l2slh265dec", "V4L2 Hardware (HEVC)"),
        ],
        VideoCodec::H264 => &[
            ("nvh264dec", "NVDEC GStreamer (H.264)"),
            ("vah264dec", "VAAPI Hardware (H.264)"),
            ("vaapih264dec", "VAAPI Hardware (H.264)"),
            ("v4l2slh264dec", "V4L2 Hardware (H.264)"),
        ],
    };
    let dri_ok = has_dri_render_node();
    for &(elem, label) in candidates {
        if elem.starts_with("va") && !dri_ok {
            continue;
        }
        if api.has_factory(elem) {
            return Some((elem, label));
        }
    }
    None
}

fn collect_hw_encoder_candidates(
    api: &GstApi,
    codec: VideoCodec,
    bitrate_kbps: u32,
) -> Vec<(String, &'static str)> {
    let br = bitrate_kbps.clamp(500, 120_000);
    let dri_ok = has_dri_render_node();
    let mut out: Vec<(String, &'static str)> = Vec::new();
    match codec {
        VideoCodec::Av1 => {
            if api.has_factory("nvav1enc") {
                let label = "NVENC GStreamer (AV1 Low-Latency)";
                out.push((
                    format!("nvav1enc name=enc rc-mode=vbr bitrate={br} zerolatency=true gop-size=-1"),
                    label,
                ));
                out.push((format!("nvav1enc name=enc bitrate={br} zerolatency=true"), label));
                out.push((format!("nvav1enc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vaav1lpenc") {
                let label = "VAAPI Low-Power (AV1)";
                out.push((
                    format!("vaav1lpenc name=enc target-usage=6 rate-control=vbr bitrate={br} key-int-max=3600"),
                    label,
                ));
                out.push((format!("vaav1lpenc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vaav1enc") {
                let label = "VAAPI Hardware (AV1)";
                out.push((
                    format!("vaav1enc name=enc target-usage=6 rate-control=vbr bitrate={br} key-int-max=3600"),
                    label,
                ));
                out.push((format!("vaav1enc name=enc bitrate={br}"), label));
            }
        }
        VideoCodec::Hevc => {
            if api.has_factory("nvh265enc") {
                let label = "NVENC GStreamer (HEVC Low-Latency)";
                // NOTE: GStreamer `nvh265enc` only registers `bframes` when the GPU reports
                // `NV_ENC_CAPS_NUM_MAX_BFRAMES > 0` (omitted on Pascal / older `gstnvh265enc`).
                // `zerolatency=true` already forces 0 B-frames, so never pass `bframes=0` here!
                out.push((
                    format!(
                        "nvh265enc name=enc preset=low-latency-hq rc-mode=vbr bitrate={br} qp-min=18 qp-max=28 zerolatency=true gop-size=-1"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "nvh265enc name=enc preset=low-latency-hq rc-mode=cbr bitrate={br} zerolatency=true gop-size=-1"
                    ),
                    label,
                ));
                out.push((
                    format!("nvh265enc name=enc bitrate={br} zerolatency=true gop-size=-1"),
                    label,
                ));
                out.push((
                    format!("nvh265enc name=enc bitrate={br} zerolatency=true"),
                    label,
                ));
                out.push((format!("nvh265enc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vah265lpenc") {
                let label = "VAAPI Low-Power (HEVC)";
                out.push((
                    format!(
                        "vah265lpenc name=enc target-usage=6 rate-control=vbr bitrate={br} min-qp=19 max-qp=28 b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "vah265lpenc name=enc target-usage=6 rate-control=cbr bitrate={br} b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!("vah265lpenc name=enc bitrate={br} key-int-max=3600"),
                    label,
                ));
                out.push((format!("vah265lpenc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vah265enc") {
                let label = "VAAPI Hardware (HEVC)";
                out.push((
                    format!(
                        "vah265enc name=enc target-usage=6 rate-control=vbr bitrate={br} min-qp=19 max-qp=28 b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "vah265enc name=enc target-usage=6 rate-control=cbr bitrate={br} b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!("vah265enc name=enc bitrate={br} key-int-max=3600"),
                    label,
                ));
                out.push((format!("vah265enc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vaapih265enc") {
                let label = "VAAPI Hardware (HEVC)";
                out.push((
                    format!(
                        "vaapih265enc name=enc rate-control=vbr bitrate={br} max-bframes=0 keyframe-period=3600"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "vaapih265enc name=enc rate-control=cbr bitrate={br} max-bframes=0 keyframe-period=3600"
                    ),
                    label,
                ));
                out.push((format!("vaapih265enc name=enc bitrate={br}"), label));
            }
        }
        VideoCodec::H264 => {
            if api.has_factory("nvh264enc") {
                let label = "NVENC GStreamer (H.264 Low-Latency)";
                out.push((
                    format!(
                        "nvh264enc name=enc preset=low-latency-hq rc-mode=vbr bitrate={br} qp-min=18 qp-max=28 bframes=0 zerolatency=true gop-size=-1"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "nvh264enc name=enc preset=low-latency-hq rc-mode=vbr bitrate={br} qp-min=18 qp-max=28 zerolatency=true gop-size=-1"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "nvh264enc name=enc preset=low-latency-hq rc-mode=cbr bitrate={br} zerolatency=true gop-size=-1"
                    ),
                    label,
                ));
                out.push((
                    format!("nvh264enc name=enc bitrate={br} zerolatency=true"),
                    label,
                ));
                out.push((format!("nvh264enc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vah264lpenc") {
                let label = "VAAPI Low-Power (H.264)";
                out.push((
                    format!(
                        "vah264lpenc name=enc target-usage=6 rate-control=vbr bitrate={br} min-qp=19 max-qp=28 b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "vah264lpenc name=enc target-usage=6 rate-control=cbr bitrate={br} b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!("vah264lpenc name=enc bitrate={br} key-int-max=3600"),
                    label,
                ));
                out.push((format!("vah264lpenc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vah264enc") {
                let label = "VAAPI Hardware (H.264)";
                out.push((
                    format!(
                        "vah264enc name=enc target-usage=6 rate-control=vbr bitrate={br} min-qp=19 max-qp=28 b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "vah264enc name=enc target-usage=6 rate-control=cbr bitrate={br} b-frames=0 key-int-max=3600"
                    ),
                    label,
                ));
                out.push((
                    format!("vah264enc name=enc bitrate={br} key-int-max=3600"),
                    label,
                ));
                out.push((format!("vah264enc name=enc bitrate={br}"), label));
            }
            if dri_ok && api.has_factory("vaapih264enc") {
                let label = "VAAPI Hardware (H.264)";
                out.push((
                    format!(
                        "vaapih264enc name=enc rate-control=vbr bitrate={br} max-bframes=0 keyframe-period=3600"
                    ),
                    label,
                ));
                out.push((
                    format!(
                        "vaapih264enc name=enc rate-control=cbr bitrate={br} max-bframes=0 keyframe-period=3600"
                    ),
                    label,
                ));
                out.push((format!("vaapih264enc name=enc bitrate={br}"), label));
            }
        }
    }
    out
}

fn launch_pipeline(
    api: &'static GstApi,
    desc: &str,
) -> Result<(*mut c_void, *mut c_void, *mut c_void), String> {
    let c_desc = CString::new(desc).map_err(|_| "invalid GStreamer pipeline string".to_string())?;
    unsafe {
        let mut err: *mut c_void = ptr::null_mut();
        let pipeline = (api.gst_parse_launch)(c_desc.as_ptr(), &mut err);
        if !err.is_null() {
            let err_msg = {
                let ge = &*(err as *const GError);
                if ge.message.is_null() {
                    "unknown GError".to_string()
                } else {
                    CStr::from_ptr(ge.message).to_string_lossy().into_owned()
                }
            };
            if let Some(free_fn) = api.g_error_free {
                free_fn(err);
            }
            // CRITICAL: `gst_parse_launch` can return a NON-NULL partially-parsed broken
            // pipeline (omitting an element with an unrecognized property like `bframes`!).
            // Reject any pipeline that produced a parse `GError` so we try the next candidate!
            if !pipeline.is_null() {
                (api.gst_object_unref)(pipeline);
            }
            return Err(format!("gst_parse_launch failed ({err_msg}) for: {desc}"));
        }
        if pipeline.is_null() {
            return Err(format!("gst_parse_launch failed for: {desc}"));
        }
        let src = (api.gst_bin_get_by_name)(pipeline, b"src\0".as_ptr() as *const c_char);
        let sink = (api.gst_bin_get_by_name)(pipeline, b"sink\0".as_ptr() as *const c_char);
        if src.is_null() || sink.is_null() {
            if !src.is_null() {
                (api.gst_object_unref)(src);
            }
            if !sink.is_null() {
                (api.gst_object_unref)(sink);
            }
            (api.gst_object_unref)(pipeline);
            return Err("failed to resolve GStreamer appsrc/appsink".into());
        }
        let rc = (api.gst_element_set_state)(pipeline, GST_STATE_PLAYING);
        if rc == 0 {
            (api.gst_object_unref)(src);
            (api.gst_object_unref)(sink);
            (api.gst_object_unref)(pipeline);
            return Err(format!("GStreamer pipeline rejected PLAYING state ({desc})"));
        }
        let mut cur_st: c_int = 0;
        let mut pend_st: c_int = 0;
        let state_rc = (api.gst_element_get_state)(pipeline, &mut cur_st, &mut pend_st, 1_000_000_000);
        if state_rc == 0 {
            let _ = (api.gst_element_set_state)(pipeline, GST_STATE_NULL);
            (api.gst_object_unref)(src);
            (api.gst_object_unref)(sink);
            (api.gst_object_unref)(pipeline);
            return Err(format!(
                "GStreamer pipeline failed state transition ({desc})"
            ));
        }
        Ok((pipeline, src, sink))
    }
}

pub struct GstHwDecoder {
    api: &'static GstApi,
    codec: VideoCodec,
    label: &'static str,
    width: u32,
    height: u32,
    pipeline: *mut c_void,
    appsrc: *mut c_void,
    appsink: *mut c_void,
    output_nv12: bool,
    output_dmabuf: bool,
}

unsafe impl Send for GstHwDecoder {}

impl GstHwDecoder {
    pub fn hevc_available() -> bool {
        GstApi::load().is_some_and(|api| select_hw_decoder_element(api, VideoCodec::Hevc).is_some())
    }

    pub fn av1_available() -> bool {
        GstApi::load().is_some_and(|api| {
            api.has_factory("av1parse") && select_hw_decoder_element(api, VideoCodec::Av1).is_some()
        })
    }

    pub fn h264_available() -> bool {
        GstApi::load().is_some_and(|api| select_hw_decoder_element(api, VideoCodec::H264).is_some())
    }

    pub fn open(codec: VideoCodec, width: u32, height: u32) -> Result<Self, String> {
        let api = GstApi::load().ok_or_else(|| "libgstreamer-1.0.so.0 not installed".to_string())?;
        let (dec_elem, label) = select_hw_decoder_element(api, codec).ok_or_else(|| {
            format!(
                "no Linux hardware {} GStreamer decoder (vah265dec/vaapih265dec/nvh265dec) found",
                codec.label()
            )
        })?;
        let (caps_in, parser) = match codec {
            VideoCodec::Av1 => ("video/x-av1,stream-format=obu-stream,alignment=tu", "av1parse"),
            VideoCodec::Hevc => ("video/x-h265,stream-format=byte-stream,alignment=au", "h265parse"),
            VideoCodec::H264 => ("video/x-h264,stream-format=byte-stream,alignment=au", "h264parse"),
        };
        // 1. When Linux Vulkan DMA-BUF import is active (`VK_EXT_external_memory_dma_buf` +
        //    `VK_EXT_image_drm_format_modifier`), try linear `DMA_DRM` NV12 zero-copy export first
        //    (`drm-format=NV12` constrains the modifier strictly to `DRM_FORMAT_MOD_LINEAR = 0`).
        // 2. Otherwise prefer direct system-memory NV12 with ZERO CPU `videoconvert`, falling back
        //    cleanly only if a driver refuses direct NV12 caps negotiation.
        let mut candidates: Vec<(String, bool, bool)> = Vec::with_capacity(4);
        // Off unless `AETHER_GPU_DECODE_RING=1`: the exported fd keeps the memory alive but the
        // decoder gets the surface back as soon as the sample is released, so it can overwrite it
        // while the renderer is still sampling.
        if crate::gpu_surface::gpu_zero_copy_allowed()
            && crate::gpu_surface::gpu_decoder_zero_copy_ring_allowed()
            && crate::gpu_surface::linux_dmabuf_render_supported()
            && api.has_dmabuf_support()
        {
            candidates.push((
                format!(
                    "appsrc name=src is-live=true format=time caps={caps_in} ! {parser} ! {dec_elem} ! video/x-raw(memory:DMABuf),format=DMA_DRM,drm-format=NV12,width={width},height={height} ! appsink name=sink max-buffers=2 drop=true sync=false"
                ),
                true,
                true,
            ));
        }
        candidates.push((
            format!(
                "appsrc name=src is-live=true format=time caps={caps_in} ! {parser} ! {dec_elem} ! video/x-raw,format=NV12,width={width},height={height} ! appsink name=sink max-buffers=2 drop=true sync=false"
            ),
            true,
            false,
        ));
        candidates.push((
            format!(
                "appsrc name=src is-live=true format=time caps={caps_in} ! {parser} ! {dec_elem} ! videoconvert ! video/x-raw,format=NV12,width={width},height={height} ! appsink name=sink max-buffers=2 drop=true sync=false"
            ),
            true,
            false,
        ));
        candidates.push((
            format!(
                "appsrc name=src is-live=true format=time caps={caps_in} ! {parser} ! {dec_elem} ! videoconvert ! video/x-raw,format=I420,width={width},height={height} ! appsink name=sink max-buffers=2 drop=true sync=false"
            ),
            false,
            false,
        ));
        let mut last_err = String::new();
        for (desc, output_nv12, output_dmabuf) in candidates {
            match launch_pipeline(api, &desc) {
                Ok((pipeline, appsrc, appsink)) => {
                    if output_dmabuf {
                        tracing::info!(
                            "Linux GStreamer {} decoder active with linear DMA-BUF zero-copy ({width}x{height})",
                            codec.label()
                        );
                    }
                    return Ok(Self {
                        api,
                        codec,
                        label,
                        width,
                        height,
                        pipeline,
                        appsrc,
                        appsink,
                        output_nv12,
                        output_dmabuf,
                    });
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    pub fn name(&self) -> &'static str {
        self.label
    }

    pub fn matches_dims(&self, w: u32, h: u32) -> bool {
        self.width == w && self.height == h
    }

    pub fn decode_into(
        &mut self,
        annexb: &[u8],
        width: u32,
        height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        if width != self.width || height != self.height {
            return Err(format!(
                "resolution changed {}x{} -> {width}x{height}",
                self.width, self.height
            ));
        }
        unsafe {
            let buf = (self.api.gst_buffer_new_allocate)(ptr::null_mut(), annexb.len(), ptr::null_mut());
            if buf.is_null() {
                return Err("gst_buffer_new_allocate failed".into());
            }
            (self.api.gst_buffer_fill)(buf, 0, annexb.as_ptr() as *const c_void, annexb.len());
            let push_rc = (self.api.gst_app_src_push_buffer)(self.appsrc, buf);
            if push_rc != 0 {
                return Err(format!("gst_app_src_push_buffer failed (GstFlowReturn={push_rc})"));
            }

            // Wait up to 35ms for decoded frame from hardware pipeline.
            let sample = (self.api.gst_app_sink_try_pull_sample)(self.appsink, 35_000_000);
            if sample.is_null() {
                return Ok(None);
            }
            let out_buf = (self.api.gst_sample_get_buffer)(sample);
            if out_buf.is_null() {
                (self.api.gst_mini_object_unref)(sample);
                return Ok(None);
            }

            // Inspect optional GstVideoMeta for exact GPU-aligned plane offsets/strides.
            let vmeta = self.api.gst_buffer_get_video_meta.and_then(|f| {
                let p = f(out_buf);
                if p.is_null() {
                    None
                } else {
                    let m = &*p;
                    if m.width == width && m.height == height && m.n_planes >= 2 {
                        Some((m.n_planes, m.offset, m.stride))
                    } else {
                        None
                    }
                }
            });

            // Fast zero-copy linear DMA-BUF export: dup the DMA-BUF fd into an `OwnedFd` and
            // hand it straight to `aether-render` Vulkan import with ZERO CPU mapping or copies.
            if self.output_dmabuf {
                if let (Some(n_mem_fn), Some(peek_fn), Some(is_dmabuf_fn), Some(get_fd_fn), Some((_, offsets, strides))) = (
                    self.api.gst_buffer_n_memory,
                    self.api.gst_buffer_peek_memory,
                    self.api.gst_is_dmabuf_memory,
                    self.api.gst_dmabuf_memory_get_fd,
                    vmeta,
                ) {
                    if n_mem_fn(out_buf) == 1 && strides[0] >= width as c_int && strides[1] >= width as c_int {
                        let mem = peek_fn(out_buf, 0);
                        if !mem.is_null() && is_dmabuf_fn(mem) != 0 {
                            let raw_fd = get_fd_fn(mem);
                            if raw_fd >= 0 {
                                let mut mem_offset = 0usize;
                                let mut mem_maxsize = 0usize;
                                let mem_size = if let Some(sz_fn) = self.api.gst_memory_get_sizes {
                                    let sz = sz_fn(mem, &mut mem_offset, &mut mem_maxsize);
                                    if mem_offset == 0 {
                                        mem_maxsize.max(sz)
                                    } else {
                                        0
                                    }
                                } else {
                                    (self.api.gst_buffer_get_size)(out_buf)
                                };
                                let dup_fd = libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0);
                                if dup_fd >= 0 {
                                    use std::os::fd::{FromRawFd, OwnedFd};
                                    let owned = OwnedFd::from_raw_fd(dup_fd);
                                    if let Some(dmabuf_surf) =
                                        crate::gpu_surface::LinuxDmaBufSurface::new(
                                            owned,
                                            width,
                                            height,
                                            [offsets[0], offsets[1]],
                                            [strides[0] as u32, strides[1] as u32],
                                            0, // linear DRM_FORMAT_MOD_LINEAR
                                            mem_size,
                                        )
                                    {
                                        (self.api.gst_mini_object_unref)(sample);
                                        let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
                                            width,
                                            height,
                                            chroma: ChromaMode::Nv12,
                                            bt709,
                                            chroma_siting: ChromaSiting::Unknown,
                                            y_plane: Vec::new(),
                                            u_plane: Vec::new(),
                                            v_plane: Vec::new(),
                                            gpu_surface: None,
                                        });
                                        out.width = width;
                                        out.height = height;
                                        out.chroma = ChromaMode::Nv12;
                                        out.bt709 = bt709;
                                        out.y_plane.clear();
                                        out.u_plane.clear();
                                        out.v_plane.clear();
                                        out.gpu_surface = Some(
                                            crate::gpu_surface::GpuDecodedSurface::from_linux_dmabuf(
                                                dmabuf_surf,
                                            ),
                                        );
                                        return Ok(Some(out));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let w = width as usize;
            let h = height as usize;
            let y_tight = w * h;
            let cw = w / 2;
            let ch = h / 2;
            let uv_tight_i420 = cw * ch;
            let uv_tight_nv12 = w * ch;
            let min_bytes = y_tight + uv_tight_nv12;

            let mut map = GstMapInfo::default();
            if (self.api.gst_buffer_map)(out_buf, &mut map, GST_MAP_READ) == 0 {
                (self.api.gst_mini_object_unref)(sample);
                return Ok(None);
            }
            if map.data.is_null() || map.size < min_bytes {
                (self.api.gst_buffer_unmap)(out_buf, &mut map);
                (self.api.gst_mini_object_unref)(sample);
                return Ok(None);
            }
            let src = std::slice::from_raw_parts(map.data, map.size);

            let mut out = recycle.unwrap_or_else(|| DecodedYuvPlanes {
                width: 0,
                height: 0,
                chroma: if self.output_nv12 {
                    ChromaMode::Nv12
                } else {
                    ChromaMode::I420
                },
                bt709,
                chroma_siting: ChromaSiting::Unknown,
                y_plane: Vec::new(),
                u_plane: Vec::new(),
                v_plane: Vec::new(),
                gpu_surface: None,
            });
            out.gpu_surface = None;
            out.y_plane.resize(y_tight, 0);

            if self.output_nv12 {
                out.u_plane.resize(uv_tight_nv12, 0);
                out.v_plane.clear();
                let (y_off, y_stride, uv_off, uv_stride) = match vmeta {
                    Some((_, offsets, strides))
                        if strides[0] >= w as c_int
                            && strides[1] >= w as c_int
                            && offsets[0] + (strides[0] as usize) * h <= src.len()
                            && offsets[1] + (strides[1] as usize) * ch <= src.len() =>
                    {
                        (
                            offsets[0],
                            strides[0] as usize,
                            offsets[1],
                            strides[1] as usize,
                        )
                    }
                    _ => {
                        let aligned_s = (w + 3) & !3;
                        if src.len() == min_bytes {
                            (0, w, y_tight, w)
                        } else if aligned_s * (h + ch) <= src.len() {
                            (0, aligned_s, aligned_s * h, aligned_s)
                        } else {
                            (0, w, y_tight, w)
                        }
                    }
                };
                if y_stride == w {
                    out.y_plane
                        .copy_from_slice(&src[y_off..y_off + y_tight]);
                } else {
                    for r in 0..h {
                        let s0 = y_off + r * y_stride;
                        out.y_plane[r * w..(r + 1) * w].copy_from_slice(&src[s0..s0 + w]);
                    }
                }
                if uv_stride == w {
                    out.u_plane
                        .copy_from_slice(&src[uv_off..uv_off + uv_tight_nv12]);
                } else {
                    for r in 0..ch {
                        let s0 = uv_off + r * uv_stride;
                        out.u_plane[r * w..(r + 1) * w].copy_from_slice(&src[s0..s0 + w]);
                    }
                }
                out.chroma = ChromaMode::Nv12;
            } else {
                out.u_plane.resize(uv_tight_i420, 0);
                out.v_plane.resize(uv_tight_i420, 0);
                let (y_off, ys, u_off, us, v_off, vs) = match vmeta {
                    Some((n, offsets, strides))
                        if n >= 3
                            && strides[0] >= w as c_int
                            && strides[1] >= cw as c_int
                            && strides[2] >= cw as c_int
                            && offsets[0] + (strides[0] as usize) * h <= src.len()
                            && offsets[1] + (strides[1] as usize) * ch <= src.len()
                            && offsets[2] + (strides[2] as usize) * ch <= src.len() =>
                    {
                        (
                            offsets[0],
                            strides[0] as usize,
                            offsets[1],
                            strides[1] as usize,
                            offsets[2],
                            strides[2] as usize,
                        )
                    }
                    _ => {
                        let ys = (w + 3) & !3;
                        let uvs = (cw + 3) & !3;
                        let y_block = ys * h;
                        let uv_block = uvs * ch;
                        if src.len() == min_bytes {
                            (0, w, y_tight, cw, y_tight + uv_tight_i420, cw)
                        } else if y_block + uv_block * 2 <= src.len() {
                            (0, ys, y_block, uvs, y_block + uv_block, uvs)
                        } else {
                            (0, w, y_tight, cw, y_tight + uv_tight_i420, cw)
                        }
                    }
                };
                if ys == w {
                    out.y_plane.copy_from_slice(&src[y_off..y_off + y_tight]);
                } else {
                    for r in 0..h {
                        out.y_plane[r * w..(r + 1) * w]
                            .copy_from_slice(&src[y_off + r * ys..y_off + r * ys + w]);
                    }
                }
                if us == cw && vs == cw {
                    out.u_plane
                        .copy_from_slice(&src[u_off..u_off + uv_tight_i420]);
                    out.v_plane
                        .copy_from_slice(&src[v_off..v_off + uv_tight_i420]);
                } else {
                    for r in 0..ch {
                        out.u_plane[r * cw..(r + 1) * cw]
                            .copy_from_slice(&src[u_off + r * us..u_off + r * us + cw]);
                        out.v_plane[r * cw..(r + 1) * cw]
                            .copy_from_slice(&src[v_off + r * vs..v_off + r * vs + cw]);
                    }
                }
                out.chroma = ChromaMode::I420;
            }

            (self.api.gst_buffer_unmap)(out_buf, &mut map);
            (self.api.gst_mini_object_unref)(sample);
            out.width = width;
            out.height = height;
            out.bt709 = bt709;
            Ok(Some(out))
        }
    }
}

impl Drop for GstHwDecoder {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.gst_element_set_state)(self.pipeline, GST_STATE_NULL);
            (self.api.gst_object_unref)(self.appsrc);
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
    }
}

pub struct GstHwEncoder {
    api: &'static GstApi,
    codec: VideoCodec,
    label: &'static str,
    width: u32,
    height: u32,
    pipeline: *mut c_void,
    appsrc: *mut c_void,
    encoder: *mut c_void,
    appsink: *mut c_void,
    fku_count: u32,
}

unsafe impl Send for GstHwEncoder {}

impl GstHwEncoder {
    pub fn open(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        let api = GstApi::load().ok_or_else(|| "libgstreamer-1.0.so.0 not installed".to_string())?;
        let candidates = collect_hw_encoder_candidates(api, codec, bitrate_kbps);
        if candidates.is_empty() {
            return Err(format!(
                "no Linux hardware {} GStreamer encoder found",
                codec.label()
            ));
        }
        let (parser, out_caps) = match codec {
            VideoCodec::Av1 => (
                "av1parse",
                "video/x-av1,stream-format=obu-stream,alignment=tu",
            ),
            VideoCodec::Hevc => (
                "h265parse config-interval=-1",
                "video/x-h265,stream-format=byte-stream,alignment=au",
            ),
            VideoCodec::H264 => (
                "h264parse config-interval=-1",
                "video/x-h264,stream-format=byte-stream,alignment=au",
            ),
        };
        let safe_fps = fps.clamp(15, 120);
        let mut last_err = String::new();
        let mut launched = None;
        for (stage, label) in candidates {
            let desc = format!(
                "appsrc name=src is-live=true do-timestamp=true format=time caps=video/x-raw,format=NV12,width={width},height={height},framerate={safe_fps}/1 ! {stage} ! {parser} ! {out_caps} ! appsink name=sink max-buffers=2 drop=false sync=false"
            );
            match launch_pipeline(api, &desc) {
                Ok(handles) => {
                    launched = Some((handles, label));
                    break;
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        let ((pipeline, appsrc, appsink), label) = launched.ok_or(last_err)?;
        let encoder = unsafe {
            (api.gst_bin_get_by_name)(pipeline, b"enc\0".as_ptr() as *const c_char)
        };
        Ok(Self {
            api,
            codec,
            label,
            width,
            height,
            pipeline,
            appsrc,
            encoder,
            appsink,
            fku_count: 0,
        })
    }

    pub fn name(&self) -> &'static str {
        self.label
    }

    /// Updates encoder target bitrate in-place via `gst_util_set_object_arg` so ABR adjustments
    /// do NOT tear down and rebuild NVENC/VAAPI pipelines every few seconds.
    pub fn set_bitrate(&mut self, bitrate_kbps: u32) -> bool {
        if self.encoder.is_null() {
            return false;
        }
        let Some(set_arg) = self.api.gst_util_set_object_arg else {
            return false;
        };
        let br = bitrate_kbps.clamp(500, 120_000);
        let Ok(val) = CString::new(br.to_string()) else {
            return false;
        };
        unsafe {
            set_arg(
                self.encoder,
                b"bitrate\0".as_ptr() as *const c_char,
                val.as_ptr(),
            );
        }
        true
    }

    pub fn encode_nv12(
        &mut self,
        nv12: &[u8],
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        unsafe {
            if force_keyframe && !self.encoder.is_null() {
                // Send an official `GstForceKeyUnit` (`all_headers = TRUE`) directly to the
                // encoder element's sink pad (`self.encoder`, NEVER `self.appsrc` which has 0
                // sink pads and silently discards downstream events in `GstBaseSrc`).
                if let Some(new_fku) = self.api.gst_video_event_new_downstream_force_key_unit {
                    self.fku_count = self.fku_count.wrapping_add(1).max(1);
                    let ev = new_fku(
                        GST_CLOCK_TIME_NONE,
                        GST_CLOCK_TIME_NONE,
                        GST_CLOCK_TIME_NONE,
                        1,
                        self.fku_count,
                    );
                    if !ev.is_null() {
                        let _ = (self.api.gst_element_send_event)(self.encoder, ev);
                    }
                }
            }
            // GStreamer raw NV12 buffers require 4-byte aligned row strides (`(w + 3) & !3`).
            // Map the GstBuffer directly (`GST_MAP_WRITE`) so strided widths write in 1 pass
            // with 0 intermediate `padded_nv12` allocation or copy.
            let w = self.width as usize;
            let h = self.height as usize;
            let stride = (w + 3) & !3;
            let uv_h = h / 2;
            if nv12.len() < w * (h + uv_h) {
                return Err("NV12 buffer too small for GStreamer encoder".into());
            }
            let buf_bytes = stride * (h + uv_h);
            let buf = (self.api.gst_buffer_new_allocate)(ptr::null_mut(), buf_bytes, ptr::null_mut());
            if buf.is_null() {
                return Err("gst_buffer_new_allocate failed".into());
            }
            let mut map = GstMapInfo::default();
            if (self.api.gst_buffer_map)(buf, &mut map, GST_MAP_WRITE) != 0
                && !map.data.is_null()
                && map.size >= buf_bytes
            {
                let dst = std::slice::from_raw_parts_mut(map.data, buf_bytes);
                if stride == w {
                    dst.copy_from_slice(&nv12[..buf_bytes]);
                } else {
                    let y_len = w * h;
                    for r in 0..h {
                        dst[r * stride..r * stride + w]
                            .copy_from_slice(&nv12[r * w..(r + 1) * w]);
                    }
                    let uv_dst_off = stride * h;
                    for r in 0..uv_h {
                        dst[uv_dst_off + r * stride..uv_dst_off + r * stride + w]
                            .copy_from_slice(&nv12[y_len + r * w..y_len + (r + 1) * w]);
                    }
                }
                (self.api.gst_buffer_unmap)(buf, &mut map);
            } else {
                (self.api.gst_mini_object_unref)(buf);
                return Err("gst_buffer_map(WRITE) failed".into());
            }
            let rc = (self.api.gst_app_src_push_buffer)(self.appsrc, buf);
            if rc != 0 {
                return Err(format!("gst_app_src_push_buffer failed ({rc})"));
            }

            let timeout_ns = if force_keyframe { 120_000_000 } else { 40_000_000 };
            let sample = (self.api.gst_app_sink_try_pull_sample)(self.appsink, timeout_ns);
            if sample.is_null() {
                return Ok(None);
            }
            let out_buf = (self.api.gst_sample_get_buffer)(sample);
            if out_buf.is_null() {
                (self.api.gst_mini_object_unref)(sample);
                return Ok(None);
            }
            let size = (self.api.gst_buffer_get_size)(out_buf);
            // Reserve leading `CODEC_HEADER_LEN` bytes so `wrap_h264_packet_prefixed` fills the
            // 10-byte AetherDesk packet header in-place (zero second allocation/copy).
            let mut packet = vec![0u8; crate::CODEC_HEADER_LEN + size];
            (self.api.gst_buffer_extract)(
                out_buf,
                0,
                packet.as_mut_ptr().add(crate::CODEC_HEADER_LEN) as *mut c_void,
                size,
            );
            (self.api.gst_mini_object_unref)(sample);

            // Strictly inspect the actual Annex-B NAL units (`IDR` / `IRAP`) rather than
            // blindly trusting `force_keyframe`: if a hardware encoder ignored `GstForceKeyUnit`
            // and emitted a delta P-frame, returning `is_keyframe = false` allows `ScreenEncoder`
            // to immediately reopen the pipeline and emit a genuine `VPS+SPS+PPS+IDR` instead of
            // feeding a reference-less P-frame (`#808080` gray mosaic) to the Viewer!
            let is_keyframe = detect_annexb_keyframe(&packet[crate::CODEC_HEADER_LEN..], self.codec);
            Ok(Some((packet, is_keyframe)))
        }
    }
}

impl Drop for GstHwEncoder {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.gst_element_set_state)(self.pipeline, GST_STATE_NULL);
            (self.api.gst_object_unref)(self.appsrc);
            if !self.encoder.is_null() {
                (self.api.gst_object_unref)(self.encoder);
            }
            (self.api.gst_object_unref)(self.appsink);
            (self.api.gst_object_unref)(self.pipeline);
        }
    }
}

fn detect_annexb_keyframe(bitstream: &[u8], codec: VideoCodec) -> bool {
    if codec == VideoCodec::Av1 {
        return crate::av1_obu::is_av1_keyframe(bitstream);
    }
    let mut i = 0usize;
    while i + 4 <= bitstream.len() {
        let hdr_off = if bitstream[i] == 0 && bitstream[i + 1] == 0 && bitstream[i + 2] == 1 {
            Some(i + 3)
        } else if i + 5 <= bitstream.len()
            && bitstream[i] == 0
            && bitstream[i + 1] == 0
            && bitstream[i + 2] == 0
            && bitstream[i + 3] == 1
        {
            Some(i + 4)
        } else {
            None
        };
        if let Some(off) = hdr_off {
            if off < bitstream.len() {
                let b = bitstream[off];
                match codec {
                    VideoCodec::H264 => {
                        let t = b & 0x1F;
                        if t == 5 {
                            return true;
                        }
                    }
                    VideoCodec::Hevc => {
                        let t = (b >> 1) & 0x3F;
                        if (16..=21).contains(&t) {
                            return true;
                        }
                    }
                    VideoCodec::Av1 => {}
                }
            }
            i = off;
        } else {
            i += 1;
        }
    }
    false
}
