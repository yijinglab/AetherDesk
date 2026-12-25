//! Native Apple VideoToolbox hardware H.264 & HEVC low-latency encoder and decoder for macOS 12.3+
//! (unified C ABI supporting both Intel `x86_64` QuickSync/AMD and Apple Silicon `aarch64` Media Engine).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use crate::{ChromaMode, ChromaSiting, DecodedYuvPlanes, VideoCodec};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

type OSStatus = i32;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFArrayRef = *const c_void;
type CFNumberRef = *const c_void;
type CVPixelBufferRef = *mut c_void;
type CVPixelBufferPoolRef = *mut c_void;
type CVImageBufferRef = *mut c_void;
type CMVideoFormatDescriptionRef = *const c_void;
type CMBlockBufferRef = *mut c_void;
type CMSampleBufferRef = *mut c_void;
type VTDecompressionSessionRef = *mut c_void;
type VTCompressionSessionRef = *mut c_void;
type VTSessionRef = *mut c_void;

const K_CM_VIDEO_CODEC_TYPE_H264: u32 = 0x6176_6331; // 'avc1'
const K_CM_VIDEO_CODEC_TYPE_HEVC: u32 = 0x6876_6331; // 'hvc1'
const K_CM_VIDEO_CODEC_TYPE_AV1: u32 = 0x6176_3031; // 'av01'
const K_CV_PIXEL_FORMAT_420V: u32 = 0x3432_3076; // '420v' NV12 video range
const K_CF_NUMBER_SINT32_TYPE: isize = 3;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;
const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;
const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

const K_CM_TIME_INVALID: CMTime = CMTime {
    value: 0,
    timescale: 0,
    flags: 0,
    epoch: 0,
};

#[repr(C)]
struct CMSampleTimingInfo {
    duration: CMTime,
    presentation_time_stamp: CMTime,
    decode_time_stamp: CMTime,
}

type VTDecompressionOutputCallback = unsafe extern "C" fn(
    decompression_output_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: u32,
    image_buffer: CVImageBufferRef,
    presentation_time_stamp: CMTime,
    presentation_duration: CMTime,
);

#[repr(C)]
struct VTDecompressionOutputCallbackRecord {
    callback: VTDecompressionOutputCallback,
    refcon: *mut c_void,
}

type VTCompressionOutputCallback = unsafe extern "C" fn(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: u32,
    sample_buffer: CMSampleBufferRef,
);

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFAllocatorNull: CFAllocatorRef;
    static kCFBooleanTrue: CFTypeRef;
    static kCFBooleanFalse: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    static kCFTypeArrayCallBacks: c_void;

    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: isize,
        key_cb: *const c_void,
        val_cb: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(dict: CFMutableDictionaryRef, key: CFTypeRef, val: CFTypeRef);
    fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: isize,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    fn CFArrayCreate(
        allocator: CFAllocatorRef,
        values: *const *const c_void,
        num_values: isize,
        call_backs: *const c_void,
    ) -> CFArrayRef;
    fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> CFTypeRef;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFGetRetainCount(cf: CFTypeRef) -> isize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(boolean: CFTypeRef) -> u8;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreVideo", kind = "framework")]
extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: CFStringRef;
    static kCVPixelBufferWidthKey: CFStringRef;
    static kCVPixelBufferHeightKey: CFStringRef;
    static kCVPixelBufferIOSurfacePropertiesKey: CFStringRef;
    static kCVImageBufferColorPrimaries_ITU_R_709_2: CFStringRef;
    static kCVImageBufferColorPrimaries_P3_D65: CFStringRef;
    static kCVImageBufferTransferFunction_ITU_R_709_2: CFStringRef;
    static kCVImageBufferYCbCrMatrix_ITU_R_709_2: CFStringRef;

    fn CVPixelBufferCreate(
        allocator: CFAllocatorRef,
        width: usize,
        height: usize,
        pixel_format_type: u32,
        pixel_buffer_attributes: CFDictionaryRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> i32;
    fn CVPixelBufferPoolCreatePixelBuffer(
        allocator: CFAllocatorRef,
        pixel_buffer_pool: CVPixelBufferPoolRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> i32;
    fn CVPixelBufferLockBaseAddress(pb: CVPixelBufferRef, lock_flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pb: CVPixelBufferRef, unlock_flags: u64) -> i32;
    fn CVPixelBufferGetWidth(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetHeight(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetPixelFormatType(pb: CVPixelBufferRef) -> u32;
    fn CVPixelBufferGetPlaneCount(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetWidthOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
    fn CVPixelBufferGetHeightOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
    fn CVPixelBufferGetBaseAddress(pb: CVPixelBufferRef) -> *mut c_void;
    fn CVPixelBufferGetBytesPerRow(pb: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> *mut c_void;
    fn CVPixelBufferGetBytesPerRowOfPlane(pb: CVPixelBufferRef, plane_index: usize) -> usize;
    fn CVPixelBufferRetain(pb: CVPixelBufferRef) -> CVPixelBufferRef;
    fn CVPixelBufferRelease(pb: CVPixelBufferRef);
}

#[link(name = "CoreMedia", kind = "framework")]
extern "C" {
    static kCMSampleAttachmentKey_NotSync: CFStringRef;

    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
        allocator: CFAllocatorRef,
        parameter_set_count: usize,
        parameter_set_pointers: *const *const u8,
        parameter_set_sizes: *const usize,
        nal_unit_header_length: i32,
        format_description_out: *mut CMVideoFormatDescriptionRef,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionCreateFromHEVCParameterSets(
        allocator: CFAllocatorRef,
        parameter_set_count: usize,
        parameter_set_pointers: *const *const u8,
        parameter_set_sizes: *const usize,
        nal_unit_header_length: i32,
        extensions: CFDictionaryRef,
        format_description_out: *mut CMVideoFormatDescriptionRef,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        video_desc: CMVideoFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
        video_desc: CMVideoFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
    fn CMBlockBufferCreateWithMemoryBlock(
        structure_allocator: CFAllocatorRef,
        memory_block: *mut c_void,
        block_length: usize,
        block_allocator: CFAllocatorRef,
        custom_block_source: *const c_void,
        offset_to_data: usize,
        data_length: usize,
        flags: u32,
        block_buffer_out: *mut CMBlockBufferRef,
    ) -> OSStatus;
    fn CMBlockBufferReplaceDataBytes(
        source_bytes: *const c_void,
        destination_buffer: CMBlockBufferRef,
        offset_into_destination: usize,
        data_length: usize,
    ) -> OSStatus;
    fn CMBlockBufferGetDataLength(the_buffer: CMBlockBufferRef) -> usize;
    fn CMBlockBufferCopyDataBytes(
        the_source_buffer: CMBlockBufferRef,
        offset_to_data: usize,
        data_length: usize,
        destination: *mut c_void,
    ) -> OSStatus;
    fn CMSampleBufferCreateReady(
        allocator: CFAllocatorRef,
        data_buffer: CMBlockBufferRef,
        format_description: CMVideoFormatDescriptionRef,
        num_samples: isize,
        num_sample_timing_entries: isize,
        sample_timing_array: *const CMSampleTimingInfo,
        num_sample_size_entries: isize,
        sample_size_array: *const usize,
        sample_buffer_out: *mut CMSampleBufferRef,
    ) -> OSStatus;
    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMVideoFormatDescriptionRef;
    fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
    fn CMSampleBufferGetSampleAttachmentsArray(
        sbuf: CMSampleBufferRef,
        create_if_necessary: u8,
    ) -> CFArrayRef;
}

#[link(name = "VideoToolbox", kind = "framework")]
extern "C" {
    static kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: CFStringRef;
    static kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder: CFStringRef;
    static kVTDecompressionPropertyKey_RealTime: CFStringRef;
    static kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTVideoEncoderSpecification_EnableLowLatencyRateControl: CFStringRef;
    static kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_MaxFrameDelayCount: CFStringRef;
    static kVTCompressionPropertyKey_ProfileLevel: CFStringRef;
    static kVTProfileLevel_H264_High_AutoLevel: CFStringRef;
    static kVTProfileLevel_HEVC_Main_AutoLevel: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_DataRateLimits: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration: CFStringRef;
    static kVTCompressionPropertyKey_ColorPrimaries: CFStringRef;
    static kVTCompressionPropertyKey_TransferFunction: CFStringRef;
    static kVTCompressionPropertyKey_YCbCrMatrix: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;

    fn VTIsHardwareDecodeSupported(codec_type: u32) -> u8;
    fn VTDecompressionSessionCreate(
        allocator: CFAllocatorRef,
        video_format_description: CMVideoFormatDescriptionRef,
        video_decoder_specification: CFDictionaryRef,
        destination_image_buffer_attributes: CFDictionaryRef,
        output_callback: *const VTDecompressionOutputCallbackRecord,
        decompression_session_out: *mut VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionCanAcceptFormatDescription(
        session: VTDecompressionSessionRef,
        new_format_desc: CMVideoFormatDescriptionRef,
    ) -> u8;
    fn VTDecompressionSessionDecodeFrame(
        session: VTDecompressionSessionRef,
        sample_buffer: CMSampleBufferRef,
        decode_flags: u32,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut u32,
    ) -> OSStatus;
    fn VTDecompressionSessionWaitForAsynchronousFrames(
        session: VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionFinishDelayedFrames(
        session: VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionInvalidate(session: VTDecompressionSessionRef);

    fn VTCompressionSessionCreate(
        allocator: CFAllocatorRef,
        width: i32,
        height: i32,
        codec_type: u32,
        encoder_specification: CFDictionaryRef,
        source_image_buffer_attributes: CFDictionaryRef,
        compressed_data_allocator: CFAllocatorRef,
        output_callback: VTCompressionOutputCallback,
        output_callback_ref_con: *mut c_void,
        compression_session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
    fn VTCompressionSessionGetPixelBufferPool(
        session: VTCompressionSessionRef,
    ) -> CVPixelBufferPoolRef;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: CVImageBufferRef,
        presentation_time_stamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut u32,
    ) -> OSStatus;
    fn VTCompressionSessionCompleteFrames(
        session: VTCompressionSessionRef,
        complete_until_pts: CMTime,
    ) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);
    fn VTSessionSetProperty(
        session: VTSessionRef,
        property_key: CFStringRef,
        property_value: CFTypeRef,
    ) -> OSStatus;
    fn VTSessionCopyProperty(
        session: VTSessionRef,
        property_key: CFStringRef,
        allocator: CFAllocatorRef,
        property_value_out: *mut CFTypeRef,
    ) -> OSStatus;
}

unsafe fn vt_session_bool_property(session: VTSessionRef, key: CFStringRef) -> Option<bool> {
    if session.is_null() {
        return None;
    }
    let mut val: CFTypeRef = ptr::null();
    let st = VTSessionCopyProperty(session, key, kCFAllocatorDefault, &mut val);
    if st != 0 || val.is_null() {
        return None;
    }
    let res = if CFGetTypeID(val) == CFBooleanGetTypeID() {
        Some(CFBooleanGetValue(val) != 0)
    } else {
        None
    };
    CFRelease(val);
    res
}

unsafe fn make_cf_dict() -> CFMutableDictionaryRef {
    CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        0,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks,
    )
}

unsafe fn make_cf_i32(val: i32) -> CFNumberRef {
    CFNumberCreate(
        kCFAllocatorDefault,
        K_CF_NUMBER_SINT32_TYPE,
        (&val as *const i32) as *const c_void,
    )
}

unsafe fn make_cf_i64(val: i64) -> CFNumberRef {
    CFNumberCreate(
        kCFAllocatorDefault,
        K_CF_NUMBER_SINT64_TYPE,
        (&val as *const i64) as *const c_void,
    )
}

unsafe fn make_cf_f64(val: f64) -> CFNumberRef {
    CFNumberCreate(
        kCFAllocatorDefault,
        K_CF_NUMBER_FLOAT64_TYPE,
        (&val as *const f64) as *const c_void,
    )
}

/// Standalone detached `CVPixelBufferRef` held by `ScreenEncoder` for static-screen IDR
/// re-encoding (`reencode_last_frame`) without pinning any `ScreenCaptureKit` IOSurface!
pub(crate) struct RetainedCvPixelBuffer {
    pb: CVPixelBufferRef,
    width: u32,
    height: u32,
    src_w: usize,
    src_h: usize,
    fourcc: u32,
    bt709: bool,
}

unsafe impl Send for RetainedCvPixelBuffer {}
unsafe impl Sync for RetainedCvPixelBuffer {}

impl RetainedCvPixelBuffer {
    /// Copies `src_pb` into `slot`, reusing the existing detached `CVPixelBuffer` in-place
    /// whenever dimensions & pixel format match (eliminating per-frame `CVPixelBufferCreate`
    /// IOSurface allocations during 24-30 FPS playback while keeping zero `SCStream` surfaces pinned).
    /// Safety: `src_pb` must be a valid non-null `CVPixelBufferRef`.
    pub(crate) unsafe fn copy_from_or_alloc(
        slot: &mut Option<Self>,
        src_pb: *mut c_void,
        width: u32,
        height: u32,
        bt709: bool,
    ) -> bool {
        if src_pb.is_null() {
            *slot = None;
            return false;
        }
        let src = src_pb as CVPixelBufferRef;
        if CVPixelBufferLockBaseAddress(src, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) != 0 {
            return false;
        }
        let w = CVPixelBufferGetWidth(src);
        let h = CVPixelBufferGetHeight(src);
        let fourcc = CVPixelBufferGetPixelFormatType(src);
        let planes = CVPixelBufferGetPlaneCount(src);

        // Reuse existing detached IOSurface iff dimensions, fourcc, and sole ownership match.
        let can_reuse = slot.as_ref().is_some_and(|cur| {
            !cur.pb.is_null()
                && cur.src_w == w
                && cur.src_h == h
                && cur.fourcc == fourcc
                && CFGetRetainCount(cur.pb as CFTypeRef) == 1
        });
        let (dst, allocated_new) = if can_reuse {
            (slot.as_ref().unwrap().pb, false)
        } else if w >= 2 && h >= 2 {
            let mut new_dst: CVPixelBufferRef = ptr::null_mut();
            let pb_attrs = make_cf_dict();
            let iosurf = make_cf_dict();
            if !pb_attrs.is_null() && !iosurf.is_null() {
                CFDictionarySetValue(
                    pb_attrs,
                    kCVPixelBufferIOSurfacePropertiesKey,
                    iosurf as CFTypeRef,
                );
            }
            let st = CVPixelBufferCreate(
                kCFAllocatorDefault,
                w,
                h,
                fourcc,
                pb_attrs as CFDictionaryRef,
                &mut new_dst,
            );
            if !iosurf.is_null() {
                CFRelease(iosurf as CFTypeRef);
            }
            if !pb_attrs.is_null() {
                CFRelease(pb_attrs as CFTypeRef);
            }
            if st == 0 && !new_dst.is_null() {
                (new_dst, true)
            } else {
                if !new_dst.is_null() {
                    CVPixelBufferRelease(new_dst);
                }
                (ptr::null_mut(), false)
            }
        } else {
            (ptr::null_mut(), false)
        };

        let copied = if !dst.is_null() && CVPixelBufferLockBaseAddress(dst, 0) == 0 {
            let mut ok = false;
            if planes >= 2 && CVPixelBufferGetPlaneCount(dst) >= 2 {
                let sy = CVPixelBufferGetBaseAddressOfPlane(src, 0) as *const u8;
                let suv = CVPixelBufferGetBaseAddressOfPlane(src, 1) as *const u8;
                let dy = CVPixelBufferGetBaseAddressOfPlane(dst, 0) as *mut u8;
                let duv = CVPixelBufferGetBaseAddressOfPlane(dst, 1) as *mut u8;
                let s_ystride = CVPixelBufferGetBytesPerRowOfPlane(src, 0);
                let s_uvstride = CVPixelBufferGetBytesPerRowOfPlane(src, 1);
                let d_ystride = CVPixelBufferGetBytesPerRowOfPlane(dst, 0);
                let d_uvstride = CVPixelBufferGetBytesPerRowOfPlane(dst, 1);
                if !sy.is_null()
                    && !suv.is_null()
                    && !dy.is_null()
                    && !duv.is_null()
                    && s_ystride >= w
                    && d_ystride >= w
                    && s_uvstride >= w
                    && d_uvstride >= w
                {
                    if s_ystride == d_ystride {
                        ptr::copy_nonoverlapping(sy, dy, s_ystride * h);
                    } else {
                        for row in 0..h {
                            ptr::copy_nonoverlapping(
                                sy.add(row * s_ystride),
                                dy.add(row * d_ystride),
                                w,
                            );
                        }
                    }
                    if s_uvstride == d_uvstride {
                        ptr::copy_nonoverlapping(suv, duv, s_uvstride * (h / 2));
                    } else {
                        for row in 0..(h / 2) {
                            ptr::copy_nonoverlapping(
                                suv.add(row * s_uvstride),
                                duv.add(row * d_uvstride),
                                w,
                            );
                        }
                    }
                    ok = true;
                }
            } else if planes == 0 {
                let sb = CVPixelBufferGetBaseAddress(src) as *const u8;
                let db = CVPixelBufferGetBaseAddress(dst) as *mut u8;
                let ss = CVPixelBufferGetBytesPerRow(src);
                let ds = CVPixelBufferGetBytesPerRow(dst);
                let row_bytes = w * 4;
                if !sb.is_null() && !db.is_null() && ss >= row_bytes && ds >= row_bytes {
                    if ss == ds {
                        ptr::copy_nonoverlapping(sb, db, ss * h);
                    } else {
                        for row in 0..h {
                            ptr::copy_nonoverlapping(
                                sb.add(row * ss),
                                db.add(row * ds),
                                row_bytes,
                            );
                        }
                    }
                    ok = true;
                }
            }
            let _ = CVPixelBufferUnlockBaseAddress(dst, 0);
            ok
        } else {
            false
        };
        let _ = CVPixelBufferUnlockBaseAddress(src, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);

        if copied {
            if allocated_new {
                *slot = Some(Self {
                    pb: dst,
                    width,
                    height,
                    src_w: w,
                    src_h: h,
                    fourcc,
                    bt709,
                });
            } else if let Some(cur) = slot.as_mut() {
                cur.width = width;
                cur.height = height;
                cur.bt709 = bt709;
            }
            true
        } else {
            if allocated_new && !dst.is_null() {
                CVPixelBufferRelease(dst);
            }
            false
        }
    }

    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.pb
    }

    pub(crate) fn dims(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub(crate) fn bt709(&self) -> bool {
        self.bt709
    }
}

impl Drop for RetainedCvPixelBuffer {
    fn drop(&mut self) {
        if !self.pb.is_null() {
            unsafe { CVPixelBufferRelease(self.pb) };
            self.pb = ptr::null_mut();
        }
    }
}

/// Splits an Annex-B bitstream (`00 00 01` or `00 00 00 01`) into raw NAL payloads (without start codes).
fn split_annexb_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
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
    let mut nals = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let payload_start = starts[idx].1;
        let payload_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            data.len()
        };
        if payload_end > payload_start {
            nals.push(&data[payload_start..payload_end]);
        }
    }
    nals
}

struct DecodeCallbackSlot {
    bt709: bool,
    recycle: Option<DecodedYuvPlanes>,
    output: Option<DecodedYuvPlanes>,
    last_status: OSStatus,
}

unsafe extern "C" fn vt_decode_output_cb(
    decompression_output_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    image_buffer: CVImageBufferRef,
    _pts: CMTime,
    _dur: CMTime,
) {
    if decompression_output_ref_con.is_null() {
        return;
    }
    let slot_lock = &*(decompression_output_ref_con as *const Mutex<DecodeCallbackSlot>);
    let Ok(mut slot) = slot_lock.lock() else {
        return;
    };
    slot.last_status = status;
    if status != 0 || image_buffer.is_null() {
        return;
    }
    let pb = image_buffer as CVPixelBufferRef;
    let w = CVPixelBufferGetWidth(pb);
    let h = CVPixelBufferGetHeight(pb);
    let planes = CVPixelBufferGetPlaneCount(pb);
    let even_w = w & !1;
    let even_h = h & !1;
    // Fast-path macOS Viewer GPU Zero-Copy: retain the VideoToolbox IOSurface-backed
    // `CVPixelBuffer` directly and pass it to `aether-render` with ZERO `Vec<u8>` CPU copy!
    if even_w >= 2 && even_h >= 2 && planes >= 2 && crate::gpu_surface::gpu_zero_copy_allowed() {
        if let Some(surf) = crate::gpu_surface::GpuDecodedSurface::from_mac_cv_pixel_buffer(
            pb,
            even_w as u32,
            even_h as u32,
        ) {
            let mut out = slot.recycle.take().unwrap_or_else(|| DecodedYuvPlanes {
                width: 0,
                height: 0,
                chroma: ChromaMode::Nv12,
                bt709: slot.bt709,
                chroma_siting: ChromaSiting::Unknown,
                y_plane: Vec::new(),
                u_plane: Vec::new(),
                v_plane: Vec::new(),
                gpu_surface: None,
            });
            out.width = even_w as u32;
            out.height = even_h as u32;
            out.chroma = ChromaMode::Nv12;
            out.bt709 = slot.bt709;
            out.y_plane.clear();
            out.u_plane.clear();
            out.v_plane.clear();
            out.gpu_surface = Some(surf);
            slot.output = Some(out);
            return;
        }
    }
    if CVPixelBufferLockBaseAddress(pb, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) != 0 {
        return;
    }
    if even_w >= 2 && even_h >= 2 && planes >= 2 {
        let y_ptr = CVPixelBufferGetBaseAddressOfPlane(pb, 0) as *const u8;
        let uv_ptr = CVPixelBufferGetBaseAddressOfPlane(pb, 1) as *const u8;
        let y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
        let uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
        let y_ph = CVPixelBufferGetHeightOfPlane(pb, 0);
        let uv_ph = CVPixelBufferGetHeightOfPlane(pb, 1);
        let ch = even_h / 2;
        if !y_ptr.is_null()
            && !uv_ptr.is_null()
            && y_stride >= even_w
            && uv_stride >= even_w
            && y_ph >= even_h
            && uv_ph >= ch
        {
            let mut out = slot.recycle.take().unwrap_or_else(|| DecodedYuvPlanes {
                width: 0,
                height: 0,
                chroma: ChromaMode::Nv12,
                bt709: slot.bt709,
                chroma_siting: ChromaSiting::Unknown,
                y_plane: Vec::new(),
                u_plane: Vec::new(),
                v_plane: Vec::new(),
                gpu_surface: None,
            });
            out.gpu_surface = None;
            // Emit native semi-planar NV12 directly (matching NVDEC/VPL/AMF/MF and `aether-render`'s
            // R8Unorm + Rg8Unorm GPU shader), eliminating per-frame scalar UV deinterleaving on Intel Macs.
            out.y_plane.resize(even_w * even_h, 0);
            out.u_plane.resize(even_w * ch, 0);
            out.v_plane.clear();
            if y_stride == even_w {
                ptr::copy_nonoverlapping(y_ptr, out.y_plane.as_mut_ptr(), even_w * even_h);
            } else {
                for row in 0..even_h {
                    ptr::copy_nonoverlapping(
                        y_ptr.add(row * y_stride),
                        out.y_plane.as_mut_ptr().add(row * even_w),
                        even_w,
                    );
                }
            }
            if uv_stride == even_w {
                ptr::copy_nonoverlapping(uv_ptr, out.u_plane.as_mut_ptr(), even_w * ch);
            } else {
                for row in 0..ch {
                    ptr::copy_nonoverlapping(
                        uv_ptr.add(row * uv_stride),
                        out.u_plane.as_mut_ptr().add(row * even_w),
                        even_w,
                    );
                }
            }
            out.width = even_w as u32;
            out.height = even_h as u32;
            out.chroma = ChromaMode::Nv12;
            out.bt709 = slot.bt709;
            slot.output = Some(out);
        }
    }
    let _ = CVPixelBufferUnlockBaseAddress(pb, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
}

pub struct VtDecoder {
    codec: VideoCodec,
    session: VTDecompressionSessionRef,
    fmt_desc: CMVideoFormatDescriptionRef,
    /// Heap-owned callback state outliving every `VTDecompressionSession` callback (freed in
    /// `Drop` strictly after `VTDecompressionSessionFinishDelayedFrames` + `Invalidate`).
    cb_slot: *mut Mutex<DecodeCallbackSlot>,
    using_hw: bool,
    vps: Vec<u8>,
    sps: Vec<u8>,
    pps: Vec<u8>,
    avcc_buf: Vec<u8>,
    frame_idx: i64,
}

unsafe impl Send for VtDecoder {}

impl VtDecoder {
    pub fn hevc_available() -> bool {
        unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_HEVC) != 0 }
    }

    pub fn av1_available() -> bool {
        unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_AV1) != 0 }
    }

    pub fn h264_available() -> bool {
        // VideoToolbox H.264 is always present on macOS 12.3+ (Intel QuickSync / AMD UVD /
        // Apple Media Engine) and handles High-Profile CABAC streams that OpenH264 cannot decode,
        // even on dual-GPU Intel Macs where `VTIsHardwareDecodeSupported` can transiently report 0.
        true
    }

    pub fn new(codec: VideoCodec) -> Result<Self, String> {
        if codec == VideoCodec::Av1 {
            return Err("macOS VideoToolbox AV1 decode requires av1C box framing; stepping down to HEVC".into());
        }
        let hw_reported = unsafe {
            VTIsHardwareDecodeSupported(match codec {
                VideoCodec::Av1 => K_CM_VIDEO_CODEC_TYPE_AV1,
                VideoCodec::Hevc => K_CM_VIDEO_CODEC_TYPE_HEVC,
                VideoCodec::H264 => K_CM_VIDEO_CODEC_TYPE_H264,
            }) != 0
        };
        // Do not reject HEVC early solely because `VTIsHardwareDecodeSupported` transiently
        // returns 0 during Intel dual-GPU switching; `rebuild_format_and_session` probes real HW
        // acceleration and updates `self.using_hw` from the live decompression session.
        let cb_slot = Box::into_raw(Box::new(Mutex::new(DecodeCallbackSlot {
            bt709: false,
            recycle: None,
            output: None,
            last_status: 0,
        })));
        Ok(Self {
            codec,
            session: ptr::null_mut(),
            fmt_desc: ptr::null(),
            cb_slot,
            using_hw: hw_reported,
            vps: Vec::new(),
            sps: Vec::new(),
            pps: Vec::new(),
            avcc_buf: Vec::with_capacity(256 * 1024),
            frame_idx: 0,
        })
    }

    pub fn name(&self) -> &'static str {
        match (self.codec, self.using_hw) {
            (VideoCodec::Av1, true) => "VideoToolbox HW (AV1)",
            (VideoCodec::Av1, false) => "VideoToolbox SW (AV1)",
            (VideoCodec::Hevc, true) => "VideoToolbox HW (HEVC)",
            (VideoCodec::Hevc, false) => "VideoToolbox SW (HEVC)",
            (VideoCodec::H264, true) => "VideoToolbox HW (H.264)",
            (VideoCodec::H264, false) => "VideoToolbox SW (H.264)",
        }
    }

    fn rebuild_format_and_session(&mut self) -> Result<(), String> {
        unsafe {
            let mut new_desc: CMVideoFormatDescriptionRef = ptr::null();
            let status = match self.codec {
                VideoCodec::H264 => {
                    if self.sps.is_empty() || self.pps.is_empty() {
                        return Err("missing H.264 SPS/PPS".into());
                    }
                    let ptrs = [self.sps.as_ptr(), self.pps.as_ptr()];
                    let sizes = [self.sps.len(), self.pps.len()];
                    CMVideoFormatDescriptionCreateFromH264ParameterSets(
                        kCFAllocatorDefault,
                        2,
                        ptrs.as_ptr(),
                        sizes.as_ptr(),
                        4,
                        &mut new_desc,
                    )
                }
                VideoCodec::Hevc => {
                    if self.vps.is_empty() || self.sps.is_empty() || self.pps.is_empty() {
                        return Err("missing HEVC VPS/SPS/PPS".into());
                    }
                    let ptrs = [self.vps.as_ptr(), self.sps.as_ptr(), self.pps.as_ptr()];
                    let sizes = [self.vps.len(), self.sps.len(), self.pps.len()];
                    CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        kCFAllocatorDefault,
                        3,
                        ptrs.as_ptr(),
                        sizes.as_ptr(),
                        4,
                        ptr::null(),
                        &mut new_desc,
                    )
                }
                VideoCodec::Av1 => {
                    return Err("VideoToolbox AV1 decode not enabled".into());
                }
            };
            if status != 0 || new_desc.is_null() {
                return Err(format!(
                    "CMVideoFormatDescriptionCreate failed (OSStatus={status})"
                ));
            }

            if !self.session.is_null()
                && VTDecompressionSessionCanAcceptFormatDescription(self.session, new_desc) != 0
            {
                if !self.fmt_desc.is_null() {
                    CFRelease(self.fmt_desc);
                }
                self.fmt_desc = new_desc;
                return Ok(());
            }

            if !self.session.is_null() {
                let _ = VTDecompressionSessionFinishDelayedFrames(self.session);
                VTDecompressionSessionInvalidate(self.session);
                CFRelease(self.session as CFTypeRef);
                self.session = ptr::null_mut();
            }
            if !self.fmt_desc.is_null() {
                CFRelease(self.fmt_desc);
                self.fmt_desc = ptr::null();
            }

            // Explicitly enable hardware-accelerated video decoding on Intel Macs (where passing
            // NULL `video_decoder_specification` defaults to CPU software decoding) and attach an
            // empty IOSurface dictionary so Intel QuickSync / AMD UVD binds HW NV12 surfaces.
            let dec_spec = make_cf_dict();
            if !dec_spec.is_null() {
                CFDictionarySetValue(
                    dec_spec,
                    kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder,
                    kCFBooleanTrue,
                );
            }
            let dst_attrs = make_cf_dict();
            let fmt_num = make_cf_i32(K_CV_PIXEL_FORMAT_420V as i32);
            let iosurf_dict = make_cf_dict();
            if !dst_attrs.is_null() {
                if !fmt_num.is_null() {
                    CFDictionarySetValue(dst_attrs, kCVPixelBufferPixelFormatTypeKey, fmt_num);
                }
                if !iosurf_dict.is_null() {
                    CFDictionarySetValue(
                        dst_attrs,
                        kCVPixelBufferIOSurfacePropertiesKey,
                        iosurf_dict as CFTypeRef,
                    );
                }
            }
            let cb_rec = VTDecompressionOutputCallbackRecord {
                callback: vt_decode_output_cb,
                refcon: self.cb_slot as *mut c_void,
            };
            let mut new_sess: VTDecompressionSessionRef = ptr::null_mut();
            let sess_st = VTDecompressionSessionCreate(
                kCFAllocatorDefault,
                new_desc,
                dec_spec as CFDictionaryRef,
                dst_attrs as CFDictionaryRef,
                &cb_rec,
                &mut new_sess,
            );
            if !iosurf_dict.is_null() {
                CFRelease(iosurf_dict as CFTypeRef);
            }
            if !fmt_num.is_null() {
                CFRelease(fmt_num);
            }
            if !dst_attrs.is_null() {
                CFRelease(dst_attrs as CFTypeRef);
            }
            if !dec_spec.is_null() {
                CFRelease(dec_spec as CFTypeRef);
            }
            if sess_st != 0 || new_sess.is_null() {
                CFRelease(new_desc);
                return Err(format!(
                    "VTDecompressionSessionCreate failed (OSStatus={sess_st})"
                ));
            }
            let _ = VTSessionSetProperty(
                new_sess as VTSessionRef,
                kVTDecompressionPropertyKey_RealTime,
                kCFBooleanTrue,
            );
            if let Some(hw) = vt_session_bool_property(
                new_sess as VTSessionRef,
                kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,
            ) {
                self.using_hw = hw;
            }
            tracing::info!(
                "macOS VideoToolbox {} decoder session active (using_hw={})",
                self.codec.label(),
                self.using_hw
            );
            self.fmt_desc = new_desc;
            self.session = new_sess;
            Ok(())
        }
    }

    pub fn decode_into(
        &mut self,
        annexb: &[u8],
        _width: u32,
        _height: u32,
        bt709: bool,
        recycle: Option<DecodedYuvPlanes>,
    ) -> Result<Option<DecodedYuvPlanes>, String> {
        let nals = split_annexb_nals(annexb);
        if nals.is_empty() {
            return Ok(None);
        }

        let mut params_changed = false;
        self.avcc_buf.clear();
        for nal in nals {
            if nal.is_empty() {
                continue;
            }
            match self.codec {
                VideoCodec::H264 => {
                    let nal_type = nal[0] & 0x1F;
                    if nal_type == 7 {
                        if self.sps.as_slice() != nal {
                            self.sps.clear();
                            self.sps.extend_from_slice(nal);
                            params_changed = true;
                        }
                        continue;
                    } else if nal_type == 8 {
                        if self.pps.as_slice() != nal {
                            self.pps.clear();
                            self.pps.extend_from_slice(nal);
                            params_changed = true;
                        }
                        continue;
                    } else if nal_type == 9 {
                        continue; // AUD
                    }
                }
                VideoCodec::Hevc => {
                    let nal_type = (nal[0] >> 1) & 0x3F;
                    if nal_type == 32 {
                        if self.vps.as_slice() != nal {
                            self.vps.clear();
                            self.vps.extend_from_slice(nal);
                            params_changed = true;
                        }
                        continue;
                    } else if nal_type == 33 {
                        if self.sps.as_slice() != nal {
                            self.sps.clear();
                            self.sps.extend_from_slice(nal);
                            params_changed = true;
                        }
                        continue;
                    } else if nal_type == 34 {
                        if self.pps.as_slice() != nal {
                            self.pps.clear();
                            self.pps.extend_from_slice(nal);
                            params_changed = true;
                        }
                        continue;
                    } else if nal_type == 35 {
                        continue; // AUD
                    }
                }
                VideoCodec::Av1 => {}
            }
            self.avcc_buf
                .extend_from_slice(&(nal.len() as u32).to_be_bytes());
            self.avcc_buf.extend_from_slice(nal);
        }

        if params_changed || self.session.is_null() {
            self.rebuild_format_and_session()?;
        }
        if self.avcc_buf.is_empty() {
            return Ok(None);
        }

        unsafe {
            if let Ok(mut slot) = (*self.cb_slot).lock() {
                slot.bt709 = bt709;
                slot.recycle = recycle;
                slot.output = None;
                slot.last_status = 0;
            }

            // Allocate a CoreMedia-owned CMBlockBuffer and copy `self.avcc_buf` into it so
            // delayed VideoToolbox frames can never read dangling `Vec<u8>` memory after return.
            const K_CM_BLOCK_BUFFER_ASSURE_MEMORY_NOW_FLAG: u32 = 1 << 0;
            let mut block_buf: CMBlockBufferRef = ptr::null_mut();
            let bb_st = CMBlockBufferCreateWithMemoryBlock(
                kCFAllocatorDefault,
                ptr::null_mut(),
                self.avcc_buf.len(),
                kCFAllocatorDefault,
                ptr::null(),
                0,
                self.avcc_buf.len(),
                K_CM_BLOCK_BUFFER_ASSURE_MEMORY_NOW_FLAG,
                &mut block_buf,
            );
            if bb_st != 0 || block_buf.is_null() {
                return Err(format!("CMBlockBufferCreate failed (OSStatus={bb_st})"));
            }
            let cp_st = CMBlockBufferReplaceDataBytes(
                self.avcc_buf.as_ptr() as *const c_void,
                block_buf,
                0,
                self.avcc_buf.len(),
            );
            if cp_st != 0 {
                CFRelease(block_buf as CFTypeRef);
                return Err(format!(
                    "CMBlockBufferReplaceDataBytes failed (OSStatus={cp_st})"
                ));
            }

            self.frame_idx += 1;
            let timing = CMSampleTimingInfo {
                duration: K_CM_TIME_INVALID,
                presentation_time_stamp: CMTime {
                    value: self.frame_idx,
                    timescale: 60,
                    flags: 1,
                    epoch: 0,
                },
                decode_time_stamp: K_CM_TIME_INVALID,
            };
            let sample_size = self.avcc_buf.len();
            let mut sbuf: CMSampleBufferRef = ptr::null_mut();
            let sb_st = CMSampleBufferCreateReady(
                kCFAllocatorDefault,
                block_buf,
                self.fmt_desc,
                1,
                1,
                &timing,
                1,
                &sample_size,
                &mut sbuf,
            );
            CFRelease(block_buf as CFTypeRef);
            if sb_st != 0 || sbuf.is_null() {
                return Err(format!("CMSampleBufferCreateReady failed (OSStatus={sb_st})"));
            }

            let mut info_flags = 0u32;
            let dec_st = VTDecompressionSessionDecodeFrame(
                self.session,
                sbuf,
                0, // synchronous decode
                ptr::null_mut(),
                &mut info_flags,
            );
            let has_output = (*self.cb_slot)
                .lock()
                .map(|g| g.output.is_some())
                .unwrap_or(false);
            if !has_output {
                let _ = VTDecompressionSessionWaitForAsynchronousFrames(self.session);
            }
            CFRelease(sbuf as CFTypeRef);

            if dec_st != 0 {
                return Err(format!(
                    "VTDecompressionSessionDecodeFrame failed (OSStatus={dec_st})"
                ));
            }
            let (out, last_status) = match (*self.cb_slot).lock() {
                Ok(mut slot) => {
                    slot.recycle = None;
                    (slot.output.take(), slot.last_status)
                }
                Err(_) => (None, 0),
            };
            if last_status != 0 {
                return Err(format!(
                    "VideoToolbox decode callback error (OSStatus={last_status})"
                ));
            }
            Ok(out)
        }
    }
}

impl Drop for VtDecoder {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                let _ = VTDecompressionSessionFinishDelayedFrames(self.session);
                VTDecompressionSessionInvalidate(self.session);
                CFRelease(self.session as CFTypeRef);
                self.session = ptr::null_mut();
            }
            if !self.fmt_desc.is_null() {
                CFRelease(self.fmt_desc);
                self.fmt_desc = ptr::null();
            }
            if !self.cb_slot.is_null() {
                let _ = Box::from_raw(self.cb_slot);
                self.cb_slot = ptr::null_mut();
            }
        }
    }
}

struct VtEncodedPacket {
    data: Vec<u8>,
    is_keyframe: bool,
    gpu_encode_us: u32,
}

struct EncodeQueueState {
    packets: VecDeque<VtEncodedPacket>,
    pending_submits: VecDeque<(usize, Instant)>,
    in_flight: usize,
    last_status: OSStatus,
    last_gpu_encode_us: u32,
}

struct EncodeCallbackContext {
    codec: VideoCodec,
    state: Mutex<EncodeQueueState>,
    cv: Condvar,
}

unsafe fn extract_annexb_packet(
    codec: VideoCodec,
    sample_buffer: CMSampleBufferRef,
) -> Option<(Vec<u8>, bool)> {
    let mut is_keyframe = true;
    let attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buffer, 0);
    if !attachments.is_null() && CFArrayGetCount(attachments) > 0 {
        let dict = CFArrayGetValueAtIndex(attachments, 0) as CFDictionaryRef;
        if !dict.is_null() {
            let not_sync = CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
            if !not_sync.is_null() && not_sync == kCFBooleanTrue {
                is_keyframe = false;
            }
        }
    }

    let data_buf = CMSampleBufferGetDataBuffer(sample_buffer);
    if data_buf.is_null() {
        return None;
    }
    let total_len = CMBlockBufferGetDataLength(data_buf);
    if total_len == 0 {
        return None;
    }
    // Allocate ONE output buffer pre-headed with `CODEC_HEADER_LEN` bytes, copy `CMBlockBuffer`
    // bytes once directly into it, and patch 4-byte AVCC/HVCC length prefixes in-place into
    // Annex-B `[0, 0, 0, 1]` start codes (cutting VideoToolbox encode bitstream copies 3x -> 1x).
    let mut annexb = Vec::with_capacity(crate::CODEC_HEADER_LEN + total_len + 256);
    annexb.resize(crate::CODEC_HEADER_LEN, 0);
    let mut nal_hdr_len: i32 = 4;
    if is_keyframe {
        let fdesc = CMSampleBufferGetFormatDescription(sample_buffer);
        if !fdesc.is_null() {
            let mut count: usize = 0;
            match codec {
                VideoCodec::H264 => {
                    let _ = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                        fdesc,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut count,
                        &mut nal_hdr_len,
                    );
                    for i in 0..count {
                        let mut p: *const u8 = ptr::null();
                        let mut sz: usize = 0;
                        if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                            fdesc,
                            i,
                            &mut p,
                            &mut sz,
                            ptr::null_mut(),
                            ptr::null_mut(),
                        ) == 0
                            && !p.is_null()
                            && sz > 0
                        {
                            annexb.extend_from_slice(&[0, 0, 0, 1]);
                            annexb.extend_from_slice(std::slice::from_raw_parts(p, sz));
                        }
                    }
                }
                VideoCodec::Hevc => {
                    let _ = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                        fdesc,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut count,
                        &mut nal_hdr_len,
                    );
                    for i in 0..count {
                        let mut p: *const u8 = ptr::null();
                        let mut sz: usize = 0;
                        if CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                            fdesc,
                            i,
                            &mut p,
                            &mut sz,
                            ptr::null_mut(),
                            ptr::null_mut(),
                        ) == 0
                            && !p.is_null()
                            && sz > 0
                        {
                            annexb.extend_from_slice(&[0, 0, 0, 1]);
                            annexb.extend_from_slice(std::slice::from_raw_parts(p, sz));
                        }
                    }
                }
                VideoCodec::Av1 => {}
            }
        }
    }

    if nal_hdr_len == 4 {
        let body_start = annexb.len();
        annexb.resize(body_start + total_len, 0);
        if CMBlockBufferCopyDataBytes(
            data_buf,
            0,
            total_len,
            annexb.as_mut_ptr().add(body_start) as *mut c_void,
        ) != 0
        {
            return None;
        }
        let mut pos = body_start;
        let end = body_start + total_len;
        let mut valid_end = body_start;
        while pos + 4 <= end {
            let nal_len = u32::from_be_bytes([
                annexb[pos],
                annexb[pos + 1],
                annexb[pos + 2],
                annexb[pos + 3],
            ]) as usize;
            if nal_len == 0 || pos + 4 + nal_len > end {
                break;
            }
            annexb[pos] = 0;
            annexb[pos + 1] = 0;
            annexb[pos + 2] = 0;
            annexb[pos + 3] = 1;
            pos += 4 + nal_len;
            valid_end = pos;
        }
        annexb.truncate(valid_end);
    } else {
        let mut raw = vec![0u8; total_len];
        if CMBlockBufferCopyDataBytes(data_buf, 0, total_len, raw.as_mut_ptr() as *mut c_void) != 0 {
            return None;
        }
        let mut pos = 0usize;
        while pos + 4 <= raw.len() {
            let nal_len =
                u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            pos += 4;
            if nal_len == 0 || pos + nal_len > raw.len() {
                break;
            }
            annexb.extend_from_slice(&[0, 0, 0, 1]);
            annexb.extend_from_slice(&raw[pos..pos + nal_len]);
            pos += nal_len;
        }
    }

    if annexb.len() <= crate::CODEC_HEADER_LEN {
        None
    } else {
        Some((annexb, is_keyframe))
    }
}

unsafe extern "C" fn vt_encode_output_cb(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    sample_buffer: CMSampleBufferRef,
) {
    if output_callback_ref_con.is_null() {
        return;
    }
    let ctx = &*(output_callback_ref_con as *const Arc<EncodeCallbackContext>);
    // Extract bitstream outside the queue lock so the submit thread never blocks on memcpy.
    let extracted = if status == 0 && !sample_buffer.is_null() {
        extract_annexb_packet(ctx.codec, sample_buffer)
    } else {
        None
    };

    let submit_id = source_frame_ref_con as usize;
    let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
    // Match exact `submit_id` so dropped frames never desynchronize latency measurements.
    let mut matched_at = None;
    if submit_id != 0 {
        while let Some((id, ts)) = st.pending_submits.pop_front() {
            if id == submit_id {
                matched_at = Some(ts);
                break;
            }
            if id > submit_id {
                st.pending_submits.push_front((id, ts));
                break;
            }
        }
    } else {
        matched_at = st.pending_submits.pop_front().map(|(_, ts)| ts);
    }
    let gpu_encode_us = matched_at
        .map(|t| t.elapsed().as_micros().min(u32::MAX as u128) as u32)
        .unwrap_or(0);
    st.in_flight = st.in_flight.saturating_sub(1);

    if status != 0 {
        st.last_status = status;
    } else if let Some((data, is_keyframe)) = extracted {
        if gpu_encode_us > 0 {
            st.last_gpu_encode_us = gpu_encode_us;
        }
        if st.packets.len() >= 4 {
            if let Some(pos) = st.packets.iter().position(|p| !p.is_keyframe) {
                st.packets.remove(pos);
            } else {
                st.packets.pop_front();
            }
        }
        st.packets.push_back(VtEncodedPacket {
            data,
            is_keyframe,
            gpu_encode_us,
        });
    }
    ctx.cv.notify_all();
}

pub struct VtEncoder {
    codec: VideoCodec,
    width: u32,
    height: u32,
    fps: u32,
    using_hw: bool,
    low_latency_rc: bool,
    bt709: bool,
    session: VTCompressionSessionRef,
    ctx: Arc<EncodeCallbackContext>,
    cb_refcon: *mut c_void,
    frame_idx: i64,
    next_submit_id: usize,
    last_submitted_id: usize,
    last_flushed_submit_id: usize,
    epoch: Instant,
    last_pts_us: i64,
    last_pts: CMTime,
    last_submit_at: Option<Instant>,
    /// Reusable IOSurface-backed NV12 pixel buffers for the CPU `encode_nv12` fallback when
    /// `VTCompressionSessionGetPixelBufferPool` is NULL (avoids per-frame `CVPixelBufferCreate`).
    nv12_pb_ring: [CVPixelBufferRef; 3],
}

unsafe impl Send for VtEncoder {}

impl VtEncoder {
    unsafe fn apply_rate_properties(
        session: VTCompressionSessionRef,
        bitrate_kbps: u32,
        fps: u32,
    ) {
        // Use clean `AverageBitRate` + `ExpectedFrameRate` without tight `DataRateLimits`:
        // on Intel Macs (QuickSync / Apple T2), strict 1.5x `DataRateLimits` triggers
        // `kVTEncodeInfo_FrameDropped` and collapses stream bitrate to ~300 kbps on bursty scenes.
        // Clamp to 150 Mbps so extreme LAN ABR ceilings (e.g. 1000 Mbps) never overflow
        // VideoToolbox's internal 32-bit VBV rate-control arithmetic.
        let bps = i64::from(bitrate_kbps.clamp(500, 150_000)) * 1000;
        let br_cf = make_cf_i64(bps);
        if !br_cf.is_null() {
            let _ = VTSessionSetProperty(
                session as VTSessionRef,
                kVTCompressionPropertyKey_AverageBitRate,
                br_cf,
            );
            CFRelease(br_cf);
        }
        let fps_cf = make_cf_i32(fps.clamp(15, 120) as i32);
        if !fps_cf.is_null() {
            let _ = VTSessionSetProperty(
                session as VTSessionRef,
                kVTCompressionPropertyKey_ExpectedFrameRate,
                fps_cf,
            );
            CFRelease(fps_cf);
        }
    }

    unsafe fn try_create_session(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
        codec_type: u32,
        cb_refcon: *mut c_void,
        require_hw: bool,
        enable_low_latency_rc: bool,
        bt709: bool,
        p3_primaries: bool,
    ) -> Result<(VTCompressionSessionRef, bool), OSStatus> {
        let spec = make_cf_dict();
        if !spec.is_null() {
            CFDictionarySetValue(
                spec,
                kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder,
                kCFBooleanTrue,
            );
            if require_hw {
                CFDictionarySetValue(
                    spec,
                    kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder,
                    kCFBooleanTrue,
                );
            }
            if enable_low_latency_rc {
                CFDictionarySetValue(
                    spec,
                    kVTVideoEncoderSpecification_EnableLowLatencyRateControl,
                    kCFBooleanTrue,
                );
            }
        }

        // Pass NULL for `sourceImageBufferAttributes` (matching Chromium / WebRTC / OBS) so
        // VideoToolbox directly ingests ScreenCaptureKit's native IOSurface CVPixelBuffers with
        // ZERO implicit `VTPixelTransferSession` copy/reformat!
        let mut session: VTCompressionSessionRef = ptr::null_mut();
        let st = VTCompressionSessionCreate(
            kCFAllocatorDefault,
            width as i32,
            height as i32,
            codec_type,
            spec as CFDictionaryRef,
            ptr::null(),
            kCFAllocatorDefault,
            vt_encode_output_cb,
            cb_refcon,
            &mut session,
        );
        if !spec.is_null() {
            CFRelease(spec as CFTypeRef);
        }
        if st != 0 || session.is_null() {
            return Err(st);
        }

        let _ = VTSessionSetProperty(
            session as VTSessionRef,
            kVTCompressionPropertyKey_RealTime,
            kCFBooleanTrue,
        );
        // Select the fastest real-time hardware preset on Intel QuickSync / Apple T2 / Apple Silicon.
        let _ = VTSessionSetProperty(
            session as VTSessionRef,
            kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
            kCFBooleanTrue,
        );
        let _ = VTSessionSetProperty(
            session as VTSessionRef,
            kVTCompressionPropertyKey_AllowFrameReordering,
            kCFBooleanFalse,
        );
        let profile = match codec {
            VideoCodec::Hevc => kVTProfileLevel_HEVC_Main_AutoLevel,
            VideoCodec::H264 => kVTProfileLevel_H264_High_AutoLevel,
            VideoCodec::Av1 => kVTProfileLevel_HEVC_Main_AutoLevel,
        };
        let _ = VTSessionSetProperty(
            session as VTSessionRef,
            kVTCompressionPropertyKey_ProfileLevel,
            profile,
        );
        // On Apple Silicon, `MaxFrameDelayCount = 0` enforces zero-frame lookahead.
        // On Intel Macs (`x86_64` QuickSync / AppleGVA / T2), `0` is frequently rejected or
        // causes HEVC driver stalls; use `1` on Intel (and fall back to `1` if `0` fails).
        let delay_val = if cfg!(target_arch = "aarch64") { 0 } else { 1 };
        let max_delay = make_cf_i32(delay_val);
        if !max_delay.is_null() {
            let md_st = VTSessionSetProperty(
                session as VTSessionRef,
                kVTCompressionPropertyKey_MaxFrameDelayCount,
                max_delay,
            );
            CFRelease(max_delay);
            if md_st != 0 && delay_val == 0 {
                let fallback_delay = make_cf_i32(1);
                if !fallback_delay.is_null() {
                    let _ = VTSessionSetProperty(
                        session as VTSessionRef,
                        kVTCompressionPropertyKey_MaxFrameDelayCount,
                        fallback_delay,
                    );
                    CFRelease(fallback_delay);
                }
            }
        }
        let max_gop = make_cf_i32(7200);
        if !max_gop.is_null() {
            let _ = VTSessionSetProperty(
                session as VTSessionRef,
                kVTCompressionPropertyKey_MaxKeyFrameInterval,
                max_gop,
            );
            CFRelease(max_gop);
        }
        let max_gop_dur = make_cf_f64(120.0);
        if !max_gop_dur.is_null() {
            let _ = VTSessionSetProperty(
                session as VTSessionRef,
                kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
                max_gop_dur,
            );
            CFRelease(max_gop_dur);
        }
        // Always stamp ITU-T H.273 / CICP VUI colorimetry so decoders & color-managed displays
        // render Display P3 (primaries=12) and BT.709/sRGB (primaries=1) accurately.
        let primaries = if p3_primaries {
            kCVImageBufferColorPrimaries_P3_D65
        } else {
            kCVImageBufferColorPrimaries_ITU_R_709_2
        };
        let _ = VTSessionSetProperty(
            session as VTSessionRef,
            kVTCompressionPropertyKey_ColorPrimaries,
            primaries,
        );
        let _ = VTSessionSetProperty(
            session as VTSessionRef,
            kVTCompressionPropertyKey_TransferFunction,
            kCVImageBufferTransferFunction_ITU_R_709_2,
        );
        if bt709 || p3_primaries {
            let _ = VTSessionSetProperty(
                session as VTSessionRef,
                kVTCompressionPropertyKey_YCbCrMatrix,
                kCVImageBufferYCbCrMatrix_ITU_R_709_2,
            );
        }
        Self::apply_rate_properties(session, bitrate_kbps, fps);

        let prep = VTCompressionSessionPrepareToEncodeFrames(session);
        if prep != 0 {
            VTCompressionSessionInvalidate(session);
            CFRelease(session as CFTypeRef);
            return Err(prep);
        }
        let using_hw = vt_session_bool_property(
            session as VTSessionRef,
            kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
        )
        .unwrap_or(require_hw);
        Ok((session, using_hw))
    }

    pub fn new(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
    ) -> Result<Self, String> {
        Self::new_with_colorspace(width, height, bitrate_kbps, fps, codec, false, false)
    }

    pub fn new_with_colorspace(
        width: u32,
        height: u32,
        bitrate_kbps: u32,
        fps: u32,
        codec: VideoCodec,
        bt709: bool,
        p3_primaries: bool,
    ) -> Result<Self, String> {
        let codec_type = match codec {
            VideoCodec::Av1 => return Err("macOS VideoToolbox does not support hardware AV1 encoding".into()),
            VideoCodec::Hevc => K_CM_VIDEO_CODEC_TYPE_HEVC,
            VideoCodec::H264 => K_CM_VIDEO_CODEC_TYPE_H264,
        };
        let ctx = Arc::new(EncodeCallbackContext {
            codec,
            state: Mutex::new(EncodeQueueState {
                packets: VecDeque::with_capacity(4),
                pending_submits: VecDeque::with_capacity(4),
                in_flight: 0,
                last_status: 0,
                last_gpu_encode_us: 0,
            }),
            cv: Condvar::new(),
        });
        let cb_refcon = Box::into_raw(Box::new(Arc::clone(&ctx))) as *mut c_void;

        unsafe {
            // Try strict `RequireHardwareAcceleratedVideoEncoder` + `EnableLowLatencyRateControl`
            // first across both Intel (macOS 11.3+) and Apple Silicon; if unsupported by an older
            // GPU driver, cleanly relax `ll_rc` and then `require_hw`.
            let attempts: &[(bool, bool)] =
                &[(true, true), (true, false), (false, true), (false, false)];
            let mut open_session: Result<(VTCompressionSessionRef, bool, bool), String> =
                Err(format!("VTCompressionSessionCreate({}) failed", codec.label()));
            for &(req_hw, ll_rc) in attempts {
                match Self::try_create_session(
                    width,
                    height,
                    bitrate_kbps,
                    fps,
                    codec,
                    codec_type,
                    cb_refcon,
                    req_hw,
                    ll_rc,
                    bt709,
                    p3_primaries,
                ) {
                    Ok((sess, hw)) => {
                        open_session = Ok((sess, hw, ll_rc));
                        break;
                    }
                    Err(st) => {
                        open_session = Err(format!(
                            "VTCompressionSessionCreate({}) failed (req_hw={req_hw}, ll_rc={ll_rc}, OSStatus={st})",
                            codec.label()
                        ));
                    }
                }
            }

            let (session, using_hw, low_latency_rc) = match open_session {
                Ok(v) => v,
                Err(err) => {
                    let _ = Box::from_raw(cb_refcon as *mut Arc<EncodeCallbackContext>);
                    return Err(err);
                }
            };

            tracing::info!(
                "macOS VideoToolbox {} encoder ready ({}x{} @ {}fps, using_hw={}, ll_rc={}, bt709={}, p3={})",
                codec.label(),
                width,
                height,
                fps.max(15),
                using_hw,
                low_latency_rc,
                bt709,
                p3_primaries
            );

            Ok(Self {
                codec,
                width,
                height,
                fps: fps.max(15),
                using_hw,
                low_latency_rc,
                bt709,
                session,
                ctx,
                cb_refcon,
                frame_idx: 0,
                next_submit_id: 1,
                last_submitted_id: 0,
                last_flushed_submit_id: 0,
                epoch: Instant::now(),
                last_pts_us: 0,
                last_pts: K_CM_TIME_INVALID,
                last_submit_at: None,
                nv12_pb_ring: [ptr::null_mut(); 3],
            })
        }
    }

    pub fn is_hardware_accelerated(&self) -> bool {
        self.using_hw
    }

    pub fn bt709(&self) -> bool {
        self.bt709
    }

    pub fn name(&self) -> &'static str {
        match (self.codec, self.using_hw, self.low_latency_rc) {
            (VideoCodec::Av1, _, _) => "VideoToolbox (AV1)",
            (VideoCodec::Hevc, true, true) => "VideoToolbox HW (HEVC Low-Latency)",
            (VideoCodec::Hevc, true, false) => "VideoToolbox HW (HEVC)",
            (VideoCodec::Hevc, false, _) => "VideoToolbox SW (HEVC)",
            (VideoCodec::H264, true, true) => "VideoToolbox HW (H.264 Low-Latency)",
            (VideoCodec::H264, true, false) => "VideoToolbox HW (H.264)",
            (VideoCodec::H264, false, _) => "VideoToolbox SW (H.264)",
        }
    }

    pub fn set_rate(&mut self, bitrate_kbps: u32, fps: u32) {
        self.fps = fps.max(15);
        unsafe {
            Self::apply_rate_properties(self.session, bitrate_kbps, self.fps);
        }
    }

    /// Temporarily prioritizes quality over speed and lifts the bitrate budget for a one-shot
    /// post-scroll static text refinement frame, then restores low-latency speed mode immediately.
    pub fn set_sharpness_boost(&mut self, active: bool, base_bitrate_kbps: u32) {
        unsafe {
            let speed_flag = if active {
                kCFBooleanFalse
            } else {
                kCFBooleanTrue
            };
            let _ = VTSessionSetProperty(
                self.session as VTSessionRef,
                kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                speed_flag,
            );
            let target = if active {
                base_bitrate_kbps.saturating_mul(3) / 2
            } else {
                base_bitrate_kbps
            };
            Self::apply_rate_properties(self.session, target, self.fps);
        }
    }

    pub fn has_pending_output(&self) -> bool {
        let st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight > 0 || !st.packets.is_empty()
    }

    pub fn last_gpu_encode_us(&self) -> u32 {
        let st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        st.last_gpu_encode_us
    }

    pub fn poll_pending(&mut self) -> Result<Option<(Vec<u8>, bool)>, String> {
        let needs_idle_flush = {
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.last_status != 0 {
                let err = st.last_status;
                st.last_status = 0;
                return Err(format!(
                    "VideoToolbox encode callback failed (OSStatus={err})"
                ));
            }
            if let Some(pkt) = st.packets.pop_front() {
                return Ok(Some((pkt.data, pkt.is_keyframe)));
            }
            // Hard stall guard: if a submitted frame stays in-flight for >=600 ms with zero
            // encoded output, declare the VideoToolbox session stalled so ScreenEncoder resets
            // or steps down to H.264 HW instead of wedging at 0 FPS / 700ms+.
            if st.in_flight > 0
                && st
                    .pending_submits
                    .front()
                    .is_some_and(|(_, ts)| ts.elapsed() >= Duration::from_millis(600))
            {
                return Err(
                    "VideoToolbox hardware encoder stalled (>600ms without output)".into(),
                );
            }
            // One-shot low-latency idle flush: during active 20-60 FPS motion frames arrive every
            // 16-50 ms so we never call `CompleteFrames` mid-stream (avoiding Intel QuickSync/T2
            // pipeline stalls and forced IDRs); if the desktop goes quiet for >=50 ms while a
            // final frame is still held in lookahead, flush strictly once per submit_id.
            st.in_flight > 0
                && self.last_pts.flags != 0
                && self.last_submitted_id != 0
                && self.last_flushed_submit_id != self.last_submitted_id
                && self
                    .last_submit_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(50))
        };

        if needs_idle_flush {
            self.last_flushed_submit_id = self.last_submitted_id;
            let flush_st =
                unsafe { complete_frames(self.session, self.last_pts, "idle flush") };
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.last_status != 0 {
                let err = st.last_status;
                st.last_status = 0;
                return Err(format!(
                    "VideoToolbox encode callback failed (OSStatus={err})"
                ));
            }
            if flush_st != 0 {
                return Err(format!(
                    "VTCompressionSessionCompleteFrames failed (OSStatus={flush_st})"
                ));
            }
            return Ok(st.packets.pop_front().map(|p| (p.data, p.is_keyframe)));
        }
        Ok(None)
    }

    unsafe fn submit_pixel_buffer_inner(
        &mut self,
        pb: CVPixelBufferRef,
        force_keyframe: bool,
        release_pb_after_submit: bool,
        wait_timeout: Duration,
        flush_on_timeout: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        if pb.is_null() {
            return Err("null CVPixelBuffer passed to VideoToolbox encoder".into());
        }

        let submit_id = self.next_submit_id;
        self.next_submit_id = self.next_submit_id.wrapping_add(1).max(1);

        // STRICT hard backpressure cap (`in_flight <= 2`): NEVER enqueue a 3rd+ frame into
        // VideoToolbox while 2 frames are still in flight! Unbounded submits pin all 6-8
        // ScreenCaptureKit IOSurfaces inside VideoToolbox on Intel Macs, causing 700ms queue
        // lag AND starving SCStream's IOSurface pool straight down to 0 FPS.
        {
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.last_status != 0 {
                let err = st.last_status;
                st.last_status = 0;
                if release_pb_after_submit {
                    CVPixelBufferRelease(pb);
                }
                return Err(format!(
                    "VideoToolbox encode callback failed (OSStatus={err})"
                ));
            }
            if st.in_flight >= 2 && st.packets.is_empty() {
                let deadline = Instant::now() + Duration::from_millis(16);
                while st.in_flight >= 2 && st.packets.is_empty() && st.last_status == 0 {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, timeout_res) = self
                        .ctx
                        .cv
                        .wait_timeout(st, deadline.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner());
                    st = guard;
                    if timeout_res.timed_out() {
                        break;
                    }
                }
                if st.last_status != 0 {
                    let err = st.last_status;
                    st.last_status = 0;
                    if release_pb_after_submit {
                        CVPixelBufferRelease(pb);
                    }
                    return Err(format!(
                        "VideoToolbox encode callback failed (OSStatus={err})"
                    ));
                }
                if st.in_flight >= 2 {
                    if let Some(pkt) = st.packets.pop_front() {
                        if release_pb_after_submit {
                            CVPixelBufferRelease(pb);
                        }
                        return Ok(Some((pkt.data, pkt.is_keyframe)));
                    }
                    let stalled = st
                        .pending_submits
                        .front()
                        .is_some_and(|(_, ts)| ts.elapsed() >= Duration::from_millis(600));
                    if release_pb_after_submit {
                        CVPixelBufferRelease(pb);
                    }
                    if stalled {
                        return Err(
                            "VideoToolbox encoder queue stalled (>600ms with 2+ frames in-flight)"
                                .into(),
                        );
                    }
                    // Drop this incoming frame cleanly without submitting so SCStream's IOSurface
                    // returns immediately and encoder lag stays strictly <= 2 frames.
                    return Ok(None);
                }
            }
            st.pending_submits.push_back((submit_id, Instant::now()));
            st.in_flight = st.in_flight.saturating_add(1);
        }

        let frame_props = if force_keyframe {
            let d = make_cf_dict();
            if !d.is_null() {
                CFDictionarySetValue(d, kVTEncodeFrameOptionKey_ForceKeyFrame, kCFBooleanTrue);
            }
            d
        } else {
            ptr::null_mut()
        };

        self.frame_idx += 1;
        let raw_us = self.epoch.elapsed().as_micros() as i64;
        let pts_us = raw_us.max(self.last_pts_us.saturating_add(1));
        self.last_pts_us = pts_us;
        let pts = CMTime {
            value: pts_us,
            timescale: 1_000_000,
            flags: 1,
            epoch: 0,
        };
        let dur = CMTime {
            value: (1_000_000 / i64::from(self.fps.max(15))).max(1),
            timescale: 1_000_000,
            flags: 1,
            epoch: 0,
        };
        self.last_pts = pts;
        self.last_submitted_id = submit_id;
        self.last_submit_at = Some(Instant::now());

        let mut info_flags = 0u32;
        let enc_st = VTCompressionSessionEncodeFrame(
            self.session,
            pb as CVImageBufferRef,
            pts,
            dur,
            frame_props as CFDictionaryRef,
            submit_id as *mut c_void,
            &mut info_flags,
        );
        if !frame_props.is_null() {
            CFRelease(frame_props as CFTypeRef);
        }
        if release_pb_after_submit {
            CVPixelBufferRelease(pb);
        }

        if enc_st != 0 {
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = st.pending_submits.iter().rposition(|(id, _)| *id == submit_id) {
                st.pending_submits.remove(pos);
            }
            st.in_flight = st.in_flight.saturating_sub(1);
            return Err(format!(
                "VTCompressionSessionEncodeFrame failed (OSStatus={enc_st})"
            ));
        }

        let mut timed_out_in_flight = false;
        {
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.last_status != 0 {
                let err = st.last_status;
                st.last_status = 0;
                return Err(format!(
                    "VideoToolbox encode callback failed (OSStatus={err})"
                ));
            }
            if let Some(pkt) = st.packets.pop_front() {
                return Ok(Some((pkt.data, pkt.is_keyframe)));
            }
            if !wait_timeout.is_zero() && st.in_flight > 0 {
                let deadline = Instant::now() + wait_timeout;
                while st.packets.is_empty() && st.last_status == 0 && st.in_flight > 0 {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, timeout_res) = self
                        .ctx
                        .cv
                        .wait_timeout(st, deadline.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner());
                    st = guard;
                    if timeout_res.timed_out() {
                        break;
                    }
                }
                if st.last_status != 0 {
                    let err = st.last_status;
                    st.last_status = 0;
                    return Err(format!(
                        "VideoToolbox encode callback failed (OSStatus={err})"
                    ));
                }
                if let Some(pkt) = st.packets.pop_front() {
                    return Ok(Some((pkt.data, pkt.is_keyframe)));
                }
                timed_out_in_flight = st.in_flight > 0;
            }
        }

        if flush_on_timeout && timed_out_in_flight {
            let _ = complete_frames(self.session, K_CM_TIME_INVALID, "submit flush");
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.last_status != 0 {
                let err = st.last_status;
                st.last_status = 0;
                return Err(format!(
                    "VideoToolbox encode callback failed (OSStatus={err})"
                ));
            }
            if let Some(pkt) = st.packets.pop_front() {
                return Ok(Some((pkt.data, pkt.is_keyframe)));
            }
        }
        Ok(None)
    }

    /// Zero-copy async submit of a GPU-resident `CVPixelBufferRef` directly from ScreenCaptureKit.
    /// Waits up to 16 ms so fast Intel/Apple HW emits on the same call with 0 extra latency, while
    /// heavier frames pipeline cleanly and are drained/idle-flushed via `poll_pending()`.
    pub unsafe fn encode_cv_pixel_buffer_async(
        &mut self,
        pb: *mut c_void,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        self.submit_pixel_buffer_inner(
            pb as CVPixelBufferRef,
            force_keyframe,
            false,
            Duration::from_millis(16),
            false,
        )
    }

    /// CPU NV12 fallback path (CoreGraphics capture / unit tests). Reuses VideoToolbox's internal
    /// `CVPixelBufferPool` when available, waits up to 25 ms, and only flushes `pts` if still held.
    pub fn encode_nv12(
        &mut self,
        nv12: &[u8],
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        let w = self.width as usize;
        let h = self.height as usize;
        let y_len = w * h;
        let uv_len = w * (h / 2);
        if nv12.len() < y_len + uv_len {
            return Err("NV12 buffer too small for VideoToolbox".into());
        }

        unsafe {
            let mut pb: CVPixelBufferRef = ptr::null_mut();
            let mut from_local_ring = false;
            let pool = VTCompressionSessionGetPixelBufferPool(self.session);
            let mut pb_st = -1;
            if !pool.is_null() {
                pb_st = CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &mut pb);
            }
            if pb_st != 0 || pb.is_null() {
                // First look for an unreferenced slot in our local 3-slot reusable NV12 ring.
                for slot in &mut self.nv12_pb_ring {
                    if !slot.is_null() && CFGetRetainCount(*slot as CFTypeRef) == 1 {
                        pb = CVPixelBufferRetain(*slot);
                        from_local_ring = true;
                        pb_st = 0;
                        break;
                    }
                }
            }
            if pb_st != 0 || pb.is_null() {
                let pb_attrs = make_cf_dict();
                let iosurf_dict = make_cf_dict();
                if !pb_attrs.is_null() && !iosurf_dict.is_null() {
                    CFDictionarySetValue(
                        pb_attrs,
                        kCVPixelBufferIOSurfacePropertiesKey,
                        iosurf_dict as CFTypeRef,
                    );
                }
                pb_st = CVPixelBufferCreate(
                    kCFAllocatorDefault,
                    w,
                    h,
                    K_CV_PIXEL_FORMAT_420V,
                    pb_attrs as CFDictionaryRef,
                    &mut pb,
                );
                if !iosurf_dict.is_null() {
                    CFRelease(iosurf_dict as CFTypeRef);
                }
                if !pb_attrs.is_null() {
                    CFRelease(pb_attrs as CFTypeRef);
                }
                if pb_st != 0 || pb.is_null() {
                    return Err(format!("CVPixelBufferCreate failed (CVReturn={pb_st})"));
                }
                if !from_local_ring {
                    if let Some(empty_slot) = self.nv12_pb_ring.iter_mut().find(|s| s.is_null()) {
                        *empty_slot = CVPixelBufferRetain(pb);
                    }
                }
            }

            if CVPixelBufferLockBaseAddress(pb, 0) != 0 {
                CVPixelBufferRelease(pb);
                return Err("CVPixelBufferLockBaseAddress failed".into());
            }
            let dst_y = CVPixelBufferGetBaseAddressOfPlane(pb, 0) as *mut u8;
            let dst_uv = CVPixelBufferGetBaseAddressOfPlane(pb, 1) as *mut u8;
            let stride_y = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
            let stride_uv = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
            if !dst_y.is_null() && !dst_uv.is_null() && stride_y >= w && stride_uv >= w {
                if stride_y == w {
                    ptr::copy_nonoverlapping(nv12.as_ptr(), dst_y, y_len);
                } else {
                    for row in 0..h {
                        ptr::copy_nonoverlapping(
                            nv12.as_ptr().add(row * w),
                            dst_y.add(row * stride_y),
                            w,
                        );
                    }
                }
                let src_uv = nv12.as_ptr().add(y_len);
                if stride_uv == w {
                    ptr::copy_nonoverlapping(src_uv, dst_uv, uv_len);
                } else {
                    for row in 0..(h / 2) {
                        ptr::copy_nonoverlapping(
                            src_uv.add(row * w),
                            dst_uv.add(row * stride_uv),
                            w,
                        );
                    }
                }
            }
            let _ = CVPixelBufferUnlockBaseAddress(pb, 0);

            self.submit_pixel_buffer_inner(
                pb,
                force_keyframe,
                true,
                Duration::from_millis(60),
                true,
            )
        }
    }
}

/// `VTCompressionSessionCompleteFrames`, logging when it blocks: it waits for every pending frame,
/// has no timeout of its own, and runs on the Host's encoder thread.
unsafe fn complete_frames(
    session: VTCompressionSessionRef,
    complete_until_pts: CMTime,
    site: &str,
) -> OSStatus {
    let started = Instant::now();
    let status = VTCompressionSessionCompleteFrames(session, complete_until_pts);
    let blocked = started.elapsed();
    if blocked >= Duration::from_secs(1) {
        tracing::warn!(
            "VideoToolbox CompleteFrames ({site}) blocked for {} ms",
            blocked.as_millis()
        );
    }
    status
}

impl Drop for VtEncoder {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                // Flush all in-flight asynchronous encode frames and invalidate synchronously
                // before dropping `cb_refcon`, eliminating callback UAF during encoder teardown.
                let _ = complete_frames(self.session, K_CM_TIME_INVALID, "teardown");
                VTCompressionSessionInvalidate(self.session);
                CFRelease(self.session as CFTypeRef);
                self.session = ptr::null_mut();
            }
            for slot in &mut self.nv12_pb_ring {
                if !slot.is_null() {
                    CVPixelBufferRelease(*slot);
                    *slot = ptr::null_mut();
                }
            }
            if !self.cb_refcon.is_null() {
                let _ = Box::from_raw(self.cb_refcon as *mut Arc<EncodeCallbackContext>);
                self.cb_refcon = ptr::null_mut();
            }
        }
    }
}
