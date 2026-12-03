//! Geometry of a locked decoder NV12 surface, kept free of COM types so it is unit-testable on any
//! platform.
//!
//! The decoder hands back a surface whose rows are `pitch` bytes apart. The luma plane occupies
//! `rows` rows and the interleaved `UV` plane starts right after it (`rows` can exceed the picture
//! height because decoders pad it). The packet header carries the size the Host *announced*, which
//! disagrees with the surface for the picture still in flight when the stream is resized, so every
//! copy bound has to come from the surface, never from the header alone.

/// Validated copy region inside a locked NV12 surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nv12Copy {
    /// Picture width in luma samples (even, never wider than the stride).
    pub width: usize,
    /// Picture height in luma rows (even).
    pub height: usize,
    /// Distance in bytes between consecutive rows.
    pub pitch: usize,
    /// Byte offset of the first `UV` row.
    pub uv_base: usize,
    /// Number of bytes of the surface that may be read.
    pub total: usize,
}

/// Plans how much of a surface may be copied.
///
/// * `announced`: picture size from the packet header.
/// * `decoded`: output size the decoder reports (`0` = unknown, fall back to `announced`).
/// * `pitch`: row stride in bytes.
/// * `surface_rows`: luma rows of the surface (padding included); raised to the picture height
///   when smaller.
pub fn plan_nv12_copy(
    announced: (u32, u32),
    decoded: (u32, u32),
    pitch: usize,
    surface_rows: usize,
) -> Result<Nv12Copy, String> {
    let limit_w = if decoded.0 > 0 { decoded.0 } else { announced.0 };
    let limit_h = if decoded.1 > 0 { decoded.1 } else { announced.1 };
    let width = ((announced.0.min(limit_w) & !1) as usize).min(pitch & !1);
    let height = (announced.1.min(limit_h) & !1) as usize;
    if width == 0 || height == 0 {
        return Err(format!(
            "empty decoded picture ({width}x{height}, pitch {pitch})"
        ));
    }

    let rows = surface_rows.max(height);
    let uv_base = pitch * rows;
    let total = uv_base + pitch * (rows / 2);
    let luma_end = (height - 1) * pitch + width;
    let chroma_end = uv_base + (height / 2).saturating_sub(1) * pitch + width;
    if luma_end > total || chroma_end > total {
        return Err(format!(
            "decoded picture {width}x{height} exceeds surface (pitch {pitch}, rows {rows}, need {}, have {total})",
            luma_end.max(chroma_end)
        ));
    }
    Ok(Nv12Copy {
        width,
        height,
        pitch,
        uv_base,
        total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Last byte offset (exclusive) a row-by-row copy of `plan` touches.
    fn copy_end(plan: &Nv12Copy) -> usize {
        let luma = (plan.height - 1) * plan.pitch + plan.width;
        let chroma = plan.uv_base + (plan.height / 2 - 1) * plan.pitch + plan.width;
        luma.max(chroma)
    }

    #[test]
    fn test_normal_picture_is_cropped_out_of_a_padded_surface() {
        // 1614x908 announced, decoder surface padded to 1616x912, stride 1664.
        let plan = plan_nv12_copy((1614, 908), (1616, 912), 1664, 912).unwrap();
        assert_eq!((plan.width, plan.height), (1614, 908));
        assert_eq!(plan.uv_base, 1664 * 912);
        assert_eq!(plan.total, 1664 * 912 * 3 / 2);
        assert!(copy_end(&plan) <= plan.total);
    }

    #[test]
    fn test_in_flight_picture_of_the_old_size_is_not_read_with_the_new_header() {
        // The crash: after a window resize the header announced 1672 wide while the decoder still
        // returned a picture from the old 1616x912 stream with a 1664-byte stride. Trusting the
        // header ran the last chroma row 8 bytes past the surface.
        let plan = plan_nv12_copy((1672, 940), (1616, 912), 1664, 912).unwrap();
        assert_eq!((plan.width, plan.height), (1616, 912));
        assert!(copy_end(&plan) <= plan.total);
    }

    #[test]
    fn test_width_is_never_larger_than_the_stride_even_if_the_decoder_size_is_unknown() {
        let plan = plan_nv12_copy((1672, 940), (0, 0), 1664, 940).unwrap();
        assert_eq!(plan.width, 1664);
        assert!(copy_end(&plan) <= plan.total);
        assert_eq!(copy_end(&plan), plan.total, "last chroma row ends exactly at the surface end");
    }

    #[test]
    fn test_surface_rows_smaller_than_the_picture_are_raised() {
        let plan = plan_nv12_copy((640, 480), (640, 480), 640, 100).unwrap();
        assert_eq!(plan.uv_base, 640 * 480);
        assert!(copy_end(&plan) <= plan.total);
    }

    #[test]
    fn test_empty_pictures_are_rejected() {
        assert!(plan_nv12_copy((0, 480), (0, 0), 640, 480).is_err());
        assert!(plan_nv12_copy((640, 1), (640, 1), 640, 480).is_err());
        assert!(plan_nv12_copy((640, 480), (640, 480), 1, 480).is_err());
    }

    #[test]
    fn test_no_combination_of_sizes_can_read_outside_the_surface() {
        let sizes = [0u32, 2, 638, 640, 1000, 1614, 1616, 1672, 1920, 2080, 3840];
        let pitches = [2usize, 640, 1664, 1920, 2048, 3840];
        let rows = [0usize, 480, 912, 940, 1088, 2160];
        for &aw in &sizes {
            for &ah in &sizes {
                for &dw in &sizes {
                    for &dh in &sizes {
                        for &pitch in &pitches {
                            for &r in &rows {
                                if let Ok(plan) = plan_nv12_copy((aw, ah), (dw, dh), pitch, r) {
                                    assert!(
                                        copy_end(&plan) <= plan.total,
                                        "announced {aw}x{ah} decoded {dw}x{dh} pitch {pitch} rows {r}: {} > {}",
                                        copy_end(&plan),
                                        plan.total
                                    );
                                    assert!(plan.width <= pitch && plan.width % 2 == 0 && plan.height % 2 == 0);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
