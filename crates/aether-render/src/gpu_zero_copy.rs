//! Viewer GPU zero-copy texture upload pipeline (`IOSurface`/`CVPixelBuffer` on macOS,
//! `ID3D11Texture2D` staging ring on Windows, and 256-byte-aligned strided NV12 DMA upload).
//!
//! When a hardware decoder attaches [`aether_codec::GpuDecodedSurface`] to [`DecodedYuvPlanes`],
//! [`GpuZeroCopyUploader::upload_frame`] locks the native hardware surface in-place and passes
//! its native hardware row stride (`bytes_per_row = y_stride / uv_stride`) straight into
//! `wgpu::Queue::write_texture` (`MTLTexture::replaceRegion` on Apple unified memory / direct
//! staging belt blit on DX12 & Vulkan), eliminating intermediate multi-megabyte `Vec<u8>` CPU
//! allocations and per-row repacking on the decoder thread.

use aether_codec::{ChromaMode, DecodedYuvPlanes, LockedNv12View};

/// Tracks live GPU upload statistics and dispatches zero-copy hardware NV12 surfaces vs. CPU planes.
#[derive(Debug, Default)]
pub struct GpuZeroCopyUploader {
    zero_copy_frames: u64,
    cpu_upload_frames: u64,
    last_mode_tag: &'static str,
}

/// Pure validation helper ensuring a strided plane slice has sufficient bytes for `wgpu::Queue::write_texture`.
#[inline]
pub fn validate_strided_plane_slice(
    data_len: usize,
    width: u32,
    height: u32,
    bytes_per_texel: u32,
    stride_bytes: usize,
) -> Option<usize> {
    if width == 0 || height == 0 || bytes_per_texel == 0 {
        return None;
    }
    let row_bytes = (width as usize).checked_mul(bytes_per_texel as usize)?;
    if stride_bytes < row_bytes {
        return None;
    }
    let last_row_off = (height as usize).checked_sub(1)?.checked_mul(stride_bytes)?;
    let min_needed = last_row_off.checked_add(row_bytes)?;
    if data_len < min_needed {
        return None;
    }
    let full_strided = stride_bytes.checked_mul(height as usize)?;
    Some(data_len.min(full_strided))
}

impl GpuZeroCopyUploader {
    pub fn new() -> Self {
        Self {
            zero_copy_frames: 0,
            cpu_upload_frames: 0,
            last_mode_tag: "CPU上传",
        }
    }

    /// Uploads `frame` into the pre-allocated Y / UV(U) / V wgpu textures.
    /// Returns `true` if the frame used the zero-copy hardware surface fast path.
    pub fn upload_frame(
        &mut self,
        queue: &wgpu::Queue,
        tex_y: &wgpu::Texture,
        tex_uv_or_u: &wgpu::Texture,
        tex_v: &wgpu::Texture,
        frame: &DecodedYuvPlanes,
    ) -> bool {
        if frame.chroma == ChromaMode::Nv12 {
            if let Some(ref surf) = frame.gpu_surface {
                let tag = surf.backend_tag();
                let uploaded = surf
                    .with_locked_nv12(|view| Self::upload_locked_nv12(queue, tex_y, tex_uv_or_u, view))
                    .unwrap_or(false);
                if uploaded {
                    self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
                    self.last_mode_tag = tag;
                    return true;
                }
            }
        }

        Self::upload_cpu_planes(queue, tex_y, tex_uv_or_u, tex_v, frame);
        self.cpu_upload_frames = self.cpu_upload_frames.saturating_add(1);
        self.last_mode_tag = "CPU上传";
        false
    }

    fn upload_locked_nv12(
        queue: &wgpu::Queue,
        tex_y: &wgpu::Texture,
        tex_uv: &wgpu::Texture,
        view: LockedNv12View<'_>,
    ) -> bool {
        let cw = view.width / 2;
        let ch = view.height / 2;
        if view.width != tex_y.width()
            || view.height != tex_y.height()
            || cw != tex_uv.width()
            || ch != tex_uv.height()
        {
            return false;
        }
        let Some(y_slice_len) =
            validate_strided_plane_slice(view.y_bytes.len(), view.width, view.height, 1, view.y_stride)
        else {
            return false;
        };
        let Some(uv_slice_len) =
            validate_strided_plane_slice(view.uv_bytes.len(), cw, ch, 2, view.uv_stride)
        else {
            return false;
        };

        write_strided_plane(
            queue,
            tex_y,
            view.width,
            view.height,
            view.y_stride as u32,
            &view.y_bytes[..y_slice_len],
        );
        write_strided_plane(
            queue,
            tex_uv,
            cw,
            ch,
            view.uv_stride as u32,
            &view.uv_bytes[..uv_slice_len],
        );
        true
    }

    fn upload_cpu_planes(
        queue: &wgpu::Queue,
        tex_y: &wgpu::Texture,
        tex_uv_or_u: &wgpu::Texture,
        tex_v: &wgpu::Texture,
        frame: &DecodedYuvPlanes,
    ) {
        write_tight_plane(queue, tex_y, frame.width, frame.height, 1, &frame.y_plane);
        match frame.chroma {
            ChromaMode::Nv12 => {
                write_tight_plane(
                    queue,
                    tex_uv_or_u,
                    frame.width / 2,
                    frame.height / 2,
                    2,
                    &frame.u_plane,
                );
            }
            ChromaMode::I420 => {
                let (cw, ch) = (frame.width / 2, frame.height / 2);
                write_tight_plane(queue, tex_uv_or_u, cw, ch, 1, &frame.u_plane);
                write_tight_plane(queue, tex_v, cw, ch, 1, &frame.v_plane);
            }
            ChromaMode::Yuv444 => {
                write_tight_plane(queue, tex_uv_or_u, frame.width, frame.height, 1, &frame.u_plane);
                write_tight_plane(queue, tex_v, frame.width, frame.height, 1, &frame.v_plane);
            }
        }
    }

    pub fn zero_copy_frames(&self) -> u64 {
        self.zero_copy_frames
    }

    pub fn cpu_upload_frames(&self) -> u64 {
        self.cpu_upload_frames
    }

    pub fn active_mode_tag(&self) -> &'static str {
        self.last_mode_tag
    }
}

fn write_strided_plane(
    queue: &wgpu::Queue,
    tex: &wgpu::Texture,
    width: u32,
    height: u32,
    stride_bytes: u32,
    data: &[u8],
) {
    queue.write_texture(
        wgpu::TexelCopyTextureInfo {
            texture: tex,
            mip_level: 0,
            origin: wgpu::Origin3d::ZERO,
            aspect: wgpu::TextureAspect::All,
        },
        data,
        wgpu::TexelCopyBufferLayout {
            offset: 0,
            bytes_per_row: Some(stride_bytes),
            rows_per_image: Some(height),
        },
        wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
    );
}

fn write_tight_plane(
    queue: &wgpu::Queue,
    tex: &wgpu::Texture,
    width: u32,
    height: u32,
    bytes_per_texel: u32,
    data: &[u8],
) {
    if width == 0 || height == 0 || width > tex.width() || height > tex.height() {
        return;
    }
    let Some(row_bytes) = width.checked_mul(bytes_per_texel) else {
        return;
    };
    let Some(expected) = (row_bytes as usize).checked_mul(height as usize) else {
        return;
    };
    if data.len() < expected {
        return;
    }
    write_strided_plane(queue, tex, width, height, row_bytes, &data[..expected]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_strided_plane_accepts_padded_hardware_rows_and_rejects_short_buffers() {
        // 1920x1080 Y plane with 2048-byte hardware stride:
        let stride = 2048usize;
        let full = stride * 1080;
        assert_eq!(validate_strided_plane_slice(full, 1920, 1080, 1, stride), Some(full));
        // Even if last row omits trailing padding (`1079 * 2048 + 1920`), slice is valid!
        let min_tail = 1079 * stride + 1920;
        assert_eq!(
            validate_strided_plane_slice(min_tail, 1920, 1080, 1, stride),
            Some(min_tail)
        );
        // Short buffer rejected cleanly:
        assert_eq!(validate_strided_plane_slice(min_tail - 1, 1920, 1080, 1, stride), None);
        // Stride smaller than row_bytes rejected:
        assert_eq!(validate_strided_plane_slice(full, 1920, 1080, 1, 1900), None);
        // UV plane (`960x540` Rg8Unorm, 2 bytes/texel -> 1920 row bytes, 2048 stride):
        assert_eq!(
            validate_strided_plane_slice(2048 * 540, 960, 540, 2, 2048),
            Some(2048 * 540)
        );
    }

    #[test]
    fn uploader_initial_metrics_default_to_cpu_mode() {
        let up = GpuZeroCopyUploader::new();
        assert_eq!(up.zero_copy_frames(), 0);
        assert_eq!(up.cpu_upload_frames(), 0);
        assert_eq!(up.active_mode_tag(), "CPU上传");
    }
}
