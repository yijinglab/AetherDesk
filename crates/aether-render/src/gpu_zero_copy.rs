//! Viewer GPU zero-copy texture upload & direct GPU-handle import pipeline:
//! - macOS: direct `IOSurfaceRef` -> `MTLTexture` zero-copy binding (`newTextureWithDescriptor:iosurface:plane:`
//!   wrapped via `wgpu::hal::metal::Device::texture_from_raw` + `create_texture_from_hal`),
//!   eliminating `CVPixelBufferLockBaseAddress` + `MTLTexture::replaceRegion` copies completely!
//! - Linux: direct `DMA-BUF` -> Vulkan `VkImage` import (`VK_KHR_external_memory_fd` +
//!   `VK_EXT_external_memory_dma_buf` + `VK_EXT_image_drm_format_modifier`), with automatic
//!   `DMA_BUF_IOCTL_SYNC` + `mmap` fallback.
//! - Windows: native D3D11 shared-device VRAM SRV zero-copy lives in [`crate::win_d3d11`], while
//!   this uploader handles `wgpu` fallback and 256-byte-aligned strided NV12 DMA uploads.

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

    pub fn record_direct_gpu_import(&mut self, tag: &'static str) {
        self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
        self.last_mode_tag = tag;
    }
}

/// Directly wraps a retained macOS VideoToolbox `IOSurfaceRef` into zero-copy Metal `wgpu::Texture`
/// planes (`R8Unorm` Y plane 0 + `Rg8Unorm` UV plane 1) with ZERO CPU lock and ZERO pixel copy.
///
/// The caller MUST keep `Arc<GpuDecodedSurface>` alive while the returned `wgpu::Texture`s are
/// bound/in-flight on the GPU.
#[cfg(target_os = "macos")]
pub fn try_import_mac_iosurface_textures(
    device: &wgpu::Device,
    surface: &aether_codec::GpuDecodedSurface,
    width: u32,
    height: u32,
) -> Option<(wgpu::Texture, wgpu::Texture)> {
    use metal::foreign_types::ForeignType;
    use objc::{msg_send, sel, sel_impl};

    if !aether_codec::gpu_surface::gpu_zero_copy_allowed() || width < 2 || height < 2 {
        return None;
    }
    let iosurf_ptr = surface.mac_iosurface_ptr()?;
    let cw = (width / 2).max(1);
    let ch = (height / 2).max(1);

    let hal_pair = unsafe {
        device.as_hal::<wgpu::hal::api::Metal, _, _>(|hal_dev_opt| {
            let hal_dev = hal_dev_opt?;
            let mtl_dev = hal_dev.raw_device().lock();
            let storage_mode = if mtl_dev.has_unified_memory() {
                metal::MTLStorageMode::Shared
            } else {
                // Intel discrete-GPU Macs reject `MTLStorageModeShared` for `MTLTexture`s backed
                // by an `IOSurface`; `MTLStorageModeManaged` is required on non-UMA Metal GPUs.
                metal::MTLStorageMode::Managed
            };
            let dev_obj = mtl_dev.as_ptr() as *mut objc::runtime::Object;

            objc::rc::autoreleasepool(|| {
                let wrap_plane = |plane_idx: usize,
                                  pw: u32,
                                  ph: u32,
                                  mtl_fmt: metal::MTLPixelFormat,
                                  wgpu_fmt: wgpu::TextureFormat|
                 -> Option<wgpu::hal::metal::Texture> {
                    let desc = metal::TextureDescriptor::new();
                    desc.set_texture_type(metal::MTLTextureType::D2);
                    desc.set_pixel_format(mtl_fmt);
                    desc.set_width(u64::from(pw));
                    desc.set_height(u64::from(ph));
                    desc.set_mipmap_level_count(1);
                    desc.set_usage(metal::MTLTextureUsage::ShaderRead);
                    desc.set_storage_mode(storage_mode);
                    let desc_obj = desc.as_ptr() as *mut objc::runtime::Object;
                    unsafe {
                        #[allow(unexpected_cfgs)]
                        let raw_tex: *mut metal::MTLTexture = msg_send![
                            dev_obj,
                            newTextureWithDescriptor: desc_obj
                            iosurface: iosurf_ptr
                            plane: plane_idx
                        ];
                        if raw_tex.is_null() {
                            return None;
                        }
                        // `newTextureWithDescriptor:iosurface:plane:` returns a +1 retained object;
                        // `metal::Texture::from_ptr` takes ownership of that +1 retain cleanly.
                        let mtl_tex = metal::Texture::from_ptr(raw_tex);
                        Some(wgpu::hal::metal::Device::texture_from_raw(
                            mtl_tex,
                            wgpu_fmt,
                            metal::MTLTextureType::D2,
                            1,
                            1,
                            wgpu::hal::CopyExtent {
                                width: pw,
                                height: ph,
                                depth: 1,
                            },
                        ))
                    }
                };

                let hal_y = wrap_plane(
                    0,
                    width,
                    height,
                    metal::MTLPixelFormat::R8Unorm,
                    wgpu::TextureFormat::R8Unorm,
                )?;
                let hal_uv = wrap_plane(
                    1,
                    cw,
                    ch,
                    metal::MTLPixelFormat::RG8Unorm,
                    wgpu::TextureFormat::Rg8Unorm,
                )?;
                Some((hal_y, hal_uv))
            })
        })
    };

    let (hal_y, hal_uv) = hal_pair?;
    let tex_y = unsafe {
        device.create_texture_from_hal::<wgpu::hal::api::Metal>(
            hal_y,
            &wgpu::TextureDescriptor {
                label: Some("Metal IOSurface Y ZeroCopy"),
                size: wgpu::Extent3d {
                    width,
                    height,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::R8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING,
                view_formats: &[],
            },
        )
    };
    let tex_uv = unsafe {
        device.create_texture_from_hal::<wgpu::hal::api::Metal>(
            hal_uv,
            &wgpu::TextureDescriptor {
                label: Some("Metal IOSurface UV ZeroCopy"),
                size: wgpu::Extent3d {
                    width: cw,
                    height: ch,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rg8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING,
                view_formats: &[],
            },
        )
    };
    Some((tex_y, tex_uv))
}

/// Attempts to open the Linux Vulkan `wgpu::Device` with `VK_KHR_external_memory_fd`,
/// `VK_EXT_external_memory_dma_buf`, and `VK_EXT_image_drm_format_modifier` enabled so decoded
/// VAAPI/GStreamer `DMA-BUF` NV12 frames can be imported straight into Vulkan with 0 CPU copies.
/// Falls back cleanly to standard `adapter.request_device` when any extension is absent.
#[cfg(target_os = "linux")]
pub fn try_request_linux_vulkan_dmabuf_device(
    adapter: &wgpu::Adapter,
    desc: &wgpu::DeviceDescriptor<'_>,
) -> Option<(wgpu::Device, wgpu::Queue)> {
    use ash::vk;

    if !aether_codec::gpu_surface::gpu_zero_copy_allowed() {
        return None;
    }

    let open_dev = unsafe {
        adapter.as_hal::<wgpu::hal::api::Vulkan, _, _>(|hal_adapter_opt| {
            let hal_adapter = hal_adapter_opt?;
            let caps = hal_adapter.physical_device_capabilities();
            let req_dmabuf = [
                ash::khr::external_memory_fd::NAME,
                ash::ext::external_memory_dma_buf::NAME,
                ash::ext::image_drm_format_modifier::NAME,
            ];
            if !req_dmabuf.iter().all(|ext| caps.supports_extension(ext)) {
                return None;
            }
            let mut enabled_extensions =
                hal_adapter.required_device_extensions(desc.required_features);
            for ext in req_dmabuf {
                if !enabled_extensions.contains(&ext) {
                    enabled_extensions.push(ext);
                }
            }
            if caps.supports_extension(ash::khr::external_memory::NAME)
                && !enabled_extensions.contains(&ash::khr::external_memory::NAME)
            {
                enabled_extensions.push(ash::khr::external_memory::NAME);
            }
            let mut enabled_phd_features =
                hal_adapter.physical_device_features(&enabled_extensions, desc.required_features);
            let family_index = 0u32;
            let priorities = [1.0f32];
            let family_info = vk::DeviceQueueCreateInfo::default()
                .queue_family_index(family_index)
                .queue_priorities(&priorities);
            let family_infos = [family_info];
            let str_ptrs: Vec<*const std::ffi::c_char> =
                enabled_extensions.iter().map(|s| s.as_ptr()).collect();
            let pre_info = vk::DeviceCreateInfo::default()
                .queue_create_infos(&family_infos)
                .enabled_extension_names(&str_ptrs);
            let create_info = enabled_phd_features.add_to_device_create(pre_info);
            unsafe {
                let raw_device = hal_adapter
                    .shared_instance()
                    .raw_instance()
                    .create_device(hal_adapter.raw_physical_device(), &create_info, None)
                    .ok()?;
                hal_adapter
                    .device_from_raw(
                        raw_device,
                        None,
                        &enabled_extensions,
                        desc.required_features,
                        &desc.memory_hints,
                        family_index,
                        0,
                    )
                    .ok()
            }
        })
    }?;

    match unsafe { adapter.create_device_from_hal::<wgpu::hal::api::Vulkan>(open_dev, desc, None) } {
        Ok(pair) => {
            aether_codec::gpu_surface::set_linux_dmabuf_render_supported(true);
            tracing::info!(
                "Linux Vulkan DMA-BUF zero-copy device opened (VK_EXT_external_memory_dma_buf + VK_EXT_image_drm_format_modifier)"
            );
            Some(pair)
        }
        Err(err) => {
            tracing::debug!("Linux Vulkan DMA-BUF create_device_from_hal failed ({err}); using standard wgpu device");
            None
        }
    }
}

/// Directly imports a Linux linear `DMA-BUF` NV12 surface (`OwnedFd`) as zero-copy Vulkan
/// `wgpu::Texture`s (`R8Unorm` Y + `Rg8Unorm` UV) via `VK_EXT_external_memory_dma_buf` +
/// `VK_EXT_image_drm_format_modifier`.
#[cfg(target_os = "linux")]
pub fn try_import_linux_dmabuf_textures(
    device: &wgpu::Device,
    surface: &aether_codec::GpuDecodedSurface,
    width: u32,
    height: u32,
) -> Option<(wgpu::Texture, wgpu::Texture)> {
    use ash::vk;
    use std::os::fd::IntoRawFd;

    if !aether_codec::gpu_surface::gpu_zero_copy_allowed() || width < 2 || height < 2 {
        return None;
    }
    let dmabuf = surface.linux_dmabuf()?;
    if dmabuf.width() != width || dmabuf.height() != height {
        return None;
    }
    let cw = (width / 2).max(1);
    let ch = (height / 2).max(1);
    let offsets = dmabuf.plane_offsets();
    let strides = dmabuf.plane_strides();
    let drm_mod = dmabuf.drm_modifier();
    let total_size = dmabuf.total_size() as u64;

    let hal_pair = unsafe {
        device.as_hal::<wgpu::hal::api::Vulkan, _, _>(|hal_dev_opt| {
            let hal_dev = hal_dev_opt?;
            let exts = hal_dev.enabled_device_extensions();
            if !exts.contains(&ash::khr::external_memory_fd::NAME)
                || !exts.contains(&ash::ext::external_memory_dma_buf::NAME)
                || !exts.contains(&ash::ext::image_drm_format_modifier::NAME)
            {
                return None;
            }
            let raw_inst = hal_dev.shared_instance().raw_instance();
            let raw_dev = hal_dev.raw_device();
            let ext_fd = ash::khr::external_memory_fd::Device::new(raw_inst, raw_dev);

            let import_plane = |pw: u32,
                                ph: u32,
                                vk_fmt: vk::Format,
                                wgpu_fmt: wgpu::TextureFormat,
                                plane_offset: usize,
                                plane_stride: u32,
                                label: &'static str|
             -> Option<wgpu::hal::vulkan::Texture> {
                let dup = dmabuf.dup_fd().ok()?;
                let raw_fd = dup.into_raw_fd();
                unsafe {
                    let fd_props = match ext_fd.get_memory_fd_properties(
                        vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
                        raw_fd,
                    ) {
                        Ok(p) => p,
                        Err(_) => {
                            libc::close(raw_fd);
                            return None;
                        }
                    };

                    let plane_layout = vk::SubresourceLayout {
                        offset: plane_offset as u64,
                        size: 0,
                        row_pitch: u64::from(plane_stride),
                        array_pitch: 0,
                        depth_pitch: 0,
                    };
                    let mut drm_mod_info = vk::ImageDrmFormatModifierExplicitCreateInfoEXT::default()
                        .drm_format_modifier(drm_mod)
                        .plane_layouts(std::slice::from_ref(&plane_layout));
                    let mut ext_img_info = vk::ExternalMemoryImageCreateInfo::default()
                        .handle_types(vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT);
                    let img_info = vk::ImageCreateInfo::default()
                        .image_type(vk::ImageType::TYPE_2D)
                        .format(vk_fmt)
                        .extent(vk::Extent3D {
                            width: pw,
                            height: ph,
                            depth: 1,
                        })
                        .mip_levels(1)
                        .array_layers(1)
                        .samples(vk::SampleCountFlags::TYPE_1)
                        .tiling(vk::ImageTiling::DRM_FORMAT_MODIFIER_EXT)
                        .usage(vk::ImageUsageFlags::SAMPLED)
                        .sharing_mode(vk::SharingMode::EXCLUSIVE)
                        .initial_layout(vk::ImageLayout::UNDEFINED)
                        .push_next(&mut ext_img_info)
                        .push_next(&mut drm_mod_info);

                    let vk_image = match raw_dev.create_image(&img_info, None) {
                        Ok(img) => img,
                        Err(_) => {
                            libc::close(raw_fd);
                            return None;
                        }
                    };

                    let mem_reqs = raw_dev.get_image_memory_requirements(vk_image);
                    let usable_bits = mem_reqs.memory_type_bits & fd_props.memory_type_bits;
                    if usable_bits == 0 {
                        raw_dev.destroy_image(vk_image, None);
                        libc::close(raw_fd);
                        return None;
                    }
                    let mem_type_idx = usable_bits.trailing_zeros();

                    let mut import_fd_info = vk::ImportMemoryFdInfoKHR::default()
                        .handle_type(vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT)
                        .fd(raw_fd);
                    let alloc_info = vk::MemoryAllocateInfo::default()
                        .allocation_size(mem_reqs.size.max(total_size))
                        .memory_type_index(mem_type_idx)
                        .push_next(&mut import_fd_info);

                    let vk_mem = match raw_dev.allocate_memory(&alloc_info, None) {
                        Ok(mem) => mem, // Vulkan now owns `raw_fd`!
                        Err(_) => {
                            raw_dev.destroy_image(vk_image, None);
                            libc::close(raw_fd);
                            return None;
                        }
                    };
                    if raw_dev.bind_image_memory(vk_image, vk_mem, 0).is_err() {
                        raw_dev.destroy_image(vk_image, None);
                        raw_dev.free_memory(vk_mem, None);
                        return None;
                    }

                    let hal_desc = wgpu::hal::TextureDescriptor {
                        label: Some(label),
                        size: wgpu::Extent3d {
                            width: pw,
                            height: ph,
                            depth_or_array_layers: 1,
                        },
                        mip_level_count: 1,
                        sample_count: 1,
                        dimension: wgpu::TextureDimension::D2,
                        format: wgpu_fmt,
                        usage: wgpu::hal::TextureUses::RESOURCE,
                        memory_flags: wgpu::hal::MemoryFlags::empty(),
                        view_formats: Vec::new(),
                    };
                    let dev_for_drop = raw_dev.clone();
                    let drop_cb: wgpu::hal::DropCallback = Box::new(move || unsafe {
                        dev_for_drop.destroy_image(vk_image, None);
                        dev_for_drop.free_memory(vk_mem, None);
                    });
                    Some(wgpu::hal::vulkan::Device::texture_from_raw(
                        vk_image,
                        &hal_desc,
                        Some(drop_cb),
                    ))
                }
            };

            let hal_y = import_plane(
                width,
                height,
                vk::Format::R8_UNORM,
                wgpu::TextureFormat::R8Unorm,
                offsets[0],
                strides[0],
                "Vulkan DMA-BUF Y ZeroCopy",
            )?;
            let hal_uv = import_plane(
                cw,
                ch,
                vk::Format::R8G8_UNORM,
                wgpu::TextureFormat::Rg8Unorm,
                offsets[1],
                strides[1],
                "Vulkan DMA-BUF UV ZeroCopy",
            )?;
            Some((hal_y, hal_uv))
        })
    };

    let (hal_y, hal_uv) = hal_pair?;
    let tex_y = unsafe {
        device.create_texture_from_hal::<wgpu::hal::api::Vulkan>(
            hal_y,
            &wgpu::TextureDescriptor {
                label: Some("Vulkan DMA-BUF Y ZeroCopy"),
                size: wgpu::Extent3d {
                    width,
                    height,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::R8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING,
                view_formats: &[],
            },
        )
    };
    let tex_uv = unsafe {
        device.create_texture_from_hal::<wgpu::hal::api::Vulkan>(
            hal_uv,
            &wgpu::TextureDescriptor {
                label: Some("Vulkan DMA-BUF UV ZeroCopy"),
                size: wgpu::Extent3d {
                    width: cw,
                    height: ch,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rg8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING,
                view_formats: &[],
            },
        )
    };
    Some((tex_y, tex_uv))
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
