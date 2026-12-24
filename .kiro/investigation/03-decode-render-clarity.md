# 03 · 查看端 解码 + 渲染呈现 + 画面清晰度 调查报告

- 版本：workspace 0.2.166（Cargo.toml），wgpu 24.0，winit 0.30，windows 0.58
- 前提：`AETHER_GPU_DECODE_RING` 未设置（环关闭，gpu_surface.rs:45-57）；`AETHER_RENDER_BACKEND` 未设置（wgpu 后端，win_d3d11.rs:130-139，选择点 aether-render/src/lib.rs:2225-2252）
- 证据标注：【代码】= 读代码确认；【推导】= 第一性原理/硬件参数估算，未实测；【未验证】= 需要再查或实测
- 局限：会话无 shell，没有对比 v0.2.160 的 git 历史；没有拿到任何运行时数据

## 0. 当前默认生效的链路（Windows）

| 解码器 | 解码线程输出 | UI 线程上传 | CPU 拷贝 | PCIe 往返（独显） |
|---|---|---|---|---|
| MF-DXVA | `CopySubresourceRegion` → STAGING NV12 → `Map(READ)`（同步等待）→ 抽样检查 → `Unmap` → 把 `Arc<staging>` 装进 `WinD3d11ZeroCopySurface` 交出 | 加 `LockDevice` + `Multithread::Enter` → 再次 `Map(READ)` → `queue.write_texture`（拷进 wgpu 上传堆）→ `Unmap` | 1 次（UI 线程） | 下行 1 次 + 上行 1 次 |
| AMD AMF | 2 槽 STAGING 交替 → `Map(READ)` → `copy_strided_plane_into` 拷进 `Vec` | `write_tight_plane` → `write_texture` | 2 次 | 下行 1 次 + 上行 1 次 |
| NVDEC | `cuMemcpy2D`（显存 → 普通内存 `Vec`，同步） | `write_texture` | 2 次（另有 CUDA 内部中转） | 下行 1 次 + 上行 1 次 |
| VideoToolbox（macOS） | 保留 `CVPixelBuffer`/IOSurface | IOSurface → MTLTexture 直接导入 | 0 | 0（统一内存） |
| Linux | DMA-BUF | Vulkan 导入，失败时退回 mmap | 0 | 0 |

证据：
- MF：mf_h264_dec.rs:821-1239（`try_read_dxgi_subresource_staged`）。环的开关在 :868；staging 描述符 `BindFlags: 0`、`CPUAccessFlags: READ` 在环代码块之后（约 :1010-1030）；交出 staging 的条件是 `need_in_place_uv_shift == 0 && gpu_zero_copy_allowed()`（约 :1085-1150）。`gpu_zero_copy_allowed()` 默认返回 true（gpu_surface.rs:23-35）。
- UI 侧再次 Map：gpu_surface.rs 里 `WinD3d11ZeroCopySurface::with_locked_nv12`（windows_surface 模块 326-986，约 :583-640）。闭包 `f` 在 `D3d11MapGuard` 存活期间执行，也就是持锁期间执行。
- wgpu 上传：gpu_zero_copy.rs:57-127（`upload_frame`/`upload_locked_nv12`），:630-657（`write_strided_plane` → `queue.write_texture`）。
- AMF：amf.rs 环开关 :1928；`staging_cursor & 1` 两槽交替（约 :2057）；`copy_strided_plane_into` 拷进 Vec（约 :2180）。
- NVDEC：nvdec.rs 环开关 :362；默认 `cuMemcpy2D` 到 `out.y_plane/u_plane` 的 Vec（约 :370-415）；4:4:4 分支拷三个全分辨率平面（约 :276-345）。
- VT：videotoolbox.rs:664-690；Metal 导入在 gpu_zero_copy.rs:186-317；渲染侧 aether-render/src/lib.rs:2700-2735。

---

## 发现 F1：所谓"直接绑定 staging SRV"的老路径不存在；"D3D11零拷贝"实际上是 CPU 读回

**现状与证据【代码】**
- D3D11 规定 `D3D11_USAGE_STAGING` 资源不能绑定到管线，BindFlags 必须为 0。代码里 staging 描述符确实是 `BindFlags: 0`（mf_h264_dec.rs staging 段；amf.rs 同样）。
- `GpuDecodedSurface::WinD3d11` 的标签 "D3D11零拷贝"（gpu_surface.rs `backend_tag`，约 :1395）只代表解码线程不再拷一份 Vec。渲染端仍然要 Map 并做 `write_texture`。
- 唯一能绑定 SRV 的是 `WinD3d11GpuTextureSurface`（DEFAULT + SHADER_RESOURCE），它只在环开启、并且使用原生 D3D11 后端时才会产生（win_d3d11.rs:1225-1250）。
- 所以问题 1 的答案是：默认走 CPU Map(D3D11_MAP_READ) 读回，而且只有 MF-DXVA 带这个"省一次 Vec 拷贝"的移交。

**单帧成本（4K NV12）【推导】**
- 数据量：3840×2160×1.5 = 12,441,600 B ≈ 11.9 MiB。按 pitch 4096、高度对齐估算约 13 MB。60 fps 下每个方向约 0.75 GB/s。
- 下行（显存 → staging）：PCIe 3.0 x16 实际约 11–13 GB/s，约 1.0 ms；PCIe 4.0 约 0.5 ms。紧跟着的 `Map(READ)` 要等 GPU 完成拷贝（如果 DXVA 解码还没跑完，也要一起等），再加 0.1–0.5 ms 的提交/刷新开销。
- UI 线程 memcpy（staging 内存 → wgpu 上传堆，写合并内存）：8–12 GB/s，约 1.0–1.6 ms。
- 上行（上传堆 → 纹理）：0.5–1.0 ms，发生在 GPU 时间线上、绘制之前。
- 合计每帧多出的延迟：MF 约 2–4 ms；AMF 约 3–5.5 ms（多一次约 1–1.5 ms 的 Vec 拷贝）；NVDEC 约 2.5–6 ms（普通内存下行通常只有 3–7 GB/s）。
- 真正零拷贝：显存内拷贝 12.4 MB（读加写共 25 MB，按 300–900 GB/s）约 0.03–0.08 ms；直接采样解码面则是 0。
- 差距：4K60 每帧约 2–5 ms，占 16.7 ms 帧预算的 12–30%。因为解码线程和 UI 线程是流水并行的，吞吐量还撑得住 60 fps，主要代价是延迟和 CPU/内存带宽。到 4K120（8.3 ms 预算）就会成为瓶颈。
- 核显（统一内存）：没有 PCIe，但 staging 拷贝要做去 tiling，还要和 CPU 抢内存带宽，代价约为上面的 50–70%。

**结论**：环关闭以后，Windows 上已经没有真正的 GPU 零拷贝。剩下能找回的收益在"去掉多余的 CPU 拷贝和锁竞争"，见 F2 和 F3。

---

## 发现 F2（优先级 P1）：AMF 和 NVDEC 没有 staging 移交，每帧多一次 12.4 MB CPU 拷贝

**现状【代码】**：见第 0 节表格。MF 的 `Arc<staging>` 移交加 `strong_count == 1` 复用判断已经是默认路径；AMF 和 NVDEC 在环关闭后只能拷进 Vec。

**理论极限**：在必须经过 CPU 中转的前提下，最少是 1 次下行 + 1 次 CPU memcpy + 1 次上行。

**改进方案**
- AMF：把 `staging_nv12: [Option<..>; 2]` 换成和 MF 一样的 3 槽 `Vec<(Arc<ID3D11Texture2D>, w, h)>`，用 `strong_count == 1` 判断空闲。在 `need_in_place_uv_shift == 0` 且抽样检查通过时，用 `GpuDecodedSurface::from_win_d3d11_staging` 交出纹理，`dxgi_manager` 传 None，`multithread` 传 AMF 设备的那个。这是直接复用 MF 已经验证过的类型和逻辑。
- NVDEC：用 `cuMemAllocHost` 分配 3 槽锁页内存，用 Arc 管理生命周期，通过新的 `GpuDecodedSurface` 变体（或者改造 `StridedNv12`，让它持有锁页内存的析构器）交出，保留原始 pitch。好处是下行速度提高 2–3 倍，而且少一次 Vec 拷贝。

**量化预期【推导】**
- AMF：每帧省约 1–1.5 ms 解码线程 CPU 时间，约 1.5 GB/s 内存流量（读加写）。置信度中。
- NVDEC：每帧省约 1.5–3 ms（下行变快加上少一次拷贝）。置信度中。

**风险**：低到中。
- AMF 设备的线程安全需要确认：`AmfContextDx11Lock` 和 `ID3D11Multithread` 是不是同一把锁。如果只靠 `Multithread::Enter` 不够，UI 线程的 Map 就需要拿 AMF 的锁。
- 锁页内存 3×13 MB ≈ 39 MB 常驻。
- 这里没有 SRV，不涉及 GPU 端跨线程读写，回退路径和现在一样。

**验证**：HUD 的 `decode_us`（viewer lib.rs 解码线程 EWMA）和 `present_ewma_us`（render lib.rs `FrameSlotState`）做 A/B 对比；用 Nsight Systems 看 `cuMemcpy2D` 的耗时和带宽；用 tracing 给 Map/拷贝打点。

---

## 发现 F3（优先级 P2）：解码线程和 UI 线程互相等设备锁

**现状【代码】**
- MF 解码线程拿到 `MfD3d11LockGuard`（mf_h264_dec.rs:77-122，`try_acquire` 在函数里环代码块之前），之后执行 `CopySubresourceRegion` 和 `Map(READ)`。`Map` 会一直等到 GPU 完成拷贝，整个过程都持锁。
- UI 线程 `with_locked_nv12` 拿 `LockDevice` + `Multithread::Enter`，在持锁状态下执行 `write_texture` 的 12.4 MB memcpy（gpu_surface.rs `D3d11MapGuard` 的作用域）。
- 异步 MFT 自己的解码线程也要 `LockDevice`。

**影响【推导】**：UI 线程上传第 N 帧时，解码线程准备第 N+1 帧会被挡住 1–1.6 ms；反过来，解码线程等 GPU 时，UI 线程也会被挡住 0.5–1.5 ms。最坏情况下每帧多 1–2 ms 串行等待。置信度低到中，需要实测。

**改进方案（按风险从低到高）**
1. 解码线程改用 `Map(..., D3D11_MAP_FLAG_DO_NOT_WAIT)` 轮询。收到 `DXGI_ERROR_WAS_STILL_DRAWING` 时先放锁、yield，再重新拿锁重试。
2. 让解码线程 Map 之后一直保持映射，把指针随 `WinD3d11ZeroCopySurface` 交出去。UI 线程不再 Map/Unmap，也不拿锁，直接读。`Drop` 时在锁内 Unmap。前提是 `strong_count == 1` 的复用判断保证映射期间不会有 `CopyResource` 写入这块纹理（D3D11 允许 staging 资源在其他资源被 GPU 使用时保持映射）。

**风险**：方案 1 低；方案 2 中（映射跨线程存活，Drop 时机要严格）。

**验证**：用 WPA/GPUView 看两个线程的等待链；在 `with_locked_nv12` 拿锁前后打点；对比 HUD 的 `wait_ewma_us` 和 `present_ewma_us`。

---

## 发现 F4：问题 2，staging 移交的安全性论证，以及它和新环的区别

**staging 移交为什么风险低【代码】**
- GPU 只在解码线程上、在 `LockDevice` + `Multithread` 锁内写 staging。CPU 读取也在同一套锁内。
- 只有 `strong_count == 1` 才复用。解码器在扫描空闲槽之前，先清掉自己回收帧里的 `gpu_surface`（mf_h264_dec.rs 函数开头约 :831-833）。
- 没有 SRV，GPU 从来不读 staging。不需要注册共享设备，wgpu 用 DX12 也照样能用，因为渲染端拿的是字节。
- 槽位用满（3 个）时退回 Lock2D/Vec 路径。

**新环多出来的风险点【代码】**
- 依赖 `register_shared_d3d11_render_device`（win_d3d11.rs:1091-1099），解码器和渲染器共用一个 immediate context。
- 渲染器只保留 1 帧 `pinned_gpu_surface`（win_d3d11.rs 约 :1232）。macOS/Linux 都有 `prev_imported_frame` 多保留一帧（aether-render/src/lib.rs WgpuRenderCore 字段）。
- 解码线程的 `CopyResource` 和 UI 线程的 SRV 采样在同一个多线程保护的 context 上交错执行，还要靠 `Flush` 和 Arc 计数配合。
- 环和原生 D3D11 交换链、Present 路径是一起上线的，同时变了好几样东西。

**如果 staging 移交已经生效，瓶颈在哪**：PCIe 往返两次（F1）、AMF/NVDEC 没有这个移交（F2）、锁竞争（F3）、适配器选择（F5）、DWM 合成（F6）。

---

## 发现 F5（优先级 P3）：wgpu 选 LowPower 适配器，解码器用默认适配器，混合显卡上可能跨卡

**现状【代码】**
- wgpu 默认 `PowerPreference::LowPower`（aether-render/src/lib.rs 约 :1843-1860）。只有设置 `AETHER_GPU_HIGH_PERF=1` 才改成 HighPerformance。Windows 上优先 DX12（约 :1870）。
- MF 走 `D3D11CreateDevice(None, ...)`，用的是 0 号适配器（mf_h264_dec.rs:456-511）。NVDEC 用 CUDA 设备，也就是 NVIDIA 独显。

**影响【推导】**：数据本来就经过 CPU，所以解码不会出错。但如果窗口所在的显示器接在独显上，而 wgpu 选了核显，DXGI 每帧要做一次跨适配器拷贝，4K 下约 1–3 ms。另外，以后任何真正的零拷贝方案都要求两边是同一块卡。

**改进**：选择拥有窗口所在显示输出的那个适配器（通过 DXGI `EnumOutputs` 匹配 HMONITOR），在日志里打出解码器和渲染器各自的适配器 LUID。

**风险**：低。**置信度**：只影响混合显卡和多卡机器，中。

**验证**：tracing 打印 wgpu `adapter.get_info()` 和解码器的 LUID；PresentMon 的 PresentMode 列如果出现 "Composed: Copy with GPU GDI" 或跨适配器，说明命中了这个问题。

---

## 发现 F6：问题 3，呈现模式和帧移交

**现状【代码】**
- 默认顺序是 `[Immediate, Mailbox, Fifo]`。`AETHER_VSYNC=1` 时改成 `[Fifo, Mailbox]`，`AETHER_PRESENT_MAILBOX=1` 时 Mailbox 优先（aether-render/src/lib.rs 约 :1905-1929）。Immediate 下 `desired_maximum_frame_latency = 1`，否则为 2（约 :1931-1935）。
- 原生 D3D11 后端：`Present(u32::from(self.vsync), ALLOW_TEARING if !vsync && allow_tearing)`（win_d3d11.rs:1771-1777）。这个后端默认不用。
- 帧移交链路：
  1. 解码线程 `push_latest`：从空到有，或者槽里的帧放了 32 ms 以上没被取走，才返回 true（aether-render/src/lib.rs 约 :1335-1360）。
  2. 返回 true 时 `proxy.send_event(FrameAvailable)`（aether-viewer/src/lib.rs:4661）。
  3. `user_event` 收到后调用 `request_redraw`（aether-render/src/lib.rs:5445-5466）。
  4. 系统投递 WM_PAINT，触发 `RedrawRequested`，取最新帧（:6375-6402）。
  5. `present_decoded_frame`（:4352-4369）→ `upload_and_present`（:2626-2796）→ `render_current`（:2798-3057）→ `output.present()`。
- 默认原因（代码注释）：低延迟优先；把上传和 Present 放到 WM_PAINT 里，是为了让键盘鼠标输入先处理。

**评估**
- 【代码】整条链路里没有任何地方等 vsync。
- 【推导】WM_PAINT 只在消息队列里没有其他投递消息或输入消息时才会生成。1000 Hz 鼠标连续移动时，帧可能被推后。代码里已经有 `wait_ewma_us` 统计这段等待（`FrameSlotState`），可以拿来看真实数据。
- 【推导】窗口模式下，即使用 Immediate，只要没进入 Independent Flip 或 MPO，DWM 仍然要合成：平均多等约 8 ms（0–16.7 ms）的 vblank，再加最多 1 帧合成。这一项通常比 F1 的拷贝成本大。

**改进**：先测再改。用 PresentMon 确认全屏时 PresentMode 是不是 "Hardware: Independent Flip"。如果 `wait_ewma_us` 的 P95 超过 2 ms，可以考虑等待超过阈值时直接在 `user_event` 里呈现（`ViewportEvent::PresentFrame` 这条路径已经存在）。

**风险**：低（只是测量）；后面的改动会牺牲一点输入优先级。

**验证**：PresentMon 的 MsUntilDisplayed、PresentMode；HUD 的 `wait_ewma_us`。

---

## 发现 F7：问题 4，色度采样和 4:4:4 覆盖面

**现状【代码】**
- 默认 4:2:0（NV12）。硬件 4:4:4 需要同时满足：
  - 查看端 `ScreenDecoder::hevc_444_available()` 只认 NVDEC（aether-codec/src/lib.rs 约 :4866-4874）；
  - 被控端 NVENC 探测：AMD/Intel 直接拒绝，NVIDIA 还要实际试建一个 HEVC 4:4:4 编码器（nvenc.rs:658-720、723-780）；
  - 码流档位必须是 `HevcHardware`（aether-viewer/src/lib.rs:319-322）。
- 另外有一条软件分块 YUV444 + LZ4 路径（`encode_yuv444_tiles`，aether-codec/src/lib.rs:3862-3934），它什么时候触发我没有查【未验证】。

**覆盖面【推导，置信度低】**：两端都是 NVIDIA，查看端要 Turing 以后的 NVDEC（HEVC 4:4:4 解码），被控端 NVENC 要支持 HEVC 4:4:4。办公电脑大多是 Intel 核显，这个组合在真实远程场景里可能不到 30–40%。
- Intel Gen11（Ice Lake）以后和 Arc 硬件支持 HEVC RExt 4:4:4 8 位解码，VDEnc 也支持 4:4:4 编码。代码里已经有 VPL 解码器（vpl.rs），但 4:4:4 写死成只认 NVDEC，这里有扩展空间（需要用 MFXQuery 实际探测）。
- AMD VCN/AMF 不支持 4:4:4。

**4:2:0 的画质损失【推导，按采样理论】**
- 色度样本只有亮度的 1/4。黑字白底这类纯亮度细节，色度下采样本身几乎不损失，损失主要来自压缩。
- 1 像素宽的彩色笔画（语法高亮、超链接、红色波浪线）：2×2 平均后色度对比降约 50%，再经双线性上采样，色彩扩散到 2–3 像素。
- ClearType 子像素抗锯齿的彩边完全是亮度奈奎斯特频率上的色度细节，在 4:2:0 下基本全丢，变成色晕。
- Y'CbCr 不是恒定亮度编码，色度出错会带出亮度误差。高饱和红/蓝边缘会出现暗边。

**渲染端的色度处理【代码】**：UV 用同一个归一化坐标做双线性采样（yuv_present.wgsl `sample_uv_raw`），等于假设色度在像素块中心。H.264/HEVC 默认 `chroma_loc_type=0` 是水平方向和偶数列对齐。如果主控端 VideoProcessor 按 MPEG-2 方式对齐，会有 0.25 个亮度像素的水平偏移，竖直边一侧出现色边。主控端 `D3d11VideoConverter`（d3d11_csc.rs:351-918）用的是驱动的 VideoProcessor，对齐方式由驱动决定【未验证】。

**改进**
1. 用色度波带板测出真实对齐方式，再在着色器里加 UV 偏移。只改着色器，风险低。
2. 可选：亮度引导的色度上采样（联合双边或 CfL 风格）。对彩色文字有可见改善，核显 4K 下要评估 GPU 开销。
3. Intel 4:4:4 探测和启用。工作量大，覆盖面收益高。

**验证**：在被控端显示测试图（ClearType 文字、1 像素彩线、色卡、色度波带板），截取查看端输出，按通道算 PSNR/SSIM 和 ΔE2000，4:2:0 和 4:4:4 对比。

---

## 发现 F8：问题 4，CAS 锐化和缩小锐化的参数与副作用

**现状【代码】**
- `CAS_STRENGTH = 0.40`（aether-render/src/lib.rs:3220）。`resample_params`（:3226-3235）：缩小倍率大于 1.05 时 CAS 关闭；整数倍放大时关闭；**1:1（包括"原始 100%"模式，这时 integer_scale 为 true）和非整数倍放大时开启**，非整数放大同时启用 Catmull-Rom。
- 缩小锐化：全屏铺满时 `sharpen = 0.32`（:3325-3373），适应/拉伸模式 0.34（:3110-3131、:3136-3217）。着色器把它限制在 ≤0.55，采样步长 `max(foot_uv*0.38, 1 texel)`。
- 着色器（yuv_present.wgsl CAS 段）：只锐化亮度，5 个采样点；`peak = -1/mix(8, 4.8, amt)`，0.40 时约 -0.149；结果先限制在 ±0.11（约 28/255），再钳制到 5 个采样点的 `[raw_mn, raw_mx]`。

**评估【推导】**
- 因为钳制到邻域最小/最大值，按构造不可能过冲，**不会产生光晕**。只动亮度，也不会有彩色光晕。
- 副作用：1:1 显示时会把邻域范围内的编码振铃和蚊式噪声推向两端，让它们更明显；抗锯齿文字的灰阶像素被推向黑白两端，字形会变粗变硬。CAS 提高的是边缘对比，补不回已经丢掉的信息。码率高或者 4:4:4 时收益接近 0，副作用还在。

**改进**：1:1 且码流质量高（4:4:4，或量化参数低）时关闭 CAS；或者做成开关，默认值由 A/B 测试决定。

**风险**：低。**验证**：同一帧开关 CAS 各截一张，和被控端原图比 SSIM；做主观对比。

---

## 发现 F9：问题 5，颜色空间、范围和精度

**现状【代码】**
- 平面纹理是 R8Unorm/Rg8Unorm（`allocate_planes` :2120-2176），8 位输入没有精度损失。着色器用 f32 运算。输出格式取第一个非 sRGB 格式（约 :1898-1903），通常是 Bgra8Unorm。着色器直接输出 gamma 编码的 R'G'B'，**没有双重 gamma，没有多余转换**。
- 矩阵：靠码流内的 `CODEC_FLAG_BT709` 标志选 601 或 709（aether-codec/src/lib.rs:4331）。**范围写死**：NV12/I420 当有限范围，YUV444 当 709 全范围（yuv_present.wgsl 末尾；color_mode 映射在 aether-render/src/lib.rs:3376-3431）。`CicpColorimetry.full_range` 只在测试里读到（colorimetry.rs:500），渲染端不读 VUI 的范围和色域。
- HDR：只在主控端处理。FP16 scRGB 经 `HDR_TO_SDR_HLSL`（colorimetry.rs:132-171）输出到 **B8G8R8A8_UNORM 中间纹理**（d3d11_csc.rs 约 :229-237），再由 VideoProcessor 转成 NV12 8 位。查看端没有 10 位或 HDR 路径。

**精度问题【推导】**
1. 有限范围 8 位：Y 只有 220 级，展开到 0–255 后约 14% 的输出码值用不到，渐变会轻微分层。
2. HDR 链路量化两次（FP16 → RGB8 → YCbCr8 有限范围），每次多约 ±0.5 LSB 误差。
3. 被控端 NVENC 4:4:4 的实际范围【未验证】。如果它输出有限范围，渲染端按全范围解释，结果是黑位抬高约 6%、白位发暗。

**改进**
- 先核实 4:4:4 硬件路径的范围。这是可能的正确性问题，优先查。
- 协议加一个范围能力标志，三家编码器都设置 `video_full_range_flag`，渲染端按标志选择。可用色阶多约 16%。风险中：要兼容老版本对端。
- 主控端 HDR 中间纹理改成 R10G10B10A2 或直接把 FP16 喂给 VideoProcessor，少一次量化。收益小。

**验证**：用灰阶渐变和 0/16/235/255 测试块，看查看端截图的码值分布。

---

## 发现 F10：问题 6，4K60 从解码器输出到屏幕的理论最短耗时 vs 当前

| 环节 | 理论最短【推导】 | 当前默认配置【推导】 |
|---|---|---|
| 解码面 → 可采样纹理 | 0（直接采样）到 0.08 ms（显存内拷贝） | MF 2–4 ms；AMF 3–5.5 ms；NVDEC 2.5–6 ms（F1、F2） |
| 锁竞争 | 0 | 0–2 ms（F3） |
| 解码线程 → UI 线程唤醒（WM_PAINT） | 小于 0.1 ms | 通常小于 1 ms，输入密集时更长（`wait_ewma_us` 可测） |
| 着色器绘制 4K | 独显 0.1–0.3 ms，核显 0.5–1 ms | 相同；遮罩背景只有 4×4 或 1/4 分辨率，开销很小（overlay.rs:1212-1433） |
| Present → 扫描输出 | Independent Flip 加撕裂或 VRR：接近 0，然后按扫描线到达（平均约 8.3 ms 到画面中部） | 窗口模式经 DWM 合成：平均多约 8 ms，最多约 16.7 ms【未验证，用 PresentMon 测】 |
| 显示器处理 | 1–10 ms（取决于显示器） | 相同 |

（硬件解码本身不在这条链路里：4K HEVC 吞吐约每秒 200–600 帧，相当于每帧约 1.7–5 ms，取决于厂商和代际。）

**结论**：可以由软件消除的差距大约是 2–6 ms（拷贝和锁）加上窗口模式下 0–16.7 ms 的 DWM 合成。DWM 这一项往往更大，所以要先测再定优先级。

---

## 发现 F11：真正的零拷贝方案（不属于低风险）

- 方案 A：在 wgpu 后端下，用 D3D11 共享 NT 句柄纹理（`SHARED_NTHANDLE` + 共享 fence 或 keyed mutex），通过 wgpu-hal DX12 导入（`texture_from_raw`）。前提是 F5 先把适配器对齐。风险高：跨 API 同步加跨线程生命周期，和环是同一类问题。
- 方案 B：原生 D3D11 后端加"渲染线程自己拷贝"。解码器只交出 IMFSample 和子资源索引，最多保留 1–2 帧；渲染线程在同一个 immediate context 上把它拷进自己独占的 DEFAULT 纹理。目标纹理只有渲染端持有，没有 Arc 环。这是 mpv/ffmpeg d3d11va 的常见做法。风险中：保留样本会占用 MFT 的输出池；而且原生后端本身还需要重新验证。
- 建议：先做 P1–P3，等原生后端和环重新验证稳定以后，再评估方案 B。

---

## 优先级汇总（收益/风险）

| 优先级 | 项目 | 预期收益（4K60） | 置信度 | 风险 |
|---|---|---|---|---|
| P1 | F2：AMF staging 移交 + NVDEC 锁页内存 | 每帧 1–3 ms，CPU/内存带宽约 1.5 GB/s | 中 | 低到中 |
| P2 | F3：缩短设备锁持有时间（DO_NOT_WAIT 轮询，或保持映射） | 每帧 0–2 ms | 低到中 | 低到中 |
| P3 | F5：渲染器和解码器适配器对齐 | 混合显卡上每帧 1–3 ms | 中 | 低 |
| P4 | F6：PresentMon 测 DWM 和 WM_PAINT 等待 | 决定是否能拿到 0–16 ms | 先测量 | 低 |
| P5 | F9：核实 4:4:4 范围；加范围标志 | 正确性，色阶多约 16% | 中 | 中 |
| P6 | F8：1:1 高质量时关闭 CAS | 主观画质 | 中 | 低 |
| P7 | F7：色度对齐校正；亮度引导色度上采样 | 彩色文字边缘 | 中 | 低 |
| P8 | F7：Intel 4:4:4 | 4:4:4 覆盖面 | 低到中 | 中到高 |
| P9 | F11：真正零拷贝 | 每帧 2–5 ms | 中 | 高 |

## 统一验证方法
- 计时：HUD 的 `decode_us`、`wait_ewma_us`、`present_ewma_us`（aether-render/src/lib.rs `FrameSlotState` 约 :1248-1290）；在 Map、拷贝、`write_texture`、拿锁前后加 tracing span。
- 呈现：PresentMon（MsBetweenPresents、MsUntilDisplayed、PresentMode）。
- GPU 和锁：PIX（DX12 拷贝队列）、Nsight Systems（CUDA 拷贝）、WPA/GPUView（线程等待链）。
- 画质：被控端测试图集；查看端截图（`copy_into_tight_nv12` 或交换链读回）；按通道算 PSNR/SSIM 和 ΔE2000；色度波带板。
