# AetherDesk Phase 3 设计文档：Intel 4:4:4 探测与色度对齐（chroma siting）校正

本次只读调查，没有改动任何文件。行号来自本次重新阅读的代码。标"约"的行号是根据相邻符号推算的，误差在 ±5 行以内。

## 0. 结论

1. **Intel QSV 编码器已经存在。** 它是 `crates/aether-codec/src/vpl.rs:568-1538` 里的 `VplEncoder`（oneVPL / MediaSDK，在采集设备的 D3D11 显存上直接编码，零拷贝）。它只支持 4:2:0：FourCC 写死为 NV12，ChromaFormat 写死为 YUV420，HEVC profile 写死为 Main。`vpl_ffi.rs` 里也没有定义 4:4:4 需要的常量。所以"Intel 4:4:4"的前提成立，不需要先从零写一个 QSV 编码器。但实际工作量明显大于"加一个探测通道"，因为下面四层都要改：编码参数、输入纹理格式、查看端 VPL 解码器的 4:4:4 输出、渲染端新增一种平面格式。另外还有一个前置阻塞项：4:4:4 的取值范围（F9）至今没有核实。
2. **色度对齐不一致在代码层面已经能确认一半。**
   - 编码端的 CSC 明确向驱动请求 `DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709`，也就是水平与左侧亮度共位、垂直居中（MPEG-2/H.264 type 0）。
   - 两套呈现着色器（wgpu 的 WGSL 和原生 D3D11 的 HLSL）都按"色度位于 2×2 块中心"来采样。
   - 如果驱动遵守 LEFT，水平方向会差 **0.5 个亮度像素**（等于 0.25 个色度纹素）。原报告 F7 写的是"0.25 个亮度像素"，单位写错了。
   - 垂直方向两边都是居中，没有偏差。
   - 驱动是否真的遵守 LEFT，因厂商、代际、驱动版本而异，代码里看不出来。
3. **建议的推进顺序：**
   - (a) 先做色度对齐。被控端在 CSC 初始化时用合成渐变图自测驱动的真实对齐方式，通过码流包头里的空闲标志位告诉查看端；查看端着色器按这个标志做 UV 偏移，没有标志时保持现在的行为。风险低，不需要多厂商实机也能保证"最坏情况等于现状"。
   - (b) Intel 4:4:4 先只做双端探测加遥测，不接入协商、不改默认行为。等 F9 的范围问题解决、手上有 Gen11+ 实机矩阵后，再放到环境变量开关后面启用。

---

## 1. 现状复核

### 1.1 4:4:4 协商链路（Windows）

| 步骤 | 位置 | 行为 |
|---|---|---|
| 查看端：本地能力 | `crates/aether-viewer/src/lib.rs:659-672`，`:1866-1880`（同一逻辑出现两次） | `ScreenDecoder::hevc_444_available()`。不支持时给出原因，并保持 4:2:0 |
| 查看端：解码能力 | `crates/aether-codec/src/lib.rs:4866-4875` | Windows 上等于 `hardware_decoding_allowed() && NvdecDecoder::hevc_444_available()`，**只认 NVDEC** |
| NVDEC 探测 | `crates/aether-codec/src/nvdec.rs:753-808` | 遍历 CUDA 设备，调用 `cuvidGetDecoderCaps(HEVC, CHROMA_444, 8bit)`，要求输出掩码里有 `SURFACE_YUV444` |
| 不可用原因 | `lib.rs:4877-4900` | AMD 和 Intel 分别给出固定的中文原因 |
| 协议能力位 | `crates/aether-proto/src/lib.rs:76`（`CAP_YUV444_NEGOTIATION`），`:79`（`CAP_VIEWER_HW_YUV444_DEC`），`:37`（`FLAG_YUV444`） | 能力位名字和厂商无关，但注释写的是 NVDEC |
| 被控端：首次探测 | `apps/aether-desktop/src/presenter.rs:330-355` | 查看端带了 `CAP_VIEWER_HW_YUV444_DEC` 才调用 `ScreenEncoder::probe_primary_hw_yuv444()`，然后发送 `ReportYuv444Support` |
| 被控端：主适配器探测 | `lib.rs:1159-1173` → `nvenc.rs:723-780` | 选第一个有输出的硬件适配器。**AMD 和 Intel 直接返回 Err**（约 `nvenc.rs:750-755`），NVIDIA 则建设备做试探 |
| 被控端：采集设备探测 | `lib.rs:1175-1184` → `nvenc.rs:658-720` | 按 `(VendorId, DeviceId)` 缓存。AMD 和 Intel 直接拒绝（约 `:683-688`）。NVIDIA 实际试建一个 256×256 的 HEVC 4:4:4 NVENC，Quality 失败再试 Safe |
| 被控端：每帧门控 | `lib.rs:2554-2576`（`encode_d3d11_or_fallback`） | `self.yuv444` 为真时，要求 `nvenc_allowed()`、HEVC 已请求且没失败、`supports_hevc_yuv444_on_device` 通过，否则写 `yuv444_rejection` 并回到 4:2:0 |
| 被控端：编码器选择 | 约 `lib.rs:1926-1933` | `want_hw_yuv444 = self.yuv444 && used_codec == Hevc`，4:4:4 时排除 AV1 |
| 被控端：打开编码器 | `lib.rs:1997-2042` | 只有 NVENC 会收到 `want_hw_yuv444`，失败后回到 4:2:0（`:2019-2020`）。VPL 的三处打开调用（`:2190-2229`）**没有 4:4:4 参数** |
| `HwEncoder::is_yuv444` | `lib.rs:356-358` | `matches!(self, Self::Nvenc(n) if n.is_yuv444())` |
| 4:4:4 输入 | `lib.rs:2589-2616` | 1:1 SDR 时把 BGRA 采集纹理直接交给 NVENC，由 NVENC 内部做 RGB→YUV444。缩放或 HDR 时 `gpu_csc` 以 `output_bgra = true` 输出 BGRA |
| 码流标签 | `lib.rs:494-501`，`:3954-3957` | `CODEC_TAG_HEVC_YUV444 = 0x28`。flags 字节只用了 `0x01`（关键帧）和 `0x02`（BT709） |
| 查看端：解码门控 | `lib.rs:4512-4518` | 收到 444 标签但 `hevc_444_available()` 为假时，返回 `CodecDegradeRequired` |
| 查看端：后端选择 | `lib.rs:4930-5132`（`decode_mf_hardware`） | 444 和 420 共用 HEVC 槽。`open_excluding` 按 NVDEC → AMF → oneVPL → MF 级联，不区分后端是否支持 444 |
| 查看端：渲染码值范围 | `crates/aether-render/src/lib.rs` 约 `:3404-3410` | `ChromaMode::Yuv444` 映射为 color_mode 2，按 709 全范围解释（F9） |

另外，软件路径 `encode_yuv444_tiles`（`lib.rs:3862-3934`，标签 `0x44`）在 `lib.rs:2554` 附近的注释里明确说不会静默回退到它。这次没有继续追查它的触发点。

### 1.2 Intel QSV 编码器（`VplEncoder`）

- 构造：`vpl.rs:629` 起的 `new_d3d11`。它按 `(LowPower, TargetUsage, ext_tier)` 依次尝试 12 种组合（约 `:690-705`），优先 VDEnc（`LowPower=ON`）加 TU7。`is_intel_arc_discrete`（`:556-566`）用 DeviceId 区间和名称区分 Arc 独显与核显。
- 写死 4:2:0 的位置：
  - `build_video_param`（`vpl.rs:1236-1309`）：`CodecProfile = MFX_PROFILE_HEVC_MAIN`，`FrameInfo.FourCC = MFX_FOURCC_NV12`，`ChromaFormat = MFX_CHROMAFORMAT_YUV420`。
  - 显存输入环（约 `vpl.rs:1310-1345`）：`Format: DXGI_FORMAT_NV12`。
  - `encode_dxgi_surface`（约 `vpl.rs:1475-1538`）：参数名叫 `nv12_tex`，直通条件只比较尺寸和 BindFlags，不检查格式。
- FFI 常量（`vpl_ffi.rs:76-90`）只有 `MFX_CHROMAFORMAT_YUV420`、`MFX_PROFILE_HEVC_MAIN`、`MFX_FOURCC_NV12/I420`。**没有** `MFX_CHROMAFORMAT_YUV444`、`MFX_PROFILE_HEVC_REXT`、`MFX_FOURCC_AYUV/RGB4`，也没有 `mfxExtChromaLocInfo`。
- VUI：`mfxExtVideoSignalInfo::default()`（`vpl_ffi.rs:470-500`）写的是 709/709/709、`VideoFullRange = 0`，只在 ext_tier 3 和 4 挂载（`vpl.rs:1200-1233`）。

### 1.3 Intel 解码器（`VplDecoder`）

- 能力探测 `probe_codec_hardware`（`vpl.rs:1589-1619`）只查询 HEVC Main + NV12 + 420。
- `init_from_header`（约 `vpl.rs:1700-1845`）在 `DecodeHeader` 之后**强制把 FourCC 改成 NV12、ChromaFormat 改成 420**（约 `:1738-1739`）。系统内存表面按 NV12 布局分配（约 `:1797-1830`，`total = luma + pitch*h/2`）。所以 Intel 查看端目前无法解码 4:4:4 码流，`lib.rs:4512` 会提前拦截。

### 1.4 色度对齐现状

**编码端（Windows 4:2:0 默认路径）。** NVENC、AMF、VPL、MF 四种编码器默认都经过同一个 `D3d11VideoConverter::convert`（`d3d11_csc.rs:704` 起，`VideoProcessorBlt`）。唯一例外是 NVENC 的原始 BGRA 输入：只有 4:4:4 或设置了环境变量 `nvenc_raw_bgra_env_enabled()` 时才会走（`lib.rs:2616`）。证据：`lib.rs:2685-2700` 先 `csc.convert`，再 `encode_dxgi_surface(&nv12_tex)` 或 `read_nv12_to_cpu`。

`D3d11VideoConverter::new` 的色彩空间设置（约 `d3d11_csc.rs:455-490`）：
- 关闭驱动的自动后处理（`SetStreamAutoProcessingMode(false)`）。
- 旧式位域：输出 `(1<<2)|(1<<4)`，即 709、16-235。旧式位域**不带对齐信息**。
- 如果能拿到 `ID3D11VideoContext1`，输出设为 `DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709`。名字里的 `_LEFT` 表示水平与左侧亮度共位、垂直居中，即 type 0。
- 驱动的下采样滤波器和是否遵守 LEFT 都由驱动实现决定，代码里看不出来。Intel 公开的（Linux）media-driver 文档列出 VEBOX/SFC 支持 "Chroma Sitting"，这说明 Intel 硬件有能力遵守对齐设置，但 Windows 驱动的实际行为没有核实。

**编码端（CPU 路径，OpenH264 回退）。** `color_convert.rs` 约 `:252-260` 先对 2×2 的 RGB 取平均，再转 Cb/Cr（`:213-220`）。这等于**中心对齐**。

**解码端。** NVDEC、AMF、VPL、MF 只重建码流里的样本，**不做色度重采样**。`mf_h264_dec.rs:1108-1118` 和 `amf.rs:2189-2209` 里的 `need_in_place_uv_shift` 是修复 UV 平面前导零行（Intel 1080→1088 对齐填充）用的，与对齐方式无关。所以"解码端的对齐约定"实际就是**渲染着色器的上采样约定**。

**渲染端。**
- WGSL：`crates/aether-render/shaders/yuv_present.wgsl`（由 `aether-render/src/lib.rs:1951` 用 `include_str!` 引入）。`sample_uv_raw`（约 `:108-115`）和 `fs_main`（约 `:145`）用与亮度相同的归一化坐标 `in.uv` 对半分辨率 UV 纹理做双线性采样。
- HLSL：`crates/aether-render/src/win_d3d11.rs:232-441`（`YUV_PRESENT_HLSL`），约 `:324-332`、`:355-372`。同样是 `s_uv = inp.uv * uv_scale`，只加了钳制。

**偏差推导【推导】。** 输出亮度像素 x 的中心在 u = (x+0.5)/W。着色器采样的色度纹素坐标是 c = u·(W/2) − 0.5 = x/2 − 0.25，等于假设第 k 个色度样本位于亮度坐标 2k+0.5，也就是中心对齐。如果采用 type 0，第 k 个色度样本位于亮度坐标 2k，正确的 c 应该是 x/2。

结论：
- 如果驱动遵守 LEFT，色度在水平方向整体向右偏 **0.5 个亮度像素**，修正量为 UV 采样坐标加 +0.25 个色度纹素。
- 如果驱动忽略 LEFT 而做 2×2 平均（中心对齐），那么现状正好是对的。
- 垂直方向两种约定都居中，不需要修正。
- 量级：对锐利的色度阶跃，经双线性上采样后，边缘 1–2 个像素上的色度误差约为阶跃幅度的 25%，表现为一侧有轻微色边。它比 4:2:0 本身的损失小，属于小幅改善。

**码流信令。** 按符号搜索，没有找到写 VUI `chroma_loc_info` 的代码。VPL 的 FFI 没有 ChromaLocInfo 扩展缓冲。渲染端也不读 VUI（与 F9 的结论一致）。

### 1.5 与 F8、F9 的关联

- **F9（范围）是 Intel 4:4:4 的硬前置。** 渲染端对 444 写死"709 全范围"（WGSL `color_mode == 2u` 分支；HLSL 同名分支；`ChromaMode::Yuv444` 的注释在 `lib.rs:663-670`）。NVENC 由 ARGB 生成的 444 实际是什么范围至今【未验证】。VDEnc 由 RGB4 生成 444 时的范围同样未知。范围不对会造成黑位抬高约 6%、白位发暗。启用 Intel 4:4:4，或做 NVIDIA 与 Intel 交叉组合之前，必须先能从 SPS VUI 读出 `video_full_range_flag`，并按它解释码值。
- **F8（CAS）与对齐无关。** CAS 只锐化亮度，并且钳制到邻域。但它会影响像素级对比，所以做对齐验证时应关闭 CAS（1:1 显示下 `cas_strength` 由 `aether-render/src/lib.rs:3226-3235` 的 `resample_params` 决定）。
- 对齐只影响 4:2:0。4:4:4 只在 `gpu_csc` 缩放时才涉及缩放滤波的相位，而且亮度和色度同相，不存在对齐问题。

---

## 2. 方案 A：色度对齐校正（建议先做）

### 2.1 思路：被控端运行时自测，码流带标志，查看端按标志偏移

不同厂商、代际、驱动版本对 LEFT 的处理不一样，所以**不在着色器里固定加一个偏移**。驱动本来就做中心对齐的机器上，固定偏移会凭空引入 0.5 像素误差。

**A1. 被控端自测（`d3d11_csc.rs`，只在 `output_bgra == false` 时执行）**
- `D3d11VideoConverter::new` 成功后，额外建一个 1:1 的小 VideoProcessor（例如 256×64 → 256×64），色彩空间设置与主处理器完全相同（同样调用 `SetOutputColorSpace1(LEFT)`）。
- 测试图（BGRA，CPU 生成后上传）：
  - 上半部分：Y 恒定（中灰），Cb 沿水平方向线性渐变（例如 −0.25 到 +0.25），Cr = 0，用 BT.709 逆矩阵换算回全范围 RGB 并取整到 8 位。
  - 下半部分：Cr 沿垂直方向线性渐变，用来顺带校验垂直方向。
- 执行 `VideoProcessorBlt`，然后用现成的 `read_nv12_to_cpu`（约 `d3d11_csc.rs:865` 起）读回。
- 计算：去掉两端各 4 个色度样本，对 k → Cb_k 做最小二乘直线拟合。线性渐变经过任何对称滤波后，值都等于滤波中心处的值，所以拟合截距可以换算出色度样本 0 的真实亮度坐标 p₀。
  - |p₀ − 0| < 0.15：判为 LEFT（type 0）。
  - |p₀ − 0.5| < 0.15：判为 CENTER。
  - 其他情况：判为 UNKNOWN，并记录 p₀ 原值。
  - 精度估算：256 像素宽、约 110 个码值的渐变，用约 120 个样本拟合，截距误差远小于 0.1 像素【推导】。
- 缓存键为（适配器 LUID、驱动版本、输出色彩空间）。只在 CSC 重建时执行（会话开始、设备变化、分辨率变化）。开销是一次小纹理上传、一次 Blt 和一次 Map，估计小于 2 ms【推导，待测】。
- 可选：再加一行 2 像素宽的色度脉冲，记录滤波器抽头，用于遥测。

**A2. 码流标志（`lib.rs:494-501` 附近，flags 字节的空闲位）**
- 新增 `CODEC_FLAG_SITING_KNOWN = 0x04` 和 `CODEC_FLAG_SITING_LEFT = 0x08`：
  - 都没设：未知或旧版本，渲染端保持现在的中心采样。
  - `0x04`：已测定为中心。
  - `0x04 | 0x08`：已测定为 LEFT。
- 只对 4:2:0 标签（`0x26`、`0x27`、`0x29`）设置。写入位置是 `wrap_h264_packet` / `wrap_h264_packet_prefixed`（约 `lib.rs:3945-4004`）的 flags 组装处。
- 各编码来源的取值：
  - VideoProcessor 路径：用 A1 的测定结果。
  - CPU OpenH264 路径：设为 KNOWN + CENTER（`color_convert.rs` 是 2×2 平均）。
  - NVENC 原始 BGRA 4:2:0（环境变量路径）、macOS、Linux 编码：不设置（未知）。
- 每个包都带这两个标志，所以设备切换（例如混合显卡故障转移）后能自动同步，不需要新的控制消息。

**A3. 查看端与渲染端**
- `DecodedYuvPlanes` 增加一个对齐字段，解码时从 flags 透传。透传点在 `ScreenDecoder` 解析 flags 的位置，与 `bt709` 相同。
- 统一参数布局不变：把 `_pad4` 改成 `chroma_offset_x`（单位：色度纹素）。WGSL 的 `PresentUniforms`、HLSL 的 `PresentCb`（`win_d3d11.rs:232-252`），以及布局测试 `win_d3d11.rs:1788-1811` 要同步修改。结构体大小不变。
- 着色器修改：
  - WGSL：`sample_uv_raw` 里改成 `p + vec2(chroma_offset_x / f32(textureDimensions(tex_u).x), 0)`。
  - HLSL：偏移量用 `uv_tex_size.x`（已经考虑了 `uv_scale` 填充），并保持 `c_min/c_max` 钳制。
  - LEFT 取 +0.25，CENTER 或未知取 0。I420（color_mode 0/1）和 NV12（3/4）都适用，444 固定为 0。
- 调试开关 `AETHER_CHROMA_SITING=auto|center|left`，用于现场排查，命名沿用 `AETHER_*` 前缀的惯例。

### 2.2 备选方案与取舍

| 方案 | 正确性 | 风险 | 结论 |
|---|---|---|---|
| A：运行时自测 + 标志 + 着色器偏移（推荐） | 按真实驱动行为修正；不确定时等于现状 | 低：协议向后兼容，渲染只多一次加法 | 采用 |
| B：着色器固定加 +0.25 | 只在驱动遵守 LEFT 时正确 | 中：在中心对齐的驱动上会引入误差 | 不采用 |
| C：自写 BGRA→NV12 着色器，统一约定，绕开 VideoProcessor | 三家厂商一致 | 中到高：放弃 Intel VEBOX/SFC 快路径；`vpl.rs` 输入环注释提到的 MMC/Aux-CCS 兼容问题需要重新验证；核显 4K 下有性能代价 | 只在 A 的遥测显示大量 UNKNOWN 或滤波质量差时再考虑 |
| D：改成请求 CENTER 色彩空间 | DXGI 没有 4:2:0 "中心"对齐的 YCbCr 色彩空间枚举【需核实】 | — | 不可行或不确定 |

### 2.3 边界条件

- **缩放**（`enc_w ≠ src_w`）：自测只覆盖 1:1。驱动在缩放时可能换用不同的相位，但对齐是相对输出亮度网格定义的，按理不受影响。这一点在 A 的验证阶段用缩放场景抽查。
- **HDR**：FP16 先经 `HdrTonemapPass` 转成 BGRA 再进 VP（`d3d11_csc.rs` 约 `:740-790`）。自测图走的是 BGRA 输入，结论适用。
- **查看端缩小显示（ratio > 1.5）**：`sample_uv_area` 的四点平均在偏移后的坐标上进行，不需要特殊处理。
- **旧版本对端**：旧被控端不设标志，新查看端走中心采样，等于现状。新被控端对旧查看端：需要确认旧版本解析 flags 时只做 `&` 掩码判断，没有整字节相等比较。`is_keyframe_packet`（`lib.rs:605-607`）是掩码判断，`bt709` 的解析点还没逐一确认（见第 7 节）。
- **VideoContext1 拿不到**：只设置了旧式位域，自测照常运行，结果如实上报。

---

## 3. 方案 B：Intel 4:4:4

### 3.1 前提与工作量

- QSV 编码器已经存在，不需要从零实现。
- 真实工作量包括：
  1. 被控端：VPL 增加 HEVC RExt 4:4:4 编码参数和输入格式，加上门控和探测的厂商分派。
  2. 查看端：VplDecoder 支持 4:4:4 输出（AYUV），渲染端增加 packed AYUV 或 CPU 拆平面。
  3. 前置：F9 的范围标志和 VUI 解析。
- 量级估计【推导】：编码端约 300–500 行，解码和渲染端约 400–700 行，开发 1.5–3 人周。
- 必备测试机：至少一台 Gen11/Gen12 核显、一台 Arc 独显（如果要覆盖）、一台 Gen9.5（UHD 620/630，反例），再加 NVIDIA 交叉组合。

### 3.2 硬件覆盖（公开资料，必须以运行时探测为准）【需核实】

- Gen9 / Gen9.5（Skylake 到 Comet Lake，UHD 6xx）：没有 HEVC 4:4:4 编解码。**2020 年以前的办公机大多是这一代，收益为 0。**
- Gen11（Ice Lake 及 JSL/EHL）、Gen12（TGL/RKL/ADL/RPL，DG1）、Xe-HPG（Arc A）、MTL/ARL/LNL、BMG：公开资料普遍记载支持 HEVC 4:4:4 8 位解码和 VDEnc 编码。只有 VDEnc（`LowPower=ON`）能编 444，VME/PAK 路径不行。
- AMD VCN/AMF：不支持，维持现状。

所以覆盖面的提升取决于用户群里 Gen11+ 的比例，这需要遥测数据。原报告"可能不到 30–40%"的估计没有数据支撑。

### 3.3 被控端设计

- FFI 补充（`vpl_ffi.rs`）：`MFX_CHROMAFORMAT_YUV444 (3)`、`MFX_PROFILE_HEVC_REXT (4)`、`MFX_FOURCC_RGB4`、`MFX_FOURCC_AYUV`。数值以 Intel `mfxstructures.h` 为准。
- 输入方案：
  - **首选 RGB4（BGRA）直接输入**，由 VDEnc 内部转成 444，与 NVENC 的直通对称。复用 `lib.rs:2589-2616` 的 `nvenc_direct_444_ok` 判断，把它泛化成"编码器支持 BGRA 直通 444"。缩放或 HDR 时继续用 `gpu_csc` 的 `output_bgra` 输出 BGRA。FFmpeg 的 `hevc_qsv` 接受 bgra 输入编 444，可以作参考【需核实 Windows 驱动的行为】。
  - **备选**：VideoProcessor 输出 `DXGI_FORMAT_AYUV`。VP 是否支持这种输出因厂商而异，而且范围更可控。只在 RGB4 失败时评估。
- `build_video_param` 和输入环格式参数化：444 时用 REXT + YUV444 + RGB4，输入环用 BGRA（`vpl.rs` 约 `:1314-1328`），强制 `LowPower=ON`，组合表只保留 VDEnc 那几行。
- `cold_reopen_for_bitrate` 和 Reset 路径都从 `base_params` 复制参数，需要确认 444 参数不会丢失。
- 探测：新增 `VplEncoder::probe_hevc_444_on_device(device)`，做法与 `nvenc.rs:658-720` 一致：
  1. `MFXVideoENCODE_Query`。
  2. 在 256×256 上试 `Init`。
  3. 编一帧合成图，解析输出 SPS，确认 `chroma_format_idc == 3`，同时记录 `video_full_range_flag`。
  4. 缓存键为（DeviceId、驱动版本）。可以选择用 DeviceId 黑名单快速排除 Gen9.x，省掉试建的耗时，但不能把它当作"支持"的依据。
- 门控分派：
  - `probe_primary_hw_yuv444` 和 `check_device_hw_yuv444`（`lib.rs:1159-1184`）改为按 VendorId 分派到 NVENC 或 VPL，并分别检查 `nvenc_allowed()` / `vpl_allowed()`。
  - 去掉 `nvenc.rs` 里的 Intel 直接拒绝，或者保留它，由上层负责分派。
  - `encode_d3d11_or_fallback` 的门控（`lib.rs:2554-2576`）同步修改。
  - `HwEncoder::is_yuv444`（`lib.rs:356-358`）加入 `Vpl`。
  - VPL 打开调用（`lib.rs:2190-2229`）传入 `want_hw_yuv444`。失败时与 NVENC 一样回到 4:2:0，并写 `yuv444_rejection`。
- 混合显卡被控端（Intel 核显 + NVIDIA 独显）：主适配器探测和采集设备探测可能落在不同的卡上，应以采集设备的厂商为准。`presenter.rs:335` 的首次报告只能作为初值。

### 3.4 查看端设计

- `VplDecoder::hevc_444_available()`：用 REXT + YUV444 + AYUV 调 `MFXVideoDECODE_Query`。更可靠的做法是额外内置一个很小的 4:4:4 RExt IDR 测试码流（例如 64×64，离线生成），实际解码一次并校验输出。
- `init_from_header`：如果 `DecodeHeader` 报告 444，就用 AYUV 和每像素 4 字节的 pitch 分配表面，不再强制 NV12（约 `vpl.rs:1738-1739` 和 `:1797-1830`）。AYUV 在内存中的字节顺序（V,U,Y,A）需要核实。
- 输出到渲染端，二选一：
  - 第一版：CPU 拆成三个平面，复用现有的 `ChromaMode::Yuv444`。4K 下每帧约 3–5 ms CPU【推导】，到 4K60 比较勉强。
  - 第二版：增加 packed AYUV 格式，用一张 Rgba8 纹理加一个新的 color_mode 做通道重排。需要改 `gpu_zero_copy.rs` 的上传器和两套着色器。
- `ScreenDecoder::hevc_444_available`（`lib.rs:4866-4875`）改为 NVDEC 或 VPL 任一支持即可。原因文案（`:4877-4900`）同步修改。
- 后端选择要感知 444：收到 444 码流时，`open_excluding` 只尝试支持 444 的后端（NVDEC、VPL），避免级联到 AMF 或 MF，在 444 关键帧上反复失败最后退掉整个 HEVC 硬件层级（`lib.rs:5085-5110`）。这个风险在 NVIDIA 加核显的机器上现在就存在。

### 3.5 协议

不需要新的能力位。`CAP_VIEWER_HW_YUV444_DEC` 本身和厂商无关，只需要更新注释。

交叉组合在标准层面可行：
- Intel → NVIDIA：VDEnc 输出 RExt 码流，NVDEC 解码。
- NVIDIA → Intel：NVENC 的 FRExt 444 码流，Gen11+ 解码。

但两边的范围约定必须先统一（F9）。

### 3.6 "要不要现在做"的判断依据

满足以下全部条件再进入实现（第 4 节的 P3），否则只做探测加遥测（P1、P2）：
1. F9 的 444 范围问题已经通过 VUI 日志核实，并有了按标志解释码值的方案。
2. 遥测显示，在请求过 4:4:4 的会话里，Intel Gen11+ 的被控端或查看端占比足够高（门槛由产品决定，例如 ≥15%）。
3. 手上至少有 Gen11/12 核显和 Arc 各一台，以及一台 Gen9.5 反例机，能做端到端验证。

---

## 4. 分步实施计划

| 阶段 | 内容 | 是否改变默认行为 | 依赖 |
|---|---|---|---|
| S0 | 被控端 VUI 日志：解析首个 IDR 的 SPS VUI（`chroma_format_idc`、`video_full_range_flag`、`matrix_coeffs`、`chroma_loc_info`），按编码器和适配器打日志。H.264 可以复用 `h264_sps.rs`，HEVC 需要一个最小的 SPS VUI 解析器 | 否 | 无 |
| A1 | `D3d11VideoConverter` 对齐自测加缓存加日志（LUID、驱动版本、p₀、分类） | 否 | 无 |
| A2 | 码流 flags 空闲位写入对齐结果；查看端透传到 `DecodedYuvPlanes` | 否：渲染端还没使用 | A1；确认旧版本按掩码解析 flags |
| A3 | 两套着色器加 `chroma_offset_x`（占用 `_pad4`），默认 `auto`；更新布局测试 | 是，但只在被控端测定为 LEFT 时生效 | A2；第 6 节的离线渲染测试通过 |
| P1 | `VplEncoder::probe_hevc_444_on_device`：只探测，结果写日志和遥测，不接入协商 | 否 | S0（顺带记录范围） |
| P2 | `VplDecoder::hevc_444_available`：Query 加测试码流试解码，只写遥测 | 否 | 无 |
| F9 | 444 范围标志和渲染端按标志解释（单独设计，本文不展开） | 是 | S0 |
| P3 | Intel 4:4:4 编码和解码实现，放在 `AETHER_INTEL_YUV444=1` 后面（默认关） | 否：默认关 | F9、P1、P2、第 3.6 节的条件 |
| P4 | 实机矩阵验证通过后，改为"探测成功即可用"，并保留环境变量强制关闭 | 是 | P3 加现场数据 |

---

## 5. 风险与缓解

| 风险 | 不确定性来源 | 量化方式 | 缓解 |
|---|---|---|---|
| 对齐自测误判 | VP 的滤波可能不对称或有非线性 | 日志里同时记录 p₀ 原值和拟合残差；残差过大判为 UNKNOWN | UNKNOWN 等于现状；`AETHER_CHROMA_SITING` 可强制覆盖 |
| 缩放场景相位不同 | 驱动缩放核可能改变相位 | 验证阶段抽查 1.5 倍和 2 倍缩放 | 必要时只在 1:1 时设置 KNOWN |
| 旧查看端误读新 flags 位 | 解析代码可能有整字节比较 | 代码审查加旧版本互通测试 | 发现问题就改用控制消息加能力位传递 |
| Intel 444 探测成功但实际编码失败或花屏 | 驱动版本差异；Query 和 Init 能过但输出不对 | 探测时编一帧并解析 SPS，最好再用本机解码回读比对 | 环境变量默认关；失败时回 4:2:0 并写 rejection，与 NVENC 一致 |
| 444 范围不一致 | NVENC 和 VDEnc 内部 CSC 的范围未知 | S0 的 VUI 日志加灰阶测试块 | F9 完成前不启用交叉厂商 444 |
| 核显 4K 444 吞吐不够 | 单管线核显的 VDEnc 444 数据量约为 2 倍 | 记录 `last_hw_encode_us` 和遥测帧率 | 按分辨率或帧率限制自动回 4:2:0；文案提示 |
| 查看端后端级联在 444 上退掉 HEVC 层级 | `open_excluding` 不感知 444 | 混合显卡机器上注入故障测试 | 444 时只尝试支持 444 的后端 |
| AYUV 字节序或 pitch 错误 | 文档与驱动可能不一致 | 测试码流解码后逐像素比对 | P2 阶段就用测试码流锁定 |

总原则：在没有多厂商实机的情况下，所有改动都满足"测不出就等于现状"。只有在探测或自测给出确定结果时才改变行为，并且全部可以用环境变量回退。

---

## 6. 验证方法

1. **渲染着色器离线测试（不需要真实硬件）**：用 wgpu 选软件适配器（Windows 上的 WARP / DX12；Linux 上的 llvmpipe）离屏渲染合成 NV12。分别构造 LEFT 和 CENTER 两种对齐的已知平面，读回后与 CPU 参考上采样比较，误差 ≤1 LSB。原生 D3D11 后端同理（WARP 支持像素着色器）。可以放进 CI【需核实 GitHub Windows runner 上 WARP D3D12 是否可用】。
2. **被控端自测单元测试**：
   - 先用 CPU 构造的"已知 LEFT"和"已知 CENTER"NV12 测试拟合和分类逻辑，不需要 GPU。
   - VideoProcessor 部分在每家厂商的机器上各跑一次，WARP 是否支持 `ID3D11VideoDevice`【未验证】。
3. **端到端像素对比**（关闭 CAS，1:1 显示）：
   - 被控端显示测试图：1 像素宽的红、蓝竖线，色度水平渐变，ClearType 彩色文字，色卡。
   - 查看端读回交换链（`copy_into_tight_nv12` 或交换链读回）。
   - 指标：单像素彩线的 Cr 质心减 Y 质心。修正前预期 ±0.5 像素（如果驱动遵守 LEFT），修正后约为 0。另外看按通道的 PSNR、SSIM 和 ΔE2000。
4. **Intel 4:4:4**：
   - S0、P1 的日志确认 `chroma_format_idc = 3` 和 range 标志。
   - 灰阶 0/16/235/255 测试块看码值分布（F9）。
   - 4:2:0 与 4:4:4 对比彩色文字的 ΔE2000。
   - 交叉组合矩阵：Intel→NVIDIA、NVIDIA→Intel、Intel→Intel，以及 Gen9.5 反例应被正确拒绝。
5. **遥测**：按（厂商、DeviceId、驱动版本）汇总对齐测定结果、444 探测结果、444 会话的编码耗时和回退次数。

---

## 7. 需要人工确认的点

1. **QSV 编码器存在与否（已确认）**：存在，`vpl.rs:568-1538` 的 `VplEncoder`，目前只支持 4:2:0。
2. 旧版本查看端解析码流 flags 时，是否全部按掩码判断，没有整字节比较。要检查 `ScreenDecoder::decode` 里 `bt709` 的取值处，以及 viewer 和 render 里所有读 `packet[1]` 的地方。
3. DXGI 有没有表示 4:2:0 "中心"对齐的 YCbCr 色彩空间（影响方案 D）。
4. Windows 上 Intel、AMD、NVIDIA 驱动的 VideoProcessor 是否遵守 `_LEFT`。这需要实机自测，正是 A1 要回答的问题。
5. Windows 上 VDEnc 是否接受 RGB4 输入直接编 HEVC 4:4:4、输出什么范围；AYUV 的内存字节顺序。
6. NVENC 由 ARGB 生成 444 的实际范围（F9 的遗留项）。
7. 用户群里 Intel Gen11+ 与 Gen9.x 的比例，作为是否进入 P3 的依据。
8. 产品层面是否接受"Intel 444 先默认关，只有环境变量才开"。

## 8. 本次调查的局限

- 没有 shell 和 rust-analyzer（LSP 不可用），引用关系靠 AST 模式搜索和直接读代码确认。部分行号标"约"。
- 没有任何运行时数据。所有性能数字和偏差量级都是推导值。
- Intel 各代际的 4:4:4 支持情况来自公开资料的普遍记载（Intel media-driver 文档的表格这次没能完整抓取），只能作为参考，最终以运行时探测为准。
- 没有追查 `encode_yuv444_tiles` 的触发条件。macOS、Linux 编码端的色度对齐不在本次范围内，方案 A 对它们保持"未知等于现状"。
