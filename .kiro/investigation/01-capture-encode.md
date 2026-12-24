# 01 · Host 采集+编码子系统 性能极限与差距调查

> 只读调查。行号对应调查时的工作区状态（f534a4d / d0b95f1 之后）。
> 证据标签：
> **[代码推导]** 读代码算出来的；
> **[外部数据]** 厂商或社区的公开数字，附来源；
> **[代码注释数字]** 仓库注释里写的数，没找到原始日志；
> **[需实测]** 结论依赖硬件行为，读代码定不了。
>
> 仓库里没有采集或编码的实测数据。`crates/aether-media/tests/chaos_benchmark.rs` 用虚拟时钟模拟网络，不涉及采集和编码。

## 0. 一帧的真实路径（Windows，默认 GPU 路径）

```
DWM 合成 → [采集线程] AcquireNextFrame(0) 轮询 ─┐ 没有帧：condvar 等 1 ms / 8 ms
           GetFrameMoveRects/DirtyRects                 (presenter.rs:3888-3903)
           query_global_win32_cursor_full()             (win_dxgi.rs:2520 附近)
           CopyResource → GPU ring 槽（共 5 槽）         (win_dxgi.rs:2882-2963, 常量 55)
           ReleaseFrame
   → LatestFrameSlot.store（Mutex+Condvar，第 1 次线程切换） (presenter_helpers.rs:265-298)
→ [编码线程] 节奏闸门 next_due、in-flight、队列预算、pacer 背压  (presenter.rs:4476-4815)
           take_wait(slot_wait)                         (presenter.rs:4870)
           D3D11VideoProcessorBlt BGRA→NV12（GPU）      (d3d11_csc.rs:700-860)
           NVENC 同步 / AMF 异步 / VPL 同步 编码
   → sync_channel(2)（第 2 次线程切换）                 (presenter.rs:3934)
→ [pacer 线程] RS-FEC 打包 → 按码率摊开发送 → UdpFastPath 直接发，或 quinn（再多一跳）
```

## 1. 问题 1：采集 API、超时、轮询与多余等待

### 1.1 各平台现状 [代码推导]

| 平台 | 调用方式 | 超时 / 轮询 | 位置 |
|---|---|---|---|
| Windows DXGI | `AcquireNextFrame(effective_timeout)` | 常态 `0`，非阻塞。只在还没拿到首帧或需要静态刷新、且打开已超过 20 ms 时用 16 ms | presenter.rs:3340；win_dxgi.rs:2363-2372 |
| Windows 没有帧时 | `wake_cap.wait_since_timeout` | 1.5 s 内有远端输入或本轮有光标 tick 时等 **1 ms**，否则等 **8 ms**。输入事件会立即唤醒 | presenter.rs:3888-3903；presenter_helpers.rs:35-72 |
| Windows 合并闸门 | 槽已占用且上次写入不到 2 ms 时等 1 ms | — | presenter.rs:3297-3302 |
| Windows 光标 tick | 只有光标 tick 时最多再 `poll_next(0)` 4 次 | — | presenter.rs:3368-3390 |
| macOS SCK | 回调推入 SharedFrameSlot，采集线程 `take_wait(min(timeout,50))`，timeout 为 8 ms，由 notify 唤醒 | `minimumFrameInterval=1/60`，`queueDepth` 8（Apple Silicon）/ 6（Intel） | mac_capture.rs:504-561, 1305-1310, 2199-2200 |
| Linux ext-image-copy | 每次 poll 先发 capture，再按 `clamp(4,50)` 的截止时间轮询 Wayland 事件。timeout 0 实际是 **4 ms** | 哈希没变时 `sleep(8)`，空闲 ≥250 ms 后 `sleep(24)` | linux_capture.rs:1380-1559 |
| Linux wlr-screencopy | 每次 poll 调一次 `capture_output`，截止时间 `max(25)` ms | 同样有 8/24 ms 休眠 | linux_capture.rs:1714-1820 |
| Linux Portal/PipeWire | `gst_app_sink_try_pull_sample(clamp(1,50) ms)`，实际 1 ms | — | linux_capture.rs:2368-2490 |

### 1.2 发现 W1：Windows 画面在动但没有输入时，走 8 ms 轮询

- **现状** [代码推导]：选 1 ms 还是 8 ms 只看 `input_active || has_cursor_tick`（presenter.rs:3898），不看"最近刚采到过帧"。看视频、日志滚动、动画时，每一帧采完后下一次 poll 拿不到帧，就进入 8 ms 等待。60 Hz 帧到达和这 8 ms 节拍不同步，所以帧被发现的延迟大致均匀分布在 0~8 ms。外加 timeBeginPeriod(1)（presenter.rs:152-231）下 condvar 计时约 1 ms 的误差，**平均约 +4~4.5 ms，p99 约 +8~9 ms**。
- **理论极限**：DXGI 帧一可用就拿到，0 等待。物理上的下限是 DWM 按 VBlank 合成，这部分不可控，属于 OS 本身的"到顶"项。
- **方案 A（推荐）**：把判断条件改成 `input_active || has_cursor_tick || last_pixel_store_at.elapsed() < ~300ms`。`last_pixel_store_at` 变量已经存在（presenter.rs:3878 附近）。连续运动时自动进入 1 ms 轮询，真正静止时仍然走 8 ms 省电。
- **方案 B（更彻底）**：给 DXGI duplication 单独建一个 D3D11 设备，用阻塞的 `AcquireNextFrame(16)` 做事件驱动，再通过 keyed-mutex 共享纹理交给编码设备。这能绕开注释里说的"DXGI 在超时期间持有设备锁"的问题（presenter.rs:3304-3311）。代价是跨设备同步，以及改动大。
- **收益**：方案 A 在"无输入的动态画面"场景下平均约 −3.5 ms，p99 约 −7 ms，置信度高（纯代码推导）。有输入的场景基本不变，原本就是 1 ms。
- **风险**：低。代价是运动期间每秒约 1000 次 `AcquireNextFrame(0)`，代码注释称设备锁占用不到 0.3%（presenter.rs:3311），CPU 预计增加单核约 1~2% [需实测]。
- **验证**：先加 present→acquire 指标：`frame_info.LastPresentTime`（QPC）和 `AcquireNextFrame` 返回时的 QPC 之差，记为 `capture_wait_us`，报 p50/p99。用"无输入、全屏播放 60 fps 视频"和"有鼠标晃动"两种场景做 A/B。**注意**：现有 `host_pipeline_us` 的起点是 `captured_at`，它在 Acquire 返回之后才取（win_dxgi.rs:2462-2463），所以看不到这部分等待。

### 1.3 发现 W2：NVENC 同步编码时持有 ID3D11Multithread 锁，采集线程的拷贝要排队

- **现状** [代码推导]：`NvencEncoder::encode_dxgi_surface` 一开始就取 `D3d11LockGuard`，持有到函数返回。中间包括 `nvEncEncodePicture` 和同步模式下**会阻塞到硬件编完**的 `nvEncLockBitstream`（nvenc.rs:1094-1196；同步模式 `enable_encode_async: 0` 在 nvenc.rs 约 505 行）。采集线程的 CopyResource 和 ReleaseFrame 用的是同一把锁（win_dxgi.rs:2909-2963，`FrameReleaseGuard` 515-537）。结果是编码帧 N 的 2~5 ms 里，帧 N+1 的拷贝和 ReleaseFrame 都被挡住。
- **理论**：CPU 侧在等硬件时不应该持有整个设备的锁。
- **方案**：(a) 在 `EncodePicture` 之后、`LockBitstream` 之前释放锁（要确认 NVENC 的 LockBitstream 不碰 D3D11 immediate context）；或者 (b) 开 `enable_encode_async=1` 加 completion event，在不持锁的状态下等事件。
- **收益**：运动场景下帧 N+1 的采集平均早约 0.5~2.5 ms，4K 时偏上限。置信度中 [需实测]。
- **风险**：中。涉及驱动线程模型。要用 D3D11 debug layer 加长时间压力测试，并在 Polaris/Pascal 这类老卡上单独回归。
- **验证**：在采集线程记录 `CopyResource` 前后取锁的等待时间（Enter/Leave 耗时）分布；配合 lib.rs 里每 60 帧打一次的 `GPU pipeline split ... csc= hw_submit=` 日志（约 2700 行）。

### 1.4 其他等待 [代码推导]

- 编码线程被 in-flight、队列预算或 pacer 背压挡住时，用 `thread::sleep(1ms)` 轮询（presenter.rs:4652, 4786, 4811），不是被 ACK 或 pacer 事件唤醒。背压解除后最多晚 1~2 ms。只在拥塞时出现，优先级低。
- 节奏闸门 `gate = next_due - min_interval/8`（presenter.rs:4476-4497），`next_due` 按绝对时间推进（5298-5302）。60 Hz 屏配 60 fps 时，2 ms 的余量能吸收 DWM 抖动，没发现多余延迟。高刷屏降采样时取"最新帧"，属于降帧本身的固有成本。
- Windows 注释和代码不一致：注释说等 50 ms（win_dxgi.rs:2358-2359, 2613-2615），代码是 20 ms（2365, 2617）。只是文档问题。

### 1.5 Linux 发现 L1：空闲休眠加轮询式截屏

- **现状** [代码推导]：哈希没变时在 poll 里 `sleep(8/24 ms)`，而 wlr 每次 poll 都重新请求一帧，不等合成器的 damage。所以空闲后的第一次变化（比如停顿后打字）**最多晚约 24 ms 加一个合成周期**。
- **方案**：wlr 改用 `copy_with_damage`，让请求阻塞到有 damage 为止；ext-image-copy 本来就会等合成器，去掉哈希相等时的 sleep 即可。
- **收益**：空闲后首帧平均约 −12 ms。置信度中。
- **风险**：低到中，取决于合成器兼容性。
- **验证**：在 Niri/Sway 上做"停 1 s 后按键"的端到端计时，用高速相机或者在画面里嵌时间戳。

## 2. 问题 2：色彩转换在哪里做、有没有重复

| 平台 / 路径 | 转换位置 | 位置 | 结论 |
|---|---|---|---|
| Windows 硬件路径（NVENC/AMF/VPL） | GPU `VideoProcessorBlt` BGRA→NV12，BT.709 limited，**做一次** | d3d11_csc.rs:700-860；lib.rs encode_d3d11_or_fallback 2546-2860 | 无重复 |
| Windows NVENC 直接吃 BGRA | 默认关，只在 `AETHER_NVENC_RAW_BGRA=1` 或 4:4:4 时开 | lib.rs:167-174, 2590-2660 | NVENC 内部照样要转色，省下的只是 Blt 的约 0.2~0.5 ms [代码推导]。色彩矩阵由驱动决定，控制力更弱，**不建议设为默认** |
| Windows HDR（FP16） | 先跑一遍 tonemap shader 到 BGRA，再跑一遍 VideoProcessor 到 NV12，**两遍** | d3d11_csc.rs:735-790 | 可以合成一个直接输出 NV12 的 shader，4K HDR 预计省约 0.3~1 ms，置信度低到中 |
| Windows 回退路径 | `ensure_bgra_bytes` 走 staging Map 读回 CPU，再做 CPU 转换，用于 OpenH264 | lib.rs:79-101；win_dxgi.rs:3278-3424 | 只在回退时走 |
| macOS | SCK 直接输出 `420v`，VT 直接吃，**不转换** | mac_capture.rs:1296-1302；videotoolbox.rs:1537-1548 | 已经到顶 |
| Linux | SHM 拷到 BGRA，CPU 做 AVX2 BGRA→NV12，再拷进 GstBuffer | linux_capture.rs:453-536；linux_hw.rs:1255-1300 | 4K 每帧约 3 次 33 MB 级拷贝加一次 CPU 转换，粗估 8~20 ms CPU [代码推导，置信度低，需实测]。真正的改进是 DMA-BUF 零拷贝，工作量大 |

**零拷贝 D3d11FrameInput 路径评估**：这条老路径是同一设备、同一 immediate context 串行执行 CopyResource→Blt→Encode，GPU 上的执行顺序有保证。ring 槽用 `Arc::strong_count==1` 判断能否复用（win_dxgi.rs:2747-2775），满了就临时分配新纹理，不会覆盖还在用的纹理。AMF 异步只持有 NV12 输出（NV12 池 8 个，d3d11_csc.rs:54），不持有 ring 纹理。三个硬件后端都在用这条路径。没发现正确性风险，真正的问题是 W2 里的锁竞争。注意：这里说的不是昨天新加、已经回退的那两个零拷贝环。

## 3. 问题 3：各编码器实际参数

| 后端 | preset / 用途 | 码控 | GOP / IDR | B 帧 / lookahead | 结论 |
|---|---|---|---|---|---|
| NVENC（nvenc.rs:243-315, 440-520；rate_plan.rs） | 1920×1200 及以下用 **P4**，≥2560 或 4:4:4 用 **P2**，tuning 都是 `ULTRA_LOW_LATENCY` | VBR，max=1.25×（拥塞时 1.0×），AQ=7，QP 21~28（拥塞时放到 36），VBV 约 3 帧，有像素数下限（rate_plan.rs:151-158） | `NVENC_INFINITE_GOPLENGTH`，单 slice | `frame_interval_p=1`，lookahead 和 temporal AQ 强制关，`zeroReorderDelay` 开（rate_plan.rs:211-228） | 按低延迟调过。P4 在 1080p 比 P1 慢约 0.5~1 ms（见 §7）。用的是 NVENC API 11.1，**拿不到 Ada 的 split-frame encode** |
| AMF H.264（amf.rs:613-720） | `Usage=2`（LOW_LATENCY），`QualityPreset=1`（SPEED），`LowLatencyInternal=true` | PCVBR(2)，peak 1.3×，**VBV 0.75 s，>30 Mbps 时 1.0 s**（amf.rs:372-397） | **`IDRPeriod=300`**（686） | B=0，PreAnalysis 关 | 有周期 IDR，VBV 很大 |
| AMF HEVC（amf.rs:473-611） | `HevcUsage=2`，`HevcQualityPreset=10`（SPEED） | LCVBR(1)，VBV = 码率/2 | **`HevcGOPSize=600`**（560） | 无 B，PreAnalysis 关 | 同上 |
| AMF AV1（amf.rs:437-471） | `Av1Usage=2`（ULL），**`Av1QualityPreset=30`** | PCVBR | **`Av1GOPSize=600`** | — | 按 SDK 头文件，30 应为 QUALITY 档，而 AMF 文档里 ULL 的默认是 SPEED（[AMF AV1 API](https://github.com/GPUOpen-LibrariesAndSDKs/AMF/blob/master/amf/doc/AMF_Video_Encode_AV1_API.md)）[需核对 `VideoEncoderAV1.h` 里的枚举数值] |
| Intel oneVPL（vpl.rs:684-700, 1130-1300） | 优先 TU7（BEST_SPEED），LowPower/VDENC | VBR，peak 1.3×，**VBV 约 (idr_boost+4) 帧，默认约 10 帧** | `GopPicSize=3600`，IdrInterval 0/1 | `GopRefDist=1`，`LookAheadDepth=0`，`AsyncDepth=1`；**LowDelayBRC 只在 1920×1200 及以下开** | 基本到位 |
| MF MFT（mf_h264.rs:667-736） | `AVLowLatencyMode=true`；QualityVsSpeed Intel 用 0、其他用 40（rate_plan.rs:42-50） | ldVBR，AMD 用 pcVBR | **GOP H.264 300 / HEVC 600**（约 717） | B=0 | 周期 I 帧 |
| VideoToolbox（videotoolbox.rs:1488-1660） | `RealTime`，`PrioritizeEncodingSpeedOverQuality`，`EnableLowLatencyRateControl` | AverageBitRate，不设 DataRateLimits | 7200 帧 / 120 s | `AllowFrameReordering=false`；`MaxFrameDelayCount` Apple Silicon 为 0，**Intel Mac 为 1** | Intel Mac 可能多一帧 [需实测] |
| OpenH264（lib.rs:2521-2526） | `ScreenContentRealTime`，`Complexity::Low`，`skip_frames(false)` | crate 默认 | 没显式设置（crate 默认） | — | 只作软件回退 |
| Linux GStreamer（linux_hw.rs:459-666） | `nvh26xenc preset=low-latency-hq zerolatency=true gop-size=-1`；VAAPI `target-usage=6 key-int-max=3600 b-frames=0` | VBR，QP 18/19~28 | — | 同上 | VAAPI TU6 不是最快的 TU7，影响很小 |

## 4. 问题 4：关键帧策略与 IDR 分片节流

### 4.1 发现 K1：AMF / MF 有周期 IDR 或 I 帧（其他后端是事件驱动或很长周期）

- **现状** [代码推导]：
  - AMF H.264 `IDRPeriod=300`（amf.rs:686）：连续运动 60 fps 时**每 5 s 一个 IDR**。
  - AMF HEVC/AV1 `GOPSize=600`（560, 464）：约 10 s。
  - MF GOP 300/600（mf_h264.rs 约 717）。
  - NVENC 无限 GOP；VPL 3600；VT 7200。
  - 系统本身已经有事件驱动的 IDR 来源：连接、改分辨率、换桌面、pacer 丢帧（250 ms 去抖，presenter.rs:4377-4385）、停顿恢复（4600 附近）、intra-refresh（NVENC/AMF）。周期 IDR 和这些是重复的。
- **外部依据** [外部数据]：AMF 文档写明 `IDRPeriod = 0` 关闭周期 IDR，`FORCE_PICTURE_TYPE` 的说明要求先把 `IDR_PERIOD` 设为 0（[AMF_Video_Encode_API.md](https://github.com/GPUOpen-LibrariesAndSDKs/AMF/blob/master/amf/doc/AMF_Video_Encode_API.md)，内容已转述）。代码现在一边保留 300 的周期，一边用 `ForcePictureType=2` 强制 IDR（amf.rs 1043-1110 附近），两者在文档层面冲突。
- **方案**：AVC 设 `IDRPeriod=0`。HEVC/AV1 的"无限 GOP"写法要先在 HEVC/AV1 API 文档里核对（`HevcGOPSize` 和 `HevcNumGOPsPerIdr` 的语义），MF 的 `AVEncMPVGOPSize=0` 语义也要核对。
- **收益**：4K AMD 在 WAN 上去掉每 5 s 一次的 IDR 突发。IDR 通常是 P 帧的数倍到十几倍大小（推导，未实测），再叠加 §4.2 的 55/85 ms 节流，周期性卡顿会消失。置信度中高。
- **风险**：低到中。丢包恢复完全依赖显式 IDR 或 intra-refresh，这两条路径已经存在。
- **验证**：用 `BitstreamDump::from_env("host")`（presenter.rs 约 3965）导出码流，统计每分钟 IDR 数和码率时间序列，前后对比；同时看 Viewer 端每隔 5 s 是否还有延迟尖峰。

### 4.2 发现 K2：IDR 和普通 P 帧都被人为节流（主要在 WAN 路径）

- **现状** [代码推导]（presenter.rs:4056-4170）：
  - IDR、非低 RTT、超过 8 个包时，按约 1.25×目标码率摊开发送，上限 **55 ms**（UdpFastPath）/ **85 ms**（QUIC）/ **75 ms**（高丢包）。例子：1080p 的 IDR 150 KB、目标 20 Mbps，摊开时间约 1.2 Mbit / 25 Mbps ≈ **48 ms**。
  - **普通 P 帧**：UdpFastPath、非低 RTT、超过 18 个包时，按 **1.05×** 码率摊开，上限 `min(min_interval, 12 ms)`。大小接近平均值的 P 帧（20 Mbps@60fps 约 41 KB）会被摊到约 **12 ms**。在 Viewer 端，这一帧要到最后一个包到达才算收齐。
  - LAN 低 RTT 时 P 帧不节流，超过 128 KB 的 IDR 最多 8 ms。这条路径没问题。
- **对标**：WebRTC 的 pacer 默认按约 2.5× 目标码率发送（据我所知，本次没有联网核对）。
- **方案**：把系数改成约 2.5×，或者用已有的 `tx_delivery` 测得的交付速率，节流速度取 `max(k×目标码率, 估计的瓶颈带宽×0.8)`；IDR 上限降到约 25~30 ms。已有的 `high_loss_mode` 分支保持不变。
- **收益**：WAN 上 P 帧收齐时间平均约 −5~−7 ms，IDR 约 −20~−40 ms。置信度中。真实收益取决于链路缓冲有多深。
- **风险**：中。在有限速策略的链路上可能出现突发丢包。**这一块属于传输侧，需要和网络负责人一起评审。**
- **验证**：先跑 `chaos_benchmark` 看 p95/p99 帧延迟有没有回归，再做真实 WAN A/B，看 pacer 里每帧"第一个包到最后一个包"的跨度，以及 Viewer 端收齐时间。

## 5. 问题 5：脏区判断

- **Windows** [代码推导]：
  - 只用 DXGI 元数据判断（win_dxgi.rs:2789-2880）。`TotalMetadataBufferSize==0` 或没有 move/dirty rect 时跳过这一帧（2799-2802, 2836-2838），取元数据失败时按全帧处理（2833-2835）。脏区由 DWM 计算，可靠。
  - 剩余风险："有 present 但元数据为 0"的帧会被跳过。只在个别 IddCx 驱动上理论可能出现。**建议只加一个计数遥测，不改逻辑。**
  - 部分拷贝路径（≤48 个矩形、≤25%、没有 move，2878）是"全帧 canvas→ring 拷贝加上脏矩形拷贝"（2920-2953），GPU 拷贝量其实**比直接整帧拷贝略多**。目的是让未变区域保持比特一致、不引入抖动噪声，不是为了省带宽。不用改。
- **Linux 发现 L2（正确性）** [代码推导]：
  - 跳帧用的 `hash_shm_quick` 每 16 行取 1 行，每 64 字节只取第 0、8 号像素，相当于只采样 **1/128** 的像素（linux_capture.rs:418-451）。光标闪烁或单个字符变化可能完全落在采样点之外，于是被判定为"没变化"，**最长 2 s** 后才会被强制发出（1503 附近，`idle_elapsed < 2s`）。
  - ext 后端已经收集了 `frame_damage_rects`，但没有用来做跳帧判断。
  - **方案**：有 damage 时用 damage 判断；没有 damage 时改成逐行全宽哈希（xxh3 一类，4K 33 MB 预计不到 3 ms [需实测]），或者沿用 tile 跟踪器但覆盖全部像素。
  - **验证**：加一个确定性单元测试：只在未采样的行列上改 1 个 8×16 字形，当前代码应该判定为"没变化"，用来证明问题存在；修复后断言能检测到。
  - 收益：消除最长 2 s 的显示陈旧。置信度高。风险低。
- **TileDirtyTracker**（dirty_area.rs:46-140）：每个 tile 采样 4×4 个点，4K 下采样间隔约 30 px。它只用来算 `dirty_area_permille` 这个元数据（Linux 上还会 `.max(1)`），**不会直接导致漏帧**。估错的影响是：小于等于 12‰ 的帧被当成"微脏"，AMF 把 MinQP 提到 24（amf.rs:780-800），画面略软；或者影响运动突发的判定（presenter_helpers.rs:28-31, 348-350）。只影响画质，不影响延迟。
- 文档不一致：`MOTION_BURST_IDLE_REFRESH_DELAY=135ms`（presenter_helpers.rs:31），而 presenter.rs 约 5005 行的注释写的是 350 ms。

## 6. 问题 6：线程切换与锁

- **线程切换** [代码推导]：采集 → LatestFrameSlot condvar → 编码 → `sync_channel(2)` → pacer → socket。走 quinn 时还要再唤醒一次 quinn/tokio 驱动。每帧 **2 次切换**（QUIC 3 次），每次唤醒约几十 µs。
- **每帧锁获取**：
  - 编码线程：`shared_cfg.lock()` 至少 2 次（4394，约 5011 的参数元组），`sent_times_enc.lock()` 2 次（约 4515、约 4750），`udp_fp_enc.lock()`，`frame_slot`。
  - pacer：`udp_fp_pacer`、`nack_cache`、`tx_delivery`、`sent_times`。
  - 采集：每次循环 `cfg_cap.lock()`（2828），`is_occupied` 和 `store`。
  - 这些都是 parking_lot 锁，不竞争时每次几十 ns，每帧合计不到 5 µs。**唯一有实际影响的竞争是 ID3D11Multithread**（见 W2）。
- **合并环节**：把采集和编码合成一个线程只能省约 50 µs，却会失去并行，**不建议**。把编码线程的 1 ms 背压轮询改成事件唤醒属于低优先级（§1.4）。

## 7. 问题 7：延迟估算和理论下限

> 以下全部是**代码推导估算，不是实测**。编码时间来自 [NVIDIA NVENC Application Note（SDK 13.0）](https://docs.nvidia.com/video-technologies/video-codec-sdk/13.0/nvenc-application-note/index.html) 的吞吐表（单引擎、1080p、最高视频时钟）。
> 表里的数字是吞吐。按单帧耗时约等于 1/fps 近似，实际单帧延迟可能更高。

**参考数据** [外部数据]：
- 1080p H.264 Turing：P1 CBR LL 855 fps（约 1.17 ms），P3 约 600 fps（约 1.67 ms）。
- HEVC Turing P1 932 fps，Ada 1055 fps。
- 4K 按像素数 ×4 粗略换算。
- AMF：有社区报告显示，同一台机器 1080p 连续提交约 4 ms，每 16 ms 提交一次约 12 ms（[AMF issue #500](https://github.com/GPUOpen-LibrariesAndSDKs/AMF/issues/500)，用户报告，非官方）。

| 阶段（Windows NVENC） | 1080p60 现状 | 1080p 理论 | 4K60 现状 | 4K 理论 |
|---|---|---|---|---|
| 发现帧的等待 | 有输入约 0.5~1 ms；**无输入约 4~4.5 ms**（p99 约 8~9） | 约 0.05 | 同左 | 同左 |
| Acquire + 元数据 + 光标 + 拷贝 | 约 0.1~0.3 | 约 0.1（到顶） | 约 0.2~0.4 | 约 0.2 |
| 交给编码线程 | 约 0.02~0.05 | 同左（到顶） | 同左 | 同左 |
| VideoProcessorBlt | 约 0.2~0.5 [需实测] | 约 0.2 | 约 0.8~1.5 | 约 0.8 |
| NVENC 编码 | P4 约 1.8~2.3（插值） | P1 约 1.2 | HEVC P2 约 4.5~5.5 | P1 约 3.8~4.3；Ada SFE 约 2~2.5 |
| **合计（采集→码流）** | **有输入约 2.7~4 / 无输入约 6.5~8** | **约 1.6~2** | **约 6~8 / 约 10~12** | **约 5（SFE 约 3.5）** |
| 差距 | 有输入约 1~2 ms（约 40%）；无输入约 5~6 ms（约 75%） | — | 约 1.5~3 ms；配合 SFE 约 4 ms | — |
| WAN 节流（另计） | P 帧约 +11~12 ms；IDR 最多 +48~55 ms | 约 +4~5 / 约 +20 | 同量级 | — |

**其他后端**：
- **AMF 1080p**：估计约 5~13 ms，桌面这种间歇提交的负载可能落在高端（推论来自 issue #500）[需实测]。收取输出用 `QueryTimeout=1` 事件加 3~5 ms 预算（amf.rs:1200-1212），超出部分在下一轮循环里 `poll_pending` 最多再等 4 ms，收取本身额外开销约 1 ms 以内。
- **VPL**：没找到公开延迟数字。代码注释称 2880×1920 下不到 13 ms [代码注释数字]。
- **macOS Apple Silicon**：采集和编码都零转换，基本到顶。
- **Linux 4K**：CPU 拷贝加转换是主要成本，粗估 8~20 ms，置信度低。

**到顶项**：
- DWM 按 VBlank 合成之后帧才可用，这一段不可控。
- 选定 preset 下的硬件编码时间。
- dGPU 上的显存拷贝（约 0.1 ms 级）。
- macOS 的 SCK→VT 零拷贝。

## 8. 优先级（按预期收益/实现风险排序）

| # | 项目 | 收益 | 风险/复杂度 | 置信度 | 位置 |
|---|---|---|---|---|---|
| 1 | W1 自适应空闲轮询（最近有帧时也用 1 ms） | 无输入动态画面平均 −3.5 ms，p99 −7 ms | 低 / 几行 | 高 | presenter.rs:3888-3903 |
| 2 | 先加 `capture_wait_us`（present→acquire）指标 | 让第 1 项可以验证 | 低 | — | win_dxgi.rs:2372 之后 |
| 3 | L2 Linux 跳帧改用 damage 或全像素哈希 | 消除最长 2 s 的陈旧画面 | 低 | 高 | linux_capture.rs:418-451, 1495-1510, 1765-1780 |
| 4 | K1 AMF/MF 去掉周期 IDR（先核对 HEVC/AV1/MF 的写法） | 去掉 5~10 s 一次的 IDR 突发 | 低~中 | 中高 | amf.rs:464/560/686；mf_h264.rs 约 717 |
| 5 | K2 WAN 节流系数改为 2.5× 或按交付速率（跨传输组） | WAN P 帧 −5~7 ms，IDR −20~40 ms | 中 | 中 | presenter.rs:4056-4170 |
| 6 | L1 Linux 事件驱动截屏，去掉 8/24 ms 休眠 | 空闲后首帧约 −12 ms | 低~中 | 中 | linux_capture.rs 同上 |
| 7 | Linux GStreamer 一次取出所有可用 sample（避免 40 ms 超时后永久落后一帧） | 消除可能的 +16.7 ms 永久滞后 | 低 | 中 | linux_hw.rs 约 1320（`timeout_ns`）；appsink `max-buffers=2`（约 1190） |
| 8 | W2 NVENC 等待期间不持锁，或改异步 | 运动时约 −0.5~2.5 ms | 中 | 中 | nvenc.rs:1094-1196 |
| 9 | AMF 非 Polaris 的 VBV 收紧到 2~4 帧（Polaris H.264 >30 Mbps 例外保留） | 减少拥塞时的帧尺寸尖峰；拥塞时收紧 VBV 的逻辑在 Init 之后根本不生效 | 中 | 中低 | amf.rs:372-397, 423-433 |
| 10 | AMF AV1 `QualityPreset` 30→SPEED（先核对枚举） | 未知（AV1 编码时间） | 低 | 低 | amf.rs:441 |
| 11 | NVENC 1080p 从 P4 改 P2/P3 | 约 −0.5~1 ms | 低（画质略降） | 中 | nvenc.rs 约 448-462 |
| 12 | 实测 Intel Mac `MaxFrameDelayCount=1` 是否多一帧 | 可能 −16.7 ms | 低 | 低 | videotoolbox.rs 约 1565 |
| 13 | HDR 合成单 pass shader；CSC 直接读 DXGI 表面，省掉 ring 拷贝 | 约 0.1~1 ms | 中 | 低 | d3d11_csc.rs:735-790；win_dxgi.rs:2909-2963 |
| 14 | 升级 NVENC API 到 12+，在 Ada 上用 SFE（4K HEVC/AV1） | 4K 约 −2 ms | 高 | 中 | nvenc_ffi.rs 全文件 |

## 9. 通用验证方法

1. **指标**：
   - 新增 `capture_wait_us`（DXGI LastPresentTime→Acquire）。
   - 已有的 `encode_latency_us` / `host_pipeline_us`（HostTelemetry，presenter.rs 约 4300-4345）。
   - 已有的 `GPU pipeline split` 和 `AMF ... submit=` 采样日志（lib.rs 约 2700，amf.rs 约 1218）。
   - pacer 每帧首包到末包的跨度（待新增）。
2. **口径注意**：`captured_at` 在各平台的取值点不同。Windows 在 Acquire 之后，Linux 在 SHM 拷贝之后，macOS 在回调时。跨平台对比 `host_pipeline_us` 会失真。
3. **场景**：
   - 无输入 60 fps 视频；
   - 鼠标持续晃动；
   - 终端里停顿后打字；
   - 4K 窗口拖动；
   - WAN 加 chaos 档位。
4. **端到端**：在 Host 屏幕上画 QPC 时间码，用 240 fps 相机同时拍 Host 和 Viewer 两块屏，统计 p50/p95/p99。只有这一项能证明真的变好了，代码推导做不到这一点。
