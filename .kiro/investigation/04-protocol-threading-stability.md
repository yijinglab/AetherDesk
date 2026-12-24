# 04 · 协议设计 / 线程并发模型 / 连接稳定性与看门狗：调查报告

> 范围：`crates/aether-proto/src/lib.rs`、`apps/aether-desktop/src/presenter.rs`（Host）、`crates/aether-viewer/src/lib.rs`（Viewer），以及它们直接调用的 `aether-net` 握手、控制读写和 QUIC 配置。
> 方式：纯只读的静态代码审阅，**没有运行程序，没有实测数据**。
> 证据等级：**【代码】** = 直接由代码确定；**【推导】** = 根据代码逻辑推出的运行行为；**【估算】** = 带假设的数量级估计。本报告里没有【实测】数据，所有数字都要用"验证方法"一栏去确认。
> 行号以本次读到的文件为准。Viewer 的 `feedback_task` 循环位于 `tokio::select!` 宏内部，AST 搜索不可用，那部分行号标"约"。

---

## 0. 优先级总览（收益 / 风险排序）

| # | 级别 | 主题 | 性质 | 主要收益 | 风险 |
|---|---|---|---|---|---|
| F1 | P0 | 视频管线看门狗在静态桌面误触发；没有限频；编码线程卡死时无法升级处理 | 稳定性/带宽 | 空闲会话不再每约 7s 一次 DXGI 重建+IDR；真正卡死时能恢复 | 低 |
| F2 | P0 | Host 控制通道多写者共用 tokio Mutex：等锁 1.2s 丢消息、写 2.5s reset 流、cursor/clip 任务一次失败就永久退出 | 稳定性 | 消除"会话还在但光标/拓扑/剪贴板不再同步"的静默失效 | 中 |
| F3 | P1 | 关键帧请求由 5–6 套机制各自触发，冷却按 RTT 而不是按 IDR 实际送达时间 | 稳定性/带宽 | 中转 4K 场景减少重复 IDR | 中 |
| F4 | P1 | 未知 `ControlMessage` 变体导致整个会话断开 | 协议健壮性 | 版本演进时不再因一个变体断开会话 | 低 |
| F5 | P1 | 超时阈值之间互相矛盾（20s 大于 18s、12s 小于 15s+15s、35s 人工审批） | 稳定性 | 删除实际不可达的分支，重连行为可预测 | 低 |
| F6 | P1 | 反馈流量：每帧数据报 ACK 1–3 份、可靠 FB 约 10 次/s；Host 对重复序号也走完整处理 | 带宽/CPU | 弱网上行省约 30–40 kbps；Host 反馈处理量约减半 | 低 |
| F7 | P2 | 握手与首帧：直连探测串行、每次重连新建 endpoint、UDP 快路径/STUN 在认证后才开始、认证需 2 RTT | 时延 | 失败路径省 0.26–0.56s，中转重连省最多 1.2s，首帧省约 1 RTT | 中 |
| F8 | P2 | `SharedEncoderState` 一个大结构混放 5 类语义；`udp_fastpath` 槽位被 6 个线程加锁 | 可维护性 | 性能收益不到 0.1% CPU（如实说明） | 中 |
| F9 | P2 | 编码线程背压时 1ms 忙等；每秒新建一个 OS 线程探测显示器数量 | CPU 唤醒 | 拥塞时唤醒减少约 90%；绝对 CPU 收益小 | 低 |
| F10 | P3 | CAP 位还剩 6 个；授权掩码多处重复；`PROTOCOL_VERSION` 要求严格相等 | 演进 | 长期可扩展 | 中 |

---

## 1. 问题 1：线程/任务清单与评估

### 1.1 Host（每个会话，`serve_authenticated_peer`，`presenter.rs:229` 起）

**OS 线程（常驻）**

| 名称/位置 | 职责 | 输入 | 输出 |
|---|---|---|---|
| 输入注入线程 `presenter.rs:1990`（`std::thread::spawn`） | `InputInjector`/`SendInput`；输入去重排序（`InputOrderer`）；拖拽合并；卡键 1.8s 释放 | `std::sync::mpsc::sync_channel(512)`（`presenter.rs:300-301`） | `capture_wake.notify()`、`last_user_input_ms` 原子量 |
| 采集线程 `presenter.rs:2613`（MMCSS Games） | DXGI/SCK 采集、光标位置数据报、光标形状、VDD 切换、拓扑 | `shared_cfg`（每轮 1 次，`2830`）、原子标志 | `LatestFrameSlot`（Mutex+Condvar）、`cursor_ctrl_tx`（tokio unbounded）、直接发数据报 |
| 编码线程 `enc_handle` `presenter.rs:4211`（MMCSS） | GPU 色彩转换+硬编、帧率/码率/BDP 信用窗、停滞恢复、1Hz 遥测 | `frame_slot.take_wait`、`shared_cfg`、`frame_sent_times` | `pacer_tx` `sync_channel(2)`（`3933`） |
| 发送节拍线程 `aether-video-pacer` `presenter.rs:3953` | RS-FEC 分片、微节拍发送、NACK 缓存插入 | `pacer_rx` | QUIC 数据报 / UdpFastPath；`frame_sent_times`、`tx_delivery` |
| 音频线程 `aether-audio-host`（`aether-audio/src/lib.rs:93`） | WASAPI 回环采集 + Opus + 冗余 | — | 回调里加锁 `udp_fastpath` 后发数据报（`presenter.rs:5490-5525`） |

**OS 线程（临时）**：假在线显示器探测，每 2.2s 最多 1 个（`presenter.rs:3670`）；显示器数量探测，**每 1s 新建 1 个**（`presenter.rs:3803`）；PTY 读线程，每个终端 1 个（`presenter.rs:5756` 附近，`aether-pty-out`）。

**tokio 运行时**：Host 有 4 个工作线程（`apps/aether-desktop/src/main.rs:1149-1150`、`2381-2382`），外加 blocking 线程池。

**常驻 tokio 任务**

| 位置 | 任务 | 说明 |
|---|---|---|
| `357` | `udp_fp_negotiator` | UDP 快路径监督：中转分配、续期、熔断、重绑定 |
| `549` | 快路径 `rx_task` | 每个 fp 1 个；输入转输入线程、NACK 重传、FB 转 `fb_dgram_tx` |
| `806` | `clip_fwd_task` | 本地剪贴板 → Viewer；**写失败就 `break`** |
| `990` | `ctrl_reader_task` | 控制流顺序读（保证取消安全） |
| `1001` | `ctrl_task` | 所有控制消息 + 60Hz 反馈/ABR/熔断 |
| `1875` / `1889` | 输入 UniStream 接收 | — |
| `1919` | `input_dgram_task` | QUIC 数据报：输入、NACK、FB |
| `2333` / `2358` | 文件/剪贴板/终端 BiStream | — |
| `2584` | `cursor_ctrl_task` | 光标形状、`DisplayTopologyChanged`、`HostNotice`；**写失败就 `break`**（`2585-2597`） |

**按次新建的任务**：每个 Ping 一个 Pong 任务（`1357`，2 次/s）；各种通知（`1452`、`1661`、`1681`、`1743`、`1775`…）；编码线程每秒的遥测 `rt_enc.spawn`（约 `4340-4352`，内部用 `try_lock`）。

**通信方式汇总**：std `sync_channel` 2 条；tokio mpsc 4 条以上；`parking_lot::Mutex` 共享状态 10 把以上；`Arc<Atomic*>` 20 个以上；`tokio::sync::Mutex<SendStream>` 1 把（所有控制写都经过它）。

### 1.2 Viewer（每个会话，`run_viewer_streams`，`lib.rs:4240` 起）

| 名称/位置 | 类型 | 职责 | 通信 |
|---|---|---|---|
| 解码线程 `lib.rs:4542` | OS | 门控、解码、**每帧发 FB 数据报**（`4659-4666`）、PLI 120ms | `BoundedDecodeQueue`（Mutex+Condvar）进；`LatestFrameQueue` + `EventLoopProxy` 出；`ack_notify` |
| `aether-fec-reasm` `lib.rs:4923` | OS | RS-FEC 重组、NACK、停滞槽位淘汰、丢包与排队时延估计 | `sync_channel(1024)` 进，`decode_queue` 出 |
| 音频播放 | OS | `ViewerAudioHandle::spawn_with_mute`（`4288` 附近，未深入） | — |
| UI/渲染 | OS（主线程） | winit 事件循环 `run_viewport_blocking`（`aether-render`，未深入） | — |
| 键盘钩子 `viewer-kbd-hook` | OS | `aether-render/src/lib.rs:8896`（回退时使用） | — |
| tokio | 2 个工作线程 | `lib.rs:686-687`、`2281-2282` | — |
| `peer_bi_accept_task` `4347`（+`4355` 每流 1 个） | task | Host 发起的剪贴板拉取等 | — |
| `dgram_task` `5163` | task | QUIC 数据报分发：视频分片、光标、音频 | — |
| `reliable_video_task` `5219`/`5226` | task | `VideoFrameReliable` 走 UniStream 的回退通道 | — |
| `feedback_task` `5271` | task | **`ctrl_tx` 的唯一写者**：Ping 500ms、可靠 FB、`ctrl_out`、HUD、控制看门狗、管线看门狗、XDP 熔断 | — |
| `input_send_task` `5856` | task | 双路径输入 | — |
| 主 select 循环（约 `6185` 起） | 内联 | 控制读 + `drive_viewport_controls` + 上传 | — |
| `active_udp_fp_task`（约 `6477`）+ `punch_task` | task | 快路径接收，直投 `shard_tx` | — |

### 1.3 评估

- **线程数量合理**【代码+推导】。Host 每会话 5 条 OS 线程，与 Sunshine 的同类拆分（采集、编码、打包发送、控制、音频、输入）大致相当。Viewer 的"重组 → 解码 → 渲染"三段流水线与 Moonlight 的划分一致。**不建议合并**采集与编码：DXGI 用 `timeout=0` 轮询，合并后编码耗时会进入采集循环。重组与解码也不建议合并：4K 的 RS 恢复是毫秒级 CPU 工作，单独线程才能和硬解并行。
- **上下文切换的主要来源是轮询节奏，不是线程数**【估算】。交互期间采集循环 1ms 等待，约 1000 次唤醒/s（`presenter.rs:3893-3902`）；编码线程在背压时 `sleep(1ms)` 循环，约 1000 次/s（`4651`、`4780`、`4797` 附近）。Windows 上每次唤醒约 2–5µs，合计约 0.2–1% 单核。
- **本该独立却共享，造成互相阻塞**：
  1. Host 所有控制写共用 `tokio::sync::Mutex<SendStream>`，见 F2。这导致：大的 `CursorShape` 或剪贴板写入会推迟 Pong，Pong RTT 偏大。Viewer 的 `compute_nack_grace` 取 `max(ping_rtt, path_rtt)`（`lib.rs:4960-4990` 附近），偏大的 Pong RTT 会放大 NACK 等待时间，丢包恢复变慢【推导】。
  2. Host `ctrl_task` 在同一个循环里既跑 60Hz 的 FB/ABR，又**同步执行**一些命令处理：`ClipboardText` 走 `bridge.apply_remote`（`1640` 附近），`SendCtrlAltDel` 走 `aether_input::send_ctrl_alt_del()`（`1690` 附近）。这些调用的阻塞时长未验证，阻塞期间信用窗与 ABR 更新停顿。
  3. Viewer `feedback_task` 串行写所有控制消息，一条大的 `ctrl_out`（例如 1 MiB 剪贴板文本）最多阻塞 Ping 和可靠 PLI 2.5s。数据报 PLI 会先发出，影响因此有限。
  4. Viewer 收到 `UdpFastPathOffer` 后在控制读循环里内联 `await bind_optional_relay`（约 `6455`），绑定期间控制读暂停（应为毫秒级，低优先级）。

---

## 2. 问题 2：热路径锁

### 2.1 Host

| 锁 | 定义 | 加锁方（频率估算，60fps 交互）【估算】 | 持锁内容 |
|---|---|---|---|
| `shared_cfg: Mutex<SharedEncoderState>` | `presenter.rs:263` | **46 处调用**【代码】。ctrl 21 处（`1128,1184,1212,1246,1267,1301,1368,1382,1386,1401,1432,1482,1509,1530,1534,1542,1572,1593,1614,1709,1850`）；采集 12 处（`2626,2830,2943,2968,3056,3159,3251,3518,3543,3631,3642,3765`）；编码 13 处（`4374,4390,4394,4612,4704,4837,4855,4900,4925,4942,5075,5263,5349`）。频率：采集每轮 1 次（`2830`，每秒 125–1000 次）；编码每帧 2–3 次，背压时约 1000 次/s（`4394` 每轮复制整个结构）；ctrl 每条 FB 3–5 次（每秒 180–300 次）。合计约 1.3k–2.5k 次/s | 复制约 150B 的 Copy 结构或改几个字段，约 50–100ns |
| `frame_sent_times: Mutex<VecDeque>` | `295` | 节拍线程每帧推入（约 `4195`）；ctrl 每条 FB 弹出（`1074` 起）；编码每轮 1–3 次遍历，最多 64 项（`4544`、`4620`、`4720` 附近） | 最多 64 项遍历，约 100–200ns |
| `retransmit_cache` | `296` | 节拍线程每帧插入（`4002` 附近）；NACK 时由 `input_dgram_task`（`1931`）和 `rx_task`（`562`）访问 | NACK 时才有竞争 |
| `udp_fastpath: Mutex<Option<Arc<UdpFastPath>>>` | `302-303` | 6 个线程/任务：节拍每帧（`3990`）、编码每轮（`4664`）、采集每次光标数据报（`3832`）、音频 50Hz（`5512`）、ctrl 每条 FB（`1102`）、NACK（`1936`） | 持锁期间还调用 `fp.active_route_snapshot()`/`relay_rtt_us()` |
| `tx_delivery` | `305` | 节拍每帧、ctrl 每条 FB | 很短 |
| `active_monitor_rect` | `290` | 输入线程每批输入（`2115`，最高约 1000 次/s）；采集只在切换时写 | 很短 |
| `capture_wake`（Mutex<u64>+Condvar） | `presenter_helpers.rs:35-72` | 输入每个事件 `notify`；采集每轮 `generation()` 加等待 | 很短 |
| `LatestFrameSlot` | `presenter_helpers.rs:282-316` | 采集每帧写、编码 `take_wait` | 很短 |
| `ctrl_tx: tokio::Mutex<SendStream>` | `294` | 8 个以上写者，见 F2 | **持有期间会执行 `write_all().await`，可长达 2.5s** |
| QUIC 内部 `conn.paths()` | `aether-net/src/lib.rs:321-341`、`516-523` | ctrl 每条 FB 调 2 次（`1100`、`1112`），每次还有 `format!`/`to_string` 分配；编码线程已有 250ms 缓存（`4486-4492` 附近） | 与 quinn 驱动争同一把连接状态锁 |

**结论【估算】**：`shared_cfg` 每秒总持锁时间约 1.3k–2.5k × 约 80ns，即 0.1–0.2ms/s，占用率约 0.01–0.02%，`parking_lot` 自旋阶段基本都能拿到锁。**锁粒度不是吞吐或延迟瓶颈。**真正的问题：
- 语义耦合：一个结构同时装了 ABR 决策、ACK 状态、一次性命令（`switch_monitor`、`pending_vdd_*`、`pending_intra_refresh`）、编解码约束和单向标志（`relay_idle_resumed`、`wan_idle_resumed`）。
- 编码线程用每轮快照 `*shared_cfg.lock()`（`4394`）配合多次单独回写（`4612`、`4704`、`4837`、`4900`、`4925`…），存在"检查-置位"窗口。目前的影响只是 IDR 请求被合并，是良性的【推导】。
- **唯一有实际意义的锁问题是 `ctrl_tx` 这把 tokio Mutex**，因为它在持锁期间执行网络写（F2）。

### 2.2 Viewer

| 锁 | 位置 | 频率 |
|---|---|---|
| `negotiator: Mutex<CodecNegotiator>` | 解码线程每帧 2 次（`4639` 的 `on_frame_decoded`、`4855` 附近的 `on_packet_observed`），外加每 40ms 一次 `poll_probe_timeout` | 约 120–150 次/s |
| `video_dims`、`decoder_label` | 每帧 1 次（`4655`、`4846`） | 60 次/s |
| `udp_fp: RwLock`（`aether-net/src/lib.rs:96-115`） | 每帧 FB 数据报 `read()`、每个 NACK、每个输入事件 | 读锁，没有问题 |
| `last_ctrl_rx_at: Mutex<Instant>` | 每条控制消息（约 `6199`） | 约 10 次/s，可改为 `AtomicU64` |
| `BoundedDecodeQueue` | 每帧 | — |

Viewer 的锁粒度合适。`udp_fp` 已经用了 `RwLock`，Host 对应的槽位还是 `Mutex`。

---

## 3. 问题 3：握手时序与 RTT 估算

### 3.1 现状（完全串行）【代码】

Viewer 一侧（`aether-net/src/lib.rs` 约 2500–2960）：

1. 信令解析（HTTP 查询；失败则 LAN 广播探测 120ms，再查缓存）（约 `2500-2577`）。
2. **每次拨号都新建 `AetherNode`**：首次在 `aether-viewer/src/lib.rs:1051`，**每次重连**在 `lib.rs:1193`。
3. 直连探测串行：同网段 260ms（`2266` 附近）→ 全球 IPv6 300ms（`2376` 附近）。如果 LAN 或 IPv6 拨通但 RTT ≥25/35ms，**会关掉这条已经握手完成的连接**再改走中转。注释写的是"150ms"，代码是 260ms，两者不一致。
4. `endpoint.online()` 最多等 1.2s（`2689`），然后 `connect`，上限 15s（`2694`）。
5. QUIC/TLS 1.3：1 RTT。注意 `initial_rtt(2ms)`（`1371`），首个 PTO 非常激进，可能在 WAN 上产生多余的 Initial 重传，待验证。
6. `open_bi` → Hello → 等 Challenge → 本地计算 PAKE → Response → 等 AuthResult（`2736-2915`）；然后 `open_uni`，再串行发送 `ConfigureAv1`/`RequestCodecTier`/`ConfigureCodec`/`StreamViewport`/`ConfigureStream`/`NegotiateStream`/…（`aether-viewer/src/lib.rs:1083-1120`）。

Host 一侧（`aether-net/src/lib.rs:3022-3308`）：收到 Hello 后才开始计算 PAKE；`AuthResult` 发出后才进入 `serve_authenticated_peer`。在那里**同步**执行 `ScreenEncoder::probe_primary_hw_yuv444()`（`presenter.rs:310-318`，在 async 函数里占住 tokio worker），然后才启动 VDD、DXGI、编码器初始化，以及 UDP 快路径中转分配（`select_fastest_relay_node` + HTTP allocate，`presenter.rs:395-420`）和 STUN 候选收集（`586`）。

### 3.2 时延估算【估算】

记 R 为路径 RTT（QUIC 中转常见 30–80ms）：

- 网络部分：QUIC 1R；Hello 在 1.5R 到达 Host；Challenge 2R 回到 Viewer；Response 2.5R 到达 Host；AuthResult 3R 到达 Viewer。Host 的管线从约 2.5R 开始初始化；Viewer 的流配置在 3.5R 到达 Host。
- **首帧 ≈ 3R + T_init（VDD + DXGI 打开 + 编码器会话，估计 100–500ms，未实测）+ T_idr（4K IDR 传输时间）+ 固定开销。**
- 固定开销：`online()` 最多 1.2s（中转路径、每次新建 endpoint 时）；直连探测失败最多 0.26 + 0.30 = 0.56s；信令解析 1 RTT 起（TLS 冷启动另加）。
- 示例（R = 50ms，直连探测命中失败、中转冷启动）：150ms（3R）+ 最多 1.2s（online）+ 最多 0.56s（探测）+ T_init。网络往返只占小部分，**主要花在串行的固定等待和 T_init 上**。
- PAKE 和 Ed25519 的计算是亚毫秒级，**提前计算基本没有收益**（如实说明）。

### 3.3 可以并行的事情

| 项 | 做法 | 收益【估算】 | 风险 |
|---|---|---|---|
| 直连/中转赛跑 | 直连先起跑 50–100ms，然后中转并发拨号，先成功者胜；RTT 比较移到连接建立之后（多路径已经在做选择） | 失败路径省 0.26–0.56s | 同时发起两次握手，Host 需要容忍重复连接 |
| 重连复用 endpoint | `dial_reconnect_once` 不再每次 `bind_viewer` 新节点（`lib.rs:1193`） | 中转路径每次重连最多省 1.2s 以及中转 WebSocket/TLS 建连时间 | 旧 endpoint 状态可能不干净，需要验证 iroh 路径缓存 |
| Host 认证阶段预热 | 收到 Hello 并通过限流后，并行开始 DXGI 打开、中转 UDP 分配、STUN 收集；认证失败就取消 | 首帧最多提前约 1R + PAKE 往返；快路径更早可用 | **认证前分配资源可被用于 DoS**：只对可信对端或通过限流者做，且只预热便宜的部分（DXGI、STUN），不预热编码器会话 |
| 首组流配置随认证捎带 | Viewer 把 viewport/codec/fps 放进 Response 的扩展字段，Host 第一帧就用正确参数 | 减少开局多余的 IDR；省 0.5–1R | 需要改协议（见 F10） |
| 1-RTT 认证 | 可信对端：用 TLS exporter（RFC 8446 §7.5）代替 Host 下发的 nonce，Viewer 在 Hello 里直接签名，省 1R。PAKE：如果所用 SPAKE2+ 允许 Viewer 先发份额，Hello 就携带 msg_a，省约 0.5–1R | 30–80ms | 改协议；需要密码学复核（绑定 TLS 会话可防重放） |

---

## 4. 问题 4：超时/看门狗/冷却常量总表

| 文件:行 | 值 | 用途 |
|---|---|---|
| `aether-net/src/lib.rs:88-89` | 15s / 15s | Host/Viewer 每个握手步骤的超时 |
| `aether-net/src/lib.rs:2892` | 35s | Viewer 等待 Host 人工审批 |
| `aether-net/src/lib.rs:2266`、`2376`、`2689`、`2694` | 260ms、300ms、1.2s、15s | LAN 直连、IPv6 直连、`online` 等待、connect |
| `aether-net/src/lib.rs:1371-1374` | `initial_rtt` 2ms、keepalive 2s、`max_idle` 18s | QUIC 传输参数 |
| `aether-net/src/lib.rs:6889-6921` | 等锁 1.2s / 写 2.5s（**超时即 `reset(2)`**） | 所有带超时的控制写 |
| `aether-net/src/udp_fastpath.rs:62`、`64` | 400ms / 20s | 快路径打洞保活 / HTTP 续期 |
| `aether-proto/src/lib.rs:987` | 60ms | 输入边沿乱序等待 |
| `presenter.rs:444-447` | 5 / 15 / 45s | 中转不可用时的退避 |
| `presenter.rs:616-621` | 6 / 15 / 30 / 60s | 快路径未确认时的重绑定 |
| `presenter.rs:646`、`741` | 25s | Host 快路径熔断后停用 / 冷却 |
| `presenter.rs:670` 附近 | 15s | 计划内的二次打洞 |
| `presenter.rs:1006`、`1009`、`305` | 30s/500ms、600ms | ACK RTT 窗口最小值、送达速率窗口 |
| `presenter.rs:1121-1129` | 1.2s（丢包 10–35% 时） | 自动帧内刷新节奏 |
| `presenter.rs:1173-1190` | 丢包 ≥55%、≥5 个样本、≥4s，停用 25s | Host XDP 熔断 |
| `presenter.rs:1295` 附近 | 100ms | ABR 最小采样间隔 |
| `presenter.rs:1341-1343` | 2 × ack_rtt，限制在 120–450ms | IDR 防风暴冷却 |
| `presenter.rs:1720-1724` | 500ms / 2s | P2P 候选消息限速 |
| `presenter.rs:2033-2034` | 4ms / 1.8s | 拖拽合并 / 卡键自动释放 |
| `presenter.rs:2236` 附近 | 50ms | 输入线程 `recv_timeout` |
| `presenter.rs:2695-2760` | 25 × 100ms | 打开采集的重试 |
| `presenter.rs:3350` 附近 | 25 × 25ms | 采集轮询错误后中断 |
| `presenter.rs:3606-3607` 附近 | 80ms | 重新获取后的稳定期 |
| `presenter.rs:3617`、`3625` 附近 | 1s / 2.2s | 拓扑检查 / 假在线探测 |
| `presenter.rs:3818` | 240ms | 隐藏光标的刷新 |
| `presenter.rs:3893-3902` | 1ms / 8ms（输入活跃窗口 1.5s） | 采集空闲等待 |
| `presenter.rs:3965` 附近 | 200ms | 节拍线程 `recv_timeout` |
| 节拍线程（`4080-4105`） | 关键帧节拍窗口 55/75/85ms；P 帧 3–18ms | 发送节拍 |
| `presenter.rs:4270` 附近 | 1s / 3s | 遥测周期 / 判定空闲 |
| `presenter.rs:4382-4390` | 250ms；QP 放开 1200/1000/900ms | 节拍丢帧后 IDR 限频 |
| 编码帧率调节器 | 400/700ms | 降档/升档间隔 |
| `presenter.rs:4486-4492` 附近 | 250ms | 路径统计缓存 |
| `presenter.rs:4577-4579` | 4 × RTT + 90ms，限制在 240–480ms | **信用窗停滞恢复，强制 IDR** |
| `presenter.rs:4580-4583` 附近；`aether-media/src/budget.rs:18` | 2 × RTT + 45ms，限制在 35–240ms | 持续积压阈值 |
| `presenter_helpers.rs:16-21` | 38ms / 16ms / 28ms | 排空进入 / 退出 / Host 队列兜底 |
| `presenter_helpers.rs:31` | 135ms | 运动结束后的定格清晰帧，**之后停在 0 FPS** |
| `presenter.rs:5040-5060` 附近 | 2s / 20s / 12s | 空闲后恢复的处理 |
| `presenter.rs:5538`、`5615-5640` | 50ms、120/220ms、6s | 会话收尾 |
| `aether-viewer/src/lib.rs:865` | **12s** | 重连单次拨号上限 |
| `aether-viewer` 重连循环 | 1.0 / 1.6s 退避；最多 18/12 次 | 重连 |
| `aether-viewer/src/lib.rs:4672-4892` | 120ms | PLI 冷却（多处）、可靠 FB 通知 |
| `aether-viewer/src/lib.rs:3919` | 30s | 暂停后释放解码器 |
| 重组线程（`4960-5000`） | LAN 10ms；有丢包时 2 × RTT + 25，限制 30–150；否则 1.25 × RTT + 10，限制 18–65ms；NACK 延迟 2.5/6ms；淘汰附加 12/40ms；统计衰减 40ms | NACK 等待与重组 |
| `aether-viewer/src/lib.rs:5281` | 500ms | Ping / HUD 节拍 |
| `feedback_task`（约 `5600-5645`） | 120ms / 250ms | 可靠 FB 最小间隔 / 帧内刷新请求 |
| `feedback_task`（约 `5645-5668`） | 10s，弱网（视频 3s 内有数据且丢包 ≥15%）延长到 20s | **控制通道静默看门狗** |
| `feedback_task`（约 `5765-5790`） | 会话 ≥8s 且连续 6 个 1Hz tick 为 0 帧 | **视频管线看门狗**，每约 6s 重复 |
| `feedback_task`（约 `5795-5815`） | 0 FPS、丢包 ≥50%、4 个 tick，停用 25s | Viewer XDP 熔断 |
| Viewer 输入（`5869-5870`） | 12ms / 8ms | 指针静止判定 / 轮询 |

### 4.1 冲突、重复触发与无人覆盖的场景

**S1 静态桌面误触发（F1，高置信）**
- 现象：Host 在桌面静止 135ms 后只发一帧定格清晰帧，然后 0 FPS（`presenter_helpers.rs:23-31`；编码器 `5000-5030` 附近的分支）。只移动鼠标不产生桌面帧，因为光标单独走数据报。
- 后果：Viewer 在会话 8s 后，连续 6s 解码数为 0，就发出 `RequestVideoPipelineRestart`。Host 在 Windows 上 `switch_monitor(cur_idx)` 重建 DXGI（`3317-3333`），`capture_epoch+1` 并强制 IDR（`1708-1713`）。解码到这个 IDR 后计数清零，6s 后再次触发。
- 结果：**空闲会话约每 7s 一次 DXGI 重建 + IDR**。【估算】4K IDR 按代码注释约 300KB，平均约 0.3 Mbps，而本该是约 0。
- 依据：从名字看，RustDesk 的 `ClientFirstFrameWatchdog` 针对的是"首帧"；本实现扩展为整个会话，需要确认这是否是有意为之。

**S2 网络故障被误判为管线故障（中置信）**
- XDP 丢包 ≥50–55%：两端熔断在约 4s 各自独立触发，停用 25s。如果回落后的 QUIC 也很差，约 6s 时管线看门狗也会触发，在高丢包链路上重建采集并发一个大 IDR，之后每 6s 重复。

**S3 编码线程卡死时无人处理（中置信，属于空窗期）**
- 如果编码线程卡在驱动调用里（例如 NVENC 挂起），`done_rx` 不会返回，Pong 和遥测照常（遥测在编码线程里，会停；但 Pong 由 ctrl 回，不受影响），所以 10/20s 的控制看门狗**不会触发**。
- 管线看门狗发出的请求只能让采集线程重建，编码线程不会读到 `epoch`，于是画面永久冻结，没有升级手段。

**S4 IDR 重复（中置信）**
- 链路：中转 RTT 150ms，冷却 300ms；4K IDR 约 300KB，节拍线程把它压缩在 ≤85ms 的突发里送出（`4080-4090`），但在 6 Mbps 瓶颈上要排约 0.4s 队，加 RTT 后，送达时间超过 450ms 的冷却上限。
- 过程：Viewer 在等关键帧期间每 120ms 发一次 PLI（`4690-4817`），冷却过期后就引发第二个 IDR。停滞恢复（240–480ms，`4577`）和节拍丢帧 IDR（250ms，`4382`）也各自独立强制 IDR。

**S5 控制通道容忍度不一致（中置信）**
- 设计意图：Viewer 在弱网下容忍 20s。
- 实际：Host 任何一次写超过 2.5s 都会 `reset` 控制流，Viewer 立刻读错误并重连；QUIC 18s 空闲先于 20s 生效。所以 20s 分支在"QUIC 也不通"时达不到。
- 触发条件：`write_all` 只有在约 1 MiB 的流窗口（`aether-net/src/lib.rs:1365`）或 1.5 MiB 的 `send_window` 用满时才会阻塞。现实触发场景是**弱上行（<3 Mbps）上连续同步大剪贴板文本（上限 1 MiB）或大量光标形状**。

**S6 重连上限与人工审批冲突（待验证）**
- 重连单次 12s（`lib.rs:865`）小于人工审批 35s（`aether-net/src/lib.rs:2892`），也小于内部 connect 15s + 每步 15s。需要人工审批的 Host 在重连时一定会超时；每次尝试是否都会在 Host 端重新弹出审批框，未验证。

**S7 其他**
- 管线看门狗的 `zero_frame_ticks` 在暂停期间不清零（影响很小）。
- 非 Windows Host 收到重启请求只会增加 `epoch`，`force_capture_reacquire` 只在 Windows 上生效（`3317-3333`）。
- 重建失败只记日志，没有退避，Viewer 每 6s 无限重试。

---

## 5. 问题 5：控制消息频率与合并

### 5.1 实际频率（60fps 解码）【代码+估算】

| 方向 | 消息 | 频率 | 载荷 | 上线字节（含 UDP/QUIC 开销约 50–60B） |
|---|---|---|---|---|
| V→H | FB 数据报（`lib.rs:4490-4518`） | **每帧 1 次**；丢包 ≥10% 时 2 份；PLI 时 2–3 份 | 12B | 约 70B × 60–120 次/s ≈ **34–67 kbps** |
| V→H | 可靠 `ReceiverFeedback` | 解码期间每 120ms 通知一次（`4669-4673`），外加 500ms 周期（`5689-5709`），**约 8–10 次/s** | 19B 帧 | 约 4–6 kbps |
| V→H | Ping | 2 次/s | 16B 帧 | 约 1 kbps |
| H→V | Pong | 2 次/s，每次新建一个 tokio 任务（`1357`） | 16B | 约 1 kbps |
| H→V | `HostTelemetry` | 1Hz | 约 70–110B（包含每次都发的 `encoder_label` 字符串） | 约 1 kbps |

### 5.2 判断

- **合并 Ping 与 FB、或用 Pong 捎带遥测，节省不到 3 kbps**，单独为此改协议不值得。
- 真正占字节的是**每帧 FB 数据报的冗余份数**。FB 本身是累计确认（`highest_frame_seq`），60fps 下下一份 16ms 后就到，丢一份基本无害。冗余只在帧稀疏（间隔 >50ms）或 PLI 时才有价值。改成"仅在稀疏或 PLI 时冗余"，弱网时上行省约 30–35 kbps（降一半）【估算，中置信】。在 1 Mbps 的移动上行上，这是 3–7% 的带宽。
- 可靠 FB 从约 10 次/s 降到 2 次/s 心跳 + PLI。可以减少丢包时控制流上的过期 FB 重传，避免它们排在 PLI 和其他消息前面造成队头阻塞。
- Host 侧：`ctrl_task` 只跳过 `<` 的旧序号（`1069` 附近），**相同序号的重复份数也会完整处理**一遍，包括 2 次 `conn.paths()` 和 3–5 次加锁。改成跳过相同序号且没有新信息的那份，加上 `conn.paths()` 100ms 缓存，弱网时 FB 处理量约减半。绝对 CPU 约在 0.1–0.4% 单核量级【估算】。
- 对标：libwebrtc 的 transport-cc 反馈按约 50–250ms 自适应间隔发送（默认约 100ms，本次未联网核实）。本项目需要每帧确认来驱动信用窗，所以不建议照搬抽稀，只去掉冗余份数。

---

## 6. 问题 6：CAP 位机制

- 现状【代码】：`u32` 已用 bit 0–25（`aether-proto/src/lib.rs:55-116`），剩 6 个。几处注释写着"Reserved"（`CAP_INTRA_REFRESH`/`AV1`/`FILE_RESUME`），但功能其实已经实现，注释与代码不一致。
- 新增一个能力需要改 5 处：Viewer 的 Hello 硬编码列表（`aether-net/src/lib.rs:2741-2758`）；Viewer 的 `requested_caps`（`aether-viewer/src/lib.rs:697-710`、`1880-1895`）；Host 的 3 份授权掩码（`aether-net/src/lib.rs` 约 3236–3256、3436、3600）。漏改任何一处，能力就静默不生效。
- `PROTOCOL_VERSION` 严格相等（约 `3087`），任何一次提升都会让新旧版本完全不能互连。由于 bincode 枚举只能追加变体，所以只要**只追加变体、不改已有变体的字段布局**，就不需要提升版本。
- 专业判断：短期（还剩 6 位）不必急着动。但在下一次需要改 Hello 时，建议一次做完以下几件：
  1. 把 Host 的授权掩码收敛成一个常量 `HOST_GRANTABLE_CAPS`，Viewer 列表同样收敛成一个常量。
  2. 用 ALPN 做版本协商：同时提供 `aetherdesk/v2` 和 `aetherdesk/v1`，由 Host 选择。这是 QUIC 生态的标准做法，可以避开"Hello 本身没法改"的问题。
  3. v2 的 Hello 改用 `u64` 位图加 `Vec<(u16, Vec<u8>)>` 形式的 TLV 扩展，承载首组流配置和 1-RTT 认证材料。
  4. 引入"特性基线"：例如"基线 3"表示 bit 0–25 全部支持，用来淘汰旧位和旧分支代码。
  5. 前提是先做完 F4（未知变体跳过而不是断开）。

---

## 7. 改进项详述

### F1（P0）视频管线看门狗：静态误触发、无限频、无升级

- **现状与证据**：见 S1/S2/S3。Viewer 看门狗约在 `lib.rs:5765-5790`；Host 处理在 `presenter.rs:1695-1714`；DXGI 重建在 `presenter.rs:3317-3333`；空闲停在 0 FPS 的依据是 `presenter_helpers.rs:23-31`。
- **理论最优/对标**：看门狗必须能区分"健康的静止"和"卡死"。只有 Host 知道采集和编码是否健康，Viewer 只看到 0 帧，两种情况无法区分。
- **改进方案**：
  1. Host 侧（不改协议，可立即做）：维护 `capture_last_ok_poll_at`、`capture_last_error`、`encoder_loop_heartbeat_at` 三个原子量。收到重启请求时：
     - 采集轮询健康、编码心跳新鲜、只是没有新帧：**不重建 DXGI**，最多每 30s 用 `reencode_last_frame` 补发一个关键帧（或者完全忽略）。
     - 采集持续报错：重建 DXGI。
     - **编码心跳超过 2s 未更新**：发 `Disconnect{reason: transport_interrupted}`，结束会话，让 Viewer 带着全新的编码器重连。这是对 S3 的升级处理。
     - 加限频：两次重启之间指数退避 6 → 12 → 24 → 60s。
  2. Viewer 侧：看门狗加门控。最近 3s 内 `rx_video_bytes` 有增长（有数据但解不出来，属于解码问题，交给协商器处理）、或 XDP 熔断/高丢包期间，都不发重启请求。暂停时清零计数。
  3. 中期（改协议）：如果 `CAP_VIDEO_PIPELINE_WATCHDOG` 还没正式发布，可以趁机改语义，让 Host 用心跳消息报告 `{frames_captured, last_capture_age_ms, idle_static}`，Viewer 据此决定是否请求重启。**这一点需要你确认该能力是否已经发布。**
- **量化预期**：空闲会话的重启和 IDR 从约 8.5 次/分钟降到 0【推导，高置信】；空闲时平均下行省约 0.1–0.3 Mbps（4K）【估算，中置信】；编码卡死从"永久冻结"变成"约 6–8s 后自动重连"【推导，中置信】。
- **风险**：判断条件写错会掩盖真正的卡死。心跳只用 `Relaxed` 原子量，开销可以忽略。
- **验证方法**：
  1. Windows Host、静态桌面（无闪烁光标、无动画），连接 120s，统计 Viewer 日志 `requesting Host video pipeline restart` 和 Host 日志 `forced DXGI capture re-acquisition` 的次数。修复前预期约 16 次，修复后应为 0。
  2. 故障注入：在编码线程里用环境变量开关插入无限 `sleep`，确认会话在约 8s 内带着 `transport_interrupted` 重连。
  3. 用 clumsy 制造 60% 丢包，确认不再出现重启请求。

### F2（P0）Host 控制写：单写者任务替代 tokio Mutex

- **现状与证据**：
  - `ctrl_tx` 是 `Arc<tokio::sync::Mutex<SendStream>>`（`presenter.rs:294`）。写者包括 Pong（`1357`）、通知、`ReportYuv444Support`、`ReportActiveCodecTier`、`UdpFastPathOffer`（`514`）、P2P（`586`、`668`、`1743`）、`cursor_ctrl_task`（`2584`）、`clip_fwd_task`（`806`）、遥测（`try_lock`，约 `4345`）。
  - `write_control_msg_locked_bounded` 等锁 1.2s 后直接丢弃消息，写 2.5s 后 `reset` 整条流（`aether-net/src/lib.rs:6889-6921`）。
  - `cursor_ctrl_task` 和 `clip_fwd_task` 一次失败就 `break`。光标形状、拓扑变化、`HostNotice` 因此在本会话内不再发出。
  - 遥测用 `try_lock`，锁忙时直接丢；而 Viewer 的控制看门狗正是靠 Pong 和遥测判断存活。
- **对标**：Viewer 自己已经是单写者模型（`feedback_task` 独占 `ctrl_tx`，`lib.rs:5271`）。Sunshine 的控制通道也是单线程事件驱动。
- **改进方案**：Host 改为一个 `ctrl_writer` 任务独占 `SendStream`，前面接 3 条队列：
  - 高优先级（Pong、`ReportActiveCodecTier`、`ReportYuv444Support`）；
  - 中优先级（遥测、拓扑、通知），只保留最新一条；
  - 低优先级（光标形状、剪贴板、候选）。
  
  其他写者只做 `try_send`，不再等锁，也不再因失败 `break`。写超时策略按消息类别区分：大载荷超时只取消该消息（剪贴板文本建议改走 BiStream），不 reset 控制流。只有连续多次超时或总静默达到阈值才判定断线，阈值与 F5 统一。Pong 改为在写者内部直接回，不再每次新建任务。
- **量化预期**：消除 S5 的触发路径，以及"会话还在但光标/拓扑/剪贴板失效"的静默故障【推导，高置信，针对机制】；Pong RTT 不再包含等锁时间，NACK 等待时间更准确【推导，中置信】。
- **风险**：需要保证消息的相对顺序，例如 `ReportYuv444Support` 必须在相关 `HostNotice` 之前，同一优先级内保持 FIFO 即可满足；改动涉及约 20 处调用点。
- **验证方法**：
  1. 用 clumsy 把上行限到 1.5 Mbps，连续复制两次 1 MiB 文本，观察修复前是否出现 `control stream write timed out` 以及光标形状停更；修复后应不断线、光标正常。
  2. 在会话中统计等锁超时次数（新增计数器），修复后应恒为 0。

### F3（P1）统一关键帧仲裁

- **现状**：PLI 120ms（Viewer 多处）、IDR 冷却 120–450ms（`1341`）、停滞恢复强制 IDR（`4577-4619`）、节拍丢帧 IDR（`4382-4391`）、快路径切换 IDR（`4704`）、重启 IDR（`1708`）、epoch IDR（`4837`）。各自独立判断，见 S4。
- **方案**：在编码线程内建一个 `KeyframeArbiter` 状态机：`Idle` → `InFlight{seq, deadline}`，其中 `deadline = 送完时刻 + srtt + 字节数 / 速率 × 1.5`。只有 IDR 的 seq 被 ACK，或者超过 deadline，才接受新请求。所有来源只登记请求原因（便于统计），不直接置 `force_keyframe`。
- **预期**：中转/弱网 4K 场景下，重复 IDR 减少【推导；比例需实测，置信度低到中】。
- **风险**：如果 deadline 估得过大，真正需要恢复时会更慢；下限保持 120ms。
- **验证**：统计每分钟各原因触发的 IDR 次数和 IDR 字节占比；在 150ms RTT、6 Mbps、5% 丢包的 netem 条件下做 A/B。

### F4（P1）未知控制消息不再断开会话

- **现状**：`read_control_msg_bounded` 在帧完整读出之后才解码（`aether-net/src/lib.rs:6935-6960`）；解码失败返回 `Err`，Host `ctrl_task` 因此断开（`presenter.rs:1022-1033`），Viewer 走 `ctrl_rx_err` 分支。
- **方案**：区分帧错误（长度、IO 错误，仍然致命）和 bincode 解码错误（记日志并跳过；连续 N 次再判定致命）。帧已经完整读出，所以跳过是安全的。
- **预期**：以后漏做能力门控，也不会让旧版本断开【推导，高置信】。
- **风险**：会掩盖真正的协议错位；用计数器加阈值兜底。
- **验证**：单元测试注入一个未知变体 tag 的帧，确认后续消息照常被读出。

### F5（P1）超时阈值统一

- **方案**：建一张单一的常量表（放在 `aether-net` 里）。满足以下约束：控制看门狗 < QUIC `max_idle`（例如 8/15s 对 18s，或者把 idle 调到 25s）；重连单次上限 ≥ connect + 2 步握手，或者在重连路径上把内部超时缩短到能放进 12s；人工审批场景下重连跳过审批或单独延长上限（**需要确认产品意图**）。修正 LAN 探测注释（150ms 与 260ms）。
- **验证**：针对每条约束写断言型单元测试，例如 `const_assert!`。

### F6（P1）反馈流量与 Host 反馈处理

- **方案**：见 5.2。FB 数据报冗余只在 `帧间隔 > 50ms` 或 PLI 时启用；可靠 FB 降到 2 次/s + PLI；Host 跳过相同序号且无新信息的 FB；`ctrl_task` 内 `conn.paths()` 加 100ms 缓存。
- **预期**：弱网上行约 −30 kbps；Host FB 处理约 −50%【估算，中置信】。
- **风险**：冗余减少后，在 FB 数据报恰好全丢时，信用窗回收会慢一些；`stall_timeout`（240–480ms）可以兜底。
- **验证**：用 Wireshark 按包长 12B 载荷统计上行 FB 包率；在 10% 和 30% 丢包下比较 FPS 和停滞恢复次数。

### F7（P2）握手与首帧

- **方案与收益**：见 3.3。建议按顺序做：重连复用 endpoint → 直连/中转赛跑 → Host 认证期并行做中转 UDP 分配和 STUN → `probe_primary_hw_yuv444` 改用 `spawn_blocking` → 首组配置捎带（改协议）→ 1-RTT 认证（改协议，需密码学复核）。
- **验证**：在 Viewer 侧对每个阶段打时间戳（signal、bind、online、probe、quic、hello、auth、first_frame），在 LAN、跨运营商中转、双栈 IPv6 失败三种场景下各连 20 次，取 P50/P95。

### F8（P2）`SharedEncoderState` 拆分与快路径槽位

- **方案**：
  - ACK 类字段（`highest_acked_seq`、`last_ack_at_us`、`ack_rtt`、`min`、`queue`）改为原子量；
  - 一次性命令（`switch_monitor`、`pending_vdd_*`）改用发往采集线程的 channel；
  - `force_keyframe` 与 `pending_intra_refresh` 并入 F3 的仲裁器；
  - 配置部分（决策、编解码约束、`max_output`、tier）用 `ArcSwap` 并带版本号；
  - Host 的 `udp_fastpath` 槽位改为 `ArcSwapOption`。
- **预期**：可维护性提升，减少"检查-置位"窗口；**性能收益不到 0.1% CPU**【估算】。
- **风险**：中等，涉及 46 处调用点。建议排在 F1–F3 之后，并且要有回归测试覆盖。
- **验证**：现有单元测试；用 4K60 回放对比编码帧率曲线。

### F9（P2）轮询与线程抖动

- **方案**：编码线程在背压时改为等待 ctrl 线程在 ACK 前进时发出的 Condvar 通知，超时上限 2ms，替代 `sleep(1ms)` 循环；显示器数量探测改为一个常驻 worker，不再每秒新建线程。
- **预期**：拥塞期编码线程唤醒约 −90%；节省约 1 次线程创建/秒。绝对 CPU 收益小【估算】。
- **验证**：Windows ETW/WPA 统计 CSwitch 次数；在 5 Mbps 限速下拖动窗口，比较前后差异。

### F10（P3）CAP 版本化

- 见第 6 节。

---

## 8. 分步实施计划

1. **阶段 0：可观测性（1–2 天，无行为变化）**
   新增计数器并输出到 HUD 或诊断包：重启请求的收/发次数、各原因 IDR 次数、控制写等锁耗时和超时次数、写 reset 次数、FB 接收速率与重复率、各握手阶段时间戳。搭建 clumsy（Windows）或 netem 场景脚本：静态桌面、60% 丢包、1.5 Mbps 上行、150ms RTT。
2. **阶段 1：P0（约 1 周）**
   F1 Host 侧限频、健康判断、编码心跳升级处理，以及 Viewer 门控；F2 单写者控制任务，cursor/clip 任务不再因失败退出。每项都用阶段 0 的场景回归。
3. **阶段 2：P1（约 1 周）**
   F4（最小改动，先做）→ F5 阈值表 → F6 → F3。
4. **阶段 3：P2**
   F7 中不改协议的部分 → F9 → F8。
5. **阶段 4：P3，与下一次协议升级一起做**
   ALPN v2 + Hello 扩展（首组配置、1-RTT 认证、心跳语义），同时收敛授权掩码。

---

## 9. 局限与未完成

- 没有任何运行时实测，所有数字都是代码推导或估算。
- 没有查看 git 历史（无 shell）。d0b95f1 的判断只基于当前代码状态。
- 没有深入阅读：`aether-render` 的渲染与 UI 线程模型、`udp_fastpath` 内部（静默 4s 计时器、`bind_optional_relay` 耗时）、`AbrController`、`ClipboardBridge` 和隐私遮罩的线程数、`send_ctrl_alt_del` 与 `apply_remote` 的阻塞时长、所用 SPAKE2+ 是否允许 Viewer 先发份额。
- Viewer `feedback_task` 位于 `tokio::select!` 宏内，那部分行号是按读取位置推算的近似值。
- 对标内容（RustDesk 看门狗针对首帧、libwebrtc transport-cc 的反馈间隔）本次没有联网核实，引用时按中低置信对待。
