# 网络传输 + FEC + ABR 子系统调查报告（02-network-fec-abr）

> 范围：`aether-net`、`aether-media`、`aether-proto`、`aether-relay`、`aether-signal`、`presenter.rs`/`presenter_helpers.rs`、`aether-viewer`。纯只读调查。
> 标注约定：**[实测]** 仓库中的真实运行数据；**[断言上限]** 测试 assert 的阈值，只能说明真实值不超过它；**[代码推导]** 由常量和逻辑计算得出；**[未知]** 代码里无法确定。

## 0. 数据来源说明

- `crates/aether-media/tests/chaos_benchmark.rs` **不含任何测得数字**。p50/p95/p99 只以 `eprintln!` 打印，再用 `assert!` 卡上限。CI 在 `.github/workflows/build-windows.yml` 里用 `cargo test -p aether-media --test chaos_benchmark -- --nocapture` 运行，真实数字只存在于 CI 日志。
- 各测试的断言上限 [断言上限]：

| 测试 | 链路 | 断言 |
|---|---|---|
| `chaos_step_bandwidth_20_to_4_to_15_mbps` | 20→4→15 Mbps，单程 12/18/12 ms，第二阶段 1% 丢包，队列 220/120/220 KB | 完成率 ≥94%，第二阶段尾段平均 ≤5200 kbps，第三阶段末 ≥6000 kbps，p50 ≤45 ms，p95 ≤230 ms |
| `chaos_loss_80ms_rtt_with_idr_bursts` | 14 Mbps，RTT 80 ms，5% 伯努利丢包 | 完成率 ≥98%，所有 IDR 必须到达，p95 ≤165 ms，p99 ≤240 ms |
| `chaos_extreme_25pct_cross_isp_loss_fec_nack_resilience` | 26 Mbps，RTT 50 ms，25% 丢包，Gilbert-Elliott 保持概率 0.3 | 完成率 ≥93%，p95 ≤210 ms |
| `chaos_vpn_derp_high_rtt_tier_guard_prevents_lan_bufferbloat` | 6 Mbps，RTT 160 ms，2% 丢包 | 完成率 ≥94%，最终码率 ≤7500 kbps |

- **仿真本身的偏差**（会让结果偏乐观）：
  - 喂给 ABR 的排队时延是 `stats.estimated_queuing_delay_us.max(q_us)`，`q_us` 是链路的真实排队时延（`link.queue_delay_us`）。
  - `note_sender_backlog()` 同样由 `q_us > 60ms` 这个真值触发。
  - 测得的 RTT 等于 `base*2 + q_us`，没有解码时间和 ACK 批处理带来的噪声。
  - 始终 `is_direct=true`，MTU 固定 1200，帧大小严格等于目标码率（没有编码器码控滞后），没有 QUIC 和路径切换。
- **获取真实数字**：在本地运行上面的命令，抓取 `[chaos_step_20_4_15] completion=... p50=... phase2_avg=... phase3_end=...` 这几行。

---

## 1. 架构质疑：QUIC（iroh）与 UdpFastPath 双栈并存

### 现状与证据
- **QUIC 侧**：自定义拥塞控制 `AetherRealtimeCc`，是 CUBIC 加上空闲衰减和时延梯度保护（`aether-net/src/lib.rs:1003-1016` 常量，`:1352-1377` 传输配置）。
  - 关键值：初始窗口 64 KiB，WAN 窗口上限 `CC_WAN_MAX_WINDOW_BYTES=320 KiB`，`CC_DELAY_FREEZE_INFLATION=25ms`，`CC_DELAY_BACKOFF_INFLATION=50ms`。
  - `initial_rtt=2ms`，`keep_alive_interval=2s`，`max_ack_delay=1ms`，datagram 发送缓冲 1 MiB。
  - **注释与代码不一致**：`lib.rs:~983-1000` 的注释写的是"上限 768 KiB、65 ms 冻结、110 ms 回退"，代码是 320 KiB / 25 ms / 50 ms。
- **UdpFastPath 侧**：没有任何拥塞控制，`try_send_datagram`（`udp_fastpath.rs:1513-1535`）和 `try_send_datagrams_batch` 都是直接发送。限速完全靠 Host 的 pacer 线程（`presenter.rs:~3934-4170`）按 ABR 目标码率分块调度。
- **视频走哪条路**（`presenter.rs` pacer）：
  - `active_udp_fp` 就绪时走 UdpFastPath，只受 ABR 和 pacer 控制。
  - 否则走 `conn.send_datagram`，在 ABR 和 pacer 之外还要叠加 QUIC 的 cwnd 和 datagram 缓冲。缓冲剩余空间小于"帧大小 + 128 KiB"时整帧丢弃，见 `CURSOR_INPUT_DGRAM_RESERVE_BYTES`。
- **快速通道的拆建**：`presenter.rs:~337-760` 的 negotiator 中：
  - `should_prefer_quic_direct` 为真时拆掉快速通道，然后 `sleep(1s)` 再轮询（`~399`）。
  - 快速通道活跃期间，每个 400 ms 的 tick 检查一次，为真就 `break` 拆除（`~610`）。
- **为什么需要 UdpFastPath（从代码推断的动机）**：
  1. iroh 中继是 QUIC-over-WebSocket-over-TCP，有队头阻塞和 bufferbloat（`lib.rs:~983-1000` 注释、`abr.rs` 中 Tier5 的说明）。
  2. 需要自研生日攻击式打洞和 UPnP/PCP 端口映射（`udp_fastpath.rs:2247-2717`）。
  3. 需要 XDP 加速的 UDP 中继（`aether-relay/src/udp_relay.rs`）。

### 相互干扰 [代码推导，置信度中高]
- **两套速率控制串联**：在 QUIC 路径上，ABR/pacer 和 QUIC CUBIC 叠加。在快速通道上，QUIC 的 CC 完全看不到视频流量。`should_prefer_quic_direct` 用的是 QUIC 那条几乎空闲路径的 RTT（只有 2 s keepalive 和控制消息），反映不出视频造成的排队。
- **路径判断分散在 7 处，阈值各不相同：**

| 位置 | 阈值 / 偏置 |
|---|---|
| `quic_path_score_ns` + `AetherLatencyPathSelector`（`lib.rs:~395-515`） | LAN −8 ms，P2P-v6 −6 ms，P2P −5 ms，VPN 0；切换迟滞 5 ms（`QUIC_PATH_SWITCH_HYSTERESIS_NS`） |
| `is_fast_direct_path` / `should_prefer_quic_direct`（`lib.rs:~505-556`） | LAN <35 ms，VPN <45 ms，P2P <95 ms；丢包 ≥50‰ 直接否决；覆盖网 VPN 需快 3 ms，原生直连容忍 +2 ms；**无驻留时间** |
| `should_promote_direct_over_relay`（`udp_fastpath.rs:819-861`） | 原生 +2 ms，覆盖网 −3 ms，对 TCP 中继 +5 ms；上限 95/120/250 ms |
| `should_keep_direct_over_relay`（`:866-885`） | 原生 +10 ms，覆盖网 +6 ms，≥150 ms 强制放弃 |
| `route_cost_us`（`:~1620`）+ 晋升门槛 2.5 ms（`:~1795`） | LAN −3 ms，v6 −1 ms，VPN +3 ms |
| `NetworkTier::classify_with_rtt`（`abr.rs:32-48`） | LAN <25 ms、VPN <12 ms 算 Tier1 |
| 建连时 `try_same_lan_direct` / `try_global_ipv6_direct` | RTT ≥25 / ≥35 ms 时丢弃已建好的连接 |

  "真 LAN"的定义同时有 5、8、15、25、35 ms 五种。
- **震荡风险**：`should_prefer_quic_direct` 每个样本都用最新的 `live_loss_permille` 判断。这个值来自 Viewer 每 40 ms 减半一次的计数器（`aether-viewer/src/lib.rs:5140`），噪声很大。丢包率在 5% 上下徘徊时，会出现 "拆除快速通道 → 1 s 后重新申请中继会话、重新打洞 → 再拆除" 的循环。每次网络等级上升还会触发 `abr.on_tier_upgrade`，把码率抬到 `min(40 Mbps, 等级上限)`（`abr.rs` `on_tier_upgrade`，约 370–395 行）。

### 双栈开销（第一性原理）[代码推导]
- **每个分片多出的字节**：
  - 快速通道每包加密层开销 40 B：会话 ID 8 + 序号 8 + SipHash 8 + GCM tag 16。
  - QUIC 直连短包头开销约 19–31 B：1 B 标志 + 连接 ID（**[未知]**，取决于 iroh/noq 配置，quinn 默认 8 B）+ 包号 1–4 B + DATAGRAM 帧类型 1 B + tag 16 B。
  - 所以**直连路径上快速通道每包多 10–20 B（0.7–1.4%）**。中继路径上快速通道更省：iroh 中继还要加中继帧、WebSocket、TLS 记录、TCP 头，而且有队头阻塞。
- **切换决策延迟**：见第 6 节。直连↔中继 0.4–2 s，快速通道开↔关 1–3 s，直连失效最长 1.6 s。
- **CPU**：AES-256-GCM 用 AES-NI 时约 1 µs/包，SipHash（只算 32 B）约 15 ns。40 Mbps（约 3600 包/s）约占 0.4% 单核。同一时刻只有一条路径承载视频，加解密并不翻倍。**可以忽略。**
- **内存**：
  - 快速通道 v4/v6 各申请 2 MiB 发送缓冲和 4 MiB 接收缓冲，最多 12 MiB 内核内存（`udp_fastpath.rs:~1060-1075`）。
  - 打洞时的生日攻击辅助 socket 最多 192 个，按注释约 9 MiB，3.6 s 后释放（`BIRTHDAY_AUX_TTL`）。
  - QUIC：send_window 1.5 MiB，receive_window 4 MiB，datagram 缓冲 1 MiB + 512 KiB。
- **后台流量**：中继 keepalive 每 400 ms 一个 41 B 包（约 0.8 kbps），直连探测每 400 ms，中继 ping 每 1.2 s，HTTP 续约每 20 s（每次新建 TLS）。

### 更简单的替代方案
| 方案 | 保留 | 丢失 / 代价 | 评估 |
|---|---|---|---|
| A. 只用 QUIC datagram，调好 CC | 一套状态，QUIC 直连包头更小 | XDP UDP 中继（iroh 中继只有 TCP/WS）、生日攻击打洞；要做 iroh 自定义 transport 或多路径 | 工作量大，风险高 |
| B. **媒体面统一走 UdpFastPath，QUIC 只承载控制/认证/可靠流（推荐）** | 所有现有功能 | QUIC 直连"干净"时**不再拆除快速通道**，改用 `bind_optional_relay(None)` 的纯直连模式继续承载视频；路径判断收敛到一个打分函数并加驻留时间；ABR 成为媒体唯一的速率控制者 | 中等工作量，风险中低 |
| C. 完全不用 QUIC 的 CC | — | 控制流、可靠流仍需要 CC | 不可行 |

- **方案 B 的预期收益** [代码推导，置信度中]：去掉 1 s 轮询和 HTTP 重新申请造成的切换空窗，正常情况下 1–3 s；去掉开关循环引起的等级重置和码率跳变；路径判断从 7 处减到 1 处。直连时每包多付 10–20 B（约 1%），可以接受。
- **风险**：QUIC 直连和快速通道直连各自打洞，存在 NAT 映射竞争；需要回归 LAN、VPN、CGNAT 场景。
- **验证**：给每次路径切换打带时间戳的日志（切换原因、两侧 RTT、拆建耗时）。在 `netem` 下让丢包在 3–7% 之间往复，统计每分钟切换次数；当前预计大于 0，目标为 0。

---

## 2. 协议开销

### 现状与证据
- `VideoShardHeader` 20 B（`aether-proto/src/lib.rs:148-196`）：类型 1、标志 1、`stream_id` 2、`frame_seq` 4、`data_shards` 2、`total_shards` 2、`shard_index` 2、`payload_len` 2、`capture_ts_us` 4。
- 快速通道封装（`udp_fastpath.rs` `seal_packet_into` 约 1288–1328 行）：`[会话 ID 8][序号 8][SipHash 8][密文][GCM tag 16]`。SipHash 只覆盖密文前 16 B（`MAC_PAYLOAD_PREFIX_LEN`）。
- 每条路由的载荷上限 `recommended_max_payload`（`:~1333-1356`）：LAN 1400，IPv4 P2P/中继 1340，IPv6/VPN 1180。
- 分片大小 `(mtu-20)&!1`（`packetizer.rs:32-39`）。**最后一个数据分片补零到满长度**（`packetizer.rs:~106-109`）。接收端要求每个分片长度都等于 `slot.shard_size`（`reassembler.rs` `push_datagram_decoded` 中的形状校验）。

### 每包开销 [代码推导，置信度高]
| 路由 | 分片载荷 | 视频头 | 快速通道头 + tag | UDP/IP | 线上总长 | 开销占比 |
|---|---|---|---|---|---|---|
| LAN (v4) | 1380 | 20 | 24+16 | 28 | 1468 | 88/1468 = **6.0%** |
| P2P/中继 (v4) | 1320 | 20 | 24+16 | 28 | 1408 | 88/1408 = **6.25%** |
| IPv6/VPN | 1160 | 20 | 24+16 | 48 | 1268 | 108/1268 = **8.5%** |

- **补零开销**：平均每帧补半个分片（约 660 B）。60 fps 时约 317 kbps：占 10 Mbps 的 3.2%，40 Mbps 的 0.8%，3 Mbps@30fps（K≈10）的 5.3%。**网络越弱，占比越高。**

### 理论下限
- 一个认证加密方案的最小开销：1 B 类型/标志 + 4 B 截断包号（nonce 由包号推出，接收端按窗口还原高位）+ 16 B tag，约 21 B。也可以用 12 B tag（NIST SP 800-38D 允许），约 17 B。
- 直连路径上，SipHash 8 B 是冗余的（GCM 已经认证过）。会话 ID 可以缩到 2–4 B，序号可以缩到 4 B。中继路径上，SipHash 仍然需要：中继没有 E2EE 密钥，靠它做门控。
- 视频头中，`stream_id`（恒为 1）、`data_shards`/`total_shards`、`capture_ts` 是每帧常量，可以改用 1 B 的 K/M 编码。可压缩到约 10–12 B。

### 改进方案（按收益/风险排序）
1. **不再给最后一个数据分片补零**。线上只发真实长度，接收端补零后再做 RS 解码。校验分片的 `payload_len` 已经携带尾部真实长度。需要新增一个能力位协商。收益 0.8–5% 带宽（置信度高），风险低。
2. **直连路径用短包头**：去掉 SipHash，序号 4 B，会话 2 B，每包省约 18 B（约 1.3%）。风险中等（协议版本、重放窗口）。
3. **视频头压缩**到约 12 B，每包省 8 B（约 0.6%）。风险中等。
4. GCM tag 缩到 12 B 只省 0.3%，**不建议**。

- **验证**：新增单元测试，对各种帧长断言 `sum(datagram.len())` 的变化，并用 `chaos_benchmark` 断言完成率不回退。

---

## 3. FEC 调参是否科学

### 现状与证据
- **ABR 曲线**（`abr.rs:663-692`）：
  - 保底值：严重拥塞 0.15；免检（RTT <5 ms 的 LAN 或 Tier5）0；**直连 0.15**；中继 0.08。
  - 曲线：≤5‰ 取 `max(保底, 0.08)`；≤50‰ 取 `p·1.85+0.08`，夹在 `[max(保底,0.10), 0.20]`；≤150‰ 取 `p/(1-p)·1.45+0.08`，夹在 `[0.18, 0.38]`；更高时取 `p/(1-p)·1.55+0.12`，夹在 `[0.38, 0.95]`。
- **发送端二次调整**（`presenter_helpers.rs:194-223`）：
  - IDR：ABR 比例 ≤0.085 时用 0.15，否则 `×1.25`，夹在 `[0.25 或 0.30, 1.10]`。
  - 快速直连且 RTT <5 ms 的 P 帧：上限 0.05。
- **校验分片数**：`ceil(K·r).max(1)`；比例 ≥0.35 且 K ≤6 时额外加量（`packetizer.rs:49-67`）。
- **丢包估计**：Viewer 每 40 ms 把计数器减半（`viewer lib.rs:5140`，`reassembler.rs` `snapshot_and_decay_stats`）。Host 合并一批反馈时**取最大值**（`presenter.rs:~1050`，`fb.loss_rate_permille.max(...)`），估计偏高。
- **模型**：曲线只吃平均丢包率，没有突发长度输入，接收端也不统计连续丢包长度。注释里说的 "Binomial / Gilbert-Elliott" 只是经验系数，不是由模型推出的。

### 对比"99.9% 帧交付所需最小 FEC"（只算 FEC、不算 NACK，伯努利丢包）[代码推导，置信度高]

典型 P 帧取 10 Mbps@60fps，约 20.8 KB，P2P MTU 下 K=16。最小 M 定义为满足 P(丢包数 > M) ≤ 1e-3 的最小值。

| 丢包 | 理论最小 M | 当前·直连公网 | 当前·中继 | 当前直连的 FEC 单独失败率 | 结论 |
|---|---|---|---|---|---|
| 0% | 0 | r=0.15 → **M=3（18.75%）** | r=0.08 → M=2（12.5%） | 0 | 直连多花 18.75%，中继多花 12.5% |
| 1% | 2（12.5%；M=1 时失败率 1.2%） | 0.15 → M=3 | 0.10 → M=2 | 0.0035% | 直连多 1 片（6.25%），中继刚好 |
| 5% | 5（31.25%；M=4 时 0.25%） | 0.1725 → M=3 | 同左 | **1.33%** | FEC **不足**，靠 NACK 兜底（多 1 RTT） |
| 20% | 13（81.25%；M=12 时 0.145%） | 0.5075 → M=9 | 同左 | **1.73%** | FEC **不足**，靠 NACK 两轮兜底 |

- **IDR**（K=46，约 60 KB）：直连公网在 **0% 丢包**时，ABR 比例 0.15 > 0.085，走"有损"分支被夹到 0.30 → M=14（30.4%）。理论值为 0；1% 丢包时最小 M=4（8.7%）。
  - **这和函数注释写的"干净 WAN 用 0.15"相反，属于阈值错配。**（置信度高）
- **小帧**：K=1 时只要比例 >0.001 就会有 1 个校验分片，额外开销 100%。绝对字节数很小，影响不大。

### 结论
- **低丢包区过度保护**：0–1% 是最常见的工况，多花 6–19%。
- **高丢包区刻意不足，靠 NACK 补**：这是合理的 FEC+NACK 混合设计，但没有按"时延预算 × RTT"推导，而是用固定系数。
- **估计器噪声大**：有效窗口约 80 ms。10 Mbps 时约 76 个数据分片，1% 丢包下标准差约 1.1%，和均值相当。FEC 比例会在保底值和 0.155 之间来回跳。

### 改进方案
1. **保底值改为"K≥8 时 1 个校验分片，K<8 时为 0"**，直连和中继统一，去掉 0.15。同时把 IDR 阈值 0.085 改为判断"实测丢包是否为 0"。
   - 收益：0% 丢包直连公网，P 帧省 12.5 个百分点，IDR 省约 23 个百分点（置信度高）。
   - 代价：真实丢包 0.1% 时，M=1 下帧失败率约 C(17,2)·1e-6 ≈ 0.014%，可以忽略。
2. **改用较长窗口的丢包估计**：EWMA 0.5–1 s，或用 Beta 后验，取上置信界来定 FEC。Host 合并反馈改为加权平均，不再取最大值。收益：FEC 比例和 `should_prefer_quic_direct` 的抖动明显下降（定性，置信度中）。
3. **在重组器里统计连续丢包长度**，用 Gilbert-Elliott 两个参数估 RS 失败尾概率，再按 "D_budget/RTT ≥ 1" 决定 FEC 与 NACK 的分工。工作量中等，风险中低。

- **验证**：
  - 在 `chaos_benchmark` 里增加 `wire_bytes / video_bytes` 统计，以及 0%/1%/5%/20% 四组场景。
  - 先把仿真里的排队时延真值换成重组器的估计值，再比较改动前后的完成率和 p95。
  - 新增纯函数测试，断言"0% 丢包直连公网时校验分片数 ≤1"。

---

## 4. ABR 控制环路

### 现状与证据
- **不是 PID**：这是基于规则、带冷却门控的多信号 AIMD（`abr.rs` `on_path_sample_at`）。
- **信号**：排队时延的 EWMA（权重 3/4）、相对 30 s 窗口最小值的 RTT 膨胀、丢包、发送端积压、按投递速率估算的容量。
- **拥塞判定**：
  - 严重：排队或 RTT 膨胀 >25 ms，或有积压。
  - 中等：>10 ms。
  - 需要连续 2 个（严重）或 3 个（中等）样本确认；积压则立即生效。
- **降速**：系数 ×0.70（积压）、×0.80（严重）、×0.88（中等）；`BACKOFF_COOLDOWN=350ms`（`abr.rs:117`）；**单步最多减半**；目标取 投递速率×0.85（`DELIVERY_HEADROOM`）。
- **升速**：远离上限时 ×1.30+400 kbps，接近上限时 ×1.10+400 kbps；`RAMP_COOLDOWN=850ms`（`:119`）。
- **采样频率**：Host 至多每 100 ms 采样一次 ABR（`presenter.rs:~1285-1297`）。反馈在**每帧解码之后**发送（`viewer lib.rs:4662-4669`），所以"发送→ACK"的 RTT 包含了解码时间。

### 阶跃收敛时间（`chaos_step_bandwidth_20_to_4_to_15_mbps`）[代码推导；仓库无实测]
- **开局**：`set_auto_negotiation` 在 Tier3 下把起始码率设为 `min(40000, 24000)` = 24 Mbps，开局就比 20 Mbps 链路高 20%。
- **20→4 Mbps**（t=5 s）：
  - 120 KB 队列大约 60–75 ms 灌满（4 Mbps 下相当于 240 ms 时延）。
  - 仿真中 `q>60ms` 触发积压，立即 ×0.7。
  - 投递速率窗口是 800 ms，刚开始还带着旧的高值，"单步最多减半"的约束起主导作用。
  - 估算路径：约 17 → 11.9 → 8.3 → 5.8 → 3.4 Mbps，**约 4 步，每步间隔 350 ms，共约 1.0–1.4 s**。断言只要求 8.5–11.8 s 区间的平均值 ≤5.2 Mbps。
- **4→15 Mbps**（t=12 s）：
  - 3.4 → 4.8 → 6.7 → 9.1 → 12.2 → 13.8 → 15.6 Mbps，每步 850 ms。
  - **约 2.6 s 达到 6 Mbps（断言阈值），约 5.1 s 达到 15 Mbps。**断言只要求末尾 ≥6 Mbps，约束较松。

### 理论更优方案与估算
1. **降速时直接跳到投递速率**：积压和投递速率容量同时成立时，允许一步降到 0.85×容量，不再受"最多减半"限制。主机侧投递速率窗口是 600 ms（`presenter.rs:~1006`），最小跨度 150 ms（`windowed.rs:80`）。
   - 预计 20→4 Mbps 的收敛从约 1.0–1.4 s 缩短到约 0.3–0.6 s，满队列（约 240 ms 时延）的持续时间少约 0.7 s。置信度中低。
2. **升速时主动探测带宽**（类似 BBR 的 ProbeBW）：用校验分片或填充包按 1.25–1.5 倍速率探测 1–2 个 RTT，再跳到 0.9×实测值。
   - 预计 4→15 Mbps 从约 5 s 缩短到约 1–1.5 s。置信度低到中，受编码器码控响应速度限制。
3. **RTT 与丢包滤波**：
   - 卡尔曼或 Beta 后验可以压低误触发。
   - 更直接的做法是**把网络 ACK（重组完成时发送）和解码 ACK 分开**，避免解码抖动被当成 RTT 膨胀。中等拥塞阈值只有 10 ms，4K 软解的抖动就可能超过它。收益是减少误降速，无法量化，置信度中。
4. **`on_tier_upgrade` 不应把码率重置到 40 Mbps**：保留有效期内的投递速率上限，只清除拥塞计数。可以避免路径一抖动就灌满队列。置信度中高，风险低。

- **验证**：
  - 在 chaos 测试里输出"阶跃后首次 ≤1.1×容量的时间"和"恢复到 0.8×容量的时间"两个指标。
  - 把排队时延真值换成重组器估计值。
  - 增加一个场景：Tier3 ↔ Tier4 每 2 s 来回切换一次，断言码率不超过投递速率的 1.2 倍。

---

## 5. 连接建立延迟

### 流程与证据（短码、公网场景，`lib.rs` `connect_viewer_with_caps` 2424–2968 行）
| 步骤 | 是否串行 | 代价 |
|---|---|---|
| 1. `bind_viewer`：每次拨号都新建 endpoint（`viewer lib.rs:1170-1210`） | 后台连接中继 | 约 3–4 个中继 RTT |
| 2. 信令解析 `SignalClient::resolve`，HTTP GET（`aether-signal/src/lib.rs:318-352`） | 串行 | 约 3 个信令 RTT（TCP+TLS+请求） |
| 3. `try_same_lan_direct`，超时 **260 ms**（`lib.rs:2252-2352`；注释写的是 150 ms） | 串行 | 只按 /24 判断同网段。异地两个家庭都用 192.168.1.0/24 时会误判，白等 260 ms；RTT ≥25 ms 时连接已建好也会被关掉重来 |
| 4. `try_global_ipv6_direct`，超时 **300 ms**（`:2358-2408`） | 串行 | v6 被防火墙挡住时白等 300 ms |
| 5. `endpoint.online()`，最多 **1.2 s** | 串行 | — |
| 6. QUIC 握手 | — | 1 个路径 RTT（经中继） |
| 7. Hello → Challenge | 串行 | 1 RTT |
| 8. Response → AuthResult | 串行 | 1 RTT（另有 `VIEWER_HANDSHAKE_STEP_TIMEOUT=15s`） |
| 9. 流配置消息（流水线发送）→ Host 编码器以 `force_keyframe` 启动 | — | 0.5 RTT + 编码器初始化 **[未知]** |
| 10. 首个 IDR | — | 分块发送最多 55–85 ms，再加 0.5 RTT |
| 关键路径之外：快速通道 | 和视频并行，但决定何时用上更好的路径 | 见下 |

- **快速通道（`presenter.rs:337-760`）**：
  - 先等 10 ms；若中继候选多于 1 个，跑 `select_fastest_relay_node`：每个候选**串行** 3 次 `/ping`，每次超时 800 ms，**每次都新建 reqwest Client，也就是新的 TCP+TLS**（`udp_fastpath.rs:609-685`）。
  - 然后 `allocate`（同样新建连接，超时 2 s）、绑定、发 offer。
  - Host 收集候选约 400 ms：网关映射 380 ms 与 DNS 120 ms + STUN 280 ms 并行。Viewer 收到后**再串行收集约 400 ms**才回复（`presenter.rs:1720-1760`）。
  - 打洞分 6 波，间隔累计 0/30/105/255/555/1155 ms（`udp_fastpath.rs:~2510`）。

### 总耗时估算 [代码推导，置信度中]
假设信令 RTT 30 ms、中继 RTT 30 ms、经中继的路径 RTT 60 ms：
- 步骤 1–2 约 120 ms，3–4 正常为 0（误判时 +560 ms），6 约 60–100 ms，7–8 约 120 ms，9–10 约 30+85 ms。
- **首帧 ≈ 0.45–0.5 s + 编码器初始化**。最坏情况（误判 LAN、v6 被挡、`online` 超时）再加约 1.8 s。
- 中继快速通道就绪：认证后约 +0.25 s。P2P 就绪：认证后约 +1.0–1.3 s。

### 可并行或可预取的步骤
| 措施 | 节省 | 置信度 | 风险 |
|---|---|---|---|
| LAN、IPv6 和 Happy-Eyeballs 并发竞速，先到且合格者胜 | 0–560 ms | 中（误判频率未知） | 低 |
| 有 `KnownPeerRecord` 缓存时，和信令解析并行投机拨号 | 约 3 个信令 RTT（90–150 ms） | 中 | 低（TLS 已绑定公钥） |
| 认证压到 1 RTT：SPAKE2 的 msg_a 随 Hello 发出；Trusted 认证改用 TLS exporter 作为挑战 | 1 个路径 RTT（60–150 ms） | 中 | **中**（要协议升级和安全评审） |
| Host 在 accept 后、认证同时预先申请中继会话和 STUN 收集（offer 仍在 AuthResult 之后发出）；Viewer 一连上就预收集候选 | 0.6–0.9 s（P2P 就绪时间） | 中 | 低到中（不能向未认证的一方泄露 offer） |
| `http_request_simple` 复用同一个 `reqwest::Client` | 每次请求 2–3 个中继 RTT；测速也不再混入握手时间 | 高 | 低 |
| 重连第一次尝试的固定 1000 ms 退避（`viewer lib.rs:799-804`）改为 0–200 ms 随机抖动 | 每次重连约 0.8 s | 高 | 低（注意加抖动，避免同时重连） |

- **验证**：在 `connect_viewer_with_caps` 的每一步打 `Instant` 埋点，输出一条耗时汇总日志。用 `netem` 设置 RTT 为 20/60/150 ms，各跑 20 次，取 p50/p95。

---

## 6. 路径选择的迟滞

| 事件 | 当前检测 / 切换时间 | 依据 |
|---|---|---|
| 备用直连变得更快 | 每 2 s 探测一次，单个 ACK 达标即晋升：**≤2 s + RTT** | `STANDBY_PROBE_INTERVAL_MS=2000`（`udp_fastpath.rs:82`） |
| 当前直连变慢 | 每 400 ms 一个样本，RTT 按 3/4 EWMA 平滑，连续 3 次才降级：**≥1.2 s，平滑后通常 2–3 s** | `DIRECT_SLOWER_DEMOTE_STREAK=3`、`:1720-1760` |
| **直连断开** | **最长 1.6 s 内视频仍发往失效地址** | `DIRECT_ROUTE_SILENCE_MS=1600`（`:79`），`try_send_datagram` 的条件 |
| 中继断开 | 4 s | `RELAY_ROUTE_SILENCE_MS=4000` |
| 中继 RTT 更新 | 每 1.2 s（每 3 个 tick 一次） | `send_punch` `:1435-1508` |
| QUIC 直连恢复"干净" → 拆快速通道 | ≤400 ms | negotiator 的 tick |
| QUIC 直连变差 → 重建快速通道 | ≤1 s 轮询 + HTTP（有多个候选时再 +测速）+ offer + 打洞 | `presenter.rs:~399` |
| iroh 内部路径切换 | 迟滞 5 ms；探测频率 **[未知]**（在 iroh 内部） | `lib.rs` 路径选择器 |

### 不必要的等待
- **1.6 s 的直连静默阈值太保守**。任何直连包都会刷新 `last_rx_ms`（`:1997`），视频活跃时 Host 每约 16 ms 就收到一个反馈包。
  - 改为自适应：`clamp(k × 实测到达间隔 p99, 300 ms, 1600 ms)`；静止画面时退回探测周期 × 2–3。
  - 进入"疑似失效"状态时同时在中继上复发（先建后断）。
  - **收益：直连失效时的黑屏从 ≤1.6 s 缩短到约 0.3 s**。机制层面置信度中高，这类事件的发生频率未知。
- **1 s 的固定轮询**：方案 B 实施后可以完全去掉。
- **`punch_tick.tick()` 先消耗一次再进循环，第一次 keepalive 晚 400 ms 才发**。`bind` 里已经有 0/15/45/110 ms 的突发，影响很小。
- **路径判断没有驻留时间**：建议每次切换至少驻留 3–5 s，并且在约 1 s 的丢包和 RTT 窗口上判断，不再看单个样本。

---

## 7. 等待、超时、间隔类硬编码常量（限本次范围）

> 分类：**P** = 物理或协议约束，基本不能动；**C** = 保守值，可以压缩；**T** = 调参值，需要实验确认。
> 局限：代码检索工具的路径过滤不生效，结果按全仓库截断，`udp_relay.rs` 中 981/1256/1296 行的 200 ms 和 1431 行的 20 ms、`nat_traversal.rs` 内部的超时可能没列全。

**aether-net / lib.rs**
| 常量 | 值 | 类 | 说明 |
|---|---|---|---|
| `HOST/VIEWER_HANDSHAKE_STEP_TIMEOUT`（87–88） | 15 s | P/C | 握手异常时的兜底超时，不影响正常流程 |
| `CC_IDLE_DECAY_TIMEOUT`（1007） | 4 s | T | RFC 7661 空闲后衰减 |
| `CC_DELAY_FREEZE/BACKOFF_INFLATION`（1013/1014） | 25 / 50 ms | T | 注释写的是 65/110 ms，不一致 |
| `initial_rtt` / `max_ack_delay` / `keep_alive` / `idle`（1352–1377） | 2 ms / 1 ms / 2 s / 18 s | T / P / C / P | `initial_rtt=2ms` 在公网上会导致首个 PTO 过早，进而误判丢包 |
| `QUIC_PATH_SWITCH_HYSTERESIS_NS` | 5 ms | T | — |
| `is_fast_direct_path` | 35 / 45 / 95 ms | T | — |
| `STREAM_WRITE/REOPEN_TIMEOUT`、`EDGE_RETRY_DELAY_1/2`（4065–4068） | 250 / 500 / 10 / 16 ms | T | — |
| `try_same_lan_direct` | 260 / 300 ms | **C** | 应改为并发竞速 |
| `try_global_ipv6_direct` | 300 ms | **C** | 同上 |
| `online()` 等待 | 1.2 s | **C** | — |
| 握手连接超时 | 6 / 15 s | P | — |
| LAN 探测 | 1200 / 120 ms | C | — |
| 信令合并超时 | 1200 ms | C | — |

**aether-net / udp_fastpath.rs**
| 常量 | 值 | 类 | 说明 |
|---|---|---|---|
| `UDP_FASTPATH_PUNCH_INTERVAL`（62） | 400 ms | P | 受 XDP 35 s 续约窗口约束 |
| `UDP_FASTPATH_RENEW_INTERVAL`（64） | 20 s | P | 会话 TTL 60 s 的三分之一 |
| `DIRECT_ROUTE_SILENCE_MS`（79） | **1600 ms** | **C** | 可改为自适应约 300 ms |
| `RELAY_ROUTE_SILENCE_MS`（80） | 4000 ms | C | — |
| `INITIAL_RELAY_RTT_GRACE_MS`（81） | 1500 ms | C | — |
| `STANDBY_PROBE_INTERVAL_MS`（82） | 2000 ms | T/C | — |
| `STANDBY_DIRECT_TTL_MS`（83） | 60 s | T | — |
| `BIRTHDAY_AUX_TTL`（90） | 3.6 s | T | — |
| `/ping` 超时 | 800 ms | C | — |
| `allocate` / `renew` 超时 | 2 s | C | — |
| `delete` 超时 | 1200 ms | C | — |
| 中继初始突发 | 0 / 15 / 45 / 110 ms | P | — |
| 打洞波次 | 12 ms 同步，0 / 30 / 75 / 150 / 300 / 600 ms（累计 1155 ms），delta 4 ms，PBA 5 / 6 ms，Stage2 8×30 ms + 45 ms | T | — |
| STUN | DNS 120 / 100 ms，等待 280 ms | T | — |
| 网关映射 | 380 ms | T | — |

**presenter.rs / presenter_helpers.rs（Host 侧）**
| 常量 | 值 | 类 |
|---|---|---|
| negotiator 初始 sleep | 10 ms | C |
| QUIC 干净时的轮询 | **1 s** | **C**（方案 B 实施后去掉） |
| 失败退避 | 5 / 15 / 45 s，绑定失败 5 s，offer 失败 2 s，重绑 250 ms | C |
| 未确认超时 | 6 / 15 / 30 / 60 s | C |
| 严重丢包冷却 | 25 s（250 ms 轮询） | T |
| XDP 熔断 | ≥55% 丢包且持续 ≥4 s、≥5 个样本 | T |
| ABR 采样 | ≥100 ms | T |
| 自动帧内刷新（IR） | 1200 ms | T |
| P2P 候选消息限速 | 500 ms / 2 s | T |
| pacer `recv_timeout` | 200 ms | P（只影响空闲唤醒） |
| 批量发送重试 | 150 µs ×3 | T |
| IDR 分块发送上限 | 55 / 75 / 85 ms | T |
| P 帧分块发送上限 | 3–18 ms | T |
| 掉帧后强制 IDR 的间隔 | 250 ms | T |
| QP 释放 | 1200 ms | T |
| 控制写超时 | 1200 / 2500 ms | P |
| `DRAIN_ENTER/EXIT_US` | 38 / 16 ms | T |
| `HOST_QUEUE_BACKSTOP_US` | 28 ms | T |
| `MOTION_BURST_IDLE_REFRESH_DELAY` | 135 ms | T |
| 卡顿判定超时（测试中） | 290 ms | T |
| `PreciseWaiter` 最短睡眠 | 250 µs | P |
| PLI 冷却 | `clamp(2×RTT, 120, 450 ms)` | T |

**aether-media**
| 常量 | 值 | 类 |
|---|---|---|
| `BACKOFF_COOLDOWN` | 350 ms | T |
| `RAMP_COOLDOWN` | **850 ms** | **C**（升速慢的主因） |
| `FPS_RAMP` / `FPS_BACKOFF_COOLDOWN` | 1.5 s / 1.2 s | T |
| `RTT_FLOOR_WINDOW` / `BUCKET` | 30 s / 500 ms | P（防止排队被吸收进基线） |
| `DELIVERY_RATE_MAX_AGE` | 1.5 s | T |
| DRS 降档 / 升档保持 | 1 s / 3 s | T |
| `SHARD_RETRANSMIT_COOLDOWN` | 18 ms | T（应随 RTT 变化） |
| `DELAY_FLOOR_WINDOW` | 30 s | P |
| `DeliveryRate::MIN_SPAN` | 150 ms | T |
| `SUSTAINED_BACKLOG` | 35 ms | T |
| NACK 重试 | `clamp(RTT, 18, 85 ms)` | T |
| IDR 最大等待 | 120 ms | T |

**aether-viewer**
| 常量 | 值 | 类 |
|---|---|---|
| 重连退避 | **1000** / 1600 ms | **C**（第一次可降到约 0–200 ms） |
| 单次拨号上限 | 12 s | P |
| 瞬时握手重试 | 250 ms | C |
| 路径统计缓存 | 250 ms | T |
| NACK 宽限 | LAN 10 ms；其他 `clamp(1.25·RTT+10, 18, 65 ms)`；高丢包 `clamp(2·RTT+25, 30, 150 ms)` | T |
| 首次 NACK 延迟 | 2.5 / 6 ms | T |
| 丢包统计衰减 | **40 ms** | **C**（太短，噪声大） |
| 重组器轮询 | 3 / 100 / 200 ms | P |
| 可靠反馈 / PLI 节流 | 120 ms | T |
| 解码线程等待 | 40 / 250 ms | P |
| Ping / HUD | 500 ms | T |
| `IDLE_DECODER_RELEASE_AFTER` | 30 s | T |

**aether-relay / aether-signal**
| 常量 | 值 | 类 | 说明 |
|---|---|---|---|
| `MAX_QUEUE_SOJOURN`（lib.rs:68） | 80 ms | T | `abr.rs` 注释写的是 120 ms，不一致 |
| `PING_INTERVAL` / `PONG_TIMEOUT` | 10 / 10 s | P | — |
| `ONE_WAY_PING_INTERVAL` | 20 s | P | — |
| `ESTABLISH_TIMEOUT` | 15 s | P | — |
| `WRITE_TIMEOUT` | 10 s | P | — |
| `HTTP_IDLE_TIMEOUT` | 10 s | P | — |
| `DEFAULT_SESSION_TTL`（udp_relay.rs） | 60 s | P | — |
| `DEFAULT_SESSION_RATE_MBPS` | 120 | T | 注释写 60 |
| `TUNNEL_IDLE_TIMEOUT` | 90 s | P | — |
| `RATE_LIMIT_WINDOW` | 60 s | P | — |
| `aether-net/tcp_tunnel.rs` 回退触发 / 退避 | 2.5 s；1→15 s | T | 用 AST 检索没找到 presenter/viewer 里的调用点，**疑似没接入**（置信度低） |

---

## 8. 优先级（按 收益/风险 排序）

| # | 改进 | 收益（置信度） | 风险 | 依据 |
|---|---|---|---|---|
| 1 | FEC 保底值改为"K≥8 时 1 个校验分片"，修正 IDR 0.085 阈值错配 | 0% 丢包直连公网：P 帧省 12.5 个百分点，IDR 省约 23 个百分点（高） | 低（改常量） | 代码推导 |
| 2 | `on_tier_upgrade` 保留投递速率上限，不再重置到 40 Mbps | 避免路径抖动时灌满队列（中高） | 低 | 代码推导 |
| 3 | 直连静默阈值改为自适应，并做先建后断 | 直连失效黑屏从 ≤1.6 s 降到约 0.3 s（中高） | 低到中 | 代码推导 |
| 4 | 丢包估计改为约 1 s 窗口加上置信界；Host 合并改为平均 | FEC 比例和路径判断的抖动明显下降（中） | 低 | 代码推导 |
| 5 | `http_request_simple` 复用 Client；第一次重连不再退避 1 s | 每次 HTTP 省 2–3 RTT，每次重连省约 0.8 s（高） | 低 | 代码推导 |
| 6 | 最后一个数据分片不补零 | 带宽省 0.8–5%，弱网收益更大（高） | 低到中（需能力位） | 代码推导 |
| 7 | 建连时 LAN/v6/中继并发竞速；Host/Viewer 预先申请和收集候选 | 首帧省 0–560 ms，P2P 就绪提前 0.6–0.9 s（中） | 低到中 | 代码推导 |
| 8 | 方案 B：媒体面统一走 UdpFastPath，路径判断收敛到一处并加驻留 | 消除开关循环和 1–3 s 切换空窗（中） | 中 | 代码推导 |
| 9 | ABR：降速时跳到投递速率；升速时主动探测 | 降速快约 0.7 s，升速从约 5 s 降到约 1–1.5 s（低到中） | 中 | 代码推导 |
| 10 | 网络 ACK 与解码 ACK 分开 | 减少由解码抖动引起的误降速（中） | 中 | 代码推导 |
| 11 | 认证压到 1 RTT | 首帧省 1 个路径 RTT（中） | 中（安全评审） | 代码推导 |
| 12 | 包头压缩（直连短头、视频头约 12 B） | 带宽省 1.5–2.8%（高） | 中高（协议变更） | 代码推导 |
| 13 | 修正注释与代码的不一致（CC 参数、150/260 ms、80/120 ms、60/120 Mbps） | 无性能收益，避免按错误注释调参 | 无 | 代码事实 |

## 9. 通用验证方法
1. 运行 `cargo test -p aether-media --test chaos_benchmark -- --nocapture`，先取得基线数字。
2. 改造 chaos 测试：
   - 把排队时延和积压的真值换成重组器的估计值。
   - 加入 MTU 1340 和 `is_direct=false` 两种组合。
   - 输出收敛时间、恢复时间、`wire_bytes/video_bytes`、路径切换次数。
   - 加入 0%/1%/5%/20% 丢包和 GE 突发场景。
3. 真机：Windows 上用 `clumsy`，Linux 上用 `tc netem`，模拟 RTT 20/60/150 ms、丢包 0–20%、带宽阶跃。采集首帧时间、p95 端到端时延（屏幕时钟比对）、每分钟路径切换次数。

## 10. 局限
- 本会话没有写文件和执行命令的工具：报告文件没有落盘，chaos 测试没有运行，所有数字要么是断言上限，要么是代码推导。
- 代码检索工具的路径过滤不生效，第 7 节的常量清单可能有遗漏（主要是 `udp_relay.rs` 内部和 `nat_traversal.rs` 内部）。
- iroh/noq 内部的路径探测频率和 QUIC 连接 ID 长度在仓库之外，标为 [未知]。
- 部分行号标了"约"，是根据读取偏移推算的。精确定位请以函数名为准。
