# AetherDesk Phase 3.1 / 3.2 设计文档：网络路径判断收敛，以及媒体面统一走 UdpFastPath

> 性质：只读设计，没有修改任何文件，也没有运行 cargo。
> 行号来源：函数范围取自 tree-sitter 符号定位，调用点取自 AST pattern_search。两者可能有 ±1 行偏差，定位时以函数名为准。
> 置信度标注沿用 02 号报告的约定：[代码事实] 指读到的代码本身，[代码推导] 指由代码逻辑推出的结论，[未知] 指仓库内无法确定的内容。

---

## 0. 结论摘要

1. **路径判断比旧报告说的更分散。** 旧报告列了 7 处。按当前代码重新统计，"决定媒体走哪条路"的函数有 4 个。仅 `should_prefer_quic_direct` 一个函数就有 6 个调用点：Host 5 个，Viewer 1 个。另有 2 套熔断器、1 处 Viewer 端 NACK 改道，以及若干只按 RTT 调参、不做选路的派生判断。"真 LAN"的 RTT 阈值同时存在 5、8、12、15、20、25、35 ms 七种。
2. **找到了一个比"阈值不一致"更直接的震荡机制** [代码推导，中高]。`should_prefer_quic_direct` 用来否决"QUIC 直连是否干净"的丢包率，是**当前承载视频那条路**测出来的，不是 QUIC 直连自己的。视频在 QUIC 直连上测到丢包后，Host 建快速通道，视频挪过去，丢包读数变成快速通道的 0，QUIC 直连又被判为"干净"，于是拆掉快速通道，视频回到 QUIC，丢包再现。一个循环约 2–4 s。
3. **每次切换的代价比旧报告估计的高。** 每次切换至少带来一次强制 IDR。Phase 2 新加的 `direct_clean_streak` 会被 `on_tier_upgrade` 清零，FEC 保底要再攒 200 个样本（≥20 s）才能降到 1/16。另外，ABR 和 Host 两处 RTT 地板都是 30 s 滑动最小值，切换时都不重置：切到 RTT 更高的路径后，最长 30 s 会被误判为严重拥塞（RTT 膨胀超过 25 ms）而持续降码率 [代码推导，中高]。
4. **Viewer 自己也会拆快速通道**（`aether-viewer/src/lib.rs:5344` 附近）。它用自己本地的丢包读数，和 Host 的判断可能不一致。两端结论不同时，会出现"Viewer 拆、Host 4 s 后发现、重新 offer"的循环。
5. **方案 B 仍然成立，而且比原先更有必要。** Phase 2 的自适应静默判定把快速通道内部的数据面故障切换缩短到约 300 ms，B 因此更有吸引力。同时 Phase 2 引入了两个新问题，B 必须先处理：
   - **活性判定的空档** [代码事实]：发送路径用 300 ms 阈值，`is_ready()` 用不低于 800 ms 的阈值。在纯直连模式（没有 XDP 中继）下，两者之间约 500 ms 内 pacer 会把视频帧直接丢掉，而不是回退到 QUIC。
   - **纯直连模式缺少自愈** [代码事实]：纯直连的快速通道没有失联重建，也没有"未确认超时"逻辑，打洞失败后只会在 +15 s 重试一次。今天是"QUIC 干净 ↔ 不干净"的来回切换顺带提供了重试；B 去掉这种切换后，这个缺口就会暴露出来。
6. **推荐顺序**：先做任务 1 的"零行为变化抽取 + 补测试"，再上 Host 端统一仲裁器（开关控制）。仲裁器的"懒拆除"就是方案 B 的第一步，两项任务在实施上自然合并。所有改变行为的步骤都放在新能力位和环境开关后面，能和旧版本混跑。

---

## 1. 现状复核

### 1.1 旧报告引用的偏差（以当前代码为准）

| 旧报告引用 | 当前真实位置 / 状态 |
|---|---|
| `should_promote_direct_over_relay` `udp_fastpath.rs:819-861` | `udp_fastpath.rs:866-908`，阈值未变 |
| `should_keep_direct_over_relay` `:866-885` | `udp_fastpath.rs:913-932`，阈值未变 |
| `DIRECT_ROUTE_SILENCE_MS=1600`（`:79`），固定值 | `udp_fastpath.rs:85`。**现在是自适应的**：`clamp(3×间隔EWMA, 300, 1600)`，常量在 85–102 行，实现在 `direct_silence_threshold_from_stats` `:1266-1273`。另需连续 2 次探测无回应（`DIRECT_PROBE_MISS_LIMIT` `:102`）才拆除直连路由 |
| 无 | **新增**：`direct_route_liveness_from_stats` `:1289-1294`，取 max(自适应阈值, 2×400 ms)，上限 1600 ms，供 `is_ready()`、`is_direct_active()`、`active_route_snapshot()` 使用 |
| `STANDBY_PROBE_INTERVAL_MS`（`:82`） | `:105`，2000 ms |
| `try_send_datagram` `:1513-1535` | `:1683-1705`；批量发送的目标解析在 `resolve_active_send_target` `:1710-1730` |
| `route_cost_us` `:~1620`，晋升门槛 2.5 ms `:~1795` | `route_cost_us` `:1815-1824`；2.5 ms 门槛在 `maybe_promote_direct` `:1871-2025` 内部 |
| `http_request_simple` 每次新建 Client | **已改**：静态 `RELAY_HTTP_CLIENT` `:622`，`relay_http_client()` `:624-633` |
| `should_prefer_quic_direct` `lib.rs:~505-556` | `lib.rs:529-557`；`is_fast_direct_path` 在 `:502-513` |
| `quic_path_score_ns` / 选择器 `lib.rs:~395-515` | `quic_path_score_ns` `:371-416`，测试镜像 `choose_quic_path_index` 在其后，`AetherLatencyPathSelector::select` `:455-494`，迟滞常量 `:355`（5 ms），在 `:1793` 装入 Endpoint |
| negotiator `presenter.rs:~337-760`，`sleep(1s)` `~399`，`break` `~610` | 约 `presenter.rs:363-797`；外层判断 `:411-415`，1 s 睡眠在其后约 `:449`；内层判断 `:675-679`，break 在其后 |
| `on_tier_upgrade` `abr.rs:~370-395` | `abr.rs:403-426`。**已改**：第 405 行新增 `direct_clean_streak = 0` |
| `NetworkTier::classify_with_rtt` `abr.rs:32-48` | `abr.rs:32-47`，阈值未变 |
| Viewer 丢包衰减 `viewer lib.rs:5140` | `aether-viewer/src/lib.rs:5163`，仍是 40 ms |
| Host 合并反馈取最大值 `presenter.rs:~1050` | 约 `presenter.rs:1098-1106`，**仍取 max**，Phase 2 没有改 |
| `tcp_tunnel.rs` 疑似没接入 | 确认：`TcpTunnelFastPath::connect` 只在 `tcp_tunnel.rs:378-396` 的测试里调用 |

### 1.2 路径判断点完整清单（任务 1.1）

分为四类：A 类直接决定媒体走哪条路；B 类是熔断器；C 类按路径给出档位或调参，不做选路；D 类在建连阶段决定。

**A 类：选路决策**

| # | 位置 | 判断条件与阈值 | 触发频率 | 动作 |
|---|---|---|---|---|
| A1 | `lib.rs:371-416` `quic_path_score_ns`，`:455-494` `AetherLatencyPathSelector::select`，`:355` | 分数 = RTT + 偏置。偏置：LAN 且 <15 ms 为 −8 ms，LAN ≥15 ms 为 0，VPN 为 0，P2P-v6 为 −6，P2P 为 −5，RTT=0 为 +50。迟滞 5 ms。**无状态，无驻留时间** | 由 iroh 内部调用，频率 [未知] | 选择 QUIC 连接内部的路径（直连或中继） |
| A2 | `lib.rs:502-513` `is_fast_direct_path` | LAN <35 ms；VPN 0<RTT<45 ms；P2P/v6 0<RTT<95 ms | 只被 A3 调用 | — |
| A3 | `lib.rs:529-557` `should_prefer_quic_direct` | 先过 A2。真 LAN 定义为 LAN 且 <15 ms。非真 LAN 时丢包 ≥50‰ 直接否决。有中继 RTT 时：覆盖网 VPN 或 LAN ≥15 ms 要求 RTT+3 ms ≤ 中继；原生直连要求 RTT ≤ 中继+2 ms。没有中继 RTT 时返回 true。**整个仓库没有它的单元测试** | 见 A3a–A3f | — |
| A3a | `presenter.rs:411-415`，negotiator 外层 | 输入：QUIC 选中路径、QUIC 备用中继 RTT、`live_loss_permille` | 为 true 时每 1 s 一次 | 拆除快速通道，`DELETE` 中继会话，睡 1 s |
| A3b | `presenter.rs:675-679`，negotiator 内层 | 输入同上，但中继 RTT 优先取 XDP 中继的 | 每 400 ms 一个 tick | 结果为 true 且快速通道没有直连时 `break`，拆除后重新进入外层 |
| A3c | `presenter.rs:1164-1168`，ctrl task | 丢包取本次反馈值 | 每条反馈（每帧一次的数据报反馈合并后，加上 ≥120 ms 一次的可靠反馈） | 决定 `is_direct`、`mode_label`、`xdp_active`（`:1182-1210`），进而影响档位、XDP 熔断和 ABR 升降档 |
| A3d | `presenter.rs:2067-2071`，从 QUIC 收到的 NACK | 同上 | 每个 NACK | 重传走快速通道还是 QUIC。注意：从快速通道收到的 NACK（`:607-612`）**不经过这个判断**，两条入口规则不一致 |
| A3e | `presenter.rs:4834-4838`，编码循环 | 路径统计每 250 ms 缓存一次（`:4657-4662`） | 每帧 | 得到 `fast_direct_path`，它决定 pacer 用不用快速通道（`:4129-4133`）、`udp_fp_ready_now`；`udp_fp_ready_now` 从假变真时**强制 IDR** |
| A3f | `aether-viewer/src/lib.rs:5344`，`emit_hud` | 丢包取 Viewer 本地 40 ms 衰减的读数 | HUD 刷新：500 ms 节拍加事件唤醒 | 结果为 true 且快速通道不是直连时，**Viewer 自己拆掉快速通道** |
| A4 | `udp_fastpath.rs:866-908` `should_promote_direct_over_relay` | 覆盖网定义为 VPN 或 LAN ≥15 ms。没有活中继但有 QUIC 中继 RTT 时：覆盖网要求 <120 ms 且 +3 ms ≤ 中继，原生要求 <120 ms 且 ≤ 中继+5 ms；完全没有中继时 <250 ms 即可。有中继但还没测到 RTT 时：在 1.5 s 宽限期内只放行 LAN <15 ms，宽限期后 LAN <35、VPN <40、其他 <95 ms。有中继 RTT 时：覆盖网 <120 ms 且 +3 ms ≤ 中继，原生 <95 ms 且 ≤ 中继+2 ms | 每个探测 ACK（打洞波次期间、备用路由每 2 s） | 晋升直连路由。**单个 ACK 达标就晋升** |
| A5 | `udp_fastpath.rs:913-932` `should_keep_direct_over_relay` 加 `DIRECT_SLOWER_DEMOTE_STREAK=3`（`:107`），RTT 按 3/4 EWMA 平滑（在 `maybe_promote_direct` 内） | 直连 ≥150 ms 且中继 <120 ms 时放弃；覆盖网需 < 中继+6 ms，原生需 < 中继+10 ms | 活跃直连每 400 ms 一个 ACK | 连续 3 次不达标就降级回中继 |
| A6 | `udp_fastpath.rs:1815-1824` `route_cost_us` 加 2.5 ms 门槛 | 偏置：LAN <15 ms 为 −3 ms，v6 为 −1，VPN 为 +3 | 每个探测 ACK | 在多条直连候选之间择优 |
| A7 | `udp_fastpath.rs:1266-1294` 与 `send_punch` `:1583-1678` | 数据面阈值：300–1600 ms 自适应。活性阈值：不低于 800 ms。拆除条件：静默且 2 次探测无回应。中继静默 4 s。备用候选每 2 s 探测，60 s 过期 | 每 400 ms | 发送时改走中继；拆除直连路由并触发重新打洞 |
| A8 | `aether-viewer/src/lib.rs:4968-4970`，`compute_nack_grace` 中的 `is_lan_nack` | QUIC 直连且 RTT <8 ms | 每 250 ms 刷新 | 为真时 NACK **只走 QUIC**（`:5088-5098`） |

**B 类：熔断器（也是路径决策）**

| # | 位置 | 条件 | 动作 |
|---|---|---|---|
| B1 | `presenter.rs:1222-1242` | Tier4 下丢包 ≥550‰，≥5 个样本，持续 ≥4 s | `park_relay_for(25s)`，强制 IDR，negotiator 冷却 25 s |
| B2 | `aether-viewer/src/lib.rs:5835` 起 | 在 XDP 中继上，0 fps，丢包 ≥500‰，持续 ≥4 s | 本端停用中继 25 s |

**C 类：按路径给出档位或调参（不选路，但消费路径判断结果）**

| # | 位置 | 阈值 |
|---|---|---|
| C1 | `abr.rs:32-47` `classify_with_rtt`，调用于 `presenter.rs:1212-1217` | LAN <25 ms 或 VPN <12 ms 为 Tier1 |
| C2 | `presenter.rs:4839-4855`：`udp_fp_direct_low_rtt`、`low_rtt_direct` | LAN <25 ms 或任意直连 <8 ms |
| C3 | `abr.rs` `on_path_sample_at` `:566-966`：`is_clean_lan`、`is_low_rtt_direct`、`zero_loss_exempt` | 8 / 15 / 5 ms |
| C4 | `lib.rs` `AetherRealtimeCc`（`:1063-1233`）：`is_low_rtt_lan`、`is_wan_or_relay` | 最小 RTT <20 ms 且 srtt <35 ms；最小 RTT ≥6 ms 或 srtt ≥12 ms。属于 CC 内部，**不在本次范围** |

**D 类：建连阶段**

| # | 位置 | 条件 |
|---|---|---|
| D1 | `lib.rs:2253-2353` `try_same_lan_direct` | 超时 260 ms；存在中继时 RTT ≥25 ms 就关掉已建好的连接 |
| D2 | `lib.rs:2359-2409` `try_global_ipv6_direct` | 超时 300 ms；存在中继时 RTT ≥35 ms 就关掉 |

### 1.3 震荡与"慢热"的机制（重新推导）

**机制 1：丢包归属错位** [代码推导，中高]
- A3 的丢包输入 `live_loss_permille` 由 ctrl task 在每条反馈上写入（`presenter.rs:~1149`）。它是 Viewer 重组器对**实际承载视频的路径**的丢包统计。
- A3 却用它判断 **QUIC 直连**干不干净。
- 循环过程：
  1. 视频在 QUIC 直连上，丢包 6%，A3 为 false。
  2. Host 建快速通道，视频改走快速通道，丢包读数变为 0。
  3. A3b 在下一个 400 ms tick 变为 true（此时快速通道没有直连），拆除快速通道。
  4. 视频回到 QUIC，丢包回到 6%，A3a 下一轮又为 false，重新申请和 offer。
- 一个周期约等于 1 s 轮询、建立时间（约 0.3–1.5 s）、400 ms tick 和丢包估计重新积累的时间之和，估计 2–4 s。每一轮快速通道就绪时，A3e 都会强制一次 IDR（`presenter.rs:4860-4866`）。

**机制 2：边界值上的单样本判断**
- A2 和 A3 的阈值（LAN 15/35 ms、VPN 45 ms、丢包 50‰）都直接作用在最新的单个样本上，没有驻留时间，丢包也没有迟滞。
- Viewer 的丢包计数器每 40 ms 减半，Host 合并反馈时还取最大值，噪声和均值同量级。

**机制 3：两端独立判断** [代码推导，中]
- A3f 在 Viewer 侧用 Viewer 的丢包读数和 Viewer 侧的 XDP 中继 RTT 独立调用 A3。Viewer 判为干净、Host 判为不干净时：
  1. Viewer 执行 `mark_closed()`。`send_punch` 返回 false，打洞任务退出，Viewer 不再发 keepalive。
  2. 接收循环其实没有退出：`recv_datagrams_batch` 不检查 `closed`，任务也没有被 abort，所以视频仍能收到。但 Viewer 的上行（输入、反馈、NACK）全部改走 QUIC。
  3. Host 侧中继在 4 s 内收不到任何东西，`is_ready()` 变为 false。negotiator 走 `need_rebind` 分支，申请新会话、发新 offer。Viewer 绑定后，HUD 可能马上又把它拆掉。
- 周期约 4–6 s。

**机制 4：切换后果放大** [代码事实 + 推导]
- `on_tier_upgrade`（`abr.rs:403-426`）会把码率至少抬到 min(40 Mbps, 档位上限)，并把 `direct_clean_streak` 清零。FEC 保底要等 200 个 ABR 样本才能从 0.15 降到 1/16，按至多每 100 ms 采样一次算，**≥20 s**。
- ABR 的 `rtt_floor` 和 Host 的 `ack_rtt_floor`（`presenter.rs:~1288-1297`，`WindowedMin` 30 s）在切换时都不重置。`on_tier_upgrade` 和 `on_tier_downgrade_at`（`abr.rs:436-454`）都不碰 `rtt_floor`；在我读到的 presenter 范围内也没找到 `ack_rtt_floor` 的重置。
  - 从 10 ms 直连切到 40 ms 中继后，`rtt_inflation_us` 约为 30 ms，大于 `queue_severe` 的 25 ms。最长 30 s 内会每 350 ms 降一次码率，下限受投递速率钳制。
  - **这一条和"慢热"可能有关，需要实测确认。**

**关于"15–46 s 慢热"**
- presenter 第 418 行附近 Phase 0 加的注释记录了现象：会话在纯 QUIC 路径上停留 15–46 s 后才发出 `UdpFastPathOffer`，原因是 A3 的结果停在 LAN/VPN 的 RTT 边界上。
- 慢的具体是什么（吞吐、时延，还是机制 4 引起的码率塌陷）在代码里确定不了，需要原始日志（见 §6）。
- 无论哪一种，"QUIC 干净就不发 offer"本身就是根因之一。方案 B 会无条件发 offer，直接消除它。

---

## 2. 任务 1：收敛成一处打分函数

### 2.1 范围边界

- **要收敛的**：A 类、B 类，以及 C 类对"当前路径是什么"的读取。C 类里的调参阈值（8 ms 免节流、5 ms FEC 免检等）描述的是时延预算，不是选路，可以保留各自的数值。但它们必须读取**同一份路径快照**，不能各自再调 A3。
- **不收敛的**：C4（QUIC CC 内部）和 D 类（建连竞速，属于 3.4 项）。
- **A1（iroh 内部选择器）只统一偏置表，不加驻留时间。** `PathSelector::select` 拿到的是单条连接的上下文，选择器本身挂在 Endpoint 上，我在代码里没有看到可以挂"每连接状态"的接口 [未知，见 §6]。方案 B 落地后，QUIC 内部路径只影响控制面，这个限制不重要。

### 2.2 模块位置

- 新文件 `crates/aether-net/src/path_policy.rs`，从 `lib.rs` 导出。
- 纯逻辑：不依赖 tokio、iroh、socket，时间由调用方注入 `now_ms`。
- 放在 aether-net 的理由：UdpFastPath（同一个 crate）、presenter 和 viewer 都依赖 aether-net。
- 档位映射（`NetworkTier` 在 aether-media）放到 `apps/aether-desktop/src/presenter_helpers.rs`，避免让 aether-net 依赖 aether-media。两者的依赖关系我没有核实 [未知]。

### 2.3 数据模型

| 类型 | 字段 / 取值 | 说明 |
|---|---|---|
| `PathKind` | Lan、VpnDirect、P2pV6、P2pV4、XdpRelay、QuicRelay | 由现有 `direct_path_label`（`lib.rs:175-184`）加传输类型推出 |
| `Transport` | Quic、FastPath | — |
| `Carrier` | (Transport, PathKind) | 媒体承载者，例如 (FastPath, P2pV4) |
| `PathObservation` | carrier、available、rtt_us（平滑值）、rtt_samples、observed_at_ms | 每个候选一条。来源：QUIC 的 `active_path_stats` / `best_relay_path_rtt`；快速通道的 `active_route_snapshot`、`relay_rtt_us`，以及新增的备用候选 RTT 查询 |
| `CarrierHealth` | 丢包 EWMA（时间常数 1 s）、样本覆盖时长 | **只属于当前承载者**。切换后 RTT+200 ms 内的样本丢弃，避免把旧路径的丢包算到新路径上 |
| `PathMemory` | 每个 Carrier 最近一次被离开的原因、当时的丢包和 RTT、时间戳 | 防止来回切换（见 2.4 规则 e） |
| `PathClass` | is_true_lan（LAN 且 <15 ms）、is_low_rtt（<8 ms）、lan_burst_ok（LAN 且 <25 ms）、is_direct、xdp | **"LAN"的唯一定义来源**，替代 C2、C3、A8 里分散的判断 |
| `PathDecision` | carrier、class、tier_hint、since_ms、epoch（每次切换 +1）、reason（Init、CarrierLost、Emergency、Better、LossLeave） | 对外快照 |

### 2.4 打分与决策规则

**单候选成本**（越小越好；返回"不合格"表示排除）：

cost = 平滑 RTT + 类型偏置 + 传输偏置 + 丢包惩罚 + 记忆惩罚

- **合格性**：available 为真；RTT 大于 0（RTT=0 的直连一律不合格，等同于现在的 +50 ms 偏置）；RTT 小于各类型上限（直连类 250 ms，与 A4 无中继时一致）。
- **类型偏置（目标值）**：Lan（<15 ms）−5 ms，P2pV6 −2，P2pV4 −2，VpnDirect +3，XdpRelay 0，QuicRelay +5。
  - +5 对应现在 A4 对 TCP 中继的放宽，原因是 TCP 中继有队头阻塞。
  - 这组数值取 A1（−8/−6/−5）、A6（−3/−1/+3）和 A3/A4（+2/−3）的中间值，必须先通过 2.6 的黄金表测试。
- **传输偏置**：同一 PathKind 下 FastPath 比 Quic 低 1 ms，用于打平。理由：媒体速率只由 ABR 一处控制，没有 QUIC datagram 缓冲丢帧，MTU 也更大（1400 对比约 1200）。
- **丢包惩罚**：只施加在当前承载者上，因为非承载路径的丢包测不到。丢包 EWMA ≥50‰ 时进入惩罚，<20‰ 时退出（迟滞）；惩罚值为 0.4 ms/‰，上限 60 ms。
- **记忆惩罚**：一个承载者因丢包或时延被离开后 30 s 内，再次评估它时加上离开时的丢包惩罚，按线性衰减到 0。

**决策顺序**：

| 步 | 规则 | 驻留时间 |
|---|---|---|
| a | 当前承载者不可用（快速通道 `can_send_now()` 为假、中继被停用、QUIC 路径消失）时，立刻选最优可用候选，原因记为 CarrierLost | 绕过 |
| b | 紧急切换：当前承载者丢包 EWMA ≥150‰ 持续 ≥1 s；或 RTT ≥ max(2×最优候选, 最优候选+50 ms) 持续 ≥1.2 s。切到最优候选，原因记为 Emergency，并写入记忆惩罚 | 绕过 |
| c | 距上次切换不足驻留时间时，保持不动 | — |
| d | 挑战者为除当前外成本最低的候选，迟滞 H = clamp(10%×当前成本, 3 ms, 15 ms)。要求"挑战者成本 + H ≤ 当前成本"**连续成立 1.2 s**（400 ms 节拍下 3 次观测）才切换，原因记为 Better 或 LossLeave | 受约束 |
| e | 防抖退避：60 s 内发生 ≥3 次非紧急切换时驻留时间翻倍，上限 32 s；连续 120 s 无切换后恢复基础值 | — |

B1、B2 熔断器保留原有的独立判定，但改为调用仲裁器的 `force_leave(carrier, Emergency, 25s)`，不再自己去改各处的状态。

### 2.5 最短驻留时间：4 s，以及依据

| 依据 | 数值 | 推导 |
|---|---|---|
| 快速通道的 RTT 估计稳定时间 | τ ≈ 1.4 s，95% 收敛约 4.2 s | 每 400 ms 一个样本，按 3/4 EWMA 平滑：τ = −0.4/ln 0.75 ≈ 1.39 s |
| 新路径的丢包估计 | 约 1.2 s | 1 s EWMA，加上切换后 RTT+200 ms 的样本丢弃期 |
| 备用候选的观测密度 | 4 s 内只有 2 个样本 | `STANDBY_PROBE_INTERVAL_MS=2000` |
| ABR 对切换的反应 | 约 2.5–3.5 s | `RAMP_COOLDOWN=850ms` 的 2–3 步，`DELIVERY_RATE_MAX_AGE=1.5s` |
| 单次切换的代价 | 1 次 IDR、FEC 连续干净计数清零（≥20 s）、可能长达 30 s 的 RTT 地板误判 | §1.3 机制 4 |

- 4 s 能让切换前后的 RTT 和丢包估计大部分反映新路径，也比 02 报告建议的 3–5 s 更靠近上沿。
- 单次切换代价是 20 s 量级，所以稳态下应控制在每分钟 1 次以内。真正起限频作用的是规则 e 的退避，驻留时间本身只负责消除亚秒级抖动。
- 路径失效不受驻留时间约束（规则 a、b），快速通道数据面 300 ms 的故障切换也不经过仲裁器，所以 4 s 不会拖慢真正的故障恢复。
- 对 Wi-Fi 漫游这类场景，4 s 是否可以接受需要产品确认（§6）。

### 2.6 迁移各调用点

| 调用点 | 迁移方式 |
|---|---|
| A1 选择器 | 偏置表改为读取 `path_policy` 的常量，保持无状态，迟滞仍为 5 ms |
| A2、A3 | 保留为薄包装，内部改调 `path_policy::classify` / `cost`，供旧逻辑和旧版本兼容分支使用。新路径不再调用 |
| A3a、A3b negotiator | 改为每 400 ms tick 调用 `arbiter.decide(now)`。外层"QUIC 干净就拆除"的分支改成"懒拆除"（2.8）。仲裁器的唯一调用点放在这里 |
| A3c ctrl task | 不再调用 A3。只做两件事：把丢包和 ACK RTT 写进 `arbiter.observe_health()`；读快照拿 `is_direct`、`mode_label`、`xdp_active` 和档位 |
| A3d、`:607-612` 两个 NACK 入口 | 统一读快照：承载者是快速通道就先发快速通道，失败再回退 QUIC；否则发 QUIC |
| A3e 编码循环 | 读快照得到 `fast_direct_path`、`low_rtt_direct`、`udp_fp_ready_now`。强制 IDR 改为由快照的 epoch 变化触发，并且只在"跨传输或跨 PathKind"时触发（见 2.9） |
| 光标（`presenter.rs:3961-3969`）、音频（`:5675-5685`） | 读快照选首选传输，单包发送失败时回退另一条。光标和音频在接收端都会去重，可以混发 |
| A3f Viewer HUD | 在能力位后面**删除拆除逻辑**，HUD 只负责显示（2.7） |
| A4–A6 快速通道内部 | 改用 `path_policy` 的成本函数。直连之间的晋升（A6）加 4 s 驻留；中继到直连的晋升（A4）要求 2 个连续 ACK 达标，不再一个就够；A5 保持 3 次连续不达标才降级；A7 不动 |
| A8 Viewer NACK | 改为读 `PathClass.is_low_rtt`，其来源与 Host 一致；"LAN 上 NACK 只走 QUIC"这条规则本身要不要保留，需要确认（§6） |
| C1 | 档位改为由快照里承载者的 kind、xdp 和 RTT 喂给 `classify_with_rtt`，阈值不变 |

**新增状态**（Host 每个会话一份）：`PathArbiter { current: Carrier, since_ms, epoch, challenger: Option<(Carrier, since_ms)>, health: CarrierHealth, memory: PathMemory, recent_switches: 环形缓冲 }`。用 `parking_lot::Mutex` 保护。热路径（pacer 每帧、音频、光标）通过 `AtomicU64` 无锁读取快照：高位放 epoch，低位放 carrier 编码和 class 位，一次 load 即可拿到全部信息。

### 2.7 Host/Viewer 是否统一（任务 1.3）

建议：**逻辑统一（同一个 crate 里的同一套纯函数），决策权单一（Host 决定）**。

| 方向 | 决策方 | 理由 |
|---|---|---|
| 下行媒体（视频、音频、光标） | Host 的仲裁器 | 字节量绝大部分在下行；ABR、FEC 和 IDR 都在 Host |
| 上行（输入、反馈、NACK） | 不需要策略，只看活性：快速通道就绪就优先，单包失败回退 QUIC | 现有的 `send_datagram_prefer_fastpath`（`lib.rs:102-116`）已经这样做，而且 Host 两个接收入口都能收（`presenter.rs:2030` 起的 QUIC 入口和 `:592-617` 的快速通道入口） |
| 快速通道内部的直连/中继选择 | 每端各自决定自己的发送方向，使用同一套成本函数 | 两端在两条路上都收，不对称不影响正确性，只会让两边测到的 RTT 略有差异 |
| 快速通道的生命周期（建/拆） | 只由 Host 决定 | 去掉 A3f。Viewer 只在 Host 发新 offer 或会话结束时替换或关闭 |

**跨版本兼容（必须做）**
- 新增能力位 `CAP_MEDIA_PATH_V2`：Viewer 声明，Host 授予。
  - 新 Host 只有在授予该位时才启用懒拆除和保持快速通道。
  - 否则保留旧逻辑。原因是旧 Viewer 仍会在 HUD 里拆快速通道，新 Host 一旦保持，就会触发 §1.3 机制 3 那种 4–6 s 的重建循环。
- 可选：新增 `ControlMessage::MediaPathUpdate { epoch, transport, kind, rtt_us }`，让 Viewer 的 HUD 显示 Host 的实际承载者。
  - Phase 1.6 已经让收到未知变体时跳过而不是断连。不过 Phase 1.6 之前的旧 Viewer 收到它仍会断开，所以只能在授予能力位时发送。

### 2.8 懒拆除（衔接任务 2）

仲裁器选中 QUIC 直连作为承载者后，不立刻拆快速通道：
- 有 XDP 中继时：继续保持中继会话作为热备，代价是 400 ms keepalive（约 0.8 kbps）加每 20 s 一次续约。
- 纯直连模式：保留 socket 和备用候选。
- 只有 QUIC 直连连续当了 ≥120 s 承载者，而且期间没有发生过 Emergency，才释放中继会话以节省服务器资源（是否需要释放见 §6）。快速通道 socket 本身保留。

### 2.9 配套的 ABR 小改动（属于任务 1 范围，否则收敛效果会被吃掉）

1. 新增 `AbrController::on_carrier_switch(new_base_rtt_hint)`。新路径的基础 RTT 比旧地板高 5 ms 以上时，重置 `rtt_floor`。presenter 的 `ack_rtt_floor` 同步重置。RTT 下降时不需要处理，滑动最小值会自然更新。
2. 只在同一 PathKind 内换传输（例如 QUIC 的 P2pV4 换到快速通道的 P2pV4，物理路径相同）时，不调用 `on_tier_upgrade`，也不清零 `direct_clean_streak`，也不强制 IDR。
3. `on_tier_upgrade` 不再把码率抬到 40 Mbps（02 报告 §4 第 4 条），改为只清拥塞计数，保留投递速率上限。

### 2.10 任务 1 分阶段计划

| 阶段 | 内容 | 行为变化 | 风险 | 前置测试 |
|---|---|---|---|---|
| 1-0 | 埋点：每个 A/B 类判断点在状态变化时记一条 `path_decision` 日志（字段：点位、输入、结果、原因）；会话级计数器（切换次数、各承载者停留时间、因切换触发的 IDR 次数）写入诊断包 | 无 | 极低 | 无 |
| 1-1 | **黄金表测试**：对 A2–A6、C1 在 kind × RTT（0–300 ms，步长 1 ms）× 丢包（0–200‰）× 有无中继的网格上，把当前输出固化成表。A3 目前没有任何测试 | 无 | 极低 | 本身就是测试 |
| 1-2 | 新建 `path_policy.rs`，A2–A6 改为包装函数，1-1 的表必须全部通过 | 无 | 低 | 1-1 |
| 1-3 | Host 仲裁器上线，A3a–A3e 和光标、音频改为读快照，放在 `AETHER_PATH_ARBITER=1` 开关后，默认关；配套 2.9 的第 1、2 条 | 有（开关后） | 中 | 仲裁器纯函数场景测试（§5.1），必须先合入 |
| 1-4 | 能力位 `CAP_MEDIA_PATH_V2`；Viewer 在授予该位时去掉 A3f | 有（新版对新版） | 中 | 新旧版本混跑矩阵（§5.3） |
| 1-5 | 统一数值（2.4 的目标偏置），快速通道内部 A4–A6 改用新成本函数并加驻留 | 有 | 中 | 1-1 的黄金表里标出预期变化的行，逐条评审 |
| 1-6 | 灰度后把 1-3 的开关改为默认开；2–3 个版本后删除旧分支 | — | — | 真机指标达标（§5.4） |

1-0、1-1、1-2 风险最低，可以马上做。1-3 和 1-5 必须先补测试再动。

---

## 3. 任务 2：媒体面统一走 UdpFastPath（方案 B）

### 3.1 方案 B 复核

**原论证**（02 报告 §1，"替代方案"表的 B 行）：
- 内容：QUIC 只承载控制、认证和可靠流。QUIC 直连干净时不再拆快速通道，改用快速通道的纯直连模式继续承载视频。路径判断收敛到一处并加驻留时间。ABR 成为媒体唯一的速率控制者。
- 收益：去掉 1 s 轮询加 HTTP 重新申请造成的 1–3 s 空窗，去掉开关循环引起的档位重置和码率跳变。
- 代价：直连时每包多 10–20 B（约 1%）。
- 风险：NAT 映射竞争；需要回归 LAN、VPN、CGNAT 场景。

**对"1–3 s 功能空窗"的修正** [代码事实]：这段时间不是黑屏。
- QUIC 干净时（A3b break）：`fp_slot` 立刻清空，pacer 下一帧就改走 QUIC，没有断流。
- QUIC 从干净变为不干净时：视频一直在 QUIC 上，同时等最多 1 s 轮询，然后申请（现在复用 HTTP client，约 1 个中继 RTT 加服务端处理）、绑定、offer、Viewer 绑定、打洞（Host 收集约 400 ms，Viewer 再收集约 400 ms，打洞波次累计 1155 ms）。
- 所以"空窗"的实质是：在被判为较差的路径上多待 0.3–2.5 s，加上快速通道就绪时的一次强制 IDR，加上 §1.3 机制 4 的后续代价。

**Phase 0–2 带来的变化**

| 变化 | 对 B 的影响 |
|---|---|
| 自适应直连静默：数据面 300 ms，探测无回应才拆除（`udp_fastpath.rs:85-102`、`:1266-1294`、`:1583-1678`） | **更有利**。有 XDP 中继时，直连失效约 300 ms 内就改走中继，快速通道自己就能完成"先建后断"，不需要 QUIC 托底 |
| `RELAY_HTTP_CLIENT` 复用 | 中性偏有利。今天开关循环的单次代价变小了，但 IDR、档位和 FEC 计数这些代价都还在 |
| `direct_clean_streak`（`abr.rs:683-711`） | **让开关循环更贵**，每次升档都清零（`abr.rs:405`），B 的收益因此变大 |
| **新障碍 1：活性空档**（发送路径 300 ms，`is_ready()` 不低于 800 ms） | 纯直连模式下，pacer 的过滤条件是 `is_ready() && (…is_direct_active())`（`presenter.rs:4129-4133`），这时仍然成立，于是选中快速通道；但 `resolve_active_send_target`（`:1710-1730`）返回 None，`send_frame` 重试 3 次、每次 150 µs 后**丢掉整帧**，不回退 QUIC。约 500 ms 后 `is_ready()` 才变为 false。有中继时不受影响。B 会让纯直连模式更常用，所以**必须先修** |
| **新障碍 2：纯直连模式缺少自愈** | negotiator 内层的"失联重建 / 未确认超时 / 续约"整段都在 `if let Some(ref alloc) = alloc_opt` 里（`presenter.rs:~719-760`），纯直连时一条也不执行。只剩 `take_repunch_needed` 和一次 +15 s 的定时重试（`punch_round < 2`）。今天"QUIC 干净 ↔ 不干净"的切换顺带提供了重建；B 去掉这种切换后，首次打洞失败的纯直连会话将**整场拿不到 P2P** |

**结论**：方案 B 仍然成立，推荐做。前提是先完成任务 1 的 1-0 到 1-3，并修好上面两个新障碍。

### 3.2 现在每类数据走哪条通道（任务 2.2）

| 数据 | 方向 | 当前通道 | 代码 |
|---|---|---|---|
| 视频分片 | H→V | 每帧选一次：`active_udp_fp`（就绪，且 QUIC 不干净或快速通道有直连）时走快速通道批量发送，否则走 QUIC datagram（缓冲剩余不足 帧大小+128 KiB 时整帧丢弃） | `presenter.rs:4129-4133`、`:4165`、`:4185` |
| 视频重传 | H→V | 从 QUIC 收到的 NACK 经 A3d 判断；从快速通道收到的 NACK 只看快速通道是否就绪 | `presenter.rs:2053-2081`、`:607-612` |
| 光标位置 | H→V | 快速通道就绪就走快速通道，否则 QUIC，**不看 A3** | `presenter.rs:3961-3969` |
| 光标形状 | H→V | QUIC 控制流 | `presenter.rs:~3975-3995` |
| 音频（Opus，带冗余） | H→V | 快速通道就绪就走快速通道，单包失败回退 QUIC | `presenter.rs:5655-5690` |
| 剪贴板、文件、遥测、offer、候选、Pong | 双向 | QUIC 流 | — |
| 紧急输入数据报 | V→H | 优先快速通道，10/16 ms 后重发 | `lib.rs:102-116`、`:4060-4199` |
| 可靠输入 | V→H | QUIC UniStream（最高优先级） | `lib.rs:4073-4120` |
| 反馈数据报 | V→H | 优先快速通道，高丢包时发 2–3 份 | `aether-viewer/src/lib.rs:4514-4542` |
| 可靠反馈 | V→H | QUIC 控制流，至少间隔 120 ms，另有 500 ms 周期发送 | `aether-viewer/src/lib.rs:5650-5680`、`:5734-5755` |
| NACK | V→H | 默认快速通道；`is_lan_nack` 时只走 QUIC | `aether-viewer/src/lib.rs:5088-5098` |

**多路复用现状** [代码事实]：
- 快速通道和 QUIC datagram 用同一种载荷格式：第一个字节是 `PACKET_TYPE_*`，由 `parse_incoming_datagram`（`lib.rs:8439-8467`）解析。
- 两端都同时从两条传输接收：
  - Viewer：快速通道任务把视频直接送进重组器，其他类型转给 `dgram_task`（`aether-viewer/src/lib.rs:~6530-6560`、`:5184` 起）。
  - Host：两个接收入口都在。
- 重组器按 frame_seq 和 shard_index 收分片，不区分传输，所以**同一帧可以跨两条传输发送**。
- 因此 B **不需要新的多路复用层**。

**优先级现状**：快速通道没有优先级，也没有 QUIC 路径上那种 128 KiB 预留。视频由 pacer 分块（每批 2–12 包，LAN 下不节流），光标和音频从各自线程直接写同一个 socket，在系统调用粒度上交错。真正的排队发生在网络瓶颈处，用户态调度帮助有限。
- **建议 v1 不做优先级调度。** 先加指标（音频抖动、光标端到端时延），有证据再考虑独立 socket 或 DSCP。

### 3.3 迁移设计

| 组件 | B 之后的行为 |
|---|---|
| negotiator（Host） | 授予 `CAP_MEDIA_PATH_V2` 且开关打开时：**会话一开始就无条件申请或绑定快速通道并发 offer**（保留 5/15/45 s 失败退避），不再"QUIC 干净就跳过"。外层 1 s 睡眠分支删除。内层 `break` 只在快速通道自身不健康时触发 |
| 纯直连模式自愈（新障碍 2） | 把"失联重建 / 未确认超时"移出 `alloc_opt` 块，对纯直连同样生效。打洞重试改为退避：+15 s、+45 s、+120 s，之后每 300 s 一次；遇到 `repunch_needed` 或本机网络变化时立即重试 |
| 发送可用性（新障碍 1） | UdpFastPath 新增 `can_send_now()`，语义与 `resolve_active_send_target().is_some()` 一致。pacer 过滤、光标、音频、NACK 改用它，`is_ready()` 只用于展示和健康判断。另外 `send_frame` 在快速通道批量发送返回 0 且 `can_send_now()` 为假时，**把本帧剩余分片转交 QUIC**，不再丢帧 |
| 承载者选择 | 由仲裁器在 {QUIC 直连、QUIC 中继、快速通道直连、快速通道 XDP 中继} 里选择。打分规则下，同一 PathKind 时快速通道优先；快速通道还没有直连时，QUIC 直连优于 XDP 中继，与今天行为一致但不再拆除 |
| 加快快速通道直连建立（可选优化） | 把 QUIC 直连路径的远端 IP（`ActivePathStats.peer_addr`）作为提示候选加入 `P2pUdpCandidates`。LAN、VPN、v6 没有 NAT，端口由对端在候选里告知，命中率高 |
| 中继会话 | 默认作为热备保留；QUIC 直连是真 LAN（<15 ms）时，offer 用纯直连模式，不申请中继（见 §6） |
| 快照与 HUD | 授予能力位时，Viewer 不再拆快速通道（A3f 删除）。HUD 显示 `MediaPathUpdate`，没收到时显示本地观测 |
| MTU | 每帧按承载者取：快速通道用 `recommended_max_payload()`，QUIC 用 `max_datagram_size()`。跨传输续发时沿用本帧已确定的分片大小，因为两者的最小值 1180 B 都小于 QUIC 通常的约 1200 B（需在测试里断言） |

### 3.4 没有快速通道时的退化路径（任务 2.3）

原则：**QUIC datagram 这条媒体路径的代码不改，并且始终可作为承载者；快速通道只在 `can_send_now()` 为真时才被选中。**

| 场景 | 今天 | B 之后 | 是否更差 |
|---|---|---|---|
| `relay_forced`（环境变量） | 不打洞，可以用 XDP 中继 | 相同 | 否 |
| 打洞失败、没有 :3478 中继（公共 n0 中继） | 纯直连快速通道打不通，视频走 QUIC | 相同；另外多了退避重试 | 否，P2P 机会更多 |
| UDP 完全被封（只有 TCP/WS 中继） | 申请 HTTP 成功但 UDP 永远确认不了，按 6/15/30/60 s 循环 | 相同。建议加上限：连续 N 次未确认后暂停，直到网络变化（可选） | 否 |
| 对端是旧版本，没有能力位 | — | 走旧逻辑 | 否 |
| 快速通道直连在会话中失效 | 有中继时约 300 ms 改走中继；纯直连时有约 500 ms 丢帧空档 | 有中继时相同；纯直连时空档修复，回退 QUIC | **更好** |
| 快速通道比 QUIC 直连差（某些 NAT） | 拆掉快速通道 | 仲裁器按成本继续用 QUIC 直连，快速通道作热备 | 否 |

### 3.5 风险与缓解

| 风险 | 说明 | 缓解 |
|---|---|---|
| R1 新旧版本混跑 | 旧 Viewer 会自己拆快速通道，新 Host 保持就会进入重建循环 | 能力位控制，旧对端走旧逻辑；混跑矩阵测试 |
| R2 中继服务器负载 | B 让每个会话都持有 XDP 会话，包括本来能直连的会话 | 真 LAN 用纯直连模式；QUIC 直连稳定 120 s 后释放中继；服务端容量需确认 |
| R3 两套打洞并存 | iroh 和快速通道使用不同本地端口，各自打洞，conntrack 占用加倍。生日攻击池最多 192 个辅助 socket，3.6 s 后释放 | 今天"不干净"的会话已经是这种状态，B 只是延长时间；关注家用路由 conntrack 上限 |
| R4 ISP UDP 限流 | presenter 第 690 行附近的注释提到过端口扫描触发限流 | B 不增加扫描次数（重试采用退避，后续轮次只重试确切候选）；保留 B1 熔断 |
| R5 优先级反转 | 快速通道没有 128 KiB 预留，视频突发可能推迟光标和音频 | 加指标观察；v1 不做调度 |
| R6 两端判断不一致 | 机制 3 | 决策权单一（2.7） |
| R7 密钥生命周期 | 快速通道将存活整个会话，GCM nonce 由单调序号派生，有 `MAX_SAFE_SEQ` 保护 | 风险低；注意每次重新 offer 都会生成新 `e2ee_key`，现状如此 |
| R8 测试缺口 | 没有覆盖"两条传输加故障注入"的集成测试 | §5.2 |
| R9 RTT 测量口径不同 | 快速通道 RTT 来自探测 ACK 的 EWMA，QUIC RTT 来自 srtt（含 `max_ack_delay` 1 ms），比较时可能有约 1 ms 偏差 | 传输偏置只有 1 ms，迟滞至少 3 ms，可以吸收 |

### 3.6 任务 2 分阶段计划与 A/B

| 阶段 | 内容 | 开关 | 风险 |
|---|---|---|---|
| 2-0（可立即做，与 B 无关） | 修复活性空档：新增 `can_send_now()`，pacer 帧内回退 QUIC | 无需开关，属于缺陷修复 | 低 |
| 2-1 | 纯直连模式自愈与打洞退避重试 | 无需开关 | 低到中 |
| 2-2 | 依赖任务 1 的 1-3、1-4：授予能力位时 negotiator 无条件发 offer、懒拆除 | `AETHER_MEDIA_PATH_V2`，默认关 | 中 |
| 2-3 | QUIC 直连地址作为提示候选；真 LAN 用纯直连模式 | 同上 | 低 |
| 2-4 | 灰度：内部机器先开，对比指标（§5.4） | 改为默认开 | 中 |
| 2-5 | 删除旧"QUIC 干净就拆除"分支（保留 2 个版本后） | — | 低 |

A/B 做法：两个开关加能力位并存一段时间。会话启动日志打印开关状态和是否授予能力位，诊断包里带上切换统计，按开关分组比较。

---

## 4. 风险与缓解汇总（跨两项任务）

1. **最大的风险是"改了选路规则后某类网络变差"。** 缓解：1-1 的黄金表把当前行为完整固化，1-5 的每一行行为变化都要逐条评审。
2. **ABR 的连带改动（2.9）会改变码率曲线。** 缓解：chaos_benchmark 增加路径切换场景（§5.2），现有 4 个场景的断言不能回退。
3. **驻留时间过长会延迟享受更好的路径。** 缓解：失效和紧急切换都绕过驻留时间；"更好"类切换最多晚 4 s 加 1.2 s，相对单次切换 20 s 量级的代价是值得的。
4. **一次改动面过大。** 缓解：每个阶段单独一个 PR，1-0、1-1、1-2、2-0、2-1 都不改变选路行为（2-0、2-1 只修复已有缺陷）。

---

## 5. 验证方法

### 5.1 单元测试（纯函数，注入时间）
- 黄金表等价（1-1、1-2）。
- 仲裁器场景：
  1. 丢包在 30–70‰ 之间以 2 s 周期振荡，10 分钟内非紧急切换 ≤10 次，进入退避后每分钟 ≤1 次。
  2. RTT 在 33–37 ms 之间带 ±3 ms 抖动，初始选择后切换 0 次。
  3. 承载者不可用时，下一次 decide 就切走。
  4. 丢包 ≥150‰ 持续 1 s 时立即切换并写入记忆惩罚。
  5. 30 s 内不回到被惩罚的路径。
  6. 切换后 RTT+200 ms 内的丢包样本不算到新路径。
  7. 同一 PathKind 换传输时，不触发升档和 IDR。
- UdpFastPath（沿用现有回环测试风格，参考 `udp_fastpath.rs:3646-3837`）：纯直连模式下停掉对端，断言在 300–800 ms 窗口内 `can_send_now()` 为假，并且发送会回退。

### 5.2 集成与仿真
- aether-net 新增集成测试：QUIC 回环（参考 `lib.rs:~7782` 的双连接测试）加快速通道回环，依次注入"关闭快速通道 socket / 停止中继 / 恢复"，断言视频分片序号连续（允许重传），并且至多一次 IDR。
- chaos_benchmark 新增场景：Tier3（10 ms）与 Tier4（40 ms）每 2 s 来回切换，断言码率不超过投递速率的 1.2 倍，并且切换到高 RTT 路径后 3 s 内没有持续降码率（用于验证 RTT 地板重置）。

### 5.3 新旧版本混跑矩阵
新 Host 加旧 Viewer、旧 Host 加新 Viewer、新加新（开关关）、新加新（开关开），覆盖 LAN、VPN、CGNAT、纯 TCP 四种网络。

### 5.4 真机指标（Windows 用 clumsy，Linux 用 netem）
| 指标 | 目标 |
|---|---|
| 稳态每分钟路径切换次数 | 0 |
| 丢包 3–7% 往复时的每分钟切换次数 | ≤1 |
| 认证后快速通道直连就绪时间（P2P） | p50 ≤1.5 s |
| 因路径切换触发的 IDR 次数 / 分钟 | ≤1 |
| HUD 端到端 p95 时延（Phase 0 已写入日志） | 不回退 |
| pacer 丢帧数 | 不回退 |
| 慢热：会话开始到稳定码率的时间 | 用 Phase 0 日志对照，目标 <5 s |

---

## 6. 需要人工确认的点

1. **"15–46 s 慢热"的原始日志**：当时慢在吞吐、时延还是码率塌陷？presenter 第 418 行附近新加的 `QUIC-direct-clean state changed` 日志，以及 Phase 0 的 HUD 遥测，能帮助区分是机制 1/2 还是机制 4。
2. **iroh `PathSelector` 的接口**：能否拿到连接标识以保存每连接状态？`select()` 的调用频率是多少？这在仓库之外 [未知]。
3. **中继资源策略**：直连会话是否接受长期持有 XDP 中继会话作为热备？120 s 后释放的阈值是否合适？self-hosted 中继的容量是多少？
4. **Viewer 在 LAN 上让 NACK 只走 QUIC**（`aether-viewer/src/lib.rs:5088-5098`）的原始动机是什么？是否保留？
5. **线上旧版本占比**：能力位方案要保留旧分支多久？
6. **aether-net 能否依赖 aether-media**：这决定档位映射放在哪里。我没有读两个 Cargo.toml 来核实。
7. **4 s 驻留时间**是否符合产品预期（例如 Wi-Fi 漫游、开关 VPN 时的体感）。
8. **Host 合并反馈取 max**（`presenter.rs:~1098-1106`）：是并入仲裁器的丢包 EWMA 一起处理，还是作为独立小改动先做。
9. **`TcpTunnelFastPath`**（`aether-net/src/tcp_tunnel.rs`）是否计划接入？本方案不依赖它。

---

## 7. 本次调查的局限

- 没有 shell，没有运行测试，也没有看 git 历史。哪些改动属于 Phase 0–2，是根据代码注释（例如 "Phase-0 observability"、"Phase 2.1"、"Phase 1.1"）和与旧报告的差异推断的。
- `udp_fastpath.rs` 里打洞与候选收集的后半段（约 2536–3121 行，包括 `spawn_synchronized_punch` 和打洞波次）只抽读了开头，没有逐行审查。旧报告关于打洞波次的数字没有重新核实。
- Viewer 的 `emit_hud` 触发路径只确认了 `hud_wake` 唤醒和 500 ms 节拍，没有逐行追踪所有调用。
- presenter 里 `ack_rtt_floor` 的"切换时不重置"只在读到的范围内成立，没有全文件确认。
- 所有收益和周期估计都是代码推导，没有实测数据。§5 的验证用于把它们变成测量值。
