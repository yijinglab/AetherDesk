# AetherDesk Phase 3.4 设计文档：握手与建连并行化

本文只做规划，没有修改任何文件。没有实测数据，所有耗时都是读代码推出来的。标注规则：**【代码】** 表示读代码直接确认；**【推导】** 表示由常量和逻辑算出；**【未知】** 表示需要实测或人工确认。

---

## 0. 结论

1. **旧报告的方向是对的，但收益要按场景分开说。** 正常的冷启动首帧，并行化大约省 0.1–0.45 s。"0.5–1.3 s"只在以下几种情况下成立：直连探测失败、带自定义中继、重连、或者 Host 需要做 4:4:4 探测。P2P 快速通道就绪时间能提前约 0.4–0.9 s，最坏情况能去掉 2.4 s 的尾延迟。
2. **"三份报告独立印证"的说法不准确。** `03-decode-render-clarity.md` 的 F7 讲的是色度对齐和 Intel 4:4:4，和握手无关。`00-master-synthesis.md` 3.4 行的引用写错了。实际上只有两个来源：02-§5，以及 04-§3 和 04-F7（这两节在同一份报告里）。
3. **建连主函数仍然叫 `connect_viewer_with_caps`**，位于 `crates/aether-net/src/lib.rs:2425-2969`。Phase 0–2 的改动没有碰这个函数本身。它们只影响快速通道就绪时间和重连路径，具体见 §1.3。
4. **安全分界线**：本方案不新增任何"由未认证对端触发"的工作。认证前能提前做的事只有两类：一是 Host 自己周期维护、与具体对端无关的缓存；二是 Viewer 在本机做的事。凡是有外部副作用、占稀缺资源或涉及隐私的动作，一律放在认证和人工审批都通过之后。理由见 §4。

---

## 1. 现状复核（已重新读代码）

### 1.1 真实时序（短码、公网、走中继这条典型路径）

```
Viewer                                                     Host
──────                                                     ────
V1 AetherNode::bind_viewer (每次拨号都新建)
   └ 配了自定义中继时: probe_relay_reachable TCP ≤2s【串行】
   └ endpoint.bind() 后 iroh 在后台连中继(home relay)
V2 SignalClient::resolve  (新 reqwest Client: DNS+TCP+TLS+GET)【串行，在 V1 之后】
V3 (Host 中继不在 RelayMap 时) resolve_relay_config + insert_relay【串行，耗时未知】
V4 try_same_lan_direct  ≤260ms【串行】
V5 try_global_ipv6_direct ≤300ms【串行】
V6 endpoint.online() ≤1.2s (从 V1 起已在后台进行，通常立即返回)
V7 endpoint.connect (经中继) ≤15s ─────────────────────→  H0 accept_incoming_conn
                                                          H1 spawn_blocking 查屏幕尺寸 ≤400ms
                                                             (在 await QUIC 握手之前)
                                                          H2 await QUIC 握手 / accept_bi
V8 open_bi + Hello ─────────────────────────────────────→  H3 限流检查 → 读 Hello → PAKE/nonce
   ←─────────────────────────────── Challenge             
V9 计算 PAKE → Response ────────────────────────────────→  H4 校验 → [人工审批 ≤32s] → AuthResult
   ←─────────────────────────────── AuthResult            H5 main.rs 交接: 等上一个会话结束 ≤4s
V10 open_uni + 一串流配置消息(不等回复) ─────────────────→  H6 serve_authenticated_peer:
                                                             probe_primary_hw_yuv444【同步阻塞】
                                                             → 拉起 negotiator / 采集线程 / 编码线程
                                                             → VDD/DXGI 打开 → 编码器初始化 → 首个 IDR
   ←─────────────────────────────── 首个 IDR (QUIC datagram)
V11 解码器初始化 + 首帧显示

快速通道（和视频并行，不在首帧路径上）:
H6 起: sleep 10ms → select_fastest_relay_node → allocate → bind → Offer
       → Host gather(~400ms) → P2pUdpCandidates
Viewer: 收到 Offer → 在控制读循环里内联 bind
        → 收到 Host 候选后才开始 gather(~400ms) → 回复 → 双方打洞(6 波, 累计 ≤1155ms)
```

### 1.2 分步代码证据与耗时

R_sig、R_relay、R_path 分别是信令、中继 HTTP、QUIC 路径的 RTT。下文的示例取 30/30/60 ms，与 02 号报告一致。

| 步骤 | 代码位置【代码】 | 串行/并行 | 典型耗时【推导】 |
|---|---|---|---|
| V1 新建 endpoint | `aether-viewer/src/lib.rs` `dial_viewer_with_legacy_fallback` 1039-1179（bind 约 1058-1063）、`dial_reconnect_once` 1182-1288（bind 约 1198-1212）；`aether-net/src/lib.rs` `bind_internal` 1774-1883 | 串行。自定义中继时先跑 `probe_relay_reachable`（1625-1642，DNS+TCP，≤2s），再 bind | 本地几 ms；带自定义中继时 +1 个中继 RTT + DNS |
| V2 信令解析 | `connect_viewer_with_caps` 短码分支（约 2525-2580）；`aether-signal/src/lib.rs` `SignalClient::new` 289-302 和 `resolve` 318-352 | 串行，排在 V1 之后。每个 node 新建一个 reqwest Client，**拨号之间不复用连接**。短码分支外层没有超时，只有 Client 自带的 4s；`aether://` 分支有 1200ms 上限（约 2441-2470） | 约 3·R_sig ≈ 90–150 ms，另加 DNS |
| V3 插入 Host 中继 | 约 2607-2632 | 串行 | 【未知】，取决于 `resolve_relay_config` |
| V4 同网段直连 | `try_same_lan_direct` 2251-2350，超时 260ms（约 2265）；`same_lan` 206-230 | 串行 | 没有同网段候选时为 0；失败 260ms；RTT ≥25ms 时连接建好也会关掉 |
| V5 全球 IPv6 直连 | `try_global_ipv6_direct` 约 2356-2408，超时 300ms | 串行，排在 V4 之后 | 本地没有 v6 时为 0；被防火墙挡住时 300ms |
| V6 等中继就绪 | `online()` 1200ms（约 2689） | 中继连接从 V1 起已在后台进行，**这一步实际上已经部分并行** | 通常为 0；冷启动最多 1.2s |
| V7 QUIC 连接 | 约 2696-2702 | — | 约 1·R_path + 中继转发 |
| V8–V9 认证 | Hello 约 2740-2770；Challenge 约 2773；AuthResult 约 2880-2905（人工审批 35s）；Host 侧 `authenticate_incoming_host_session` 3017-3317，可信分支 `complete_trusted_host_auth` 3344-3478 | 串行，2 个 RTT | 2·R_path ≈ 120 ms |
| V10 流配置 | `dial_*` 内 `stream_control_messages_with_policy` 循环（约 1100-1135、1240-1270） | 流水线发送，不等回复 | 0.5·R_path |
| H1 查屏幕尺寸 | `apps/aether-desktop/src/main.rs` 约 1567-1579 和 3253-3265 | 串行，排在 await QUIC 握手之前 | 通常几 ms，上限 400ms。握手在这期间是否继续推进【未知】 |
| H5 会话交接 | `main.rs` 约 1597-1610 | 串行 | 只有上一个会话还在时才发生，最多 4s。**旧报告没有提到这一项**，重连时可能在关键路径上 |
| H6a 4:4:4 探测 | `presenter.rs` 316-323：在 async 函数里同步调用 `ScreenEncoder::probe_primary_hw_yuv444()`（`aether-codec/src/lib.rs` 1161-1173 → NVENC 探测） | 串行，**排在所有任务和线程启动之前**，并占住一个 tokio worker | 只有 Viewer 声明支持硬件 4:4:4 解码时才执行；耗时【未知】，估计几十到几百 ms |
| H6b 采集与编码 | 采集线程 `cap_handle`（约 2700 起：`rebind_input_desktop`、`DisplayWakeGuard`、VDD、DXGI） | 采集线程启动时**不等** Viewer 的流配置，`pending_vdd_mode.take()` 和配置到达之间有竞态 | T_init 估计 100–500 ms【未知】 |
| F1 中继选择 | `udp_fastpath.rs` `select_fastest_relay_node` 688-723 | **已改为**用 JoinSet 对各候选并发测速，每个候选内部 3 次 `/ping` 串行，共享 `relay_http_client`（624-633）。**要等所有候选都返回才出结果** | 只有 1 个候选时为 0；通常约 3·R_relay；有一个候选不可达时 **2.4s** |
| F2 分配中继会话 | `allocate_udp_relay_session` 726-781，超时 2s；调用点 `presenter.rs` 约 470-483 | 串行 | 1 个 R_relay（连接是热的）到 3 个 R_relay |
| F3 Host 收集候选 | `presenter.rs` 约 626-642，Offer 写出后才 spawn；`gather_p2p_candidates` 2421-2598（网关映射 380ms 与 STUN 120+280ms 用 `join!` 并行） | Host 内部已并行 | 约 400 ms |
| F4 Viewer 绑定 | `aether-viewer/src/lib.rs` 约 6476-6580：在控制读循环里内联 await `bind_optional_relay` | 串行，绑定期间不读控制消息 | 几 ms |
| F5 Viewer 收集候选 | 约 6582-6612：**收到 Host 候选之后**才开始 gather | 串行 | 约 400 ms |

**示例合计**（短码、无同网段候选、对端 v6 被挡、不需要人工审批）【推导】：V1 约 10 + V2 约 120 + V5 300 + V7 约 80 + V8–9 约 120 + V10 约 30 + H6 (T_init + IDR ≤85) ≈ **0.75 s + T_init + H6a**。可以去掉的部分：V5 的 300、V1/V2 的重叠部分（约 10–120）、H6a（未知），重连时再加 V6 和 V1 的冷启动（最多 1.2 s 以上）。

### 1.3 和旧报告的差异

| 旧结论 | 现状 | 依据 |
|---|---|---|
| `select_fastest_relay_node` 每个候选串行测速，每次新建 Client | **已改为**多候选并发 + 全局复用 Client；但仍要等所有候选返回，一个坏候选会拖 2.4s | `udp_fastpath.rs:624-633, 688-723` |
| HTTP 续约每次新建 TLS | 已不成立。allocate/renew/delete 都走 `http_request_simple` → `relay_http_client`，20s 一次续约能让连接池保持热状态 | `udp_fastpath.rs:649-684` |
| 同网段只按 /24 判断 | 192.168.x 按 /24，10.x 和 172.x 按 /16，误判面比旧报告说的更大 | `lib.rs:206-230` |
| 注释写 150ms，代码是 260ms | 仍然不一致 | `lib.rs` 约 2636 处注释 vs 约 2265 |
| 第一次重连固定退避 1s | **已改为** 0–200ms 随机抖动 | `aether-viewer/src/lib.rs` 约 799-814 |
| `probe_primary_hw_yuv444` 同步阻塞 | 仍然同步 | `presenter.rs:316-323` |
| 每次重连新建 endpoint | 仍然新建 | `dial_reconnect_once` 1182-1288 |
| （旧报告未提及）信令 Client 不跨拨号复用 | 新发现 | `aether-signal/src/lib.rs:289-302` + `bind_internal` |
| （旧报告未提及）自定义中继 TCP 探测 ≤2s，串行排在 bind 前 | 新发现 | `lib.rs:1625-1642, 1774-1883` |
| （旧报告未提及）Host 查屏幕尺寸 ≤400ms，排在握手前；交接等待 ≤4s | 新发现 | `main.rs` 约 1567-1610、3253-3290 |
| （旧报告未提及）Host 预认证限流对中继连接基本无效 | 新发现，见 §4.1 | `lib.rs:949-958`、`1731-1737` |

Phase 0–2 改过的自适应直连判定属于连接建立之后的路由逻辑。本次没有逐行核对，按它的职责判断不在建连路径上。

---

## 2. 设计方案

### 2.1 设计原则

- 只并行没有数据依赖的步骤。认证消息的先后顺序和"Offer 只在 AuthResult 之后发出"这两条约束不变。
- 并发用结构化方式实现。同一个 async 函数内部的竞速用 `tokio::select!` 加状态机；需要跨越认证边界存活的预热，用一个拥有所有权的句柄类型（`PrewarmHandle`），在 `Drop` 中保证取消和清理。不使用匿名 `tokio::spawn` 放出去不管。
- 本阶段不改协议。首组配置随认证捎带、1-RTT 认证这两项单独评审（§3 P4）。

### 2.2 Viewer 侧

**V-A：信令解析与 bind 并行，信令 Client 复用（无协议改动，低风险）**

- 把 `connect_viewer_with_caps` 拆成两个函数：
  - `resolve_target(signal: Option<SignalClient>, peer_store, query) -> ResolvedTarget`：不依赖 endpoint，覆盖现在 2431-2600 行的三个分支。
  - `connect_resolved(&self, ResolvedTarget, passcode, caps)`：从插入中继（2607 行起）开始往后的部分。
- 在 `dial_once` 和 `dial_reconnect_once` 里写成 `let (node, target) = tokio::join!(bind_viewer(..), resolve_target(..));`。两者谁失败都直接返回；bind 成功但 resolve 失败时，调用 `node.shutdown()`。
- `SignalClient` 改成进程级 `OnceLock` 单例，参照 `relay_http_client` 的写法。`AetherNode.signal_client` 改为持有这个单例的克隆（reqwest Client 内部就是 Arc）。
- 收益【推导】：冷启动省 min(T_bind, T_resolve)，带自定义中继时约 30–120 ms；重连时信令连接是热的，再省约 2·R_sig。
- 边界：
  - 直连 IP 分支（`probe_lan_ip` 1200ms）也一起并行。
  - 短码分支补一个外层 1200–2000ms 的超时，和 `aether://` 分支保持一致，避免信令慢时占满 12s 的重连预算。

**V-B：LAN、v6、Happy Eyeballs 竞速（无协议改动，中低风险）**

- 用 `race_connect(&self, addr) -> (Connection, Endpoint)` 替换 2636-2702 行的串行代码。内部有三个 `Option<Pin<Box<Fut>>>`，用 `tokio::select! { biased; ... }` 循环推进：
  - `lan`：t0 启动，就是现有的 `try_same_lan_direct`，保留 25ms 的 RTT 判定。
  - `v6`：t0 启动，就是现有的 `try_global_ipv6_direct`，保留 35ms 的 RTT 判定。
  - `he`：启动时刻取 `min(t0 + 60ms, lan 和 v6 都已失败或不适用的时刻)`，执行 `online()`（≤1.2s）后 `connect(full_addr)`。
- 选胜规则：
  1. 合格的直连先完成，直接胜出。`biased` 保证 LAN 优先于 v6。
  2. `he` 先完成，直接胜出，丢弃还没完成的直连尝试。`full_addr` 本身就带着 LAN 和 v6 地址，iroh 的路径选择器之后会自己迁移到更好的直连路径，所以不需要再等直连。
  3. 直连完成但 RTT 偏高：沿用现有行为，以 `high_rtt_compare_relay` 关闭，然后继续等 `he`。
- 输家处理：输家永远不会发 Hello。已经建好的输家要显式 `close(0, b"race_loser")`；还在握手中的输家直接 drop。顺序上必须先处理完输家，胜者才发 Hello。
- 60ms 的起跑差参照 RFC 8305 的 Happy Eyeballs 思路。LAN 握手通常不到 20ms，这个差值能让 LAN 场景基本不产生第二条连接，同时把直连失败时的 260–560ms 压到约 60ms。
- `is_direct_ip` 和 `force_relay_only` 两条路径保持不变。
- 收益【推导】：直连失败或不合格时省 0.2–0.5 s。

**V-C：Offer 到达后立即预收集候选（无协议改动，低风险，只改 Viewer）**

- 时序上的空隙：Host 写完 Offer 之后才开始自己约 400ms 的 gather，然后再发候选。Viewer 现在要等收到 Host 候选才开始 gather，所以两次 400ms 是串行的。
- 改法：在 `UdpFastPathOffer` 分支里（约 6497-6520），bind 成功后立刻 spawn 一次 `gather_p2p_candidates(&ips, 1, true)`，结果存进 `Arc<Mutex<Option<Shared<..>>>>` 这样的单次结果槽。收到 `P2pUdpCandidates{round:1, is_ack_sync:false}` 时，先 await 这个预收集结果再回复，后续步骤照旧（10ms 后 `spawn_synchronized_punch`）。
- 约束：
  - 同一个 fp 同时只允许一次 gather 在跑，因为 `gather_p2p_candidates` 开头会清空 `stun_obs` 和 `pending_stun_tx`（2427-2428）。
  - round ≥2 一律重新收集。
  - 预收集结果超过 5s 视为过期，丢弃重收。
  - fp 被替换（新 Offer）时，丢弃旧的结果槽。
- 顺带把 `bind_optional_relay` 移出控制读循环：读循环只负责派发，bind 放进一个任务里。但"bind 完成才处理候选"的顺序必须保留，可以用 per-fp 的 `watch` 或 `Notify` 实现。这一项是可选的小改动。
- 收益【推导】：P2P 就绪提前约 400 ms。

**V-D：重连复用 endpoint（无协议改动，中风险，后做）**

- `dial_reconnect_once` 改为持有上一轮的 `AetherNode`，复用前调用 `endpoint.network_change()`。只有以下情况才新建：上次失败原因是 `TLS identity mismatch`，或者需要切换 legacy identity。
- 风险点：
  - 临时传输密钥会在多次重连之间保持不变。这和 `bind_internal` 注释里"避免中继槽位冲突"的设计动机相冲突，见 §6。
  - iroh 的路径缓存可能残留旧状态。
- 收益【推导】：每次走中继的重连省 V1 + V6，最多约 1.2 s 外加中继 WebSocket/TLS 建连时间。

### 2.3 Host 侧（全部在认证之后，或者与具体对端无关）

**H-A：4:4:4 探测移出关键路径（低风险）**

- 把 `presenter.rs:316-323` 改成 `spawn_blocking`。先用 `false` 启动管线，探测完成后再发 `ReportYuv444Support`；现在这条消息本来就是异步发送的（325-340）。
- 进一步可以做进程级缓存，带 TTL，在显卡或驱动变化、或者显示拓扑变化时失效。这样每个会话就不用再探测一次。
- 边界：Viewer 可能在探测返回前就请求 4:4:4。此时按"不支持"处理，探测完成后再发 `ReportYuv444Support{supported:true}`，由 Viewer 的现有协商流程升级。这需要确认 Viewer 收到晚到的 `true` 时会重新协商，见 §6。

**H-B：屏幕尺寸查询与 QUIC 握手并行，或者改成缓存（低风险）**

- `main.rs` 约 1567 行和 3253 行：改成 `tokio::join!(dims_probe, incoming)`。更好的做法是由 Host 维护一个缓存，在显示拓扑变化时刷新。这样**未认证的连接就不再触发任何 `spawn_blocking`**，同时也收窄了攻击面。

**H-C：中继节点选择改为后台维护，并且可以提前结束（低风险）**

- 新增一个 Host 进程级的 `RelaySelectionCache`。启动时、网络变化时、以及每 60s 刷新一次，执行 `select_fastest_relay_node`。会话开始时直接读缓存；缓存为空或已过期时，才同步测一次。
- `select_fastest_relay_node` 本身也要改：拿到第一个结果后再给 30ms 宽限，或者设一个总时限 600ms，超时就返回当前最好的结果，不再等所有候选。
- 这一项与具体对端无关，所以不受认证门控限制。

**H-D：Offer 写出前就开始 Host gather；锥形 NAT 不等网关映射（低风险）**

- 把 Host 的 round-1 gather 移到 bind 之后、写 Offer 之前就 spawn，和 Offer 的发送并发。候选在 AuthResult 之后才发出，这一点不变。
- 在 `gather_p2p_candidates` 内部：STUN 已经判定为 EndpointIndependent（锥形 NAT）时，网关映射的结果可以不等，直接返回。映射主要用来把对称 NAT 升级成 EIM，锥形 NAT 用不上；映射在后台继续完成，结果并入下一轮。
- 收益【推导】：锥形 NAT 时 Host 候选约提前 0–100 ms。不确定性见 §6。

**H-E：会话交接拆成网络阶段和媒体阶段（中风险，后做）**

- 现在新会话要等旧会话完全结束（最多 4s），才进入 `serve_authenticated_peer`。改法：控制读写和 negotiator（中继分配、gather）这些网络部分立即启动；采集、VDD、编码器这些媒体部分等 `prev.finished` 之后再启动。原因是 NVENC 会话数量和 DXGI 复制都是独占资源。
- 前提：先用 P0 的埋点确认交接等待在重连时确实是长尾。

**不做（理由见 §4）**：认证前打开 DXGI、预开编码器会话、认证前分配中继会话、认证前做 UPnP/PCP/NAT-PMP 映射。

### 2.4 预热任务的生命周期

```
struct PrewarmHandle {          // 由会话所有
    tasks: Vec<AbortHandle>,
    relay_alloc: Option<(String /*base*/, u64 /*sid*/)>,  // 已分配、需要 DELETE 的会话
}
impl Drop for PrewarmHandle {
    fn drop(&mut self) {
        for t in &self.tasks { t.abort(); }
        if let Some((base, sid)) = self.relay_alloc.take() {
            // 通过 Handle::try_current() 派生一个后台 DELETE 任务（带 1.2s 超时）
        }
    }
}
```

- 规则 1：每一个会产生外部状态的预热（中继会话、端口映射）都必须挂在一个 owner 上。这个 owner 的生命周期等于会话，`Drop` 时必须清理。
- 规则 2：认证失败、人工审批被拒或超时、交接失败、Viewer 断开，这些路径都只做一件事：drop 掉 owner。不靠逐条路径手动清理。
- 规则 3：竞速里的输家只存在于 `race_connect` 的栈上，函数返回时自动 drop，不留后台任务。
- 规则 4：Viewer 的预收集结果挂在 fp 上，fp 被 `mark_closed` 时，结果一起作废。
- 关于"认证失败要不要取消已经发起的预热"：按本方案的分界线，认证前根本没有发起对端相关的预热，所以这个问题只剩下 G2 预热（见 §4.2）。对 G2 预热，答案是必须取消，并且要清理外部状态。

---

## 3. 分阶段实施计划

| 阶段 | 内容 | 改动范围 | 风险 | 预期收益【推导】 |
|---|---|---|---|---|
| **P0 埋点** | Viewer：在 `dial_*` 和 `connect_viewer_with_caps` 的 bind/resolve/lan/v6/online/quic/hello/auth/config 各阶段记 `Instant`，再加首帧解码时间，汇总成一行 `handshake_timing`。Host：accept / quic / hello / verify / approval / auth_result / handoff_wait / probe444 / first_idr_sent。快速通道：offer / host_gather / viewer_gather / first_direct_ack。我通读了 2425-2969 行，目前没有分阶段计时 | 只加日志 | 无 | 让后面每一项的收益都可以验证 |
| **P1a** | V-A：resolve 与 bind 并行，信令 Client 单例，短码解析加外层超时 | `aether-net`、`aether-viewer` | 低 | 30–150 ms；重连时再省约 2·R_sig |
| **P1b** | V-C：Offer 到达后预收集（可选：bind 移出读循环） | 只改 `aether-viewer` | 低 | P2P 就绪提前约 400 ms |
| **P1c** | H-A、H-B：4:4:4 探测异步化，屏幕尺寸缓存 | `presenter.rs`、`main.rs` | 低 | 未知（H6a 一般有几十到几百 ms） |
| **P1d** | H-C：中继选择缓存 + 提前结束 | `udp_fastpath.rs`、presenter | 低 | 快速通道就绪最坏情况省 2.4 s |
| **P2** | V-B：LAN/v6/HE 竞速 | `aether-net` | 中低 | 直连失败时省 0.2–0.5 s |
| **P2'** | H-D：Host gather 提前，锥形 NAT 不等映射 | `udp_fastpath.rs`、presenter | 中低 | 0–100 ms |
| **P3** | V-D 重连复用 endpoint；H-E 交接拆分 | 两侧 | 中 | 重连最多省约 1.2 s；交接最多省约 4 s（待测） |
| **P4（单独评审，不属本阶段）** | 首组配置随认证捎带；1-RTT 认证（TLS exporter / 让 SPAKE2 份额提前发） | 协议 + ALPN v2 | 中，需要密码学评审 | 首帧省 0.5–1 个 R_path，减少开局多余的 IDR |

先做 P1a 和 P1b 的理由：只改 Viewer，或者只是改变本机的调用顺序，Host 看到的消息序列完全不变，旧版本 Host 也兼容。P2 虽然也只改 Viewer，但 Host 会看到重复的入站连接，所以排在后面单独验证。

**前置的加固项**（建议和 P1 一起做，与并行化本身无关）：Host 在 Hello 之前的超时从 15s 缩短到约 5s，也就是 `accept_bi` 和 Hello 读取这两步。原因见 §4.1。

---

## 4. 安全性分析

### 4.1 现有的预认证防线（读代码确认）

- 握手并发上限：`Semaphore::new(8)` 加 `try_acquire_owned`，超出的连接直接丢弃（`main.rs` 约 1539-1553、3224-3237）。
- 限流器只在**认证失败之后**才封禁。`check_allowed` 只检查 `blocked_until`（`lib.rs:883-893`），失败次数由 `record_failure` 累计（896-921）。
- 限流的 key：直连时按 IP；走中继时按 `ep:<remote_id>`（`lib.rs:949-958`）。但 Viewer 默认使用**临时传输密钥**（`bind_viewer` 传入 `use_ephemeral_transport_key=true`，1731-1737），每个连接的 remote_id 都不同。**所以经中继进来的连接，按对端限流基本无效**，只剩"全局连续失败后轮换临时密码"这一道兜底。
- Hello 里的 `viewer_endpoint_id` 在签名或 PAKE 校验通过之前只是对方自己声称的值。`is_trusted`（约 3112-3116）只决定走哪个认证分支，**不能当作已经认证**。
- 已有的慢速攻击面：8 个连接只完成 QUIC 握手、不发 Hello，就能把所有握手名额占住最多约 30s（`accept_bi` 15s + Hello 15s）。

由此得出：04 号报告提议的"通过限流就预热"，这道门本身不可靠，不能拿它作为认证前分配资源的依据。

### 4.2 分界线

| 阶段 | 定义 | 允许做 |
|---|---|---|
| G0 | QUIC 握手完成之前 | 什么都不做 |
| G1 | QUIC 已建立，Hello 已解析，对端尚未证明身份 | 只允许本地、O(1)、无外部副作用、已经计入握手名额的计算（PAKE、nonce）。**不新增任何东西** |
| G2 | 密码学证明已通过（`verify_viewer_response` / `verify_trusted_auth_response` 返回 Ok），人工审批尚未结束 | 只允许可撤销、对用户不可见、不占稀缺资源的动作，并且必须挂在 `PrewarmHandle` 上。本阶段**默认也不做**，只有当 P0 数据显示人工审批场景占比可观时才启用 |
| G3 | AuthResult 已发出（已通过人工审批） | 全部允许 |
| 与对端无关 | 由 Host 自己按定时器或网络事件维护 | 中继选择缓存、屏幕尺寸缓存、4:4:4 能力缓存、STUN 目标 DNS 预解析 |

### 4.3 逐项判定

| 动作 | 成本 / 副作用 | 能否被未认证方触发放大 | 最早阶段 | 理由 |
|---|---|---|---|---|
| PAKE / nonce 计算 | 亚毫秒 | 已计入名额 | G1（现状） | 不变 |
| 查屏幕尺寸 | 一次 `spawn_blocking` | 能，现在每个入站连接都会触发 | 改为与对端无关的缓存 | 去掉认证前的阻塞工作 |
| 中继 `/ping` 测速 | 每个候选 3 次 HTTPS | 能（1 个连接对应 3×N 个请求） | 改为与对端无关的缓存 | 从会话路径上移走以后，对端就触发不了 |
| 中继 `POST /udp/session` | 占用中继配额，带 Host 的 bearer token | 能，可能把 Host 的 token 打到被限流 | G3（G2 需要 owner 负责 DELETE） | 外部状态 + 稀缺配额 |
| STUN Binding | 每次几个包；会暴露 Host 公网映射，但只有发给对端时才算暴露 | 能 | G3（与会话绑定）；对 STUN 目标做 DNS 预解析可以与对端无关 | 候选只能在 AuthResult 之后发出 |
| UPnP / PCP / NAT-PMP 映射 | 路由器上的持久状态（租期 3600s），会打开入站端口 | 能 | **G3** | 外部持久副作用 |
| `rebind_input_desktop` / `DisplayWakeGuard` / VDD | 唤醒显示器、创建用户可见的虚拟屏 | 能 | **G3** | 隐私和用户感知；人工审批的意义就在于"未批准之前什么都不发生" |
| DXGI 复制 | 独占资源，会读取屏幕内容 | 能 | **G3** | 未经审批就采集屏幕，破坏同意边界 |
| 编码器会话（NVENC 等） | 消费级显卡对并发会话数有上限 | 能，可以直接挤掉合法会话 | **G3** | 直接构成 DoS |
| 4:4:4 探测 | 可能打开 NVENC 探测会话【未知】 | 现在只在认证后执行 | G3（异步化）或与对端无关的缓存 | 同上 |
| Viewer 的竞速、预收集、并行解析 | 只在 Viewer 本机，访问 Viewer 自己的路由器 | 不能（由 Viewer 发起；预收集在 AuthResult 之后） | 任意 | Viewer 是发起方，Offer 来自已认证的控制流 |
| 竞速输家连接 | Host 端会短暂占用 1 个握手名额 | 由 Viewer 自己发起 | — | 主动 close 后 Host 的 `accept_bi` 会立即报错退出；close 包丢失时最多占用到超时（因此有 §3 的前置加固项） |

### 4.4 需要守住的不变量

1. 任何 `UdpFastPathOffer`、`P2pUdpCandidates`、中继地址和会话密钥，都只能在 AuthResult(accepted) 之后写出。现在已经满足（negotiator 在 `serve_authenticated_peer` 内部启动），重构时不能破坏。
2. 竞速里只有胜者会发 Hello。不允许两条连接同时进入认证，否则会触发 Host 的交接逻辑，把刚刚建立的会话顶掉（`main.rs` 约 1597 行起）。
3. 任何新增的预热不得跳过 `handshake_sem` 名额的计数。

---

## 5. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| 竞速时同一个 iroh Endpoint 对同一 EndpointId 有多条连接，互相干扰地址簿或路径状态 | 路径选择异常、偶发断连 | P2 之前写一个 iroh 行为验证测试（§6-1）；60ms 起跑差让 LAN 场景基本只有一条连接；功能开关 `AETHER_DIAL_RACE=0` 可以回退到串行 |
| 输家的 close 包丢失，Host 名额被占到超时 | 并发拨号时偶发 "host busy" | 前置加固：Hello 前的超时缩短到 5s |
| 预收集的 STUN 结果过期（NAT 映射已变） | 打洞失败 | 5s 新鲜度上限；round ≥2 一律重新收集；打洞失败后现有的 repunch 机制兜底 |
| 并发 gather 清空了 `stun_obs` | 候选错误 | 每个 fp 单飞（single-flight） |
| 4:4:4 探测异步化后 Viewer 先按 4:2:0 开局 | 开局多一次切换和 IDR | 用进程级缓存让大部分会话一开始就拿到结论；需要确认 Viewer 收到晚到的 `true` 后会重新协商 |
| 信令 Client 单例在网络切换后连接池里留着失效连接 | 第一次请求失败 | reqwest 会自动重试新连接；再加外层超时兜底 |
| 复用 endpoint 导致临时密钥在重连之间不变 | 中继槽位冲突（注释里提到的原始动机） | 放在 P3，先确认原始问题的场景 |
| 并行化掩盖了真正的慢点 | 收益达不到预期 | 每一项都必须先有 P0 基线 |

---

## 6. 需要人工确认或实测的点

1. **iroh 的行为**：同一个 Endpoint 对同一个 remote 并发 `connect` 时，地址信息是否会合并，路径状态是否共享；drop 一个未完成的 `Connecting` 会不会发 CONNECTION_CLOSE；`IncomingHostConn.0` 在被 await 之前握手是否继续推进（这决定 H1 的 400ms 是否真的在关键路径上）。这些都在仓库之外。
2. `probe_primary_hw_yuv444` 的实际耗时，以及它是否会打开真正的 NVENC 会话。
3. 交接等待（最多 4s）在重连场景下的真实分布，以及旧会话收到 `stop_flag` 后多久能结束。
4. Host 编码器在收到第一条 `ConfigureStream` 或 `StreamViewport` 后是否会重新初始化并多发一个 IDR。这决定 P4 的"首组配置捎带"值不值得做。
5. Host 的网关映射能否接受"会话前就建立、短租期、只映射到一个会丢弃所有未加密包的 socket"。这是产品和安全上的取舍，本方案默认不做。
6. 人工审批场景的占比。这决定 G2 预热有没有价值，本方案默认不启用。
7. 中继服务端对 `/ping` 和 `/udp/session` 按 token 或 IP 的限额（`aether-relay` 的 `RATE_LIMIT_WINDOW` 60s 等），用来确认后台刷新缓存的频率不会碰到限额。
8. `bind_internal` 注释里"临时密钥避免中继槽位冲突"的具体场景，这决定 V-D 是否可行。
9. 本次没有逐行读 `complete_dual_pake_host_auth`，只读了单 SPAKE2 分支和可信分支，假设它的结构相同。`resolve_relay_config` 的耗时也没有核实。
10. 晚到的 `ReportYuv444Support{supported:true}` 能否让 Viewer 的 `CodecNegotiator` 正确升级。

---

## 7. 验证方法

- **基线和对比**：P0 埋点输出 `handshake_timing`。场景矩阵：
  - 同网段 LAN；
  - 跨运营商 IPv4 走中继；
  - 对端 v6 被防火墙挡住（Windows 防火墙规则丢弃入站 v6 UDP）；
  - 带自定义中继；
  - 网络闪断后重连；
  - 开启人工审批。
  
  在 `clumsy` 或 `netem` 下分别设置 RTT 20/60/150 ms，每个场景连接 20 次，比较 p50 和 p95。主要指标：`first_frame_ms`、`p2p_ready_ms`、`handoff_wait_ms`。
- **单元测试**：
  - 把 `race_connect` 的选胜逻辑抽成一个对 future 泛型的纯函数，用 `tokio::time::pause` 模拟各种完成顺序，断言"只有胜者发 Hello""输家被 close"。
  - 预收集单飞和过期判定。
  - `select_fastest_relay_node` 的提前结束：一个候选不可达时，结果应在 ≤600ms 内返回。
- **集成测试**：沿用 `udp_fastpath.rs` 现有的回环测试（约 3223-3800 行附近的 `bind_optional_relay(None, ..)` 用例），新增"Offer 后预收集，候选到达后立即回复"的用例。
- **安全回归**：
  - 用一个脚本对 Host 发起 N 个只完成 QUIC 握手、不发 Hello 的连接，以及 N 次错误密码的连接，断言日志里中继 `POST /udp/session`、UPnP 映射、DXGI 打开、VDD 创建、编码器初始化的次数都是 0。
  - 人工审批拒绝或超时的用例：断言没有启动采集，也没有残留中继会话（中继侧会话计数回到 0）。
  - 竞速场景下 Host 日志里 `race_loser` 关闭的次数，并且没有出现"会话被新连接顶掉"。

---

## 8. 局限

- 没有任何运行时数据，所有耗时都来自代码和常量。T_init、H6a 和 iroh 的内部行为标为【未知】。
- 引用的行号来自本次读取的文件，带"约"的是根据读取位置推算的，定位时以函数名为准。
- 没有读 `aether-render`、解码器初始化（V11），也没有读 `aether-relay` 服务端的限额实现。
