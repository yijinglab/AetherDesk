# AetherDesk Phase 3.3 · 关键帧（IDR）统一仲裁设计文档

> 性质：只读设计，没有改任何文件，也没有运行程序。
> 证据等级：**【代码】** 表示我这次重新读代码确认过；**【推导】** 表示从代码逻辑推出的运行行为；**【待测】** 表示必须靠阶段 A 的遥测确认。
> 行号以本次读到的文件为准，一般给出几行范围。和 04 号报告对不上的地方，在 §1.4 单独列出。

---

## 0. 结论摘要

1. 会导致 Host 发出新 IDR 的机制远多于 04 号报告写的 5–6 套。按"谁置位"统计，**Host 共有约 30 个置位点，可归为 14 类来源**（§1.2）。只有其中一类（Viewer PLI）有冷却逻辑，另外两类各有自己的节流，其余全部无条件生效。
2. 这次复核发现了 04 号报告没写的四个问题：
   - **帧内刷新（IR）回退成全量 IDR。** Intel VPL、Media Foundation、OpenH264 以及非 Windows 的硬编都不支持 IR，`presenter.rs:5258-5262` 这时会把 IR 请求直接换成 IDR。Viewer 在丢包 1.5%–35% 时最多每 250ms 请求一次 IR（`aether-viewer/src/lib.rs:5676-5691`），Host 在丢包 10%–35% 时自己每 1.2s 也请求一次（`presenter.rs:1168-1178`）。这类 Host 在轻度丢包下，**每秒最多可能产生约 4 个 IDR**【代码+推导，真实频率待测】。这可能比 S4 场景更值得先处理。
   - **Host 合并反馈数据报时把 PLI 的序号弄脏了。** `presenter.rs:1102-1109` 对同一批数据报取 `highest_frame_seq` 的最大值，`request_keyframe` 取"或"。一份早于 IDR 的旧 PLI，和一份已越过 IDR 的普通 ACK 合并后，就变成"序号已越过 IDR 的 PLI"，冷却判断会放行，产生一个重复 IDR【代码+推导】。
   - **节拍线程丢帧后的 250ms IDR 节流实际不起作用。** `encoder.on_frame_dropped()`（`presenter.rs:~4538`，实现在 `aether-codec/src/lib.rs:1220-1233`）每次都会无条件设置 `force_next_idr` 和 `discard_until_idr`，并直接调用 `hw.request_idr()`。250ms 节流只作用在 `shared_cfg.force_keyframe` 这个外层标志上【代码】。不过这里丢 P 帧后必须发 IDR，属于正确性要求，不能简单去掉。
   - **停滞恢复和在途 IDR 冲突。** 停滞超时只有 240–480ms（`presenter.rs:~4727-4729`），而中转 4K IDR 的实际送达时间可能超过 450ms（04-S4）。这样停滞恢复会在 IDR 还在路上时又强制一个 IDR，而它等待的那个"未确认帧"往往正是在途的 IDR【推导】。
3. "IDR 实际送达"现在**没有直接信号，但有一个可用的间接信号**：Viewer 反馈里的 `highest_frame_seq` 是累计序号（`fetch_max`），Host 已经在 `ctrl_task` 里逐帧对账（`presenter.rs:1127-1146`）。它的语义是"Viewer 解码线程处理到的最高帧"，**不等于"成功解码的最高帧"**：等关键帧期间被丢掉的 P 帧、重组超时被淘汰的帧，都会推进这个序号（§2.2）。所以它能可靠回答"这个 PLI 是不是在 Viewer 看到 IDR 之前发出的"，不能单独回答"IDR 是否解码成功"。设计以这条"序号因果"规则为主，以"按实际字节和送达速率算出的截止时间"为兜底。
4. 推荐方案：新增一个**纯逻辑、可单测的 `KeyframeArbiter` 状态机**，所有来源都调用 `request(reason)`。请求按紧急程度分为 C0–C3 四级（§3.3）。"必须产出一帧"和"这一帧必须是 IDR"拆成两个信号，静态桌面下配置变更仍然能出帧。
5. 实施顺序：**先加遥测，并让仲裁器以影子模式运行**（只记录"如果启用会吞掉哪些请求"，不改变行为），拿到重复 IDR 的真实基线。然后修两个不依赖仲裁器的低风险点（批量合并、IR 回退）。最后再决定要不要把仲裁器真正接到各个来源上。

---

## 1. 现状复核

### 1.1 关键帧相关的数据通路【代码】

```
             ┌────────── ctrl_task (tokio) ──────────┐
Viewer FB ──►│ ReceiverFeedback（数据报/可靠流）       │──┐
Viewer 控制 ►│ ConfigureX / Restart / Unpause ...    │  │  置位 shared_cfg.force_keyframe
             └───────────────────────────────────────┘  │  （SharedEncoderState，presenter.rs:43-94）
采集线程 ── switch_monitor / VDD / reacquire / rect ─────┤
编码线程 ── 停滞恢复 / 快路径就绪 / epoch / 尺寸 / 恢复 ─┘
                │ 每轮取快照，消费 force_keyframe（presenter.rs:5238-5262）
                ▼
        ScreenEncoder.force_next_idr（aether-codec/src/lib.rs）◄── 编码器内部 20+ 处置位
                │（会话重建、编解码切换、yuv444、设备重建、丢帧后 discard_until_idr ...）
                ▼
        后端（NVENC / AMF pending_force_idr / MF / VPL / OpenH264 / VT / GStreamer）
                ▼
        节拍线程：发送完成后写 last_idr_sent_seq / last_idr_sent_us（presenter.rs:~4318-4325）
```

- `force_keyframe` 只是一个 bool。多个来源同时置位时，只要还没被消费，就会自然合并成一次，这是现在唯一的去重方式。
- 静态桌面（没有新帧）时，`force_keyframe` 还承担"唤醒编码线程重编最后一帧"的职责（`presenter.rs:5065-5115`）。这一点是设计上的硬约束，见 §3.5。

### 1.2 全部 IDR 来源清单（重新核实后）

#### A. Viewer 发起（经 `ctrl_task`）

| # | 来源 | 触发条件 | 节流/冷却 | 位置 |
|---|---|---|---|---|
| A1 | **PLI**（`ReceiverFeedback.request_keyframe`） | Viewer 侧见 A1 子表 | **唯一有冷却的来源**：`冷却 = clamp(2 × max(ack_rtt_us, 60ms), 120ms, 450ms)`。条件是 `last_idr_seq > highest_frame_seq` 且距"上一个 IDR 发送完成"不到冷却时间，满足就吞掉 | `presenter.rs:1384-1399`；数据报合并在 `1097-1117`；旧序号过滤在 `1123-1125`（带 PLI 的旧序号**不会**被过滤） |
| A2 | `RequestIntraRefresh` → 后端不支持 IR 时回退成 IDR | Viewer 丢包 15‰–350‰，并且在发可靠 FB 时距上次 IR 超过 250ms | Viewer 侧 250ms；Host 侧没有节流 | Viewer `lib.rs:5676-5691`；Host 存入 `presenter.rs:~1431-1434`；回退在 `5258-5262`；不支持 IR 的后端见 `aether-codec/src/lib.rs:378-384`（`Vpl`/`Mf` 返回 false） |
| A3 | `ConfigureAv1` / `ConfigureCodec` / `RequestCodecTier` | 握手阶段和降级时发送 | 无（**参数没变也会置位**） | `presenter.rs:1429`、`1447`、`1466` |
| A4 | `ConfigureStream` / `NegotiateStream` | 握手阶段、用户改码率或帧率 | 无（只改码率也会置位） | `presenter.rs:1538`、`1568` |
| A5 | `StreamViewport` | 输出尺寸变化 | 只在尺寸真的变化时置位 | `presenter.rs:1600` |
| A6 | `RequestVideoPipelineRestart` | Viewer 连续 6s 0 帧（会话满 8s 后） | **Phase 1.1 已改**：采集和编码都健康时忽略；编码超过 2s 无输出就断线；只有采集不健康时才 `epoch+1` 加 IDR，并按 6→12→24→60s 指数退避 | `presenter.rs:~1724-1858`（置位在 `1820`） |
| A7 | `SetVideoPaused{false}` | 恢复视频 | 无；和 B1 重复置位 | `presenter.rs:1972` |

**A1 子表：Viewer 置 PLI 的位置**（全部汇入 `need_pli_keyframe`，由 `feedback_task` 发出 1–3 份数据报加 1 份可靠 FB）

| 子源 | 条件 | Viewer 侧节流 | 位置（`aether-viewer/src/lib.rs`） |
|---|---|---|---|
| 等关键帧期间收到 P 帧 | `awaiting_recovery_keyframe` | 120ms | `~4815-4823` |
| 序号跳洞 | `seq > last_decoded_seq + 1` | 120ms，并立即发数据报 | `~4826-4844` |
| 解码返回空且仍在等关键帧 | `is_awaiting_keyframe()` | 120ms | `~4700-4707` |
| 解码错误 | `Err` | 120ms | `~4727-4733` |
| 解码队列溢出 | `take_overflow()` | 120ms | `~4783-4790` |
| 40ms 巡检 | 仍在等关键帧 | 120ms | `~4898-4905` |
| 编解码降级 | `commit_degrade` | 无（降级本身很少发生） | `~4599-4623` |
| 重组淘汰未收齐的帧 | 超过 `nack_grace + 12/40ms` | 无；ACK 推进到被淘汰的序号，并立即发 PLI 数据报 | `~5116-5131`、`~5144-5158` |
| XDP 熔断（Viewer 侧） | 0 FPS、丢包 ≥50%、持续 4s | 4s | `~5837-5860` |

#### B. Host 编码线程

| # | 来源 | 触发条件 | 节流 | 位置（`presenter.rs`） |
|---|---|---|---|---|
| B1 | 暂停后恢复 | `was_video_paused` | 无（和 A7 重复） | `4527-4534`（`4531`） |
| B2 | 节拍线程丢帧 | `pacer_dropped` | 外层 250ms；**内层 `on_frame_dropped()` 无条件**，见 §0 | `4535-4548` |
| B3 | **信用窗停滞恢复** | `should_trigger_inflight_stall_recovery(...)`，`stall_timeout = clamp(4×ack_rtt + 90ms, 240ms, 480ms)` | 无（每次判定成立都强制） | `~4727-4774`（置位 `4774`） |
| B4 | UDP 快路径刚就绪 | `udp_fp_ready_now && !udp_fp_was_active` | 边沿触发 | `4856-4863`（`4860`） |
| B5 | `capture_epoch` 变化 | 采集切屏、VDD 等 | 边沿触发；同时直接调用 `encoder.request_keyframe()` | `4986-4993` |
| B6 | `max_output` 变化 | 尺寸变化 | 边沿触发 | `5010-5012` |
| B7 | 静态重编失败后重新置位 | `reencode_last_frame()` 返回 None 且没有待取输出 | 4ms 自旋重试 | `5081-5098` |
| B8 | XDP 熔断（Host 侧） | Tier4、丢包 ≥55%、5 个样本、持续 4s | 实际上每 4s 最多一次 | `1213-1234`（位于 `ctrl_task`） |

#### C. Host 采集线程（全部是"切换后 `epoch+1` 加 IDR"，属于结构性 IDR）

| 场景 | 位置（`presenter.rs`） |
|---|---|
| 按需第二虚拟屏启用（含 200ms 后的二次打开） | `3065`、`3090` |
| 删除虚拟屏后切回主屏 | `3178` |
| VDD 改分辨率后重新打开 | `3282` |
| `SwitchMonitor` | `3373` |
| 关屏 VDD 接管（含二次打开） | `3647`、`3672` |
| DXGI 重新获取后尺寸变化，或 Winlogon/UAC 桌面切换 | `3745-3762`（`3758`） |
| 桌面矩形变化 | `3765-3771`（`3769`） |
| 物理屏重新点亮、卸载 VDD | `3894` |
| Phase 1.1 的强制重新获取 | `3435-3452`（只做重建；IDR 由 A6 置位） |

#### D. 编码器内部（`ScreenEncoder.force_next_idr`，不经过 presenter）

| 类别 | 例子 | 位置（`aether-codec/src/lib.rs`） |
|---|---|---|
| 外部请求入口 | `request_keyframe()` | `1197-1199` |
| 丢帧后保证参考链 | `on_frame_dropped()`；`discard_until_idr` 期间每个 P 帧都会重新置位 | `1220-1233`、`1255-1258`、`1300-1303` |
| 编解码或参数切换导致会话重建 | `set_av1`、`set_codec`、`set_force_openh264`、`update_abr` 里的 yuv444 切换 | `1408-1414`、`1445-1451`、`~1480-1496`、`1694-1700` |
| D3D11 设备重建 | `on_device_rebuilt` | `~1838` |
| 原地改尺寸、新建会话 | NVENC reconfigure、NVENC 新会话 | `1961`、`2091`，以及 AMF/MF/VPL 对应位置 `2177`–`2852` |
| 后端失败降级、重开（含 Linux GStreamer、macOS） | 多处 | `3140-3217`、`3353`、`3467-3487`、`3613-3644` |
| 软件 4:4:4 tile 尺寸变化 | — | `3875` |

#### E. 编码器自带的周期 IDR

| 后端 | 现状 | 位置 |
|---|---|---|
| AMD AMF | **Phase 1.3 已改成纯事件驱动**：H.264 `IDRPeriod=0`，HEVC `HevcGOPSize=0`，AV1 `Av1GOPSize=0`。按需 IDR 通过 surface 属性 `ForcePictureType`/`HevcForcePictureType`/`Av1ForceFrameType` 注入，`pending_force_idr` 在 `SubmitInput` 成功后才清零 | `amf.rs` `configure_properties` 415-739（AV1 约 459，HEVC 约 572，H.264 约 690）；`request_idr` 749-751；`encode_dxgi_surface` 1038-1243 |
| Media Foundation | GOP 3000 帧（H.264）/ 6000 帧（HEVC）。按帧计数，60fps 下约 50s/100s；静态桌面不计帧 | `mf_h264.rs:720-733` |
| Intel VPL | `GopPicSize = 3600` | `vpl.rs:1280` |
| NVENC | `NVENC_INFINITE_GOPLENGTH` | `nvenc.rs:257/272/294` |

### 1.3 "IDR 已发出/已送达"现有信号【代码】

| 信号 | 含义 | 位置 |
|---|---|---|
| `last_idr_sent_seq` / `last_idr_sent_us` | 节拍线程**发完最后一片**的时刻和序号（帧被丢弃则不更新） | 定义 `presenter.rs:292-294`；写入 `~4318-4325` |
| `frame_sent_times: VecDeque<(seq, sent_at, bytes)>` | 每帧发送完成时刻和字节数，`ctrl_task` 按 ACK 弹出 | `presenter.rs:295`；弹出 `1127-1146` |
| `DeliveryRate`（600ms 窗口） | 按 ACK 统计的实际送达速率 | `presenter.rs:~1047`、`1315-1328` |
| `ack_rtt_floor`（30s 滑动最小值） | 无排队时的发送到 ACK 时间 | `presenter.rs:1281-1290` |
| Viewer `highest_frame_seq` | 解码线程处理到的最高序号，**包括被丢弃的帧** | Viewer `ack_one.fetch_max` 在 `~4648`；等关键帧时丢 P 帧也会推进（`~4817`）；淘汰帧推进（`~5123`、`~5151`） |
| Viewer `rx_keyframes` | Viewer 收到的关键帧计数（HUD 用） | `lib.rs:~4506` |

### 1.4 04 号报告行号和描述的偏差

| 04 号报告写法 | 当前实际情况 |
|---|---|
| IDR 冷却 `presenter.rs:1341-1343` | `1384-1399`，公式没变 |
| 节拍丢帧 IDR `4382-4391` | `4535-4548`；而且外层节流被 `on_frame_dropped()` 绕过（新发现） |
| 停滞恢复 `4577-4619` | `~4727-4774` |
| 快路径切换 IDR `4704` | `4856-4863` |
| 重启 IDR `1708` | `~1810-1825`；Phase 1.1 已加健康判断、退避和断线升级 |
| epoch IDR `4837` | `4986-4993` |
| "5–6 套机制" | 14 类来源，30 多个置位点（§1.2），另有编码器内部 20 多处 |
| 01-K1 / 总览 1.3 "AMF/MF 周期 IDR 每 5–10 秒" | AMF 已改成 0；MF 已改成 3000/6000 帧；VPL 3600 帧 |
| Viewer 管线看门狗 `~5765-5790` | `~5806-5835`。**Viewer 侧没有加门控**，Phase 1.1 只改了 Host 侧 |

---

## 2. 问题机理

### 2.1 S4 重复 IDR 的具体路径【推导】

设中转 RTT 150ms，瓶颈 6 Mbps，4K IDR 约 300KB：

1. t=0：PLI 触发 IDR，seq=S。节拍线程用 ≤85ms 把它突发发出（`presenter.rs:~4205-4215`），`last_idr_us` 记在约 85ms。
2. 在瓶颈上排队约 400ms，再加单程时延。Viewer 大约在 t≈550–650ms 才收齐 S。
3. 这期间 Viewer 每 120ms 发一次 PLI，携带的 `highest_frame_seq` 都小于 S。Host 冷却 = clamp(2×ack_rtt, …, 450ms)。超过 t≈535ms 后，**旧 PLI 被放行**，产生第二个 IDR S'，又是 300KB，于是再次排队，形成正反馈。
4. 同一窗口内，B3 停滞恢复在 240–480ms 时，因为 S 迟迟没有 ACK，也会强制 IDR。
5. 反馈数据报批量合并（§0 第 2 点）会让第 3 步在冷却期内也可能触发。

### 2.2 为什么不能只用"ACK 越过 IDR 序号"判定送达

- Viewer 等关键帧期间收到 S+1、S+2…，也会推进 `highest_frame_seq`，并发 PLI（受 120ms 节流）。所以 Host 可能先收到一份"序号 ≥ S、不带 PLI"的反馈（比如 500ms 周期反馈恰好落在 PLI 节流窗口里，`lib.rs:~5741-5757`），但 IDR 实际上丢了。
- 反过来，**"序号 ≥ S 并且带 PLI"一定说明 S 没起作用**：要么被淘汰（`~5116-5131` 会把 ACK 推到 S 并发 PLI），要么 S 之后又出了问题。这是可靠的"IDR 失败"信号。
- **"序号 < S 并且带 PLI"一定是在 Viewer 处理 S 之前生成的**（序号是 `fetch_max` 单调推进的）。这是可靠的"过期 PLI"信号。

所以仲裁的主规则用**序号因果**，时间只作为兜底。只有一种情况必须靠时间兜底：**S 的所有分片全丢，后面又没有任何帧**（静态桌面 0 FPS）。这时 Viewer 的重组器根本不知道 S 存在，只会不停发"序号 < S"的 PLI。

---

## 3. 设计方案

### 3.1 组件划分

| 组件 | 职责 | 建议位置 |
|---|---|---|
| `KeyframeArbiter`（纯逻辑） | 状态机、分级、去重、截止时间计算。不依赖 I/O，时间通过参数传入 | 新文件 `crates/aether-media/src/keyframe_arbiter.rs`。同 crate 已有 `budget.rs`、`windowed`，便于单测和接入 `chaos_benchmark` |
| `ArbiterHandle` | `Arc<parking_lot::Mutex<KeyframeArbiter>>`，和 `shared_cfg` **分开加锁，不嵌套持有** | `presenter.rs` 会话初始化处（约 `292-296`，替代 `last_idr_sent_*`） |
| 入口：`request(reason, ctx)` | 所有来源只调用这一个函数，不再直接写 `force_keyframe` | 各置位点 |
| 观测：`on_keyframe_emitted(seq, bytes, encoded_at)`、`on_keyframe_sent(seq, sent_done_at)`、`on_keyframe_dropped(seq)` | 编码线程和节拍线程上报。**不管 IDR 是哪个来源触发的（包括编码器内部、MF/VPL 周期 GOP），只要 `is_keyframe` 就上报** | 编码线程 `~5610-5640`，节拍线程 `~4318-4325` |
| 观测：`on_feedback(highest_seq, pli_seq: Option<u32>, now)` | `ctrl_task` 上报 | `presenter.rs:1119-1146` |
| 输出：`take_decision() -> {force_idr: bool, need_frame: bool}` | 编码线程每轮调用一次，替代读写 `force_keyframe` | `presenter.rs:5238-5262`、静态分支 `5065-5115` |

这里没有采用 04 号报告建议的"状态机放进编码线程局部变量"，原因是请求来自 3 个线程，PLI 判定又要用 `ctrl_task` 里的 ACK 和送达速率。放在线程局部会迫使所有信息先经过 `shared_cfg`，等于把 F8 指出的语义耦合再加重一层。独立的小锁临界区很短（几十纳秒），F8 的锁竞争测算对它同样适用。

### 3.2 状态机

```
            request(C*)            encoded IDR (seq=S)
  Idle ───────────────► Pending ───────────────────► InFlight{S, bytes, sent_at?, deadline}
   ▲                       ▲                              │
   │                       │ request(C0/C1/C2 有效)        │ FB: highest ≥ S 且无 PLI → Delivered
   │                       │                              │ FB: pli_seq ≥ S          → Lost
   │                       │                              │ now > deadline           → Expired
   │                       │                              │ on_keyframe_dropped(S)   → Lost
   │                       └──────────────────────────────┘
   └──── Delivered{S, at}（保持记录，用于过滤过期 PLI）
```

- **Pending 合并**：请求还没被编码消费时，多个请求合并成一个（取最高紧急级别），这和现在的 bool 合并等价。
- **满足规则**：请求在登记时带一个"满足条件"。任何一个**编码时间晚于请求时间**（PLI 则是**序号 > pli_seq**）的关键帧，无论来源，都算满足了这个请求。编码器内部 IDR、MF/VPL 周期 IDR 也能顺带满足待处理的低级别请求。
- **截止时间**（仅用于兜底）：
  `deadline = sent_done_at + max(min_ack_rtt, 30ms) + bytes × 8 / max(delivery_rate, 下限) × 1.5 + nack_budget`
  结果钳制在 `[120ms, 2000ms]`。
  - `bytes` 来自 `frame_sent_times` 中该帧的字节数；`delivery_rate` 用 `DeliveryRate.kbps()`（拿不到时用当前目标码率）；`nack_budget` 取 `2 × min_ack_rtt`，和 Viewer `compute_nack_grace` 的量级一致。
  - 截止时间从**发送完成时刻**起算，替代现在从"发送完成"起算但只按 RTT 估计的 120–450ms 冷却。
  - `sent_done_at` 还没上报时（帧还在节拍队列里），截止时间从 `encoded_at` 起算并额外加上节拍窗口上限（85ms）。

### 3.3 紧急级别和互相影响

| 级别 | 含义 | 包含的来源 | 在途 IDR 未送达、未失败、未过期时 | 已送达之后 |
|---|---|---|---|---|
| **C0 结构性** | 不发 IDR 码流就无法解码，或编码参数/画面源已经变了，在途 IDR 已经作废 | C 类全部（采集切换/VDD/桌面切换/矩形变化）、B5、B6、A6（采集不健康分支，会 bump epoch）、D 类编码器内部重建；A3/A4/A5 中**确实改变编码参数**的情况 | **永不吞掉**。作废当前 InFlight，进入新的 Pending | 直接接受 |
| **C1 已证实丢失** | 有证据表明 Viewer 的参考链已经断了，并且晚于最近一个 IDR | `pli_seq ≥ S_last`（含淘汰、解码错误、降级）；`on_keyframe_dropped`（节拍线程把 IDR 本身丢了）；B2 节拍丢帧（P 帧丢失导致参考链断） | 接受。**只做最小间隔合并**：距上一次 IDR 编码不足 1 个帧间隔（`min_interval`）时合并，用来吸收 1–3 份数据报副本加可靠副本 | 接受（同样做最小间隔合并） |
| **C2 恢复/看门狗** | 恢复类机制，各有自己的触发理由 | B3 停滞恢复、B4 快路径就绪、B8 XDP 熔断、A7/B1 恢复播放 | **按理由分别处理**（见下面四条） | 接受 |
| **C3 建议性** | 不提供新证据的请求 | `pli_seq < S_last` 的 PLI；A2 的 IR 回退；A3/A4/A5 中**参数没变**的情况 | **吞掉**，直到 Delivered、Lost 或 Expired | 过期 PLI（`pli_seq < S_last`）继续吞掉；其余请求如果距 Delivered 已超过 1 个 `min_ack_rtt` 就接受 |

C2 各来源的处理：

- **B3 停滞恢复**：释放信用窗（剪枝 `frame_sent_times`、推进本地 `highest_acked_seq`）这一部分**照常执行**，否则会死锁。IDR 请求部分：如果**被剪掉的帧里包含在途 IDR S**，并且 S 的截止时间还没到，就吞掉，因为恢复要等的就是 S。截止时间已过，或在途帧里没有 IDR，就接受。
- **B4 快路径就绪 / B8 XDP 熔断**：路由变了，旧路径上的分片可能再也到不了。如果在途 IDR 是在**旧路由**上发出的（仲裁器记录 IDR 发送时的路由标识），就接受，并作废 InFlight；否则合并。
- **A7/B1 恢复播放**：暂停期间编码管线被清空（`held_async_encoded=None`），所以按 C0 处理。顺带消除 A7 和 B1 的重复置位。
- **A6 看门狗**：它的有效分支一定会 bump epoch，已经归入 C0。它有自己的 6–60s 指数退避，**不受仲裁器任何冷却影响**，看门狗的意义因此保持不变。编码卡死时的断线升级分支不经过仲裁器。

C1 和 C3 的分界完全由 `pli_seq` 和 `S_last` 的比较决定，不看时间。所以真实的新丢包永远不会被冷却吞掉。

### 3.4 `ctrl_task` 侧的配套修正

1. **批量合并分别保留 PLI 序号**（`presenter.rs:1102-1109`）：ACK 序号照旧取最大值。PLI 另外记 `pli_seq = 带 PLI 的那些数据报序号的最大值`，再把 `Option<pli_seq>` 交给仲裁器。这项修正和仲裁器无关，可以单独先做（阶段 B）。
2. `request_keyframe` 为 true 时，`highest_frame_seq` 就是 `pli_seq`，可靠 FB 路径不需要改。
3. **仲裁器必须用 Viewer 上报的序号，不能用本地的 `g.highest_acked_seq`**：B3 停滞恢复会在本地强行推进 `highest_acked_seq`（`~4757-4762`），它不代表 Viewer 的真实状态。

### 3.5 拆分"必须出一帧"和"必须是 IDR"

静态桌面下，编码线程只有看到 `force_keyframe` 才会重编最后一帧（`presenter.rs:5065-5115`）。配置变更（A3/A4/A5）现在靠置位 `force_keyframe` 让新参数立刻生效。仲裁器的输出分两位：

- `need_frame`：参数或画面源变了，需要尽快产出一帧，即使桌面静止。
- `force_idr`：这一帧必须是 IDR。

对 C0 中的编解码切换，`ScreenEncoder` 自己会在会话重建时置 `force_next_idr`（`lib.rs:1408-1496`）。presenter 层只需要给出 `need_frame`，不需要再强调 IDR，两边就不会重复。对于 C3 中"参数没变"的配置消息，两位都不置。

### 3.6 IR 回退策略（A2）

回退位置在 `presenter.rs:5258-5262`。建议改成：后端不支持 IR 时，IR 请求**不再自动换成 IDR**，只作为 C3 登记并计数。真正的参考链断裂会以 C1 PLI 的形式到达。另一种做法是保留回退，但限制为"距上一个 IDR 至少 N 秒"。选哪种取决于产品取舍，见 §7 第 2 点。还可以加一个独立的小优化：Host 在会话里把 `encoder` 是否支持 IR 告诉 `ctrl_task`，让 1.2s 一次的自动 IR（`1168-1178`）在不支持的后端上直接跳过。

### 3.7 可选的协议增强（阶段 E，需要 CAP 门控）

- **E1 显式送达确认**：在 `ReceiverFeedbackDatagram` 末尾追加 4 字节 `last_decoded_keyframe_seq`。`from_bytes` 只检查 `len < LEN`（`aether-proto/src/lib.rs:~272-278`），旧 Host 会忽略多出来的字节。但快路径 `rx_task`（`presenter.rs:~549`）的解析逻辑这次没核实（§7 第 5 点），所以仍然要用 CAP 门控。有了这个字段，Delivered 就从推断变成确认。
- **E2 Viewer 侧压制 PLI（不改协议）**：分片头已经带 `is_keyframe`（`packetize_frame_with_fec` 的参数）。如果重组器里有一个序号大于上次 PLI 的关键帧槽位正在收，Viewer 就暂停发 PLI，直到它收齐或被淘汰。这样能从源头减少 S4 里的过期 PLI。前提是确认重组器能暴露这个状态（§7 第 6 点）。

---

## 4. 分阶段实施计划

| 阶段 | 内容 | 行为变化 | 依赖 | 进入下一阶段的条件 |
|---|---|---|---|---|
| **A 遥测加影子仲裁** | ① Host：每类原因的请求计数；IDR 实际产出计数、字节数、字节占比；每个 IDR 的 `seq/bytes/encoded_at/sent_done_at/first_ack_at/结局（Delivered/Lost/Expired/Superseded）`。② 实现 `KeyframeArbiter` 纯逻辑和单测，**以影子模式接入**：所有置位点额外调用 `arbiter.observe_request(reason)`，记录"启用后会吞掉还是放行"，但不改 `force_keyframe`。③ Viewer：PLI 按子源计数、IR 请求计数，配合现有 `rx_keyframes`。④ 1Hz 汇总写入现有的 `aether_host::telemetry` 日志（`presenter.rs:~4450-4462`）和诊断包 | 无 | 无 | 拿到 §6 场景的基线数字 |
| **B 两项独立的低风险修正** | B1 修正批量合并（§3.4 第 1 点）；B2 IR 回退策略（§3.6）。两项分别上线、分别验证 | 小 | A（用于对比） | 基线中"重复 IDR"仍然明显，才进入 C |
| **C 仲裁器接管 PLI 路径** | 用仲裁器的 C1/C3 判定替换 `1384-1399` 的冷却；上报点改为真正驱动状态机；**保留环境变量开关**（例如 `AETHER_KF_ARBITER=off`）回退到旧逻辑 | 中 | A、B1 | 3 类场景的 A/B 对比达标（§6） |
| **D 其余来源改走入口** | B3 停滞恢复（§3.3 C2 规则）→ B4/B8 → A3/A4/A5（拆分 need_frame/force_idr）→ C 类和 A6/A7/B1（C0，主要是统一记账）。每批独立上线 | 中 | C | 每批回归无新增冻结 |
| **E 协议增强（可选）** | E2（不改协议）先做；E1 跟下一次协议升级（04-F10）一起做 | 中 | D | — |

阶段 A 是决策点。如果影子模式显示真实链路上"会被吞掉的重复 IDR"很少（例如中转 4K 场景少于 1 次/分钟），IR 回退造成的 IDR 也接近 0，那么做完阶段 B 就可以停，不必投入 C/D。

---

## 5. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| 误吞真正需要的 IDR | 画面冻结，最长到截止时间 | C1 判定只看序号，不受时间影响；截止时间上限 2s；看门狗（A6）不受影响；保留环境变量开关 |
| 截止时间估得过大（送达速率被低估） | 全丢 IDR 加静态桌面时恢复变慢 | 下限 120ms、上限 2s；`delivery_rate` 拿不到时用目标码率；遥测记录 Expired 次数和等待时长 |
| `highest_frame_seq` 语义被误用成"已解码" | 把丢失的 IDR 当成已送达 | 只把"序号 ≥ S 且无 PLI"当作**暂定**送达；之后出现 `pli_seq ≥ S` 立即翻转成 Lost；阶段 E1 再做成显式确认 |
| 新锁和 `shared_cfg` 嵌套导致死锁或延迟 | 编码线程卡顿 | 规定两把锁不嵌套持有；仲裁器只在临界区里做 O(1) 运算 |
| 停滞恢复被吞掉 IDR 后仍然死锁 | 0 FPS | 信用窗释放部分不变，只有 IDR 请求受控；截止时间一过立即接受 |
| 编码器内部 IDR 和仲裁器状态不一致 | 重复或漏判 | 所有关键帧不论来源都上报 `on_keyframe_emitted`；仲裁器只负责"要不要额外请求"，不阻止编码器自己出 IDR |
| 序号回绕（`frame_seq.wrapping_add`） | 比较出错 | 比较统一用回绕安全的写法；60fps 下约 2.2 年才回绕，风险很低 |
| 新旧版本混跑 | — | 阶段 A–D 只改 Host，不改协议；E1 用 CAP 门控 |
| 改动面较大（约 30 个置位点） | 回归 | 按阶段 D 分批；每批有独立的场景回归 |

---

## 6. 验证方法

**单元测试**（纯逻辑，时间通过参数注入）：
- S4：在途 IDR、过期 PLI 序列（`pli_seq < S`）、截止时间之前全部被吞，之后放行一次。
- `pli_seq ≥ S` 立即放行；1–3 份副本只产生 1 个 IDR。
- 全丢 IDR 加静态桌面：截止时间到后放行，且只放行一次。
- C0 在 InFlight 期间到达：立即作废并重新请求。
- B3 停滞：被剪的帧包含 S 且未过期时吞掉；过期后放行。
- 批量合并：旧 PLI 加新 ACK 不再被判成 C1。

**场景测试**（clumsy 或 netem，先跑基线，再跑每个阶段）：

| 场景 | 条件 | 关注指标 |
|---|---|---|
| 中转 4K | RTT 150ms、6 Mbps、丢包 5% | 每分钟 IDR 数（按原因）、IDR 字节占比、PLI 到关键帧解码的恢复时间 p50/p95、冻结时长 p95 |
| Intel QSV 或 MF Host 轻度丢包 | 丢包 3%、10% | IR 回退产生的 IDR 次数 |
| 静态桌面 | 无丢包，连接 120s | IDR 数应接近 0（同时回归 Phase 1.1） |
| 全丢 IDR | 注入：节拍线程丢掉某个 IDR 的全部分片 | 恢复时间不超过截止时间 + 1 RTT |
| 路由切换 | 中转 → 快路径打通 | B4 IDR 只出现 1 次 |

**验收建议**：中转 4K 场景重复 IDR（定义见下）下降，同时**恢复时间 p95 不高于基线**。如果恢复时间变差，应以恢复时间为准回退，而不是以 IDR 数量为准。

"重复 IDR"的定义（阶段 A 用于统计）：一个 IDR 产出时，上一个 IDR 处于"未送达、未证实丢失、未过期"状态，而且这次触发不属于 C0。

可以在 `crates/aether-media/tests/chaos_benchmark.rs` 里加一个使用仲裁器纯逻辑的仿真场景。注意 00 号报告已经指出这个仿真偏乐观，只能当作趋势参考。

---

## 7. 需要人工确认的点

1. **参数没变的配置消息是否需要 IDR**：`ConfigureStream` 只改码率或帧率、`NegotiateStream`、重复的 `ConfigureCodec` 都会置位（`presenter.rs:1447/1538/1568`）。这是有意为之（例如给用户一个"切换生效"的清晰帧），还是历史遗留？这决定它们归 C0 还是 C3。
2. **IR 回退策略**：不支持 IR 的后端（VPL、MF、OpenH264、macOS、Linux）收到 IR 请求时，是完全不发 IDR，还是限频后再发（多少秒一次）？
3. **截止时间上限**：设成 2s 在"全丢 IDR 加静态桌面"的极端情况下意味着最多 2s 不恢复。这个上限可以接受吗？
4. **MF 3000/6000 帧和 VPL 3600 帧的周期 GOP** 是否保持不变？本方案只观测它们，不改。
5. **快路径 `rx_task` 的反馈解析**（`presenter.rs:~549`）这次没逐行核实，不确定它是否和 `aether-net/src/lib.rs:8461` 共用 `from_bytes`。阶段 E1 前必须确认。
6. **Viewer 重组器能否暴露"关键帧槽位正在收"**（阶段 E2 的前提），这次没读 `FrameReassembler` 的内部实现。
7. **Viewer 侧管线看门狗还没有门控**（`lib.rs:~5806-5835`，04-F1 第 2 条）。这不属于本任务，但它和"看门狗 IDR"相关，请确认是否另行排期。
8. **macOS VideoToolbox 和 Linux GStreamer 后端**的内部 IDR 行为只看了 `lib.rs` 里的置位点，没读后端文件。仲裁器设计对它们只做观测，影响有限。
9. 以上所有频率和收益都是读代码推导的。尤其是 §0 第 2 点"约 4 个 IDR/秒"，只是代码允许的上限，需要阶段 A 的遥测确认真实频率。
