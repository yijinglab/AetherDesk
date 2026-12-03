# AetherDesk 架构与演进路线图

## 已完成里程碑

### M1 核心引擎与极速链路（`v0.2.0` – `v0.2.17`）
- **身份与零信任鉴权**：Ed25519 本地 DPAPI 密钥存储、9 位 Luhn 校验短码、`aether-signal` HTTP+redb 持久化信令、SPAKE2+ 防中间人握手、直连 `aether://` 票据与离线节点缓存。
- **P2P 穿透与中继**：Happy Eyeballs 并发拨号（中继秒出首帧 + 自动 NAT 打洞升级 `P2P` / `P2P-v6` 直连）、同一局域网秒连识别、`aether-relay` 静态 Linux musl 二进制、本地内嵌信令 `:8440`。
- **超低延迟视频管线**：DXGI Desktop Duplication 显存驻留、`ID3D11VideoProcessor` GPU 缩放与色彩转换零拷贝、Media Foundation `H.265/HEVC` 与 `H.264` 硬编（OpenH264 / YUV444 兜底）、DXVA 硬解 + `wgpu` 双平面 `Immediate` 关 V-Sync 渲染（超采样缩略锐化）、2 帧队列硬上限与分阶段延迟 HUD。
- **键鼠与会话基础能力**：全事件 QUIC Datagram + 超时自愈 `UniStream` 双通道输入、相对鼠标锁定（`Ctrl+Alt+Shift+Z`）、UIPI 自动请求 UAC 提权与输入桌面重绑、双向剪贴板文本同步、拖拽 BLAKE3 校验传文件。

### P0 工程收口与核心体验补齐（`v0.2.18`）
- **共享运行时 `aether-viewer`**：统一 `aether-desktop` 视口子进程与 `aether-cli` 的解码重排、反馈控制、输入发送与 HUD 逻辑，消除千行级重复代码。
- **多显示器无缝切换**：打通 `SwitchMonitor` 主控端热键（`Ctrl+Alt+M` / `Ctrl+Alt+1..9`、CLI `--monitor`）与基于真实 `DXGI_OUTPUT_DESC` 桌面坐标的精准鼠标映射，并在标题栏 HUD 实时显示当前屏幕序号。
- **实时音频回传**：新增 `aether-audio` crate（WASAPI Loopback 采集 + 纯 Rust RFC 6716 Opus 96 kbps 低延迟编码 + 20ms 抖动缓冲/PLC 丢包隐藏 + DTX 静音抑制 + `Ctrl+Alt+A` 静音 / `--no-audio`）。
- **文档与容器部署补全**：同步 `README.md`、`ROADMAP.md` 与 `deploy/docker-compose.yml`（同时编排 `aether-signal` 与 `aether-relay`）。

---

## M2 产品化阶段（P1 — 接下来重点推进）

1. **无人值守访问与信任设备白名单**
   - 基于现有 `Ed25519` 公钥建立本地受信任主控端白名单（授权设备免 6 位临时验证码直连），并增加可选持久化固定无人值守访问口令（DPAPI 加密落盘）。
2. **Windows Service 与系统托盘后台常驻**
   - 最小化托盘运行；配套 `SYSTEM` 权限 Windows Service（Session 0 启动器向交互会话投递/桥接桌面权限），解决开机自启、锁屏界面（Winlogon）与 UAC 安全桌面下无需人工干预即可远控的问题，并支持发送 `Ctrl+Alt+Del`。
3. **常用设备簿与断线自动重连**
   - 将 `%LOCALAPPDATA%\AetherDesk\known_peers.json` 升级为可视化「最近连接 / 收藏设备列表」（支持别名备注、状态标记与一键发起连接）。
   - 网络短暂切换/休眠恢复时在视口内执行退避自动重连并保留画质偏好，而非直接退出视口进程。
4. **视口内自动隐藏悬浮工具栏**
   - 在视口顶部提供轻量悬浮操作栏，集中暴露显示器切换、静音、分辨率/缩放、相对鼠标、发送组合键、`Ctrl+Alt+Del`、性能面板与断开按钮，降低热键记忆门槛。
5. **双向文件传输与远程文件浏览**
   - 在现有低优先级 BiStream + BLAKE3 校验机制上补齐「从被控端拉取文件」与轻量目录列表协议，支持主被控双向互传与进度展示。

---

## M3 生态拓展与长期演进（P2）

1. **跨平台主控端（macOS / Linux）**
   - 利用 `iroh`、`wgpu`、`aether-audio` 与 `aether-viewer` 跨平台基座，率先接入 macOS VideoToolbox 硬解（及 CoreAudio）与 Linux VA-API/软件解码，实现 Windows/macOS/Linux 互控。
2. **信令与中继安全运营加固**
   - 为 `aether-signal` 增加租约 TTL 自动淘汰、IP 限流与可选集群鉴权 Token；利用 SPAKE2+ 已衍生的 `audit_key` 记录不可篡改的端到端会话审计日志。
3. **新一代编码与隐私能力**
   - 支持 **AV1 硬件编解码协商**（面向支持 AV1 的现代 GPU 进一步压低跨网码率）；
   - 实现协议已预留的 `CAP_PRIVACY_SCREEN` 被控端物理屏幕黑屏保护，以及无头主机/自定义分辨率虚拟显示器适配。
