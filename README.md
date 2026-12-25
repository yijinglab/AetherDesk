# AetherDesk

基于 **Rust + iroh (QUIC P2P) + 跨平台原生硬件编解码（AV1 · HEVC · H.264 / NVENC·NVDEC · AMD AMF · Intel oneVPL · Apple VideoToolbox · Linux VAAPI）+ wgpu 零拷贝渲染 + Opus 低延迟音频** 构建的超低延迟零信任跨平台远程桌面系统（支持 **Windows / macOS (Apple Silicon & Intel) / Linux (Wayland·Niri·X11)**）。

项目演进路线图请参阅 [ROADMAP.md](./ROADMAP.md)。

## 核心架构与特性

- **零信任身份、安全控制与差分热更新**：
  - **公钥即身份 + 9 位友好短码**：底层基于 `Ed25519` 公钥寻址（Windows DPAPI 本地加密存储），配套轻量信令 `aether-signal`（支持 `XXX-XXX-XXX` Luhn 校验短码），并在信令不可用时支持直连票据（`aether://`）与本地离线缓存兜底。
  - **SPAKE2+ 防中间人零知识鉴权**：将双端 `EndpointId` 与 9 位短码强绑定进 SPAKE2+ 密码学上下文，6 位临时密码（支持断开后自动刷新）永不上传信令服务器。
  - **无人值守、白名单与设备簿**：支持固定无人值守密码、基于 `Ed25519` 公钥的受信任控制端白名单（免密直连）、可视化设备簿（备注名、收藏置顶、一键连接）与弱网断线自动重连。
  - **隐私屏 + 输入锁定 + 仅观看模式**：支持一键开启被控端隐私黑屏遮罩（Windows 采用 `WDA_EXCLUDEFROMCAPTURE` 对远控透明，macOS/Linux 原生隐私幕布）、独立锁定被控端本地键鼠输入，以及主被控双端阻断输入的「仅观看模式（View-Only）」，断开连接自动解除保护。
  - **Ed25519 签名差分热更新**：内置 `aether-delta` 差分补丁与强制 `Ed25519` 发布签名校验（Linux 系统目录更新自动弹出 `pkexec` 提权），跨版本小流量安全秒升。
  - **三端系统服务与托盘常驻**：Windows 支持一键安装/卸载 `AetherDeskSvc` SYSTEM 服务（支持开机自启、锁屏 Winlogon、UAC 安全桌面与 `Ctrl+Alt+Del`）；macOS / Linux（`systemd` 用户服务）均提供托盘图标、关闭窗口隐藏至托盘与退出二次确认。
- **Happy Eyeballs P2P 穿透 + 三平面盲中继（含 eBPF/XDP 与 TCP-443 隧道）**：
  - **智能选路与网关租约生命周期**：并发探测局域网直连、多节点中继、IPv6 与 QUIC NAT 打洞；自动通过 **UPnP-IGD / PCP / NAT-PMP** 申请端口映射，按 75% TTL 主动续期并在节点退出时发送 `DeletePortMapping` / `lifetime=0` 清理路由器映射表。设置 `AETHER_FORCE_RELAY=1` 可强制仅走中继。
  - **三平面加密盲中继 `aether-relay`**：
    - HTTP/WebSocket 原地零拷贝透传（`:3340`，兼容 `iroh-relay-v2`）；
    - `SO_REUSEPORT` 批量 `recvmmsg` + SipHash-2-4 验签与 2048 包防重放的端到端加密 UDP 快车道（`:3478`），Linux 版（`aether-relay-xdp-linux-x64`）支持 **Aya eBPF/XDP 网卡驱动层零拷贝转发**；
    - **TCP / TLS-443 隧道兜底（`--tcp-tunnel-bind` / `L6-TcpTunnel`）**：在企业/校园防火墙彻底封锁出站 UDP 时自动回落至 AES-256-GCM 端到端加密 TCP 隧道（指数退避重连，UDP 恢复后自动升级回 UDP/P2P）。
  - **零队头阻塞双通道传输**：
    - **音视频**：全部走 `QUIC Datagram`（视频内置 `reed-solomon-simd` 前向纠错与低堆积发送预算；音频使用纯 Rust RFC 6716 Opus + 自适应抖动缓冲/PLC + DTX 静音抑制，覆盖 Windows WASAPI、macOS CoreAudio、Linux PipeWire-Pulse）。
    - **键鼠控制**：UI 线程鼠标直通与高优先级（Priority 100）`QUIC Datagram` 发送（点击/按键边缘带二次冗余），辅以超时自愈 `UniStream`、解耦硬件光标同步与卡键自动释放看门狗。
- **AV1 / HEVC / H.264 硬件编解码、GPU 零拷贝与 Intra-Refresh 抗弱网**：
  - **全平台四级硬编硬解协商**：覆盖 **NVIDIA（NVENC / NVDEC）**、**AMD（AMF）**、**Intel（oneVPL / QSV）**、**Apple（VideoToolbox）** 与 **Linux（GStreamer NVENC / VAAPI）**，支持 **`AV1 硬件 → HEVC 硬件 → H.264 硬件 → OpenH264`** 平滑阶梯协商与 `YUV 4:4:4` 无损色度模式。
  - **主控端 GPU 零拷贝呈现**：引入跨平台 `GpuDecodedSurface`（macOS VideoToolbox 直接锁定 `IOSurface`/`CVPixelBuffer`、Windows DXVA 采用 3-slot `ID3D11Texture2D` staging ring 消除 CPU `Vec<u8>` 帧拷贝），按硬件行距直传 `wgpu`（DX12 / Metal / Vulkan）纹理，配合超采样与 CAS 锐化呈现。
  - **Intra-Refresh 抗弱网与双模式 ABR**：轻微丢包优先触发 NVENC / AMF 硬件渐进式 **Intra-Refresh 刷新波**（平滑码率不产生 IDR 突刺卡顿），严重丢包自动回退全量 IDR；Auto 模式下提供「**文字办公优先**（死保原生分辨率，弱网降码率与帧率）」与「**极致跟手流畅**（死保原生分辨率与帧率，弱网仅降码率）」双策略及静止帧锐化。
- **跨平台虚拟显示器（VDD）与关屏/无头接入**：
  - Windows 内置经 SHA-256 校验的离线 [Virtual-Display-Driver (`MttVDD`)](https://github.com/VirtualDrivers/Virtual-Display-Driver) 驱动安装包（原生静态 Win32 API 安装，一次安装跨更新永久生效），支持关屏/锁屏自动接管、亮屏自动恢复物理主屏、自动匹配主控分辨率与 DPI，并智能识别复用网易 UU / ToDesk / 向日葵 / Parsec / RustDesk / AnyDesk 等现成第三方虚拟屏避免冲突；同时支持 macOS 与 Linux（Wayland/Niri）虚拟屏创建。

## 会话内功能与快捷键

- **单窗口多设备标签、内嵌远程终端与系统键接管**：
  - **多设备单窗口管理**：同时连接多台主机时复用同一主控视口，左上角以 `备注名(短码)` 下拉切换或关闭单路会话；按住 `Ctrl+Alt` 连续点按 `]` 可不松手循环切换所有已连接设备。
  - **内嵌式远程终端（`>_ 远程终端`）**：直接在当前视口内按主机隔离多开原生远程 Shell（Windows ConPTY / macOS & Linux PTY），支持极速 Tokyo Night 样式重绘与原生 ANSI 切换、自定义等宽/中文字体与字号行高、可拖动滚动条、终端内搜索高亮（`Ctrl+Shift+F`）、OSC 52 剪贴板同步、鼠标划选复制及常用运维命令片段面板。
  - **视口顶部栏与悬浮控制**：窗口模式采用固定顶部栏，全屏模式切换为可自由拖动的悬浮控制胶囊，集成屏幕切换、虚拟副屏、远程终端、全屏、音频静音、控制菜单（隐私屏 / 锁定本地输入 / 仅观看 / 共享剪贴板 / 系统键接管 / 导出诊断 `.zip`）、文件快传与断开确认弹窗。
  - **系统快捷键拦截**：默认开启，聚焦视口时可将 `Win`、`Alt+Tab`、`Alt+Esc`、`Alt+Space` 透传至被控端；随时按 `Ctrl+Alt+Shift+Q` 暂停/恢复接管以切回本地桌面。
- **常用快捷键速查**：

| 快捷键 | 功能 |
| :--- | :--- |
| `Ctrl+Alt+]`（按住 `Ctrl+Alt` 连按 `]`） | 在已连接的多台远控设备间循环切换 |
| `Ctrl+Alt+M` / `Ctrl+Alt+1`–`9` | 轮切 / 直接跳转到指定被控端显示器（CLI `--monitor <序号>`） |
| `Ctrl+Alt+V` | 按需开启 / 关闭虚拟副屏（VDD） |
| `Ctrl+Alt+A` | 远程音频静音 / 取消静音（CLI `--no-audio` 关闭） |
| `Ctrl+Alt+R` | 循环切换传输分辨率（原生 / 自动匹配窗口 / 2160p / 1440p / 1080p / 720p） |
| `Ctrl+Alt+S` | 循环切换显示缩放（适应窗口锐利 / 100% 点对点 / 150% 放大 / 铺满拉伸） |
| `Ctrl+Alt+F` | 进入 / 退出无边框全屏 |
| `Ctrl+Alt+Shift+Z` | 锁定 / 解锁相对鼠标模式（第一人称视角 / 3D 游戏） |
| `Ctrl+Alt+Shift+Q` | 暂停 / 恢复系统键（`Win` / `Alt+Tab`）接管（全屏逃生通道） |
| 终端内 `Ctrl+Shift+F` / `C` / `V` / `T` / `W` | 远程终端搜索高亮 / 复制选区 / 粘贴 / 新建标签 / 关闭标签 |

- **画质、剪贴板、文件断点续传与诊断导出**：
  - **编码与码率**：支持 `AV1 (硬件优先)` / `Auto（优先 HEVC）` / `H.264` / `H.265`（`--codec`）；帧率支持 `Auto` 及 `30 / 60 / 90 / 120 FPS`（`--fps`）；码率支持 `Auto (8–1000 Mbps)` 或手动指定（`--bitrate`）。
  - **双向系统剪贴板与开关**：自动双向同步文本、图片与文件至本机系统剪贴板（支持跨多台远控设备复制粘贴），可在「控制」菜单随时开关「共享剪贴板」。
  - **文件夹递归传输与断点续传**：远程文件抽屉默认显示「此电脑（所有盘符 / 挂载点）」，支持拖拽上传、整目录递归上传与下载，以及基于 `.aetherpart` + **BLAKE3 偏移校验**的断线自动续传（单文件上限 8 GiB）。
  - **分阶段性能 HUD 与一键诊断导出**：状态详情卡片实时展示传输路径（`LAN` / `P2P` / `P2P-v6` / `Relay` / `TcpTunnel` + 对端地址）、分阶段延迟、FPS、码率、丢包率与编解码器；控制菜单支持一键「导出诊断日志 (.zip)」（自动脱敏凭据与密钥，包含网关 UPnP/PCP/NAT-PMP 租约摘要）。
- **常用调试环境变量**：
  - 编解码与零拷贝：`AETHER_HW_ENCODER=0`、`AETHER_HW_DECODER=0`、`AETHER_GPU_ZERO_COPY=0`、`AETHER_GPU_CSC=0`、`AETHER_NVENC=0`、`AETHER_AMF=0`、`AETHER_VPL=0`、`AETHER_CHROMA_FILTER=0`（Windows 主控端关闭色度滤波，仅在显卡驱动对色度做单点采样时才会启用该滤波）
  - 网络与渲染：`AETHER_FORCE_RELAY=1`、`AETHER_VSYNC=1`、`AETHER_VDD_FORCE=1`
  - 查看端渲染/解码后端（默认均为历史已验证稳定的路径，新路径需显式开启）：`AETHER_RENDER_BACKEND=d3d11`（默认 `wgpu`，可切换到新原生 D3D11 呈现器）、`AETHER_GPU_DECODE_RING=1`（默认关闭，开启 AMD AMF / NVIDIA NVDEC / Media Foundation DXVA 的 GPU-to-GPU 零拷贝解码环，以及 Linux 的 DMA-BUF 零拷贝解码）

## 快速获取构建产物与 CLI 用法

每次推送代码至 `main` 后，GitHub Actions 会运行 `cargo-deny` MIT 许可证门禁、三端无头单元测试并编译全套可执行文件；打 `v*` 标签将自动发布包含 **Ed25519 签名与差分补丁** 的多平台正式 Release：

- **Windows（64 位）**：`aether-desktop.exe`（绿色单文件，内置离线 `MttVDD` 驱动与应用内差分热更新）、`aether-cli.exe`
- **macOS 12.3+**：`AetherDesk-macos-arm64.dmg`（Apple Silicon M 系列）、`AetherDesk-macos-x64.dmg`（Intel Mac）
- **Linux（64 位）**：`aetherdesk-<ver>-1-x86_64.pkg.tar.zst`（Arch Linux / Manjaro / EndeavourOS 原生 pacman 包，支持 `sudo pacman -U` 一键安装）、`aetherdesk_<ver>_amd64.deb`（Ubuntu / Debian）、`aetherdesk-linux-x86_64.tar.gz`（通用 Linux 便携压缩包，含 `PKGBUILD` 与 `systemd` 单元）
- **自建服务端**：
  - `aether-signal.exe` / `aether-signal-linux-x64`：9 位短码映射信令服务端
  - `aether-relay.exe` / `aether-relay-linux-x64`：三平面加密盲中继（HTTP/WS + `SO_REUSEPORT` UDP + 可选 `--tcp-tunnel-bind` TCP/TLS-443 隧道）
  - `aether-relay-xdp-linux-x64`：集成 Aya eBPF/XDP 驱动层零拷贝转发的 Linux 静态 musl 中继

在 Windows PowerShell 中一键拉取最新构建至 `./dist-local/`：

```powershell
.\scripts\pull-latest-exe.ps1                  # 拉取最新正式版本 Tag
.\scripts\pull-latest-exe.ps1 -Tag m1-latest   # 拉取 main 最新滚动构建
```

`aether-cli` 常用命令示例：

```powershell
# 查看本机 Ed25519 身份与 9 位短码
.\dist-local\aether-cli.exe info

# 连接远端桌面（支持 9 位短码或 aether:// 票据）
.\dist-local\aether-cli.exe connect 712-904-331 123456 --codec auto --resolution native --fps auto

# 检查或配置本机虚拟显示器（MttVDD）
.\dist-local\aether-cli.exe vdd status
.\dist-local\aether-cli.exe vdd auto-gpu
.\dist-local\aether-cli.exe vdd set-res 2560 1440 --hz 60
```

## 自建信令与中继服务（`aether-signal` + `aether-relay`）

### 0. Linux 一键自动部署脚本（推荐：Debian / Ubuntu / CentOS）

无需在服务器上配置 Rust 环境或手动拉取 Docker Hub 镜像，直接在 `x86_64` Linux 服务器（兼容 Debian / Ubuntu / CentOS / RHEL / Rocky / AlmaLinux / Fedora / Anolis）执行：

```bash
curl -fsSL https://raw.githubusercontent.com/yijinglab/AetherDesk/main/deploy/install-server.sh -o install-server.sh
sudo bash install-server.sh
```

脚本将自动完成全流程部署：
- **自动拉取最新版**：查询并下载 GitHub 最新正式 Release 的静态 `musl` 二进制并校验 ELF 完整性（国内服务器可附加 `--gh-proxy https://ghfast.top` 加速）。
- **强制提示必填 Token**：交互式提示输入必填的 `AETHER_RELAY_CONTROL_TOKEN`（支持自定义密钥或输入 `auto` 自动生成 32 位随机安全密钥，也可通过 `--token <密钥>` 非交互传入）。
- **自动服务器内核优化**：自动写入 `/etc/sysctl.d/99-aether-desk.conf`（开启 `FQ` + `BBR`、32 MiB Socket 收发缓冲、50µs NAPI 轮询、高并发句柄上限）并优化默认出口网卡队列。
- **自动检测 eBPF/XDP 并兜底**：自动检查内核版本（`>= 5.4`）、`/sys/kernel/btf/vmlinux` 与二层以太网卡；支持则自动部署 `aether-relay-xdp-linux-x64`（若运行时内核/云厂商网卡不支持挂载，自动平滑切换为标准 `aether-relay-linux-x64`）。
- **Docker / Podman 优先，无容器引擎自动注册 Linux 服务**：按 `Docker -> Podman -> systemd` 自动探测（自动识别 RHEL/CentOS 的 `podman-docker` 兼容层，构建零镜像仓库依赖的本地 `FROM scratch` 容器，Podman 模式自动启用 `podman-restart.service` 与 SELinux/XDP 兼容参数）；未安装容器引擎时自动注册并启动 `aether-signal.service` 与 `aether-relay.service`，同时安装快捷运维命令 `aetherdesk-server {status|logs|start|stop|restart}`。
- **端口放行提示与本机防火墙辅助**：自动提醒需在**云服务器安全组**放行 `TCP 8440`、`TCP/UDP 3340`、`UDP 3478`（如启用 TCP-443 隧道兜底另行放行对应端口），并支持自动放行本机已开启的 `ufw` / `firewalld`。

常用参数示例：

```bash
# 指定 Token 与加速镜像，非交互一键部署（支持重复执行无缝升级最新版）
sudo bash install-server.sh --token "your-strong-secret-token" --gh-proxy https://ghfast.top --open-firewall

# 显式指定使用 Podman / Docker / Linux systemd 服务部署，或强制禁用 XDP
sudo bash install-server.sh --podman
sudo bash install-server.sh --docker
sudo bash install-server.sh --systemd
sudo bash install-server.sh --no-xdp

# 查看运行状态与实时健康检查 / 卸载服务
sudo aetherdesk-server status
sudo aetherdesk-server logs
sudo bash install-server.sh --uninstall
```

### 1. 手动 Docker Compose 部署（信令 + 三平面中继）

仓库 `deploy/` 目录提供精简容器编排：

```bash
git clone https://github.com/yijinglab/AetherDesk.git
cd AetherDesk/deploy
docker compose up -d --build
```

- 在云服务器安全组/防火墙放行：
  - **`TCP 8440`**：`aether-signal` 短码信令（可通过 `AETHER_SIGNAL_PORT` 修改）
  - **`TCP/UDP 3340`**：`aether-relay` HTTP/WebSocket 控制面与 QAD（可通过 `AETHER_RELAY_PORT` 修改）
  - **`UDP 3478`**：`aether-relay` 高性能 `SO_REUSEPORT` 加密 UDP 快车道（可通过 `AETHER_RELAY_UDP_PORT` 修改）
  - **可选 `TCP 443` / `3479`**：`aether-relay` 严格防火墙兜底隧道（通过 `--tcp-tunnel-bind` 或环境变量 `AETHER_RELAY_TCP_TUNNEL_BIND` 启用，可前置 Nginx/Caddy 终结 TLS-443）
- 健康检查：`curl http://127.0.0.1:8440/healthz` 应返回 `{"status":"ok","active_leases":0}`。

### 2. Linux eBPF/XDP 零拷贝加速中继（可选）

若宿主机内核支持 BTF/XDP，可使用 `deploy/docker-compose.xdp.yml` 拉取预编译的 `aether-relay-xdp-linux-x64` 并启用驱动层零拷贝转发（默认 `AETHER_RELAY_XDP_IFACE=auto` 自动绑定默认路由网卡，无法挂载时自动平滑回退至用户态 `recvmmsg`）：

```bash
docker compose -f deploy/docker-compose.xdp.yml up -d --build
```

### 3. 客户端接入与离线构建

- 在 `aether-desktop` 的「**网络节点与画质偏好**」中填写：
  - **Signal URL**：`http://<公网IP>:8440`
  - **Relay URL**：`http://<公网IP>:3340`（留空则默认使用公共中继 + P2P 打洞）
  - **Relay Control Token**：若服务端配置了 `AETHER_RELAY_CONTROL_TOKEN`，在此填入对应 Token 即可完成 UDP/XDP/TCP 隧道控制面鉴权。
- 若需在无 GitHub Release 访问环境下从源码离线构建容器：
  - `docker build -f deploy/Dockerfile.source -t aether-signal:latest .`
  - `docker build -f deploy/Dockerfile.relay.source -t aether-relay:latest .`

## 项目结构概览

| 模块 | 职责说明 |
| :--- | :--- |
| `apps/aether-desktop` | Slint 图形化三端主被控一体桌面端、隐私屏、诊断 `.zip` 导出、托盘常驻、热更新与 `AetherDeskSvc` 服务管理 |
| `apps/aether-cli` | 命令行客户端、身份诊断与 VDD 虚拟屏控制工具 |
| `apps/aether-release` | 发布端 Ed25519 签名清单与跨版本差分补丁生成工具 |
| `crates/aether-proto` | 线协议定义、帧分片、控制消息（AV1 / Intra-Refresh / 隐私屏 / 仅观看）、终端流与断点续传协议 |
| `crates/aether-crypto` | Ed25519 身份、DPAPI 密钥保护、SPAKE2+ 零知识握手与 BLAKE3 校验 |
| `crates/aether-delta` | 面向可执行文件的差分补丁生成/应用引擎与 Ed25519 签名校验 |
| `crates/aether-net` | 基于 `iroh` 的 QUIC P2P、UPnP/PCP/NAT-PMP 租约管理、UDP 快车道、TCP-443 隧道、目录浏览与断点续传 |
| `crates/aether-media` | `reed-solomon-simd` FEC 前向纠错、ABR 双模式拥塞控制与发送节奏调度 |
| `crates/aether-capture` | 跨平台屏幕捕获（Windows DXGI 零拷贝、macOS ScreenCaptureKit、Linux Wayland/PipeWire/X11） |
| `crates/aether-codec` | AV1 / HEVC / H.264 硬件编解码（NVENC/NVDEC、AMF、oneVPL、VideoToolbox、GStreamer、MF）、GPU 零拷贝载体与多线程色彩转换 |
| `crates/aether-render` | `wgpu` 跨平台低延迟渲染、GPU 零拷贝纹理上传、超采样/CAS 锐化、顶部栏/覆盖层、内嵌终端渲染与 `WH_KEYBOARD_LL` 钩子 |
| `crates/aether-input` | 跨平台键鼠注入（Windows `SendInput` / macOS `CGEvent` / Linux `uinput`）、系统剪贴板桥接与卡键看门狗 |
| `crates/aether-audio` | 跨平台桌面音频回传（WASAPI / CoreAudio / PipeWire-Pulse）与纯 Rust Opus 编解码、抖动缓冲及 DTX |
| `crates/aether-vdd` | 离线内置 `MttVDD` 静态 Win32 驱动管理、第三方虚拟屏复用与 macOS/Linux 虚拟屏适配 |
| `crates/aether-terminal` | 跨平台原生伪终端（Windows ConPTY / Unix PTY）与自适应流式合并 |
| `crates/aether-viewer` | 主控端共享会话运行时（解码重排、弱网 Intra-Refresh 恢复、自动重连与分阶段 HUD） |
| `crates/aether-signal` | 轻量无状态 9 位短码信令服务端（Axum + `redb`） |
| `crates/aether-relay` | 三平面加密盲中继（HTTP/WS + `SO_REUSEPORT` UDP + TCP/TLS-443 隧道 + XDP 加载器） |
| `crates/aether-ebpf` / `aether-ebpf-common` | Aya eBPF/XDP 内核态零拷贝 UDP 转发程序与共享数据结构 |

## 法律声明与免责条款 (Legal Disclaimer)

**使用本软件前，请仔细阅读以下条款。下载、安装、编译或使用本软件即表示您已阅读、理解并同意受本声明的约束。**

1. **合法用途声明**
   本软件（[软件名称]）是一款纯粹的技术中立的开源远程协助与桌面管理工具，仅限用于合法的个人学习、技术研究、企业内部运维及经过明确授权的远程技术支持。**严禁将本软件用于任何未经授权的计算机系统访问、监控、数据窃取、网络攻击、电信诈骗或其他任何违反当地法律法规的活动。**

2. **授权原则**
   在建立任何远程连接之前，控制端用户必须确保已获得被控端设备所有者的明确、合法授权。任何因未经授权使用本软件而引发的法律纠纷及后果，均由使用者自行承担。

3. **无担保声明（按“现状”提供）**
   本软件按“现状”（AS IS）提供，不附带任何明示或暗示的担保，包括但不限于适销性、特定用途适用性及非侵权性的担保。开发者不对软件的安全性、稳定性、无错误或无漏洞作出任何承诺。

4. **责任限制**
   在适用法律允许的最大范围内，开发者及贡献者不对因使用或无法使用本软件而导致的任何直接、间接、偶然、特殊或后果性损害（包括但不限于数据丢失、业务中断、设备损坏或信息泄露）承担任何赔偿责任。

5. **合规义务**
   使用者在使用及二次开发、分发本软件时，必须严格遵守所在国家或地区的法律法规（包括但不限于网络安全法、数据安全法及隐私保护相关法律）。如发现任何利用本软件从事违法犯罪的行为，开发者保留配合执法机构调查的权利。

---

**Disclaimer (English Version)**

**Please read the following terms carefully before using this software. By downloading, installing, compiling, or using this software, you acknowledge that you have read, understood, and agreed to be bound by this disclaimer.**

1. **Intended Use**
   [Software Name] is a strictly neutral, open-source remote assistance and desktop management tool intended solely for lawful personal learning, technical research, internal IT maintenance, and authorized remote support. **You are strictly prohibited from using this software for unauthorized access, surveillance, data theft, cyberattacks, fraud, or any other activities that violate applicable local laws and regulations.**

2. **Authorization Requirement**
   Before initiating any remote connection, the controlling user must obtain explicit and legal authorization from the owner of the controlled device. The user assumes full legal responsibility for any consequences arising from unauthorized use.

3. **No Warranty ("AS IS")**
   This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. The developers make no guarantees regarding the security, stability, or error-free operation of the software.

4. **Limitation of Liability**
   To the maximum extent permitted by applicable law, in no event shall the developers or contributors be liable for any direct, indirect, incidental, special, or consequential damages (including, without limitation, loss of data, business interruption, hardware damage, or privacy breaches) arising out of the use or inability to use this software.

5. **Compliance**
   Users and secondary developers must comply with all applicable laws and regulations in their respective jurisdictions when using, modifying, or distributing this software.

## 开源许可

本项目采用 [MIT License](./LICENSE) 开源。控制面板壳层使用 Slint（遵循 Slint Royalty-Free 2.0 桌面许可并在界面附带致谢标识），视频编解码、音频 Opus、传输与 `wgpu` 渲染全部通过 `cargo-deny` 开源许可证检查。
