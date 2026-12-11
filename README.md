# AetherDesk

基于 **Rust + iroh (QUIC P2P) + Windows DXGI/D3D11 + 三大厂商原生硬编硬解（NVENC/NVDEC · AMD AMF · Intel oneVPL/QSV）+ wgpu DX12 + WASAPI/Opus** 构建的超低延迟零信任远程桌面系统。

项目演进路线图请参阅 [ROADMAP.md](./ROADMAP.md)。

## 核心架构与特性

- **零信任身份、无人值守与系统服务**：
  - **公钥即身份 + 9 位友好短码**：底层基于 `Ed25519` 公钥寻址（Windows DPAPI 本地加密存储），配套轻量信令 `aether-signal`（支持 `XXX-XXX-XXX` Luhn 校验短码），并在信令不可用时支持直连票据（`aether://`）与本地离线缓存兜底。
  - **SPAKE2+ 防中间人零知识鉴权**：将双端 `EndpointId` 与 9 位短码强绑定进 SPAKE2+ 密码学上下文，6 位临时密码（支持断开后自动刷新）永不上传信令服务器。
  - **无人值守与白名单**：支持设置 DPAPI 加密的固定无人值守密码、基于 `Ed25519` 公钥的受信任控制端白名单（免密直连），以及可视化设备簿（备注名、收藏置顶、一键连接）与弱网断线自动重连。
  - **Windows SYSTEM 服务与托盘常驻**：支持一键安装/卸载 `AetherDeskSvc` 系统服务并最小化至系统托盘，解决开机自启、锁屏界面（Winlogon）与 UAC 安全桌面下的完整键鼠控制，支持发送 `Ctrl+Alt+Del`。
- **Happy Eyeballs P2P 穿透 + 三层加速中继（含 eBPF/XDP）**：
  - **智能选路与无感切换**：同一拨号并发探测局域网直连、多节点中继与 NAT 打洞；局域网毫秒级直连，跨网由中继秒出首帧，后台通过 QUIC NAT 打洞与 UPnP/NAT-PMP/PCP 映射自动升级至 `P2P` / `P2P-v6` 直连并释放中继。设置 `AETHER_FORCE_RELAY=1` 可强制仅走中继。
  - **双平面加密盲中继 `aether-relay`**：兼容 `iroh-relay-v2` 的 HTTP/WebSocket 原地零拷贝透传（`:3340`），并内置 `SO_REUSEPORT` 批量 `recvmmsg` + SipHash 校验的端到端加密 UDP 快车道（`:3478`）；Linux 版（`aether-relay-xdp-linux-x64`）支持 **Aya eBPF/XDP 网卡驱动层零拷贝转发**（具备三层平滑回退与可选 Bearer Token 鉴权）。
  - **零队头阻塞双通道传输**：
    - **音视频**：全部走 `QUIC Datagram`（视频内置 `reed-solomon-simd` 前向纠错与低堆积发送预算；音频使用纯 Rust RFC 6716 Opus + 自适应抖动缓冲/PLC + DTX 静音抑制）。
    - **键鼠控制**：UI 线程鼠标直通与高优先级（Priority 100）`QUIC Datagram` 发送（点击/按键边缘带二次冗余），辅以超时自愈 `UniStream`、解耦硬件光标同步与卡键自动释放看门狗。
- **三大厂商原生零拷贝硬编硬解与双模式自适应画质**：
  - **全平台 GPU 硬件加速**：原生支持 **NVIDIA（NVENC / NVDEC）**、**AMD（AMF 编解码）**、**Intel（oneVPL Direct / QSV MFT）** 的 `H.265 (HEVC)` 与 `H.264 (AVC)` 硬件编解码协商（`OpenH264` 与 `YUV 4:4:4` 无损色度兜底），显存零拷贝送编/直出，配合 `wgpu` DX12 `Immediate` 无 V-Sync 渲染、超采样缩略与 CAS 锐化。
  - **双模式弱网自适应（ABR）**：Auto 模式下提供「**文字办公优先**（死保原生分辨率，弱网降码率与帧率）」与「**极致跟手流畅**（死保原生分辨率与帧率，弱网仅降码率）」双策略，结合硬 QP 上限与静止帧锐化（Stop-Motion Sharpening），兼顾静态文字清晰度与拖动跟手度。
- **虚拟显示器（VDD）与无头主机支持**：
  - 内置 `aether-vdd` 控制器，深度集成 [Virtual-Display-Driver (`MttVDD`)](https://github.com/VirtualDrivers/Virtual-Display-Driver)，支持无头主机自动挂载虚拟屏、与第三方虚拟显示器和平共存、按需一键开关 4K 虚拟副屏（`Ctrl+Alt+V`）、动态分辨率与实时 DPI 缩放及物理 GPU 自动绑定。

## 会话内功能与快捷键

- **视口悬浮工具栏与系统键接管**：
  - 视口内置轻量悬浮工具栏，集中提供显示器切换、虚拟副屏开关、音频静音、分辨率/缩放切换、发送 `Ctrl+Alt+Del` 与常用组合键、双向远程文件浏览与传输、断开连接等操作。
  - 内置专用 `WH_KEYBOARD_LL` 系统快捷键钩子，聚焦视口时可将 `Win`、`Alt+Tab`、`Alt+Esc`、`Alt+Space` 透明转发至被控端；随时按 `Ctrl+Alt+Shift+Q` 可暂停/恢复接管以切回本地桌面。
- **常用快捷键速查**：

| 快捷键 | 功能 |
| :--- | :--- |
| `Ctrl+Alt+M` / `Ctrl+Alt+1`–`9` | 轮切 / 直接跳转到指定被控端显示器（CLI `--monitor <序号>`） |
| `Ctrl+Alt+V` | 按需开启 / 关闭虚拟副屏（VDD） |
| `Ctrl+Alt+A` | 远程音频静音 / 取消静音（CLI `--no-audio` 关闭） |
| `Ctrl+Alt+R` | 循环切换传输分辨率（原生 / 自动匹配窗口 / 2160p / 1440p / 1080p / 720p） |
| `Ctrl+Alt+S` | 循环切换显示缩放（适应窗口锐利 / 100% 点对点 / 150% 放大 / 铺满拉伸） |
| `Ctrl+Alt+F` | 进入 / 退出无边框全屏 |
| `Ctrl+Alt+Shift+Z` | 锁定 / 解锁相对鼠标模式（第一人称视角 / 3D 游戏） |
| `Ctrl+Alt+Shift+Q` | 暂停 / 恢复系统键（`Win` / `Alt+Tab`）接管（全屏逃生通道） |

- **画质、音频、文件与实时 HUD**：
  - **编码与码率**：支持 `Auto（优先 HEVC）` / `H.264` / `H.265`（`--codec`）；帧率支持 `Auto` 及 `30 / 60 / 90 / 120 FPS`（`--fps`）；码率支持 `Auto (8–1000 Mbps)` 或手动指定（`--bitrate`）。
  - **实时音频回传**：默认开启 WASAPI Loopback + Opus 低延迟回传，支持一键静音。
  - **剪贴板与双向文件传输**：自动双向同步文本剪贴板（上限 1 MiB）；拖拽文件至视口即可经独立低优先级 BiStream 上传并校验 BLAKE3 保存至被控端 `%USERPROFILE%\Downloads\AetherDesk`（单文件上限 8 GiB），亦可通过工具栏浏览远端目录并双向收发文件。
  - **分阶段性能 HUD**：标题栏实时显示传输路径（`LAN` / `P2P` / `P2P-v6` / `Relay` + 对端地址）、分阶段延迟估计 `lat~T [host net dec ui show]`、分辨率与缩放、显示器序号、音频状态、真实 FPS、丢包率与编解码器状态。
- **常用调试环境变量**：
  - 编解码控制：`AETHER_HW_ENCODER=0`、`AETHER_HW_DECODER=0`、`AETHER_GPU_CSC=0`、`AETHER_NVENC=0`、`AETHER_AMF=0`、`AETHER_VPL=0`
  - 网络与渲染：`AETHER_FORCE_RELAY=1`、`AETHER_VSYNC=1`、`AETHER_VDD_FORCE=1`

## 快速获取构建产物与 CLI 用法

每次推送代码至 `main` 后，GitHub Actions 会运行 `cargo-deny` MIT 许可证门禁、核心单元测试并交叉编译产出全套可执行文件至 `m1-latest`（`v*` Tag 发布对应正式 Release）：

- `aether-desktop.exe`：图形化桌面主控与被控一体客户端（支持浅色/暗夜主题、托盘常驻与 SYSTEM 服务管理）
- `aether-cli.exe`：命令行连接、身份诊断与 VDD 虚拟显示器管理工具
- `aether-signal.exe` / `aether-signal-linux-x64`：9 位短码映射信令服务端（Windows / Linux 静态 musl）
- `aether-relay.exe` / `aether-relay-linux-x64`：零拷贝双平面加密盲中继（HTTP/WS + `SO_REUSEPORT` UDP，Windows / Linux 静态 musl）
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
- **端口放行提示与本机防火墙辅助**：自动提醒需在**云服务器安全组**放行 `TCP 8440`、`TCP/UDP 3340`、`UDP 3478`，并支持自动放行本机已开启的 `ufw` / `firewalld`。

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

### 1. 手动 Docker Compose 部署（信令 + 双平面中继）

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
- 健康检查：`curl http://127.0.0.1:8440/healthz` 应返回 `{"status":"ok","active_leases":0}`。

### 2. Linux eBPF/XDP 零拷贝加速中继（可选）

若宿主机内核支持 BTF/XDP，可使用 `deploy/docker-compose.xdp.yml` 拉取预编译的 `aether-relay-xdp-linux-x64` 并启用驱动层零拷贝转发（默认 `AETHER_RELAY_XDP_IFACE=auto` 自动绑定默认路由网卡，无法挂载时自动平滑回退至用户态 `recvmmsg`）：

```bash
docker compose -f deploy/docker-compose.xdp.yml up -d --build
```

### 3. 客户端接入与离线构建

- 在 `aether-desktop.exe` 的「**网络节点与画质偏好**」中填写：
  - **Signal URL**：`http://<公网IP>:8440`
  - **Relay URL**：`http://<公网IP>:3340`（留空则默认使用公共中继 + P2P 打洞）
  - **Relay Control Token**：若服务端配置了 `AETHER_RELAY_CONTROL_TOKEN`，在此填入对应 Token 即可完成 UDP/XDP 控制面鉴权。
- 若需在无 GitHub Release 访问环境下从源码离线构建容器：
  - `docker build -f deploy/Dockerfile.source -t aether-signal:latest .`
  - `docker build -f deploy/Dockerfile.relay.source -t aether-relay:latest .`

## 项目结构概览

| 模块 | 职责说明 |
| :--- | :--- |
| `apps/aether-desktop` | Slint 图形化主被控一体桌面端、系统托盘、`AetherDeskSvc` Windows 服务与视口调度 |
| `apps/aether-cli` | 命令行客户端、身份诊断与 VDD 虚拟屏控制工具 |
| `crates/aether-proto` | 线协议定义、帧分片、控制消息、文件/剪贴板与 9 位短码编解码 |
| `crates/aether-crypto` | Ed25519 身份、DPAPI 密钥保护、SPAKE2+ 零知识握手与 BLAKE3 校验 |
| `crates/aether-net` | 基于 `iroh` 的 QUIC P2P 穿透、多中继测速选路与加密 UDP 快车道客户端 |
| `crates/aether-media` | `reed-solomon-simd` FEC 前向纠错、ABR 双模式拥塞控制与发送节奏调度 |
| `crates/aether-capture` | Windows DXGI Desktop Duplication 零拷贝屏幕捕获与多显示器拓扑 |
| `crates/aether-codec` | NVENC/NVDEC、AMD AMF、Intel oneVPL/QSV、Media Foundation、OpenH264 与 D3D11 色彩缩放 |
| `crates/aether-render` | `wgpu` DX12 低延迟渲染、超采样/CAS 锐化、硬件光标、悬浮工具栏与 `WH_KEYBOARD_LL` 钩子 |
| `crates/aether-input` | Windows `SendInput` 注入、多屏坐标映射、相对鼠标、UIPI 桌面重绑与卡键看门狗 |
| `crates/aether-audio` | WASAPI Loopback 采集与纯 Rust Opus 低延迟编解码、抖动缓冲及 DTX |
| `crates/aether-vdd` | `Virtual-Display-Driver (MttVDD)` 管道/XML/PnP 控制、DPI 缩放与第三方 VDD 共存 |
| `crates/aether-viewer` | 主控端共享会话运行时（解码重排、反馈控制、自动重连与分阶段 HUD） |
| `crates/aether-signal` | 轻量无状态 9 位短码信令服务端（Axum + `redb`） |
| `crates/aether-relay` | 双平面加密盲中继（HTTP/WS + `SO_REUSEPORT` UDP + XDP 加载器） |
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
