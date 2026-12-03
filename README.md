# AetherDesk

基于 **Rust + iroh (QUIC P2P) + Windows DXGI/D3D11 + wgpu DX12 + WASAPI/Opus** 构建的去中心化超低延迟远程桌面系统（MIT 协议开源）。

项目后续演进路线图请参阅 [ROADMAP.md](./ROADMAP.md)。

## 核心架构特性（M1 + P0）

- **公钥即身份 + 9 位友好短码秒连**：底层基于 `Ed25519` 公钥寻址，配套轻量开源无状态短码映射信令 `aether-signal`（支持 `XXX-XXX-XXX` Luhn 校验短码与私有域联邦），并在信令不可用时支持直连票据（`aether://`）与本地 `known_peers.json` 离线缓存兜底。
- **数学级防中间人零知识鉴权**：将主被控双方 `EndpointId` 与 9 位短码强绑定进 **SPAKE2+** 密码学上下文（Associated Transcript），6 位验证码（支持可选会话结束后自动轮换）永不上传信令服务器。
- **Happy Eyeballs P2P 穿透 + 零队头阻塞双通道传输**：
  - 同一拨号同时携带中继（默认按地域自动测速选择或使用自定义 `aether-relay`）与直连候选地址：局域网优先直接走毫秒级直连；跨网由中继秒出首帧，同时后台执行 QUIC NAT 打洞与 UPnP/NAT-PMP/PCP 端口映射，打洞成功后自动迁移至 `P2P` / `P2P-v6` 直连并释放中继。设置 `AETHER_FORCE_RELAY=1` 可强制仅走中继（不打洞）。
  - **音视频**：全部视频帧与音频帧均走 `QUIC Datagram`（视频内置 `reed-solomon-simd` 前向纠错与 2 帧本地队列硬上限；音频使用纯 Rust RFC 6716 Opus + 自适应抖动缓冲 + DTX 静音抑制）。
  - **键鼠控制**：鼠标移动、滚轮与点击/按键优先通过 `QUIC Datagram` 零阻塞发送（点击与按键边缘带 `12ms` 二次冗余），辅以 `250ms` 超时自愈 `UniStream` 与 `60ms` 乱序越障缓冲，消除卡流与按键死锁。
- **Windows 10/11 原生零拷贝硬编硬解 + UIPI 自动提权**：
  - 支持 `H.265 (HEVC)` 与 `H.264 (AVC)` 硬件编解码协商（`ID3D11VideoProcessor` 显存缩放及 `BGRA -> NV12 BT.709` 转换 + `MFCreateDXGISurfaceBuffer` 零拷贝送编，DXVA 硬件解码直出双平面纹理），可切换 `YUV 4:4:4` 真彩编码；被控端启动时自动请求 UAC 管理员提权以跨越 Windows UIPI 操控高权限窗口，并将 UIPI/安全桌面状态实时回显至主控端 HUD。

## 会话内功能与快捷键

- **实时音频回传（WASAPI Loopback + Opus）**：默认开启，在启动器勾选 `Enable Remote Audio (WASAPI + Opus)` 启用（CLI 用 `--no-audio` 关闭）；会话中按 `Ctrl+Alt+A` 一键静音/恢复。
- **多显示器无缝切换**：支持在多屏被控端之间即时切换捕获屏幕与精确鼠标坐标映射；会话中按 `Ctrl+Alt+M` 轮切显示器，或按 `Ctrl+Alt+1`–`9` 直接跳转对应屏幕（CLI 用 `--monitor <序号>` 指定初始屏幕）。
- **画质、分辨率、帧率、编码与码率控制**：
  - **传输分辨率**：默认「Native（跟随被控端）」，可选「Auto（跟随远程窗口，缩放 0.4s 后切换）」「2160p」「1440p」「1080p」「720p」（CLI `--resolution`）。
  - **编码格式**：支持 **Auto（双端支持硬件 H.265 时自动优先 HEVC，否则回退 H.264）**、**H.264**、**H.265 / HEVC**（CLI `--codec <auto|h264|h265>`）。
  - **帧率与码率**：默认 **Auto 自动协商**（`30–120 FPS`、`8–1000 Mbps`），基于排队延迟梯度与本地队列积压动态平滑升降档；支持手动指定 `30/60/90/120 FPS`（`--fps`）与 `8` / `10–1000 Mbps`（`--bitrate`）。
  - **显示缩放与超采样锐化**：可选「Fit Window（自适应锐化）」「100%」「150% Zoom」「Stretch Fill」（CLI `--scale`），4K 缩小时启用 2x2 / 4x4 超采样与 CAS 锐化。
  - **超低延迟调度**：Windows `1ms` 调度定时器、MMCSS `Games` 线程优先级、`IDXGIDevice` 最高 GPU 优先级、发送队列 ~2 帧硬上限，以及 `wgpu` `Immediate` 无 V-Sync 渲染（设置 `AETHER_VSYNC=1` 可恢复垂直同步）。
- **常用会话热键与实时分阶段 HUD**：
  - `Ctrl+Alt+M` / `Ctrl+Alt+1..9`：切换被控端显示器
  - `Ctrl+Alt+A`：远程声音静音 / 取消静音
  - `Ctrl+Alt+R` / `Ctrl+Alt+S` / `Ctrl+Alt+F`：循环分辨率 / 循环显示缩放 / 无边框全屏
  - `Ctrl+Alt+Shift+Z`：锁定/解锁相对鼠标模式（第一人称视角 / 3D 游戏）
  - 标题栏实时显示传输路径（`LAN` / `P2P` / `P2P-v6` / `Relay` + 对端地址）、分阶段延迟估计 `lat~T [host net dec ui show]`、当前分辨率与缩放、显示器序号、音频状态、真实 FPS、丢包率与编解码器状态。
- **剪贴板双向同步与拖拽传文件**：自动同步两侧文本剪贴板（上限 1 MiB）；将文件拖入远程视口即可经独立低优先级 BiStream 上传并校验 BLAKE3 保存到被控端 `%USERPROFILE%\Downloads\AetherDesk`（单文件上限 8 GiB）。
- **常用调试环境变量**：`AETHER_HW_ENCODER=0`、`AETHER_HW_DECODER=0`、`AETHER_GPU_CSC=0`、`AETHER_FORCE_RELAY=1`、`AETHER_VSYNC=1`。

## 快速获取客户端构建产物

每次推送代码至 `main` 后，GitHub Actions 会运行 MIT 许可证门禁、核心单元测试并交叉编译产出全套可执行文件至 `m1-latest`（`v*` Tag 发布对应正式 Release）：

- `aether-desktop.exe`：图形化桌面主控与被控一体客户端
- `aether-cli.exe`：命令行身份诊断与连接工具
- `aether-signal.exe` / `aether-signal-linux-x64`：9 位短码映射信令服务端（Windows / Linux 静态 musl 版）
- `aether-relay.exe` / `aether-relay-linux-x64`：零拷贝直通加密盲中继服务端（原地 WebSocket 透传、不拆包不解包 QUIC 载荷、兼容 `iroh-relay-v2`、Docker Host 网络直通，Windows / Linux 静态 musl 版）

在 Windows PowerShell 中拉取最新构建至 `./dist-local/`：

```powershell
.\scripts\pull-latest-exe.ps1            # 拉取最新正式版本 Tag
.\scripts\pull-latest-exe.ps1 -Tag m1-latest   # 拉取 main 最新滚动构建
```

## 使用 Docker 自建信令与中继服务（`aether-signal` + `aether-relay`）

仓库 `deploy/` 目录提供基于 `FROM scratch` 的双服务容器配置（单个镜像约 **3 MB**）：

```bash
git clone https://github.com/yijinglab/AetherDesk.git
cd AetherDesk/deploy
docker compose up -d --build
```

- 在云服务器安全组/防火墙放行 **`TCP 8440`**（`aether-signal`，可通过 `AETHER_SIGNAL_PORT` 修改）与 **`TCP/UDP 3340`**（`aether-relay`，可通过 `AETHER_RELAY_PORT` 修改）。
- 健康检查：`curl http://127.0.0.1:8440/healthz` 应返回 `{"status":"ok","active_leases":0}`。
- 在 `aether-desktop.exe` 底部填写 **Signal Server**（`http://<公网IP>:8440`）与可选 **Relay Server**（`http://<公网IP>:3340`），设置立即生效并持久化保存（清空 Relay 栏恢复默认公共中继 + P2P 打洞）。
- 若需在无 GitHub Release 访问环境下从源码离线构建容器：`docker build -f deploy/Dockerfile.source -t aether-signal:latest .`。

## 开源许可

本项目采用 [MIT License](./LICENSE) 开源。控制面板壳层使用 Slint（遵循 Slint Royalty-Free 2.0 桌面许可并在界面附带致谢标识），视频编解码、音频 Opus、传输与 `wgpu` 渲染全部通过 `cargo-deny` 开源许可证检查。
