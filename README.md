# AetherDesk

基于 **Rust + iroh (QUIC P2P) + Windows DXGI/D3D11 + wgpu DX12** 构建的去中心化超低延迟远程桌面系统（MIT 协议开源）。

## 核心架构特性（M1 阶段）

- **公钥即身份 + 9 位友好短码秒连**：底层基于 `Ed25519` 公钥寻址，配套轻量开源无状态短码映射信令 `aether-signal`（支持 `XXX-XXX-XXX` Luhn 校验短码与私有域联邦），并在信令不可用时支持直连票据（`aether://`）兜底。
- **数学级防中间人零知识鉴权**：将主被控双方 `EndpointId` 与 9 位短码强绑定进 **SPAKE2+** 密码学上下文（Associated Transcript），6 位动态一次性验证码永不上传信令服务器。
- **QUIC 双通道隔离 + SIMD 纠删码抗丢包**：控制与键鼠走可靠流（`BiStream` / `UniStream`），视频帧走非可靠数据报（`QUIC Datagram`）避免队头阻塞，内置 `reed-solomon-simd` 前向纠错与排队延迟梯度自适应码率控制（ABR）。
- **Windows 10/11 多进程视口隔离与原生低延迟管线**：支持 `DXGI Desktop Duplication` 脏矩形桌面捕获、硬件鼠标光标独立分离、`NV12 / YUV 4:4:4` 宏块增量编码，以及独立子进程 `wgpu` DX12 低延迟渲染视口（支持无硬件 DX12 的虚拟机自动回退）。

## 会话内功能

- **画质、分辨率、帧率与码率控制**：
  - **传输分辨率**：默认选择「Native（跟随被控端）」，直接按被控端原生桌面分辨率编码（4K 桌面对 4K 桌面，不再被小窗口强行压糊）；也可选择「Auto（跟随远程窗口大小，缩放 0.4 秒后自动切换）」「2160p (4K)」「1440p (2K)」「1080p (1K)」「720p (HD)」；命令行用 `--resolution <native|auto|4k|2k|1080p|720p>`。固定档位只设上限，不会放大低分辨率被控端。
  - **帧率与码率自动协商 + 可调上限**：默认采用 **Auto 自动协商**（帧率 `30–120 FPS`、码率 `8–1000 Mbps`），根据真实传输路径（Direct 直连 vs Relay 中继）与延迟梯度自动平滑升降档，避免跨网或弱上行链路因排队膨胀引发高延迟和掉帧；启动器与 CLI 均支持一键切换手动档位，帧率可选 **Auto / 30 / 60 / 90 / 120 FPS**（`--fps`），码率支持 **Auto / 8 / 10–1000 Mbps** 预设与自定义输入（`--bitrate`）。
  - **Sunshine / Moonlight 式超低延迟管线**：Windows 端启用 1ms 高精度系统调度定时器与编码器 3ms 无休眠自旋等待；发送端按链路 BDP 动态计算在途帧窗口（消除 `2` 帧停等造成的低帧率锁定），非首帧 I 帧走 RS-FEC 数据报并对大突发帧做微秒级平滑分批发包；解码与 `wgpu` 渲染间采用单槽最新帧队列，丢弃过期积压帧。
  - **信令 / 中继即时生效**：在底部修改 **Signal Server** 或 **Relay Server** 地址后会自动防抖即时切换，或点击 **Apply Now** / 按回车立即生效并重新发布租约（清空 Relay 框即恢复默认 iroh 中继）。
  - **显示缩放与超采样锐化**：连接前或会话中均可切换「Fit Window（自适应锐化）」「100%（1:1 原像素平移观察）」「150% Zoom（放大细节）」「Stretch Fill（铺满窗口）」；命令行用 `--scale <fit|100%|150%|stretch>`。在 4K 画面缩放到较小本地窗口时，着色器按像素覆盖足迹自动启用 2x2 / 4x4 超采样面积滤镜与输出尺度 CAS 锐化，整数倍缩放自动切换最近邻采样。
  - **会话内热键与实时链路 HUD**：远程窗口内按 `Ctrl+Alt+R` 实时切换分辨率、`Ctrl+Alt+S` 切换显示缩放、`Ctrl+Alt+F` 切换无边框全屏；标题栏实时显示真实传输路径（`Direct` 直连 UDP 或 `Relay` 中继）、实时 RTT、当前视频分辨率、缩放模式、实测/目标帧率、码率上限与解码器。
- **硬件编码与显存色彩零拷贝**：被控端采集桌面后常驻显存，经同显卡 `ID3D11VideoProcessor` 在显存内完成缩放与 `BGRA -> NV12`（`BT.709`）色彩转换，并通过 `MFCreateDXGISurfaceBuffer` 零拷贝直喂 H.264 硬件编码器（NVIDIA NVENC、Intel Quick Sync、AMD AMF，按显示器 `AdapterLuid` 自动亲和匹配）；无可用硬件管线时自动退回 CPU 转换与 OpenH264 软编。当前管线显示在被控端状态栏；可通过 `AETHER_HW_ENCODER=0` 或 `AETHER_GPU_CSC=0` 手动切换回退路径。
- **硬件解码与 NV12 双平面直出**：主控端经 DXVA 硬件解码后以只读模式（`IMF2DBuffer2`）直接输出 `NV12` 半平面纹理，由 `wgpu` 以 `R8Unorm`（Y）+ `Rg8Unorm`（UV）双平面着色器单趟完成 `BT.709 / BT.601` 色彩还原，省去 CPU 逐像素拆平面拷贝；出错时自动退回 OpenH264 并请求关键帧。当前解码器显示在远程窗口标题栏，设置 `AETHER_HW_DECODER=0` 可强制使用 OpenH264。
- **剪贴板文本双向同步**：会话建立后，任一端复制的文本（不超过 1 MiB）会自动同步到另一端；连接前已在剪贴板中的内容不会被发送。
- **拖拽传文件**：把文件拖进远程视口窗口即可上传到被控端，保存在被控端的 `%USERPROFILE%\Downloads\AetherDesk`。传输走独立的低优先级 QUIC 流，完成后校验 BLAKE3 哈希；文件名经过清洗，不会覆盖已有文件，单个文件上限 8 GiB。窗口标题栏显示上传进度。
- **键鼠双通道**：鼠标按键和键盘按键同时走可靠流和 QUIC 数据报，被控端按序号去重，先到先执行，丢包时按键不卡顿也不会重复触发。
- **信令离线兜底**：成功连接过的设备会记录在本机 `%LOCALAPPDATA%\AetherDesk\known_peers.json`，信令服务器不可达时仍可用 9 位设备码重连。

## 快速获取客户端构建产物

每次推送代码后，GitHub Actions 会自动交叉编译产出全套可执行文件并发布至 `m1-latest`：

- `aether-desktop.exe`：图形化桌面主控与被控一体客户端
- `aether-cli.exe`：命令行身份诊断与连接工具
- `aether-signal.exe` / `aether-signal-linux-x64`：9 位短码映射信令服务端（Windows / Linux 静态 musl 版）
- `aether-relay.exe` / `aether-relay-linux-x64`：无状态加密盲中继服务端（基于 `iroh-relay`，Windows / Linux 静态 musl 版）

在 Windows PowerShell 中可一键拉取最新编译好的 `.exe` 到本地 `./dist-local/`：

```powershell
.\scripts\pull-latest-exe.ps1
```

## 使用 Docker 自建短码信令服务（`aether-signal`）

仓库 `deploy/` 目录提供了开箱即用的 `Dockerfile`（基于 `FROM scratch` 构建，最终镜像仅约 **3 MB**，运行时内存占用 **< 10 MB**）与 `docker-compose.yml`。

### 1. 一键部署步骤（适用于任意安装有 Docker 的 Linux 云服务器）

```bash
git clone https://github.com/yijinglab/AetherDesk.git
cd AetherDesk/deploy
docker compose up -d --build
```

*(如果服务器无需克隆完整仓库，只需将 `deploy/Dockerfile` 和 `deploy/docker-compose.yml` 两个文件放到服务器任意空目录，执行 `docker compose up -d --build` 即可在数秒内完成拉取与启动。)*

### 2. 防火墙与健康检查

在云服务器安全组/防火墙放行 **`TCP 8440`** 端口（可通过环境变量 `AETHER_SIGNAL_PORT` 自定义宿主机映射端口），验证服务运行状态：

```bash
curl http://127.0.0.1:8440/healthz
# 预期返回: {"status":"ok","active_leases":0}
```

### 3. 客户端接入自建信令

打开 `aether-desktop.exe`，在底部 **Signal Server** 输入框填入你的自建信令地址（例如 `http://<你的服务器域名或公网IP>:8440`），点击 **Re-Publish Lease to Signal**。客户端会将该地址自动持久化保存在本机配置中，此后双端只需直接输入 9 位数字设备码与 6 位动态验证码即可跨网秒连。

### 4. 可选：从完整源码离线构建容器

若需在无 GitHub Release 访问条件下从源码完整编译构建容器，可在仓库根目录执行：

```bash
docker build -f deploy/Dockerfile.source -t aether-signal:latest .
```

## 开源许可

本项目采用 [MIT License](./LICENSE) 开源。控制面板壳层使用 Slint（遵循 Slint Royalty-Free 2.0 桌面许可并在关于页面附带致谢标识），核心传输、编解码与 `wgpu` 远程渲染视口均为 100% 纯净 MIT 代码。
