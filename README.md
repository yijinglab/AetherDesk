# AetherDesk

基于 **Rust + iroh (QUIC P2P) + Windows DXGI/D3D11 + wgpu DX12** 构建的去中心化超低延迟远程桌面系统（MIT 协议开源）。

## 核心架构特性（M1 阶段）

- **公钥即身份 + 9 位友好短码秒连**：底层基于 `Ed25519` 公钥寻址，配套轻量开源无状态短码映射信令 `aether-signal`（支持 `XXX-XXX-XXX` Luhn 校验短码与私有域联邦），并在信令不可用时支持直连票据（Ticket）与本地发现兜底。
- **数学级防中间人零知识鉴权**：将主被控双方 `EndpointId` 与 9 位短码强绑定进 **SPAKE2+** 密码学上下文（Associated Transcript），6 位动态一次性验证码永不上传信令服务器。
- **QUIC 双通道隔离 + SIMD 纠删码抗丢包**：控制与键鼠走可靠流（`BiStream` / `UniStream`），视频帧走非可靠数据报（`QUIC Datagram`）避免队头阻塞，内置 `reed-solomon-simd` 前向纠错与排队延迟梯度自适应码率控制（ABR）。
- **Windows 10/11 原生超低延迟管线**：支持 `DXGI Desktop Duplication` 脏矩形桌面捕获、硬件鼠标光标独立分离、MediaFoundation `NV12` 硬编解码与 `wgpu` DX12 原生双平面着色器上屏渲染。
- **零本地编译负担**：全套 Windows x64 原生二进制由 GitHub Actions `ubuntu-latest + cargo-xwin` 极速交叉编译产出。

## 快速获取构建产物

推送代码后，GitHub Actions 会自动构建全套 Windows 可执行文件：

- `aether-desktop.exe`：图形化桌面主控与被控一体客户端
- `aether-cli.exe`：无头被控主机、命令行连接诊断与基准延迟压测工具
- `aether-signal.exe`：9 位短码映射信令服务端（单二进制 + `redb` 持久化）
- `aether-relay.exe`：无状态加密盲中继服务端（基于 `iroh-relay`）

在已安装 GitHub CLI 的开发机上可一键拉取最新 `.exe`：

```powershell
.\scripts\pull-latest-exe.ps1
```

## 开源许可

本项目采用 [MIT License](./LICENSE) 开源。控制面板壳层使用 Slint（遵循 Slint Royalty-Free 2.0 桌面许可并在关于页面附带致谢标识），核心传输、编解码与 `wgpu` 远程渲染视口均为 100% 纯净 MIT 代码。
