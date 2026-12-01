# P2Premote — 纯 Rust TLS 1.3 + QUIC P2P 远程控制网络核心

基于 **Rust + 强制 TLS 1.3 QUIC (`quinn`) + 自研单端口多路复用 UDP 打洞 + 自研 UDP & TCP/TLS 1.3 中继** 的跨平台 P2P 传输内核。

## 一、连接优先级（多路径并行探测）

| 优先级 | 连接方式 | 说明 |
| :--- | :--- | :--- |
| **P0** | 局域网直连（LAN Direct） | 同内网私有地址直连 |
| **P1** | 公网 IPv6 直连 | 全局单播 IPv6 直连 |
| **P2** | 公网 IPv4 直连 | 本地公网 IPv4 / 静态映射直连 |
| **P3** | UDP NAT 打洞 | 双向 HMAC 认证 `PING/PONG` 同时打开穿透 NAT |
| **P4** | 自研 UDP 中继 | 短期 HMAC RouteToken 校验转发，支持防放大攻击 |
| **P5** | 自研 TCP/TLS 1.3 中继 | 针对禁 UDP 内网的长度前缀 TLS 1.3 数据报隧道 |

所有候选路径**并行探测**：中继率先就绪时先由中继快速建立 QUIC 会话，后台打洞或高优直连成功后**无感热升级**至更高优先级路径；主路径中断时自动无缝故障转移，整个过程 QUIC 连接不断开。

## 二、TLS 1.3 QUIC 传输通道矩阵

全链路强制 **TLS 1.3**（已禁用 TLS 1.2）+ P2P **Ed25519 证书指纹双向钉扎（mTLS）**：

| 承载方式 | 传输特性 | 通道列表 |
| :--- | :--- | :--- |
| **QUIC Datagram (RFC 9221)** | 低延迟、不可靠传输 | 屏幕视频（自动分片与无阻塞重组）、实时音频、鼠标移动（乱序丢旧）、网络探测（端到端 RTT/MTU） |
| **QUIC Stream** | 可靠、有序、分流隔离 | 授权与控制指令（HMAC 质询鉴权 + 权限位）、键盘与鼠标按键、剪贴板同步（SHA-256 校验）、文件传输（独立流 + 断点续传 + SHA-256 校验） |

完整二进制报文规范与状态机见 [docs/protocol.md](docs/protocol.md)。

## 三、工程结构

- `crates/p2p-proto`：协议层（TLS 1.3 配置与指纹钉扎、首字节 Demux、信令、公网地址探测、打洞、UDP/TCP-TLS 中继、8 路 QUIC 远控应用帧）
- `crates/p2p-server`：服务端（TLS 1.3 信令撮合、IPv4/IPv6 地址探测、UDP/TCP-TLS 中继、证书持久化）
- `crates/p2p-core`：客户端 P2P 核心（`MuxSocket`、`PathManager`、并行探测与**多端口预测打洞**引擎、`RemoteSession` 8 路分发器、NAT/防火墙仿真器）
- `crates/p2p-media`：跨平台媒体与系统交互引擎（Windows DXGI Desktop Duplication / GDI 采屏、Media Foundation 硬件 H.264 + 纯 Rust 自适应 JPEG 编解码、Win32 `SendInput` 键鼠注入、WASAPI 实时音频内录/播放、系统剪贴板双向防回环同步）
- `crates/p2p-desktop`：原生 **wgpu + winit + egui-wgpu** 桌面远控客户端/被控端 GUI（GPU 纹理零拷贝渲染、原生键鼠接管、文件拖拽传输、TLS 1.3 / 路径 / RTT / FPS 悬浮监控栏）
- `crates/p2p-cli`：命令行联调与无头被控端工具（`host` 诊断模式 / `host --real` 真实远控模式 / `connect`）
- `.github/workflows/`：GitHub Actions 跨平台 CI 与 Release 自动构建打包（Linux amd64/arm64、Windows x64、macOS arm64/x64）
- `deploy/`：Linux VPS 一键 systemd 部署脚本、Docker Compose 部署、Windows 一键安装脚本

## 四、快速验证与本地联调

```powershell
# 1. 运行全套协议单元测试、TLS 1.3 / 8 路通道测试与 NAT 仿真端到端测试
cargo test --workspace

# 2. 启动服务端（支持持久化证书目录）
cargo run -p p2p-server -- --signal-bind 127.0.0.1:7000 --probe-bind 127.0.0.1:7001 --relay-udp-bind 127.0.0.1:7002 --relay-tcp-bind 127.0.0.1:7003

# 3. 启动被控端 (Host)
cargo run -p p2p-cli -- host --peer-id host-1 --signal 127.0.0.1:7000 --probe-v4 127.0.0.1:7001 --secret my-pass

# 4. 启动控制端 (Client，自动验证 TLS 1.3 + 全部 8 路 QUIC 通道)
cargo run -p p2p-cli -- connect --peer-id client-1 --target host-1 --signal 127.0.0.1:7000 --probe-v4 127.0.0.1:7001 --secret my-pass

# 5. 启动原生 wgpu 桌面客户端（图形界面，支持 Host / Client 切换、真实桌面渲染与键鼠/音频/剪贴板/拖拽传文件）
cargo run --release -p p2p-desktop

# 或使用命令行无头真实被控端（配合 p2p-desktop 远程控制）
cargo run --release -p p2p-cli -- host --real --peer-id host-1 --signal 127.0.0.1:7000 --probe-v4 127.0.0.1:7001 --secret my-pass
```

## 五、跨平台构建与一键部署

### GitHub Actions 自动打包发布
推送版本标签（例如 `git tag v0.1.0 && git push origin v0.1.0`）或在 GitHub Actions 页面手动触发 **Release** 工作流，即可自动构建并发布以下平台的压缩包与 `SHA256SUMS.txt`：
- `linux-x86_64` / `linux-aarch64`
- `windows-x86_64`
- `macos-aarch64` / `macos-x86_64`

### Linux VPS 一键部署服务端（systemd）
```bash
# 从 GitHub Release 一键下载并安装为 systemd 服务（自动配置防火墙、随机密钥、持久化 TLS 1.3 证书）
sudo P2P_REPO="YzMzx/P2Premote" bash deploy/install-server.sh

# 或在源码目录直接本地编译部署
sudo bash deploy/install-server.sh --from-source
```

### Docker Compose 一键部署
```bash
cd deploy
docker compose up -d --build
docker compose logs -f p2p-server
```

### Windows 一键安装脚本
```powershell
# 本地源码构建安装到 %LOCALAPPDATA%\P2Premote\bin 并写入用户 PATH
.\deploy\install-windows.ps1 -FromSource

# 或从 GitHub Release 下载预编译包安装
.\deploy\install-windows.ps1 -Repo "YzMzx/P2Premote" -Version "latest"
```
