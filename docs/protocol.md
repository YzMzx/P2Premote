# P2Premote 网络传输协议规范（v1）

本规范定义 **P2Premote** 第一阶段纯 Rust P2P 网络核心的完整协议族，包含：
1. **单端口多路复用（UDP Demux）**
2. **信令与会话撮合协议（Signaling over TCP/TLS）**
3. **公网地址与 NAT 探测协议（Address Probe / STUN-lite）**
4. **多路径并行探测与 UDP NAT 打洞协议（Hole Punch & Path Probe）**
5. **自研 UDP 中继协议（P4 UDP Relay）**
6. **自研 TCP/TLS 中继协议（P5 TCP/TLS Relay）**
7. **QUIC 承载层与端到端认证（QUIC over MuxSocket）**

---

## 1. 连接优先级与多路径并行策略

连接优先级严格按以下 6 个等级排列（数值越小优先级越高）：

| 优先级 | 标识 | 连接方式 | 典型场景 |
| :--- | :--- | :--- | :--- |
| **P0** | `LanDirect` | 局域网直连（RFC 1918 / RFC 6598 / 链路本地） | 同一内网 / 办公网 / 家庭 Wi-Fi |
| **P1** | `PublicIpv6Direct` | 公网 IPv6 直连 | 双端具备全局单播 IPv6 |
| **P2** | `PublicIpv4Direct` | 公网 IPv4 直连 | 本地接口直连公网 IPv4 或静态端口映射 |
| **P3** | `UdpNatPunch` | UDP NAT 打洞直连 | 锥型 NAT / 受限 NAT 双向打洞 |
| **P4** | `UdpRelay` | 自研 UDP 中继转发 | 对称 NAT 互连，或打洞完成前的秒连通道 |
| **P5** | `TcpTlsRelay` | 自研 TCP/TLS 中继转发 | 企业网 / 校园网禁用 UDP 的兜底通道 |

### 并行探测与无缝升级原则
1. **全路径并行启动**：会话撮合完成后，双方**同时**启动 P0、P1、P2、P3、P4、P5 所有可用候选路径的探测与建连，绝不串行等待超时。
2. **先通先用（Fast-First）**：若 P4/P5 在数十毫秒内率先就绪而 P0–P3 仍在打洞中，QUIC 立即通过 P4/P5 发起 TLS 1.3 握手并开始收发业务流。
3. **高优无感升级（Seamless Promotion）**：后台持续探测更高优先级路径；一旦更高优先级路径通过双向 HMAC 认证的 `PING/PONG` 校验，`PathManager` 立即将发包路由切换至高优路径。由于底层 `MuxSocket` 对 `quinn` 暴露稳定的虚拟对端地址，**QUIC 连接不中断、不重新握手、不丢流**。
4. **故障自动降级（Automatic Failover）**：已激活路径若连续心跳超时（默认 3 个保活周期无收包），立即无缝回退到当前健康且优先级最高的备用路径。

---

## 2. 单 UDP 端口多路复用（Demux 规则）

客户端对 IPv4 与 IPv6 各自只维护一个常驻 UDP Socket，确保地址探测、打洞、中继与 QUIC 共享同一 NAT 映射端口。

利用 RFC 9000 QUIC 首字节特征（禁用 Grease QUIC Bit 后，所有合法 QUIC 长/短包头首字节的 bit 6 固定为 `1`，首字节值 `>= 0x40`），本协议将首字节高 4 位为 `0x1`（即 `0x10..=0x1F`）保留给自研控制与中继报文：

| 首字节 | 归属协议 | 说明 |
| :--- | :--- | :--- |
| `0x10` | `AddressProbe` | 公网地址探测请求 / 响应 |
| `0x11` | `PathControl` | 打洞与路径探测 `PING` / `PONG` / `PATH_CLOSE` |
| `0x12` | `UdpRelay` | 自研 UDP 中继控制与封装数据帧 |
| `>= 0x40` | `QUIC` | 原始 QUIC 数据报，直接透传给 `quinn` |
| 其他值 | 无效 | 静默丢弃 |

> 所有多字节整数字段均采用 **大端序（Network Byte Order / Big-Endian）**。

---

## 3. 二进制子协议报文格式

### 3.1 公网地址探测协议（`0x10`）

用于客户端向信令/探测服务器查询自己的公网映射地址（替代 STUN），支持双端口探测以识别对称 NAT。

```
+--------+--------+--------+--------+
| 0x10   | Ver(1) | Kind   | Flags  |  4 bytes
+--------+--------+--------+--------+
|           TransactionId           |  8 bytes (u64)
+-----------------------------------+
|        Body (仅响应报文携带)        |
+-----------------------------------+
```

* `Kind`：`0x01 = ProbeRequest`，`0x02 = ProbeResponse`
* `ProbeResponse Body`：
  * `AddrFamily (u8)`：`4 = IPv4`，`6 = IPv6`
  * `Port (u16)`
  * `IpBytes (4 bytes for IPv4, 16 bytes for IPv6)`

### 3.2 打洞与路径探测协议（`0x11`）

所有打洞与路径心跳报文均携带由信令阶段派生的会话认证密钥计算的截断 **HMAC-SHA256（16 bytes）**，防止伪造路径劫持或第三方探测包污染。

```
+--------+--------+--------+--------+
| 0x11   | Ver(1) | Kind   | Prio   |  4 bytes
+--------+--------+--------+--------+
|             SessionId             |  16 bytes (128-bit)
+-----------------------------------+
|              PathId               |  4 bytes (u32)
+-----------------------------------+
|               Nonce               |  8 bytes (u64, 用于 RTT 计算与防重放)
+-----------------------------------+
|            TimestampMs            |  8 bytes (u64, 发送方本地单调毫秒)
+-----------------------------------+
|         HMAC-SHA256 (16B)         |  16 bytes (覆盖前 40 字节)
+-----------------------------------+
Total = 56 bytes
```

* `Kind`：
  * `0x01 = PunchPing`：双向打洞兼路径探活请求
  * `0x02 = PunchPong`：原样回显请求方 `Nonce` 与 `TimestampMs`，用于计算精确往返时延（RTT）并证明双向可达
  * `0x03 = PathClose`：优雅通知对端关闭某条候选路径
* `Prio`：发送方声明的候选路径优先级编码（`0..=5` 对应 `P0..=P5`）

### 3.3 自研 UDP 中继协议（`0x12`）

中继转发使用服务器签发的短期 **`RouteToken`（24 bytes）** 进行绑定与路由，服务端不解密载荷（载荷为已加密的 QUIC 报文或已认证的打洞包）。

```
+--------+--------+--------+--------+
| 0x12   | Ver(1) | Kind   | Flags  |  4 bytes
+--------+--------+--------+--------+
|        RelaySessionId (16B)       |  16 bytes
+-----------------------------------+
|           Role (u8) + Pad(3B)     |  4 bytes (0 = Initiator, 1 = Responder)
+-----------------------------------+
|         AuthTag / Token (16B)     |  16 bytes = HMAC-SHA256(relay_secret, session_id || role || expires_unix)[0..16]
+-----------------------------------+
|         ExpiresUnixSec (u64)      |  8 bytes
+-----------------------------------+
|      Payload (仅 RELAY_DATA)       |  变长 (最大 1400 bytes)
+-----------------------------------+
Header = 48 bytes
```

* `Kind`：
  * `0x01 = RelayBind`：客户端向中继注册/刷新自己在本会话中的最新 UDP 地址
  * `0x02 = RelayBindAck`：中继确认绑定成功，客户端收到后即认为 P4 路径就绪
  * `0x03 = RelayData`：转发载荷至同会话的对端已绑定 UDP 地址（发包同时隐式刷新发送方 NAT 映射地址）
* **防反射放大**：未携带有效 `AuthTag` 且未过期的包全部静默丢弃；未完成对端绑定的数据包不向未知地址转发。

### 3.4 自研 TCP/TLS 中继协议（P5）

当客户端所在网络彻底封禁 UDP 时，客户端通过 TCP/TLS 连接中继端口，使用极简长度前缀帧协议传输数据报：

```
+-------------------+-------------------+
| FrameLen (u32 BE) | FrameBody (bytes) |
+-------------------+-------------------+
```

* 建连后第一帧必须为 `RelayBind`（复用 3.3 节 48 字节二进制头，`Kind = 0x01`），服务端校验 `AuthTag` 与有效期后回复 `RelayBindAck`（`Kind = 0x02`），双方即进入透明数据报转发模式。
* 后续每个 `FrameBody` 为原始负载（如 QUIC 数据报或 `PathControl` 报文），最大单帧限制 `2048 bytes`（防止内存耗尽攻击）。
* 写通道采用有界队列 + 过期丢弃策略（Tail-drop），避免 TCP 队头阻塞在弱网下无限堆积旧视频/QUIC 重传包。

---

## 4. 信令协议（Signaling over TCP/TLS）

信令连接采用长度前缀（`u32 BE`）+ UTF-8 JSON 消息帧，最大单帧 `64 KiB`。

### 核心消息流

```
Initiator (A)                 Signaling Server                 Responder (B)
     | --- Register(peer_id, cert_fp) ---> |                         |
     | <--- Registered ------------------> | <--- Register(...) ---- |
     |                                     |                         |
     | --- ConnectRequest(target=B,        |                         |
     |       candidates_A, cert_fp_A) ---> |                         |
     |                                     | --- IncomingSession --> |
     |                                     |   (session_id, key,     |
     |                                     |    relay_grant, cands_A)|
     |                                     |                         |
     |                                     | <-- SessionAccept ----- |
     |                                     |      (candidates_B)     |
     | <--- SessionReady ----------------- |                         |
     |   (session_id, key, relay_grant,    |                         |
     |    cands_B, punch_start_delay_ms)   |                         |
     |                                     |                         |
     | === [P0..P5 并行探测 & 双向打洞 & 中继建连] ===               |
     | === [QUIC 握手与多路复用传输（优先通道自动升级）] ===         |
```

### 关键安全字段
1. **`session_key`（32 bytes）**：由信令服务器为每次会话随机生成并通过 TLS 信道下发给双方，用于 `PathControl` 报文的 HMAC-SHA256 认证。
2. **`cert_fingerprint`（32 bytes SHA-256）**：双方节点启动时生成自签名 Ed25519 TLS 证书，在信令阶段交换证书指纹；QUIC TLS 1.3 握手时**强制校验对端证书指纹精确匹配**，杜绝中间人攻击（即使经过中继服务器）。
3. **`relay_grant`**：包含 `relay_udp_addr`、`relay_tcp_addr`、`expires_unix_sec` 与双方各自独立的 `auth_tag`，过期自动失效。

---

## 5. 路径状态机与切换策略

每条候选路径独立维护如下状态机：

* `Init` -> 收到对端候选列表后立即进入 `Probing`
* `Probing` -> 按退避间隔发送 `PunchPing`（初始高频突发 50ms × 10 次以穿透严格 NAT，随后 250ms 探测）
* `Verified` -> 收到合法 `PunchPong`，记录平滑 RTT（EWMA）与 `last_rx`
* `Active` -> 当前承载 QUIC 出站流量的主路径
* `Degraded / Dead` -> 超过 `path_timeout`（默认 4s）未收到对端任何包，移出候选集合并触发立即切换

### 路径择优规则
1. 首先比较路径优先级等级：**`P0 > P1 > P2 > P3 > P4 > P5`**。
2. 只要存在**已验证且健康**的更高优先级路径，即执行**无感升级**（例如 `P4 -> P3` 或 `P3 -> P0`）。
3. 同优先级内存在多条健康路径时（例如多网卡 LAN 或多公网 IP），优先选择平滑 RTT 最低者，并带 `15ms` 滞回阈值防止抖动来回切换。
4. 在打洞初期（前 150ms 宽限期），若高优直连尚未就绪但 P4/P5 已就绪，允许短暂等待（可配置，默认 120ms）给 LAN/IPv6/直连一次抢跑机会；宽限期一过若直连仍未通，立即启用 P4/P5 发起 QUIC 握手，后台继续打洞并在成功后热切换。

---

## 6. TLS 1.3 加密规范与 QUIC 远控应用层通道

### 6.1 强制 TLS 1.3 与端到端双向认证（mTLS）
全系统禁止 TLS 1.2 及以下版本（`rustls` 编译特性移除 `tls12`，所有服务端与客户端均显式锁定 `&[&rustls::version::TLS13]`）：
1. **信令与 P5 TCP/TLS 中继链路**：使用 `TLS 1.3` + ALPN `p2premote-ctrl/1`，支持通过 `--cert-dir` 持久化服务端 Ed25519 证书与指纹，客户端可钉扎 `server_cert_fp`。
2. **P2P QUIC 会话链路（RFC 9001）**：使用 `TLS 1.3` + ALPN `p2premote/1` + **双向 Ed25519 证书指纹钉扎（mTLS）**，双方指纹在信令阶段交换，确保即便经由 P4/P5 中继转发，中继节点也无法解密或中间人劫持任何业务流量。
3. 为确保在所有 6 级路径（含 IPv6 与 48 字节中继封装）下均不发生 IP 分片，QUIC 传输层配置安全 MTU 上限 `1200 bytes` 并关闭 Grease QUIC Bit。

### 6.2 QUIC Datagram（RFC 9221，低延迟、不可靠传输）

所有 QUIC Datagram 首字节为 `DgramTag`，丢包不重传、不阻塞后续帧：

| Tag | 通道名称 | 用途 | 报文结构 |
| :--- | :--- | :--- | :--- |
| `0x01` | **屏幕视频（VideoChunk）** | H.264/H.265/AV1/VP9 编码帧分片 | `[tag:1][frame_id:4][pts_us:8][codec:1][flags:1][chunk_idx:2][chunk_count:2][payload]`；接收端 `VideoFrameAssembler` 采用有界乱序重组窗口，旧残帧自动丢弃绝不卡顿新帧 |
| `0x02` | **实时音频（AudioFrame）** | Opus / PCM16 实时音频包 | `[tag:1][seq:4][pts_us:8][codec:1][channels:1][sample_rate_khz:1][payload]` |
| `0x03` | **鼠标移动（MouseMove）** | 高频低延迟光标位置（归一化绝对/相对增量） | `[tag:1][seq:4][mode:1][display_id:1][x:4][y:4]`；接收端按 `seq` 丢弃乱序过期包 |
| `0x04` | **网络探测（NetProbe）** | 端到端 QUIC 链路 RTT / 抖动 / MTU 探针 | `[tag:1][probe_id:4][is_ack:1][send_ts_us:8][peer_rx_ts_us:8][padding_len:2][padding]`；对端收到 `is_ack=0` 后立即原路回送 `is_ack=1` |

### 6.3 QUIC Stream（可靠、有序传输）

每条双向 QUIC Stream 的首字节为 `StreamKind` 路由标识，按业务类型隔离流控、互不阻塞：

| StreamKind | 通道名称 | 用途 | 帧格式与安全机制 |
| :--- | :--- | :--- | :--- |
| `0x01` | **授权与控制指令（AuthControl）** | 会话级权限鉴权 + 远控指令 | `[u32 len][JSON AuthControlMsg]`；建连首步执行 **32B 随机 Nonce Challenge + HMAC-SHA256 应答** 鉴权并协商 `PermissionBits`，随后复用该流传输 `RequestKeyframe`、`SetVideoProfile`、`SwitchDisplay`、`SetAudioEnabled`、`Disconnect` |
| `0x02` | **键盘与鼠标按键（InputReliable）** | 键盘按下/抬起、鼠标按键、滚轮 | `[u16 len][binary ReliableInputEvent]`（`0x01 Key` / `0x02 MouseButton` / `0x03 MouseWheel`），保证不丢键、不卡键 |
| `0x03` | **剪贴板同步（ClipboardSync）** | 双向文本 / HTML / PNG 剪贴板同步 | `[u64 revision][u8 mime][32B sha256][u32 len][payload]`（上限 16 MiB），接收端强制校验 SHA-256 |
| `0x04` | **文件传输（FileTransfer）** | 单文件独立 QUIC Stream 流式传输 | `[u8 frame_kind][u32 body_len][body]`：`Offer(0x01) -> Accept(0x02, start_offset 断点续传) / Reject(0x03) -> Chunk(0x04, <=256KiB) -> Complete(0x05) -> Verified(0x06)`，端到端流式 SHA-256 校验 |
