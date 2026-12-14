# 订阅协议 UDP 转发补齐开发设计（Hysteria2 / SS / Trojan / VMess）

> 状态：设计定稿（待 Codex 实施与验收）
> 适用仓库：`z-net`（`znet-proxy` / `znet-daemon`）
> 前置文档：[UDP-AND-WAKE-RECOVERY-DESIGN.md](./UDP-AND-WAKE-RECOVERY-DESIGN.md)

---

## 1. 背景与目标

`e4be211` 已打通 TUN 数据面的 `RoutedUdpTable` 与 `LineRouter::dial_udp_target`，目前支持 `Direct`、`OverlayDirect`、`SOCKS5` 与 `AnyTLS (UoT)` 的 UDP/QUIC 转发。但其余 4 种常用机场订阅协议（`Hysteria2`、`Shadowsocks`、`Trojan`、`VMess`）在 `Line::connect_udp_target` 中仍返回 `NetError::Unsupported`，导致走这些订阅节点的 UDP/QUIC 流量只能回退 TCP。

本设计补齐全部 4 种协议的原生 UDP 客户端实现，并接入 `znet-daemon` 的 `Line::supports_udp` 与 `Line::connect_udp_target`，统一支持 **`Target::Domain`（`fake-ip` 域名透传）与 `Target::Ip`**，对外实现统一的 `znet_transport::Datagram` trait。

---

## 2. 四协议 UDP 规范与实现设计（`znet-proxy`）

### 2.1 Hysteria 2 UDP（`crates/znet-proxy/src/hysteria2.rs`）
遵循官方 Hysteria 2 UDP Message 规范（apernet/hysteria）：
1. **QUIC Datagram 传输配置**：
   - 在 `establish()` 的 `quinn::TransportConfig` 中启用 QUIC Datagram：`datagram_receive_buffer_size(Some(65535))` 与 `datagram_send_buffer_size(65535)`。
2. **HTTP/3 认证响应校验**：
   - `POST https://hysteria/auth` 返回状态码 `233` 后，读取响应头 `Hysteria-UDP`（大小写不敏感，值为 `"true"` 表示服务端开启 UDP）；
   - `connect_udp` 路径下若 `Hysteria-UDP != "true"`，明确返回 `NetError::Unsupported("hysteria2 server does not support UDP")`。
3. **UDP Message 线格式**：
   ```text
   Session ID (4B BE u32)
   | Packet ID (2B BE u16)
   | Frag ID (1B u8)
   | Frag Count (1B u8)
   | Addr Len (QUIC varint)
   | Addr ("host:port" UTF-8，复用 authority_of)
   | Data...
   ```
   - 单片发送：`frag_id = 0, frag_count = 1`。
   - 超 MTU 分片：当编码后超过 `conn.max_datagram_size()` 时按片拆分（同 `packet_id`、`frag_id = 0..frag_count`）发送；单包过大（如超过 64 KiB 或无法容纳头部的极小 MTU）显式报错。
   - 接收重组：实现有界重组器（仅保留当前 `session_id`、最多缓存 16 个在途 `packet_id`），收到完整分片后拼接返回 `(len, Endpoint::direct(self.logical_dest))`，忽略非本 `session_id` 或畸形报文。
4. **公开接口**：
   - `pub struct Hysteria2UdpSocket`（实现 `Datagram`，持有 `endpoint`、`conn`、`h3_driver`、`h3_send_request`、`session_id`、`next_packet_id`、`target`、`logical_dest`、重组器）。
   - `Hysteria2Client::connect_udp(&self, target: &Target, logical_dest: SocketAddr) -> NetResult<Hysteria2UdpSocket>`。

### 2.2 Shadowsocks UDP（`crates/znet-proxy/src/ss.rs`）
支持现有全部 5 种加密方法（经典 SIP004 AEAD + SS2022）：
1. **经典 AEAD（`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）**：
   - 每个 UDP 报文独立加密，**无 2 字节长度分块**：
     ```text
     [salt (key_len B)] [AEAD(subkey, nonce=[0;12], ATYP|ADDR|PORT || payload) + 16B tag]
     ```
   - `subkey = derive_subkey(method, master_key, salt)`；地址段复用 `encode_target` / 新增 `decode_target`。
2. **SS2022（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm`）**：
   - 独立头加密（Separate Header，16 字节 `[session_id(8B BE) | packet_id(8B BE)]` 用 AES-128/256-ECB + `master_key` 加解密）；
   - 载荷用 `BLAKE3 derive_key("shadowsocks 2022 session subkey", master_key || session_id)` 与 12 字节 nonce `separate_header[4..16]` 做 AES-GCM 加解密；
   - 客户端请求体：`[type=0(1B)] [timestamp(8B BE)] [padding_len(2B BE)] [padding] [ATYP|ADDR|PORT] [payload]`；
   - 服务端响应体：`[type=1(1B)] [timestamp(8B BE)] [client_session_id(8B BE)] [padding_len(2B BE)] [padding] [ATYP|ADDR|PORT] [payload]`（校验 `type == 1` 与 `client_session_id` 匹配本会话）。
3. **公开接口**：
   - `pub struct SsUdpSocket`（实现 `Datagram`，持有底层 `BoxDatagram`、解析后的 `server: Endpoint`、`method`、`master_key`、`session_id`、`next_packet_id`、`target`、`logical_dest`）。
   - `SsClient::connect_udp(&self, target: &Target, logical_dest: SocketAddr) -> NetResult<SsUdpSocket>`。

### 2.3 Trojan UDP（`crates/znet-proxy/src/trojan.rs`）
遵循官方 Trojan UDP Associate 规范：
1. **握手请求头**：
   - 新增 `pub const CMD_UDP_ASSOCIATE: u8 = 0x03;`；
   - 复用 TLS（+ 可选 WebSocket）建连，发送 `hex(SHA224(pw)) CRLF 0x03 ATYP ADDR PORT CRLF`。
2. **UDP 帧格式（流上逐包分帧）**：
   ```text
   ATYP(1B: 1=IPv4, 3=Domain, 4=IPv6) | ADDR | PORT(2B BE) | Length(2B BE) | CRLF(\r\n) | Payload(Length B)
   ```
   - `encode_udp_packet(target, payload)` 与 `read_udp_packet(read_half, buf)`（严格校验 `CRLF` 与长度上限）。
3. **公开接口**：
   - `pub struct TrojanUdpSocket`（实现 `Datagram`，持有 `split_conn()` 拆分的 `read` / `write` 两半、`target`、`logical_dest`）。
   - `TrojanClient::connect_udp(&self, target: &Target, logical_dest: SocketAddr) -> NetResult<TrojanUdpSocket>`。

### 2.4 VMess AEAD UDP（`crates/znet-proxy/src/vmess.rs`）
遵循官方 VMess AEAD（`alterId = 0`，`Option = 0x01`）UDP 规范：
1. **握手请求头**：
   - 使用已定义的 `CMD_UDP = 0x02`（替代 `CMD_TCP = 0x01`）构建 VMess AEAD 请求头并发送到 TCP / TLS / WS 流。
2. **按 Chunk 保持 UDP 报文边界**：
   - 复用现有 AEAD chunk 编解码器（`ChunkWriter` / `ChunkReader`）：
     - `send_to`：将单条 UDP payload 封装为 **1 个 AEAD chunk** 写入写半部；
     - `recv_from`：首次读取先消费加密响应头，然后从读半部读出 **1 个完整 AEAD chunk** 作为 1 条完整 UDP payload 返回 `(len, Endpoint::direct(self.logical_dest))`（不拼接也不拆散相邻 UDP 包）。
3. **公开接口**：
   - `pub struct VmessUdpSocket`（实现 `Datagram`，持有拆分后的 `read` / `write` 及对应 AEAD chunk 状态、`logical_dest`）。
   - `VmessClient::connect_udp(&self, target: &Target, logical_dest: SocketAddr) -> NetResult<VmessUdpSocket>`。

---

## 3. Daemon 线路接线设计（`crates/znet-daemon/src/forward.rs`）

1. **`Line::supports_udp(&self) -> bool`**：
   - `Line::Shadowsocks { udp, .. }` → `*udp`
   - `Line::Trojan { udp, .. }` → `*udp`
   - `Line::Vmess { udp, .. }` → `*udp`
   - `Line::Hysteria2 { obfs, .. }` → `obfs.is_none()`
2. **`Line::connect_udp_target(&self, target: &Target, logical_dest: SocketAddr)`**：
   - `Shadowsocks`：校验 `udp == true`，构造 `SsClient`（注入 `resolver`），调用 `connect_udp(target, logical_dest)`；
   - `Trojan`：校验 `udp == true`，经 `UdpStreamTransport` + `UdpStreamLifetime` 包装（确保取消会话时及时中断阻塞的 TLS/WS 拨号），构造 `TrojanClient`，调用 `connect_udp(target, logical_dest)`；
   - `Vmess`：校验 `udp == true`，同样经 `UdpStreamTransport` + `UdpStreamLifetime` 包装，构造 `VmessClient`，调用 `connect_udp(target, logical_dest)`；
   - `Hysteria2`：构造 `Hysteria2Client`（注入 `resolver`、`sni`、`skip_cert_verify`、`obfs`、`up_mbps`、`down_mbps`），调用 `connect_udp(target, logical_dest)`。
   - 对 `udp == false` 的节点继续明确返回 `NetError::Unsupported`，触发 `RoutedUdpTable` 的优雅 ICMP 回落。

---

## 4. 任务拆解与验收标准

| 阶段 | 执行方 | 涉及文件 | 验收标准 |
| --- | --- | --- | --- |
| **Phase 1（协议层实现）** | Codex | `znet-proxy/src/{hysteria2,ss,trojan,vmess,lib}.rs` 及 `znet-proxy/tests/` | 4 种协议均补齐 UDP 编解码单测与本地回环/Mock 端到端测试（覆盖 `Target::Domain` 与 `Target::Ip`、Hysteria2 分片重组与 `Hysteria-UDP: false` 拒绝、SS 经典 AEAD + SS2022 UDP、Trojan UDP 帧、VMess UDP 多包边界保持）；`cargo test -p znet-proxy` 全绿零警告 |
| **Phase 2（Daemon 接线）** | Codex | `znet-daemon/src/forward.rs`（及必要单测） | 4 种协议接入 `Line::supports_udp` 与 `Line::connect_udp_target`；单测验证 `LineRouter::dial_udp_target` 对 4 种协议的 `udp=true` 正常转发、`udp=false` 返回 `Unsupported`；`cargo test -p znet-daemon` 全绿零警告 |
| **Phase 3（总验收）** | 主控 Agent | 全量 diff 审查 + 全仓回归 | `cargo test --workspace` 全绿零警告 |
