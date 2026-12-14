# Direct UDP Cone NAT（EIM + ADF）改造设计

> 状态：已评审优化（待拆解任务并实施）
> 适用仓库：`z-net`（`znet-daemon`）
> 相关文档：[UDP-AND-WAKE-RECOVERY-DESIGN.md](./UDP-AND-WAKE-RECOVERY-DESIGN.md) · [ARCHITECTURE.md](./ARCHITECTURE.md)

---

## 1. 问题背景

当前在开启系统接管（`capture_internet = true`）时，所有非 53 端口的 UDP 报文统一由 [tun_common.rs](./crates/znet-daemon/src/tun_common.rs) 中的 `RoutedUdpTable` 转发：

1. **四元组独立建连（Symmetric NAT）**：`RoutedUdpTable` 以 `UdpKey { client, remote }`（即 `(src, dst)` 四元组）为键，每条流通过 `LineRouter::dial_udp_target` 独立调用 `Line::Direct` -> `OsTransport::bind_udp(0.0.0.0:0)` 分配一个全新的随机本地端口。
2. **严格四元组源校验**：首先在 `FixedRemoteDatagram`（[forward.rs](./crates/znet-daemon/src/forward.rs)）校验真实源端点，随后 `RoutedUdpWorker::run` 再校验逻辑源 `if source != remote { continue; }`，非原目的地址/端口的回包会被直接丢弃。

这会导致 **CrossDesk / WebRTC / ICE 等依赖 STUN + P2P 打洞的应用无法建立直连**：
- 向 STUN 服务器发包时分配出口端口 `P1`；
- 向对端 Peer 发包时分配另一个出口端口 `P2 != P1`；
- 对端向 `P1` 回包时，因为不存在 `(client, peer)` 绑定到 `P1` 的 socket 且源校验不通过，包被丢弃，P2P 建连失败。

---

## 2. 设计目标与 NAT 语义

### 2.1 目标与范围
1. **本机出口语义：Endpoint-Independent Mapping (EIM) + Address-Dependent Filtering (ADF)**：
   - 改善经过双向连通性检查的 ICE / P2P 场景（RFC 4787 §4.1/§5、RFC 8445 §7）。注：公网映射稳定性仍受上游路由器 NAT 与防火墙影响，本设计保证 z-net 自身不把 Cone NAT 退化成 Symmetric NAT。
   - **EIM**：同一个 TUN 源端点 `client: SocketAddr` + 同地址族的真实 IP 直连 UDP 流量，复用**同一个物理 UDP socket**。
   - **ADF**：放开下行源端口限制，只要 `source.ip()` 是该物理 socket 当前活跃逻辑流曾**成功发送过**且未过期的远端 IP，即允许接收其任意端口的回包并转发回 `client`；未主动联系过的陌生 IP 回包仍拦截。
2. **首版接入范围（收窄以消除 fake-IP 冲突）**：
   - **仅真实 IP（`!is_fake_ip(dst.ip())`）且最终选线为 `Line::Direct` 的 UDP 接入 `DirectConePool`**。
   - `fake-ip` 直连 UDP（需按流精确还原各自 `fake-ip` 源地址，防止多域名解析到同 `IP:Port` 时串账）、代理线路（`SOCKS5` / `AnyTLS UoT` 等）和 `OverlayDirect` 继续走现有 `RoutedUdpWorker` 路径，行为 100% 不变。
3. **保留现有架构契约**：
   - 继续保留 `SceneRouter`（含异步进程归属 `decide_async`）、`ConnectionRegistry`（连接列表、流量统计、`Converge` 精准断流）、`UDP_SETUP_TIMEOUT`（10s）、以及 `Unsupported` 的 ICMP 回退。
   - 不修改 `znet-transport::Transport` 与 `Datagram` trait 签名，保证 `MockTransport` 可完整单测。

---

## 3. 详细设计

### 3.1 原子选线：消除 `LineRouter` TOCTOU
在 [forward.rs](./crates/znet-daemon/src/forward.rs) 的 `LineRouter` 上新增单次原子选线方法（避免先查 `is_direct_udp_line` 再 `dial_udp_target` 期间 `URLTest` / `Select` 发生切换）：

```rust
pub enum UdpDialPlan {
    /// 最终命中直连物理出口（仅用于真实 IP 的 Cone NAT 路径）。
    Direct {
        requested_name: String,
        transport: Arc<dyn Transport>,
    },
    /// 其他线路（代理 / OverlayDirect / URLTest 代理组 / 不支持 UDP）。
    Routed {
        requested_name: String,
    },
}
```
- `LineRouter::plan_udp_dial(&self, name: Option<&str>) -> NetResult<UdpDialPlan>`：单次调用 `self.udp_line(name)?`，若选中的是 `Line::Direct { transport, .. }` 则返回 `UdpDialPlan::Direct`，否则返回 `UdpDialPlan::Routed`（保留 `requested_name` 供 `ConnectionRegistry` 登记和按组 `Converge` 取消）。

### 3.2 物理 Socket 池：`DirectConePool`
在 [tun_common.rs](./crates/znet-daemon/src/tun_common.rs) 中新增 `DirectConePool`（通过 `Arc<Mutex<DirectConePoolInner>>` 共享，**绝不跨 `.await` 持锁**）：

1. **池键与双栈规范化**：
   - `ConeKey { client: SocketAddr, is_ipv6: bool }`
   - 仅当 `client` 与 `remote` 同地址族（`client.is_ipv4() == remote.is_ipv4()`）时进入 `DirectConePool`；IPv4-mapped IPv6（`::ffff:a.b.c.d`）或跨族包直接拒绝或规范化，避免 `build_udp` 构包失败与 `IPV6_V6ONLY` 差异。
2. **网络代际（`generation: u64`）与 `clear()` 竞态防护**：
   - `DirectConePoolInner` 维护单调递增的 `generation: u64` 和自增 `next_socket_id: u64`。
   - 调用 `DirectConePool::clear()`（切网 / 休眠唤醒 / 退出接管）时：
     1. `generation += 1`；
     2. 取消所有现存 `ConeSocketHandle` 的 `Cancellation`；
     3. 清空 `sockets` 与 `pending_binds`。
   - 任何正在进行的 `bind_udp` 或刚完成 `decide_async` 的逻辑流，在发布或向池申请句柄时校验 `generation`；若代际已变化，直接丢弃，绝不把旧代际 socket 回填到新池中，也不把旧代际回包写入 `replies`。
   - `ConeSocketWorker` 退出清理自身条目时，校验 `(ConeKey, socket_id)` 匹配后才移除，防止误删同 key 下刚重建的新 socket。
3. **独立容量预算与 Singleflight Bind**：
   - 容量上限常量：`CONE_POOL_CAPACITY = 256`、`CONE_PENDING_BINDS = 32`、`CONE_UPLINK_QUEUE = 128`、`CONE_ALLOWED_IPS_PER_SOCKET = 1024`。
   - **Singleflight Bind**：同 `ConeKey` 并发首包到达时，在锁内检查 `sockets`：
     - 若 `Ready`：直接克隆 `ConeSocketHandle`；
     - 若 `Pending(watch::Receiver)`：释放锁后在 `UDP_SETUP_TIMEOUT`（或逻辑流取消）内等待同一个 bind 结果，**只调用 1 次 `transport.bind_udp()`**；
     - 若不存在：检查池容量与 pending 上限（优先清理已结束或无活跃流的条目，仍满则拒绝新建并计数），插入 `Pending` 条目并 spawn bind 任务；bind 成功转 `Ready`，失败/超时/取消时移除 `Pending` 并唤醒所有等待者。
4. **物理与逻辑流生命周期解耦 + 严格隔离**：
   - 每个逻辑流拥有唯一 `flow_id: u64` 与 `Cancellation`。
   - 上行消息 `ConeMsg`：
     - `Send { flow_id: u64, remote: SocketAddr, payload: Vec<u8>, metric: Option<Arc<ConnMetricHandle>>, flow_cancel: Arc<Cancellation> }`
     - `RemoveFlow { flow_id: u64 }`（逻辑流被 `Converge` 取消、空闲退出或 drop 时发送）
   - **发送成功后再提交放行与统计**：
     - `ConeSocketWorker` 收到 `Send` 后，先校验 `!flow_cancel.is_cancelled()`；
     - 在带超时的 `tokio::time::timeout(CONE_SEND_TIMEOUT, socket.send_to(&payload, Endpoint::direct(remote))).await` **成功返回 `Ok(Ok(_))` 后**，才：
       1. 记录 `flow_remotes`（该 `flow_id` 关联的 `remote` 和 `remote.ip()`）；
       2. 刷新 `allowed_ips` 中 `(remote.ip(), flow_id) -> last_send_instant`（TTL = `120s`，超上限时按最久未活跃淘汰）；
       3. 记录 `active_flows[remote] = (flow_id, metric, flow_cancel)`；
       4. 累加 `metric.add_up(payload.len())`。
     - 若发送失败或超时，不开放下行权限、不刷 TTL、不记统计。
   - **下行 ADF 过滤与精确投递**：
     - `socket.recv_from(&mut buf)` 收到 `Endpoint::Direct { addr: source }` 且 `len <= UDP_MTU` 时：
     - 校验 `generation` 仍为当前代际；
     - 检查 `allowed_ips` 中 `source.ip()` 是否存在至少一个**未取消且未过期（120s 内）**的 `flow_id`；若无则丢弃；
     - 若 `active_flows` 精确匹配 `source`（`IP:Port`）：
       - 若该流已取消，直接丢弃（禁止兜底投递给已取消流）；
       - 否则累加 `metric.add_down(len)` 并刷新物理空闲计时器；
     - 若 `source.ip()` 已放行但 `source` 端口是新端口（P2P 对端换端口回包）：
       - 允许写回 `replies`（实现 ADF），不强行归账到不确定的统计流（或仅在 `source.ip()` 唯一对应一个活跃流时记入统计），同时刷新物理 socket 空闲计时器。
     - 调用 `build_udp(source, client, &buf[..len])` 写回 `replies`。
   - **回收策略**：
     - 逻辑流空闲超时：`ROUTED_UDP_IDLE = 60s`（释放 `ConnectionRegistry` 登记并发送 `RemoveFlow(flow_id)`）；
     - 物理 Cone socket 空闲超时：`CONE_SOCKET_IDLE = 120s`（对齐 RFC 4787 UDP 映射 2 分钟建议，避免短暂停顿导致端口重建）；
     - 若物理 worker 因空闲或错误退出，逻辑流下次 `try_send` 遇到 `Closed` 时可透明向 `DirectConePool` 重新获取/重建新的 `ConeSocketHandle`。

### 3.3 `RoutedUdpTable` 集成逻辑
1. 在 `RoutedUdpTable` 中持有 `cone_pool: DirectConePool`。
2. `RoutedUdpTable::forward` 命中已有逻辑流且未取消时，照常 `try_send(packet.payload)`；
3. 新建逻辑流进入 `RoutedUdpWorker::run`（仍受 `setup_slots` 64 并发许可与 `UDP_SETUP_TIMEOUT` 10s 约束）：
   - `decide_without_process` / `decide_async` 决议路由；
   - 若 `!is_fake_ip(key.remote.ip())` 且 `key.client.is_ipv4() == key.remote.is_ipv4()`，调用 `router.plan_udp_dial(outbound)`：
     - 若为 `UdpDialPlan::Direct { requested_name, transport }`：
       1. 检查 `registration.finish_routing(scene, requested_name)`；
       2. 在 `UDP_SETUP_TIMEOUT` 内调用 `cone_pool.get_or_bind(ConeKey, transport, replies, setup_cancel)` 获取共享句柄（若 `generation` 已变或 bind 失败则直接结束）；
       3. 注册 `flow_id` 并进入轻量转发循环：监听 `uplink.recv()` -> `cone_handle.send(ConeMsg::Send { ... })`（遇 `Closed` 且未取消时重新 `get_or_bind`）、`cancellation.cancelled()`、以及 60s 空闲超时；退出时发送 `ConeMsg::RemoveFlow { flow_id }`。
     - 若为 `UdpDialPlan::Routed { .. }`（或 `is_fake_ip`）：走原有 `RoutedUdpWorker` 拨号路径。
4. `RoutedUdpTable::clear()`：清空 `self.sessions` 并调用 `self.cone_pool.clear()`。
5. `RoutedUdpTable::purge_finished()`：清理已结束的逻辑会话，并调用 `self.cone_pool.purge_finished()`。

---

## 4. 任务拆解（供 Codex 分步实施）

### Task 1：`LineRouter` 原子选线接口（`crates/znet-daemon/src/forward.rs`）
- 新增 `UdpDialPlan` 与 `LineRouter::plan_udp_dial(&self, name: Option<&str>) -> NetResult<UdpDialPlan>`。
- 保留 `dial_udp_target` 兼容现有代理/fake-IP 路径。
- 补充单测：验证 `Direct`、`Socks5`、`URLTest`（指向 `Direct` 或代理节点）及未知出站的 `plan_udp_dial` 行为。

### Task 2：`DirectConePool` 与 `ConeSocketWorker` 实现（`crates/znet-daemon/src/tun_common.rs`）
- 实现 `ConeKey`、`DirectConePool`（含 `generation`、容量上限、singleflight bind、`clear()`、`purge_finished()`）。
- 实现 `ConeSocketWorker`（无锁持有 `BoxDatagram`、发送成功后提交 ADF 放行与上行统计、下行 ADF 过滤 + `RemoveFlow` 隔离 + 代际校验、120s 空闲回收）。

### Task 3：`RoutedUdpTable` 接入与生命周期联动（`crates/znet-daemon/src/tun_common.rs`、`tun_runner.rs`）
- 在 `RoutedUdpTable` 中集成 `DirectConePool`，真实 IP 的 `UdpDialPlan::Direct` 走共享池，`fake-ip` / 代理 / `OverlayDirect` 保持原路径。
- 确认 `RoutedUdpTable::clear()` 和 `purge_finished()` 联动 `cone_pool`；检查 `tun_runner.rs` 切网/唤醒恢复时的清理路径。

### Task 4：完整单元测试与编译验收（`crates/znet-daemon/src/tun_common.rs`）
- 补充单测覆盖：
  1. EIM 端口复用（同 `client` 访问多个真实 IP 只调用 1 次 `bind_udp`）+ ADF 换端口回包放行；
  2. 未联系过的陌生 IP 回包被拦截，发送失败不开放权限；
  3. 两条流共享 socket 时取消其中一条（`Converge`），已取消流的迟到包不回写 TUN，另一条继续正常；
  4. 并发首包 singleflight bind（仅 bind 一次）、bind 失败恢复重建、以及 `clear()` 代际竞态隔离；
  5. `fake-ip` 直连与代理线路隔离（不进 `DirectConePool`）；
  6. 物理 worker 空闲退出后下一包自动重建、池满上限保护、IPv4/IPv6 同族校验。
