# UDP 代理数据面打通与休眠唤醒恢复开发设计

> 状态：设计定稿（待 Codex 实施与验收）
> 适用仓库：`z-net`（`znet-proxy` / `znet-platform` / `znet-daemon`）
> 配套文档：[ARCHITECTURE.md](./ARCHITECTURE.md) · [PLAN.md](./PLAN.md)

---

## 1. 背景与目标

对照 [ARCHITECTURE.md](./ARCHITECTURE.md) 最初设计，桌面端（macOS / Windows）在数据面与稳定性上仍有两项关键未闭环能力：

1. **任务 A：被分流应用的 UDP 代理（`fake-ip` UDP + 代理线路 QUIC）打通**
   - **现状**：[tun_runner.rs](./crates/znet-daemon/src/tun_runner.rs) 中，凡目标为 `fake-ip`（`198.18.0.0/15`）的 UDP 包以及命中代理线路的 `UDP:443`（QUIC），目前统一直接返回 `ICMP Port Unreachable` 逼迫应用回落 TCP；其余 UDP 全部走 `stack_udp` 直连物理网卡，**完全绕过了 `SceneRouter` 与 `LineRouter`**。同时 `Line::connect_udp` 仅接受 `SocketAddr`，无法对 `fake-ip` 反查出的 `Target::Domain` 进行 `ATYP=3` / UoT 域名透传或直连物理 DNS 解析。
   - **目标**：让进入 `z-net` 代理 TUN 的非 DNS UDP 流量完整接入 `FakeIpDns` 反查 + `SceneRouter`（含异步进程归属）+ `LineRouter`（`Direct` / `SOCKS5 UDP ASSOCIATE` / `AnyTLS UoT v2`）+ `ConnectionRegistry`（可观测、可收敛）；仅当所选线路不支持 UDP（如 `HTTP CONNECT`、`AnyTLS udp=false`、尚未接 UDP 的协议）或 `fake-ip` 反查未命中时，才对 `UDP:443` / `fake-ip` 优雅回退返回 `ICMP Port Unreachable`。

2. **任务 B：休眠唤醒与切网自动恢复闭环**
   - **现状**：
     - macOS [netmon.rs](./crates/znet-platform/src/netmon.rs) 目前仅通过 2 秒轮询 `route`/`ifconfig`/`networksetup` 检测默认物理接口变更，虽然定义了 `NetworkEvent::Wake`，但**没有任何系统事件源触发 `Wake`**；合盖唤醒后若接口名和 IP 未变，不会主动触发恢复。
     - Windows [windows/network.rs](./crates/znet-platform/src/windows/network.rs) 已接入 `NotifyIpInterfaceChange`，但同样缺少系统休眠唤醒通知。
     - [tun_runner.rs](./crates/znet-daemon/src/tun_runner.rs) 中的 `NotifyRecovery` 未区分 `Wake` 与 `InterfaceChanged`，唤醒后不会清理陈旧 UDP 会话、收敛失效长连接、刷新系统 DNS 缓存或主动触发 EasyTier 覆盖网重探与 `OverlayOsTransport` 网卡索引重绑。
   - **目标**：在 macOS 与 Windows 上补齐真实系统休眠唤醒（`Wake`）监听，并在 daemon 数据面与覆盖网 supervisor 之间打通完整的唤醒恢复闭环。

---

## 2. 任务 A 详细设计：被分流应用的 UDP 代理（`fake-ip` UDP / QUIC）

### 2.1 数据流架构

```text
TUN 入站非 53 端口 UDP 报文 (src, dst, payload)
  │
  ├─ 1. 目标还原：
  │     ├─ is_fake_ip(dst.ip()) → SharedDns::lookup_domain(dst.ip())
  │     │     ├─ 命中 → Target::Domain { host, port: dst.port() }
  │     │     └─ 未命中 → 回复 ICMP Port Unreachable，丢弃
  │     └─ 真实 IP → Target::Ip(dst)
  │
  ├─ 2. 复用已有四元组会话 (src, dst)：
  │     └─ 已存在且活跃 → 直接经 uplink channel 转发 payload（零重复规则/进程查询）
  │
  ├─ 3. 新建会话路由决议（SceneRouter）：
  │     ├─ 快路径：scene_router.decide_without_process(&target, dst)
  │     └─ 慢路径（含进程规则）：异步 scene_router.decide_async(&target, src, dst, SocketProto::Udp)
  │        （并发期间按四元组缓存首包队列，上限 16 包 / 64 流，防洪泛）
  │
  ├─ 4. 线路出站拨号（LineRouter::dial_udp_target）：
  │     ├─ Line::Direct:
  │     │     Target::Domain → DirectDnsResolver 解析真实 IPv4/IPv6 → OsTransport::bind_udp
  │     │     Target::Ip     → OsTransport::bind_udp
  │     ├─ Line::Socks5:
  │     │     Socks5Client::associate_udp() → 绑定固定 Target（支持 ATYP=3 域名透传）
  │     ├─ Line::AnyTls { udp: true, .. }:
  │     │     AnyTlsClient::connect_udp_target(&target, dst) → UoT v2 Connect 模式透传 Target
  │     ├─ Line::OverlayDirect:
  │     │     OverlayTransport::bind_udp(...)
  │     └─ 不支持 UDP（Http / AnyTls udp=false / SS / Trojan / VMess / Hysteria2）:
  │           返回 NetError::Unsupported → 若 dst.port() == 443 或 is_fake_ip(dst.ip())，
  │           回写 ICMP Port Unreachable 引导浏览器平滑回落 TCP，并记录限频 debug 日志
  │
  └─ 5. 会话托管、回包改写与连接收敛：
        ├─ 登记 ConnectionRegistry（target = "udp:<host/ip>:<port>", scene, outbound）
        ├─ 监听 Cancellation：场景开关/切出口/唤醒收敛时立即中止会话并释放 socket
        ├─ 收到上游回包 → 将 IP/UDP 源地址改写回原始 TUN dst（fake-ip 或真实 IP），目的地址为 src
        └─ 空闲 60s 自动回收，会话表上限 512（满时 LRU 淘汰最久未活跃会话）
```

### 2.2 模块接口变更明细

#### A1. `znet-proxy/src/anytls/udp.rs`
- 新增 `AnyTlsClient::connect_udp_target(&self, target: &Target, logical_dest: SocketAddr) -> NetResult<AnyTlsUdpSocket>`：
  - 建立到 `UOT_MAGIC_HOST:UOT_MAGIC_PORT` 的 AnyTLS 流；
  - 调用 `encode_uot_request(true, target)`（直接支持 `Target::Domain` 与 `Target::Ip`）；
  - 返回 `AnyTlsUdpSocket::new(read, write, logical_dest)`（对外 `Datagram` 抽象仍以 `logical_dest` 对齐，方便会话层匹配）。
- 保留 `connect_udp(&self, dest: SocketAddr)` 作为对 `connect_udp_target(&Target::Ip(dest), dest)` 的薄封装，保持向后兼容。

#### A2. `znet-daemon/src/forward.rs`
- 为 `Socks5Datagram` 扩展固定目标支持：
  - 新增 `fixed_target: Option<Target>` 与 `logical_dest: Option<SocketAddr>` 字段（或独立包装 `TargetSocks5Datagram`）：
    - `send_to` 时若配置了 `fixed_target`，使用该 `Target`（从而将 `Target::Domain` 以 `ATYP=3` 发给 SOCKS5 UDP relay）；
    - `recv_from` 时无论对端回包携带 `Target::Ip` 还是 `Target::Domain`，统一返回 `logical_dest` 对应的 `Endpoint`，不因域名回包报错。
- 为 `Line::Direct` 的 `Target::Domain` 场景新增 `FixedRemoteDatagram` 包装：
  - 建连时经 `DirectDnsResolver` 解析出真实 `SocketAddr`（`resolved`），内部 `send_to` 发往 `resolved`，`recv_from` 返回 `logical_dest`，从而对 `fake-ip` 直连 UDP（如直连域名 QUIC）透明生效。
- 在 `Line` 上新增：
  - `pub fn supports_udp(&self) -> bool`（`Direct`、`OverlayDirect`、`Socks5`、`AnyTls { udp: true, .. }` 返回 `true`，其余返回 `false`）。
  - `pub async fn connect_udp_target(&self, target: &Target, logical_dest: SocketAddr) -> NetResult<BoxDatagram>`（`connect_udp(remote)` 委托调用 `connect_udp_target(&Target::Ip(remote), remote)`）。
- 在 `LineRouter` 上新增：
  - `pub fn supports_udp(&self, name: Option<&str>) -> bool`
  - `pub async fn dial_udp_target(&self, name: Option<&str>, target: &Target, logical_dest: SocketAddr) -> NetResult<(String, BoxDatagram)>`

#### A3. `znet-daemon/src/tun_common.rs` & `tun_runner.rs`
- 在 `tun_common.rs` 中新增 `RoutedUdpTable`（保留现有 `UdpSessionTable` 供纯单测或简单场景兼容，或统一替换为支持路由器的实现）：
  - 持有 `router: Arc<LineRouter>`、`scene_router: Arc<SceneRouter>`、`registry: Arc<ConnectionRegistry>`、`replies: mpsc::Sender<Vec<u8>>`、`capacity: 512`、`idle: 60s`。
  - `forward(&mut self, datagram: UdpDatagram, raw_packet: Vec<u8>)`：
    1. 校验 MTU（`datagram.check_mtu()`）；
    2. 查已有会话 `(src, dst)` → 存在且未关闭则 `try_send(payload)` 直接返回；
    3. 还原 `Target`（`is_fake_ip` 反查 `SharedDns`，未命中直接写回 `ICMP Port Unreachable`）；
    4. 启动/复用单流 worker：异步执行 `scene_router.decide_async`（若快路径已命中则零异步开销）→ `router.dial_udp_target`：
       - 若返回 `NetError::Unsupported`：对 `dst.port() == 443` 或 `is_fake_ip(dst.ip())`，将首包生成 `ICMP Port Unreachable` 经 `replies` 写回 TUN；
       - 若拨号成功：登记 `ConnectionRegistry`（带 `scene`、`outbound`、`Cancellation`），进入双向 `tokio::select!`（上行 `rx.recv` / 下行 `socket.recv_from` / `cancellation.cancelled()` / 空闲超时 60s），退出时从 `ConnectionRegistry` 移除。
    5. `update_routing(router, scene_router)`：热重载时更新新会话使用的路由表（旧会话由 `ConnectionRegistry::converge_*` 精准取消，无需暴力清空未受影响的会话）。
- 精简 `tun_runner.rs`：
  - 移除 `quic_routes` / `pending_quic` 的特判硬编码回退逻辑，所有非 53 端口 UDP 统一交由 `RoutedUdpTable::forward(datagram, packet)` 处理；
  - `epoch` 变化时调用 `routed_udp.update_routing(...)` 并在 `shutdown`/退出接管时调用 `routed_udp.clear()`。

### 2.3 任务 A 验收标准
1. `AnyTlsClient::connect_udp_target` 单测：验证 `Target::Domain` 经 UoT v2 Connect 模式编码为 `ATYP=3` 并完成双向收发。
2. `LineRouter::dial_udp_target` 单测：
   - `Direct` + `Target::Domain` 经 `DirectDnsResolver` 解析并双向回传；
   - `Socks5` + `Target::Domain` 经 `MockTransport` 跑通 `ATYP=3` UDP 收发；
   - `Http` / `AnyTls(udp=false)` 返回 `NetError::Unsupported`。
3. `RoutedUdpTable` 端到端单测：
   - `fake-ip` UDP 命中 `Socks5` 场景 → 反查域名 → `ATYP=3` 转发 → 回包源 IP 改写回 `198.18.x.y`；
   - `fake-ip` UDP 命中 `Direct` 场景 → 物理 DNS 解析直连 → 回包源 IP 改写回 `198.18.x.y`；
   - `UDP:443` 命中 `Http`（不支持 UDP）→ 收到 `ICMP Port Unreachable`；
   - 活跃 UDP 会话出现在 `ConnectionRegistry::snapshot()`，调用 `converge_scene` 后会话被立即取消并清理。

---

## 3. 任务 B 详细设计：休眠唤醒与切网自动恢复闭环

### 3.1 平台唤醒监听设计

#### B1. `znet-platform/src/netmon.rs`（通用时钟跳变检测 + macOS 原生电源唤醒）
1. **纯 Rust 可测组件：`ClockJumpWakeDetector`**
   - 维护上一次采样的 `(wall: SystemTime, mono: Instant)` 与阈值 `threshold`（默认 `Duration::from_secs(5)`）。
   - `check(wall_now, mono_now) -> bool`：
     - 计算 `wall_delta` 与 `mono_delta`；
     - 在 macOS 上 `Instant`（`mach_absolute_time`）休眠期暂停而 `SystemTime` 继续前进，若 `wall_delta > mono_delta + threshold` 则判定发生系统休眠唤醒；
     - 同样作为轮询线程的通用兜底（防止偶发原生回调丢失）。
2. **macOS 原生休眠唤醒监听（`#[cfg(target_os = "macos")]`）**
   - 使用 macOS 系统 C 框架 `IOKit`（`IORegisterForSystemPower`、`IOAllowPowerChange`、`IODeregisterForSystemPower`）+ `CoreFoundation`（`CFRunLoopGetCurrent`、`CFRunLoopAddSource`、`CFRunLoopRun`、`CFRunLoopStop`），零外部 crate、零 Objective-C 依赖：
     - 收到 `kIOMessageCanSystemSleep` / `kIOMessageSystemWillSleep`：必须立即调用 `IOAllowPowerChange`，避免阻塞系统休眠；
     - 收到 `kIOMessageSystemHasPoweredOn`：立即向 `NetworkEventSink` 发送 `NetworkEvent::Wake`；
     - `MonitorHandle::drop` 时调用 `CFRunLoopStop` + `IODeregisterForSystemPower` 干净退出线程，无泄漏、不阻塞退出。
   - 在 `MacNetworkMonitor::watch` 中同时运行：
     - 现有轮询线程（接口变更探测 + `ClockJumpWakeDetector` 兜底）；
     - macOS IOKit 电源唤醒监听线程（秒级响应合盖唤醒）。
   - 两者共享一个 `MonitorHandle`（扩展支持管理多个后台线程或统一关闭回调，确保 `drop` 时全部干净 join）。

#### B2. `znet-platform/src/windows/network.rs`（Windows 电源唤醒监听）
- 在 `#[cfg(target_os = "windows")] mod system` 中通过 `#[link(name = "powrprof")]` 引入：
  - `PowerRegisterSuspendResumeNotification(flags: u32, recipient: *const c_void, registration_handle: *mut *mut c_void) -> u32`
  - `PowerUnregisterSuspendResumeNotification(registration_handle: *mut c_void) -> u32`
  - 使用 `DEVICE_NOTIFY_CALLBACK`（`2`）注册无窗口回调，兼容 `ZNetDaemon` SYSTEM 后台服务模式；
  - 回调收到 `PBT_APMRESUMEAUTOMATIC`（`0x12`）或 `PBT_APMRESUMESUSPEND`（`0x07`）时，发送 `NetworkEvent::Wake`（注意做短暂去抖，因为 Windows 唤醒时可能连续触发 `0x12` 与 `0x07`）；
  - `MonitorHandle::drop` 时调用 `PowerUnregisterSuspendResumeNotification` 释放注册。
- 提取纯函数 `is_windows_resume_event(event_type: u32) -> bool` 与去抖逻辑，确保在 macOS 宿主机上也能单测覆盖 Windows 唤醒事件判定。

### 3.2 Daemon 唤醒恢复闭环（`znet-daemon`）

#### B3. `tun_runner.rs` 与 `main.rs`
1. **区分 `Wake` 与 `InterfaceChanged`**：
   - 在 `tun_runner.rs` 中将 `NotifyRecovery` 升级为携带 `wake_pending: Arc<AtomicBool>` 与 `recovery_notify: Arc<Notify>`：
     - `on_interface_refresh`：通知 `recovery_notify`；
     - `on_reprobe(reason)`：若 `reason == "wake"`，置 `wake_pending.store(true, Ordering::Release)` 并通知 `recovery_notify`。
2. **`Wake` 恢复执行清单**（在 `data_loop` 响应 `recovery_notify` 时）：
   - 读取 `let is_wake = wake_pending.swap(false, Ordering::AcqRel);`
   - 若 `is_wake == true`：
     1. 记录日志 `logging::info("network-recovery", "system wake detected; refreshing physical interface, sessions, DNS and overlay")`;
     2. **强制重探物理接口**：即便接口名/索引未变，也强制调用 `apply_physical_endpoint` 刷新 `OsTransport`、`direct_dns`、`runtime`；
     3. **清理失效会话与 DNS 缓存**：调用 `routed_udp.clear()`、`state.registry().converge_all()`，并确保刷新一次系统 DNS 缓存（`flush_dns("wake")`）；
     4. **唤醒 EasyTier 覆盖网重探**：触发 `overlay_reprobe_notify.notify_one()`。
3. **Overlay Supervisor 响应唤醒重探（`main.rs`）**：
   - 将 `overlay_reprobe_notify: Arc<Notify>` 传入 `overlay_supervisor` 与 `tun_runner`；
   - `overlay_supervisor` 的 `tokio::select!` 监听 `overlay_reprobe_notify.notified()`：
     - 立即拉取最新对端/VIP 状态（不等 3 秒轮询周期）；
     - 重新探测 EasyTier 原生 TUN 网卡索引并刷新 `OverlayOsTransport` 绑定；
     - 若子进程在休眠期间异常退出，立即走已有的自愈拉起流程。

### 3.3 任务 B 验收标准
1. `znet-platform` 单测：
   - `ClockJumpWakeDetector`：正常时间推进不误报；wall 跳变 > threshold 且 mono 未推进时准确触发 `Wake`；时间回拨（NTP 校时）不 panic、不误报；
   - Windows `is_windows_resume_event` 识别 `PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`，忽略无关电源事件；
   - macOS `MacNetworkMonitor::watch` 构造与 `MonitorHandle::drop` 干净启动和退出（不卡死、不泄漏）。
2. `znet-daemon` 单测：
   - 模拟向 `RecoveryBridge` 注入 `NetworkEvent::Wake`：验证 `wake_pending` 置位、通知触发、`ConnectionRegistry` 存量连接被收敛、DNS 刷新钩子被调用、`overlay_reprobe_notify` 被唤醒。

---

## 4. 任务拆解与 Codex 执行排期

由于任务 A 与任务 B 均需修改 `crates/znet-daemon/src/tun_runner.rs`，采用**串行两阶段派发给 Codex**，确保零文件冲突、每阶段独立编译测试通过：

| 阶段 | 执行方 | 涉及文件 | 验收命令 |
| --- | --- | --- | --- |
| **Phase 1（任务 A：UDP 代理）** | Codex | `znet-proxy/src/anytls/udp.rs`、`znet-daemon/src/forward.rs`、`znet-daemon/src/tun_common.rs`、`znet-daemon/src/tun_runner.rs` | `cargo test -p znet-proxy -p znet-daemon` 零警告全绿 |
| **Phase 2（任务 B：唤醒恢复）** | Codex | `znet-platform/src/netmon.rs`、`znet-platform/src/windows/network.rs`、`znet-daemon/src/tun_runner.rs`、`znet-daemon/src/main.rs` | `cargo test -p znet-platform -p znet-daemon` 零警告全绿 |
| **Phase 3（总验收）** | 主控 Agent | 全量 diff 审查 + 边界条件核对 + 全仓测试 | `cargo test --workspace` 全绿零警告 |
