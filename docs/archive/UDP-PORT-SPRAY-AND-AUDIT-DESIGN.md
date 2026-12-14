# z-net EasyTier 防扫端口、UDP 扇出护栏与操作审计设计方案

> 状态：评审定稿（已与 Codex 联合源码评审）
> 适用仓库：`z-net`（`znet-overlay`、`znet-daemon`、`znet-cli`、`apps/flutter`）
> 相关文档：[CONE-UDP-NAT-DESIGN.md](./CONE-UDP-NAT-DESIGN.md) · [HEALTH-WARNINGS-DESIGN.md](./HEALTH-WARNINGS-DESIGN.md)

---

## 1. 背景与根因摘要

1. `v0.0.12` 引入 `DirectConePool`（Direct UDP Cone NAT）后，同一本地端口复用单个物理 UDP socket，不再受旧版逐流建 socket 的并发/建连开销限制。
2. 开启 EasyTier 后，其内置的对称 NAT 生日攻击打洞（`disable_sym_hole_punching = false`）默认使用不绑物理设备的控制 socket，流量落入 `utun7` 经 `DirectConePool` 发出，在 2~3 分钟内向同一公网对端 IP（如 `119.39.115.70`）随机扫出 2,000~3,000 个不同目的端口，触发企业出口防火墙/IPS 的 60 秒公网出站封禁，反复引发 `DirectOutage`。
3. 排查过程中发现：
   - `znetd.log` 缺少始终落盘的控制面操作审计日志（`[audit]`）与告警生命周期日志（`[diag]`）；
   - 「组网与设备」页缺少本机/对端 NAT 类型、打洞结果原因说明及对称 NAT 穿透开关。

---

## 2. 模块设计

### 模块一：EasyTier 源头止血（`znet-overlay` + `znet-daemon`）

1. **新增配置字段**：
   - `NetworkConfig`（`crates/znet-daemon/src/config.rs`）：新增 `#[serde(default = "default_true")] pub disable_sym_hole_punching: bool`（兼容旧配置文件缺字段时自动迁移为 `true`，保留用户显式设为 `false` 的能力）。
   - `EasyTierConfig`（`crates/znet-overlay/src/config.rs`）：新增 `pub disable_sym_hole_punching: bool`（构造器默认 `true`）。
   - `NetworkConfig::to_easytier_config` 与 `to_easytier_no_tun_config` 两个转换路径均透传该字段。
2. **覆盖全部 3 条 EasyTier 启动路径**：
   - 原生 TUN 子进程：`EasyTierConfig::to_toml()` 在 `[flags]` 中显式输出 `disable_sym_hole_punching = true/false`；
   - `no_tun` 子进程：`crates/znet-overlay/src/subprocess.rs` 的 `core_args()` 透传 `--disable-sym-hole-punching`；
   - 进程内原生 provider：`crates/znet-overlay/src/native.rs` 生成内嵌 TOML 时同步输出 `disable_sym_hole_punching`。
3. **控制面可切换**：
   - 支持通过配置/API 更新 `disable_sym_hole_punching`（例如在 `NetJoin` 或独立配置更新入口透传并在 `StatusReport` 暴露当前值），变更后触发 overlay reconcile 生效。

---

### 模块二：轻量级操作审计日志 `[audit]` 与告警生命周期日志 `[diag]`（`znet-daemon`）

1. **始终落盘且不阻塞业务的日志通道（`crates/znet-daemon/src/logging.rs`）**：
   - 新增 `logging::audit(tag: &str, message: impl AsRef<str>)`：即使 `debug_logging = false`，也写入内存环形缓冲并异步落盘到 `znetd.log`。
   - 审计与生命周期落盘走有界队列 + 单写线程（统一处理追加、清空、5MB 轮转与优雅退出时限时排空），不持有业务锁执行文件 I/O，维护丢弃/写入失败原子计数。
   - 严格字段白名单 + 控制字符转义：仅记录固定命令名、布尔开关、有界标识、稳定错误码、单调时钟耗时，**绝不记录原始请求/响应、密码、network_secret、订阅 URL 或凭据**。
2. **控制面操作审计（`crates/znet-daemon/src/api.rs` + `main.rs`）**：
   - 在 `handle_async_shared()` 外层统一分类与计时（覆盖异步 `ResetNetwork`、订阅刷新及 `spawn_blocking` 分支），使用穷举 `match` 明确区分「变更类」与「只读轮询类」：
     - **记录 `[audit]`**：`SetTakeover`、`SetOverlay`、`ExitSet`、`SceneToggle`、`SceneGroupToggle`、`SceneGroupSubToggle`、`SceneGroupSubUpdate`、`UpsertSceneGroup`、`DeleteSceneGroup`、`UpsertScene`、`DeleteScene`、`AddFakeIpFilter`、`UpsertOutbound`、`DeleteOutbound`、`SharingAclSet`、`SharedExitUpsert`、`SharedExitDelete`、`NetJoin`、`Reload`、`ImportSnapshot`、`ResetNetwork`、`SetLogging`、`Logs { clear: true }`、`Shutdown`、`MetricsReset`、`MetricsConfigSet`、`SubscriptionUpsert`、`SubscriptionDelete`、`SubscriptionRefresh`、`SubscriptionSelect`、`SubscriptionSetImportRules`、`SubscriptionImportText`。
     - **跳过高频只读**：`Status`、`Diagnostics`、`NetRoutes`、`SceneList`、`SceneGroupList`、`OutboundList`、`Conns`、`ClosedConns`、`PeerExitsDiscover`、`Bench`、`UrlTest`、`ExportSnapshot`、`Ping`、`Logs { clear: false }`、`MetricsOverview`、`MetricsBreakdown`、`MetricsHistory`、`DiscoverActive`、`SubscriptionList`。
   - `SetOverlay` 审计记录配置提交结果，实际启停结果在 `main.rs` 的 overlay reconcile 完成后追加一条 `[audit]` 事件。
   - `SetLogging` 持久化失败时在日志中明确标出运行时开关已切换但落盘失败。
3. **告警生命周期日志 `[diag]`（`crates/znet-daemon/src/diagnostics.rs`）**：
   - 在告警进入 `Active`、严重度升级、健康恢复（`transition_reason = "healthy"`）以及代际/切网导致结束（`transition_reason = "generation_changed"`）时，在 `relate()` 完成后生成轻量快照，释放 `Store` 锁后通过 `logging::audit("diag", ...)` 输出一行结构化日志（含 `alert_id`、`code`、`scope`、`severity`、`state`、`occurrences`、`generation`、`transition_reason`、`related_alert_id`）。

---

### 模块三：物理 Direct 公网 UDP 端口扇出观测与护栏（`tun_common.rs` + `diagnostics.rs`）

1. **准入位置**：
   - 保留 `RoutedUdpTable::forward` 的已有会话快路径（已有 `(client, remote)` 正常收发包零影响）。
   - 在新建 UDP 流的 worker 得到 `UdpDialPlan::Direct` 之后、`finish_routing` / 绑定 cone socket / 实际物理发送之前执行检查，避免误伤 `Routed` 代理出口。
2. **去重与地址边界**：
   - 仅对**公网单播 IP** 生效（集中实现 `is_public_udp_guard_ip`，跳过 IPv4/IPv6 回环、RFC1918 私网、CGNAT `100.64.0.0/10`、链路本地、ULA `fc00::/7`、组播、文档/保留网段，规范化 IPv4-mapped IPv6）。
   - 按物理出口上规范化的 `dst_ip` 为主键，在 **30 秒滑动窗口**内对 `dst_port` 去重（更换源端口或会话过期重建共享同一目的端口去重集合；外层目标表与每目标端口集合均有上限并定期清理）。
   - 阈值：单公网 `dst_ip` 30 秒内最多允许 **48** 个不同目的端口；超出后静默丢弃该新端口探测包（不发往物理网卡、不完成 `finish_routing` 登记，避免刷爆 `ConnectionRegistry` 和 `traffic.db`）。
3. **诊断统计与关联**：
   - 原子计数 `udp_port_spray_throttled`（拒绝的数据报数）+ 按窗聚合上报给 `DiagnosticsAggregator`（避免高频拒绝打爆 `try_send` 有界队列）。
   - 新增诊断告警/观测项 `UdpPortSpray`（在达到窗口阈值时提示目标 IP/进程与被拦截端口数），并在 `relate()` 中与同物理出口、同网络代际、同时间窗的 `DirectOutage` 关联（说明“同期命中 UDP 端口护栏”）。

---

### 模块四：EasyTier NAT 类型、打洞结果展示与开关（`znet-daemon` + `apps/flutter`）

1. **后端状态透出**：
   - `StatusReport` 透出 `disable_sym_hole_punching: bool`（与现有 `nat_type`、各 peer 的 `cost`/`nat_type`/`tunnel_proto`/`lat_ms` 一起供 UI 消费）。
   - 新增或复用配置变更 API 支持在 UI 一键切换 `disable_sym_hole_punching`。
2. **Flutter「组网与设备」页（`apps/flutter/lib/pages/network_page.dart`）**：
   - 顶部/组网设置区展示：**本机 NAT 类型** + **防扫端口保护（禁用对称 NAT 暴力打洞）开关**（带简明说明：公司/企业网建议开启，家里或宽松网络如需强行对称 NAT 穿透可关闭）。
   - 对端设备卡片展示：**对端 NAT 类型**、**连接方式（P2P 直连 / 中继转发 + 协议/延迟）**，以及**通俗的打洞结果提示**：
     - P2P 直连时显示「P2P 直连成功」；
     - 走中继时结合本机/对端 `nat_type` 与 `disable_sym_hole_punching` 给出原因与建议（例如「已启用防扫描保护，对称 NAT 自动走中继；如需直连可在对端路由器开启 UPnP/端口映射，或关闭防扫描保护」）。

---

## 3. 验证与验收标准

1. **Rust 单元测试（`cargo test`）**：
   - `znet-overlay`：覆盖 `disable_sym_hole_punching` 默认 `true`、显式 `false` 在 `to_toml()` / `core_args()` / `native.rs` 三条路径的输出；
   - `znet-daemon`：
     - `NetworkConfig` 旧配置缺字段反序列化默认为 `true`、显式 `false` 保留与往返序列化；
     - UDP 端口扇出护栏：可控时钟测试 30s 窗口边界、同 IP 同端口去重、源端口变化共享预算、公网/私网地址分类、超限拒绝不发物理包、已有会话不受影响、切网清理；
     - `[audit]` 日志：穷举分类覆盖、变更成功/失败/异步分支恰好一条、脱敏不泄露 secret/URL、debug 关闭时仍落盘；
     - `[diag]` 日志：激活、升级、`healthy` 恢复与 `generation_changed` 结束区分。
2. **Flutter 测试（`flutter test`）**：
   - 覆盖 `network_page.dart` 的 NAT 类型、打洞状态提示及 `disable_sym_hole_punching` 开关交互。
3. **实机验收（本机 Mac）**：
   - 编译更新后验证开启 z-net 接管 + EasyTier，持续观察 3 分钟以上不触发 `direct_outage`、`traffic.db` 中 `119.39.115.70` 端口数回落正常、`znetd.log` 清晰记录 `[audit]` 与 `[diag]`。
