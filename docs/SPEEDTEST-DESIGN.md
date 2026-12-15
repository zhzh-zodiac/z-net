# z-net 虚拟内网节点间测速设计方案（v3 · 定稿）

> 状态：已完成两轮 Codex 源码级联合评审并闭环全部阻塞项，可进入拆解开发
> 目标范围：`znet-core` + `znet-daemon` + `znet-cli` + `apps/flutter`（全平台含 Linux Headless）

---

## 1. 背景与目标

当前 z-net 已在组网页面与 CLI 展示对端节点的连通方式（`p2p` / `relay`）与基础延迟（来自 `easytier-cli`），但无法直接测量**虚拟内网节点之间的真实上下行带宽与抖动**。

本方案在 `znetd` 内置零外部依赖的轻量测速能力：
1. **默认开启、三端覆盖**：macOS / Windows / Linux Headless 只要 EasyTier 组网运行并获得有效 VIP，自动在 VIP 固定端口启动内置测速服务端，无需安装 `iperf3` 或手动配置。
2. **直测虚拟内网真实速度**：测速客户端强制经 `state.overlay_transport()`（`OverlayOsTransport`）拨号对端 VIP，走 EasyTier 原生 TUN，不经过 `z-net` 代理栈，不受系统接管影响。
3. **指标清晰、口径明确**：一次测速返回 **测速开始时的拓扑快照（`p2p`/`relay`、下一跳、隧道协议）**、**TCP RTT 与抖动（`min / avg / max / jitter`）**、**上行速率（Mbps）**、**下行速率（Mbps）**，并明确区分旧版 daemon、对端未升级/端口拒绝、对端繁忙、本机繁忙、来源未授权等错误。
4. **安全与资源护栏**：仅监听 EasyTier VIP、严格校验已知 peer VIP 来源、并发会话（带实例 ID 与取消信号）与待握手连接双限流、控制面绕过通用槽位 + 断连自动取消，严格遵守 workspace `unsafe_code = "forbid"`。

---

## 2. 端口常量与保留策略

### 2.1 固定端口：`DEFAULT_SPEEDTEST_PORT = 10799`

- 现状核查：`DEFAULT_EXIT_DISCOVERY_PORT = 10800`，`DEFAULT_PEER_EXIT_PORT = 10801`，`10802` 已被 `examples/znet.example.toml` 及 Flutter 新建共享出口默认起始端口使用。
- 选用 **`DEFAULT_SPEEDTEST_PORT: u16 = 10799`**，在 `crates/znet-core/src/outbound.rs` 定义并经 `znet-core/src/lib.rs` 导出。

### 2.2 保留端口校验与旧配置升级兼容

- **启动加载不破坏历史配置**：`config.rs::validate()` **不拒绝** 历史配置文件中已存在的 `10799` 共享出口，确保旧配置平滑升级。
- **新增/修改端口校验**：仅在新增或将共享出口端口修改为 `10799` 时拦截：
  - `crates/znet-daemon/src/api.rs`（`Request::SharedExitUpsert`：仅当新增条目或修改后的端口为 `10799` 且与原条目端口不同时拒绝，允许对历史 `10799` 条目做开关/改名等不改端口的操作）
  - `crates/znet-cli/src/args.rs`（CLI 新增共享出口参数校验禁止 `10799`）
  - `apps/flutter/lib/pages/network_page.dart` 与 `apps/flutter/lib/mock_daemon_client.dart`（表单校验禁止 `10799`，自动选号避开 `10799`）
- **运行时共享出口优先**：`SpeedtestServerManager::reconcile` 每次同步都检查当前启用中的 `shared_exits` 端口集合；若 `10799` 被任一启用的共享出口占用，则立即停止/跳过测速监听并记录 warn 日志，确保不与共享出口争抢端口。

---

## 3. 测速线上协议与统计口径

### 3.1 帧格式（16 字节固定握手头 + 2 字节响应）

客户端连接 `VIP:10799` 后发送 16 字节大端固定头：
- `magic: [u8; 8]` = `b"ZNETSPD1"`
- `op: u8`：`1 = PING`、`2 = UPLOAD`、`3 = DOWNLOAD`
- `reserved: u8` = `0`
- `duration_ms: u16`（BE，服务端强制 clamp 至 `[1000, 15000]`；`PING` 模式忽略）
- `session_id: u32`（BE，客户端单次测速生成随机非零 `session_id`，三阶段复用同一 `session_id`）

服务端在 3s 读超时内校验 `magic`、`op`、来源 VIP 与会话并发锁后，回复 2 字节响应：
- `status: u8`：`0 = OK`、`1 = BUSY`、`2 = BAD_REQUEST`、`3 = FORBIDDEN`
- `reserved: u8` = `0`

### 3.2 三阶段执行与精确同步计时

> 注：`OsTransport` 在拨号和 accept TCP 时已默认设置 `TCP_NODELAY`；吞吐使用 64 KiB 预分配读写块。

1. **`PING (op=1)`**（1 条流，默认 10 轮）：
   - 每轮客户端发送 8 字节大端序号 `u64`，服务端 `read_exact(8)` 原样回写 8 字节，客户端 `read_exact(8)` 计时。
   - 总超时 5s，服务端最多允许 20 轮。
   - 统计指标（单位 ms）：`min_ms` / `avg_ms` / `max_ms` / `jitter_ms`（相邻 RTT 差的均值 `mean(|rtt[i] - rtt[i-1]|)`，样本 < 2 时为 `0.0`）。

2. **`UPLOAD (op=2)`**（`streams` 条并发流，默认 4，范围 `1..=8`）：
   - **同步起跑**：先并发完成全部 `streams` 条流拨号与握手（均收到 `status == OK`）；任一流失败则取消全部流并返回错误。
   - 全部握手成功后，经 `tokio::sync::Barrier` 同步放行并记录客户端单调时钟 `t0 = Instant::now()`。
   - 每条流在 `duration_ms` 内写入 64 KiB 块，到期后调用 `shutdown()` 半关闭写端；服务端持续读取至 EOF（硬超时 `duration_ms + 4s`），回写 16 字节大端结果帧 `bytes_received: u64` + `elapsed_ms: u64` 并关闭连接。
   - 客户端在 5s 独立排空+结果读超时内收齐每条流的 16 字节结果帧。
   - **吞吐口径**：`total_bytes = sum(server_bytes_received)`，`elapsed = t0.elapsed()`（包含排空与确认时间），`mbps = (total_bytes as f64 * 8.0) / (elapsed.as_secs_f64() * 1_000_000.0)`。任一流超时/RST/短帧即判定失败。

3. **`DOWNLOAD (op=3)`**（`streams` 条并发流，默认 4，范围 `1..=8`）：
   - **显式 `GO` 起跑信号（消除先握手流提前发包误差）**：
     - 服务端回复 `OK (0)` 后，**等待客户端发 1 字节 `GO (0x01)`**（读超时 5s）才开始在 `duration_ms` 内写入 64 KiB 块，到期后 `shutdown()` 关闭写端。
     - 客户端先完成全部 `streams` 条流握手，经 `Barrier` 同步记录 `t0 = Instant::now()`，每条流发送 `0x01` 后立即持续读取至 EOF（单流硬超时 `duration_ms + 5s`）。
   - **吞吐口径**：`total_bytes = sum(client_bytes_received)`，`elapsed = t0.elapsed()`，同上换算 `mbps`。任一流异常中断或超时判定失败。

### 3.3 服务端并发锁、会话实例回收与入站校验

- **待握手连接限流**：`pre_handshake_sem = Semaphore::new(16)`，防止半开/畸形连接泛洪；握手完成释放。
- **会话实例锁（`instance_id` + `watch::Sender<bool>` 取消信号）**：
  - `ActiveSession { instance_id: u64, peer_ip: IpAddr, session_id: u32, active_streams: usize, expires_at: Instant, cancel_tx: watch::Sender<bool> }`（`Mutex<Option<ActiveSession>>`）：
    - 新建或替换已过期会话时：分配单调递增 `instance_id`；若存在旧过期会话，向旧 `cancel_tx.send(true)` 立即中止所有旧流；
    - 相同 `(peer_ip, session_id)` 且未过期且 `active_streams < 8` 时允许入场（`active_streams += 1`，刷新 `expires_at`）；否则回 `BUSY (1)`；
    - 每条流持有 RAII `StreamGuard { instance_id }`，`Drop` 时仅当当前活跃会话 `instance_id` 匹配才执行 `active_streams -= 1`，归零时置 `None`。
- **在途连接统一回收**：`serve_speedtest` 使用 `JoinSet` 持有所有连接任务，监听任务被 `abort()` 或退出时自动中止全部在途流。
- **入站来源校验（严格已知 peer VIP）**：
  - 服务端通过注入 `PeerValidator = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>` 校验 `peer_ip`；
  - 生产默认实现：实时读取 `DaemonState::status().peers`，**仅放行当前已知组网对端 VIP**（不放行未知同网段地址，生产代码无回环特例）；若快照尚未同步该 peer，回 `FORBIDDEN (3)` 并由客户端给出清晰错误提示；
  - 单元测试通过注入测试 `PeerValidator` 验证回环与拒绝分支。

---

## 4. Daemon 编排与控制面设计

### 4.1 独立 `SpeedtestServerManager`（与共享出口解耦）

- 在 `crates/znet-daemon/src/main.rs` 新增 `SpeedtestServerManager { bound_vip: Option<IpAddr>, task: Option<ExitServerTask> }`，由 `supervise_overlay` 独立调用 `reconcile`：
  - overlay 停止 / 重启 / 异常退出分支：一律调用 `speedtest_manager.stop()` 立即释放端口并取消在途流；
  - overlay 运行中：
    - 若 `10799` 被当前启用的 `shared_exits` 占用：停止监听并记 warn；
    - 若快照查询失败（`Err`）：保持现有监听；
    - 若快照成功且确认无有效 VIP（如 DHCP 撤销 `None` 且配置无静态 VIP）：停止监听；
    - 若有效 VIP 与当前 `bound_vip` 不同或任务已退出：绑定 `SocketAddr::new(vip, DEFAULT_SPEEDTEST_PORT)` 并启动 `serve_speedtest`。
- 彻底不修改 `shared_exit_status`、`discovery_running`、`discovery_error`。macOS / Windows / Linux Headless 全部复用 `supervise_overlay`，三端自动默认开启。

### 4.2 控制面协议、非阻塞分流与断连取消

1. **命令与参数**（`crates/znet-daemon/src/api.rs`，线上命令名 `"net-speedtest"`）：
   ```rust
   NetSpeedtest {
       target: String,
       #[serde(default = "default_speedtest_duration")]
       duration_secs: u8, // 默认 3，合法范围 1..=15
       #[serde(default = "default_speedtest_streams")]
       streams: u8,       // 默认 4，合法范围 1..=8
       #[serde(default = "default_speedtest_mode")]
       mode: SpeedtestMode, // "both" | "upload" | "download" | "ping"
   }
   ```
   - 目标解析：拒绝本机 VIP；hostname 大小写不敏感匹配，重名时报错要求传 VIP；记录测速开始时的 `topology_snapshot`（`route_cost`、`next_hop`、`tunnel_proto`）。
   - 返回结构：按 `mode` 省略未执行方向（`skip_serializing_if = "Option::is_none"`），所有模式均返回 `rtt` 与 `topology_snapshot`。

2. **绕过 `COMMANDS` 4 槽与断连取消（`server.rs` + `api.rs`）**：
   - `server.rs` 先解析请求 JSON：
     - 若为 `Request::NetSpeedtest`，**绕过全局 4 槽 `COMMANDS` 信号量**，直接调用 `api::dispatch_speedtest(state, req)`；
     - `dispatch_speedtest` 先用 `state.speedtest_lock().try_acquire_owned()`（容量 1），拿不到立即返回 `Response::err("本机已有测速正在进行中")`，绝不排队阻塞控制面；
     - 整次测速受统一 `daemon_deadline` 约束：`ping => 10s`、`upload/download => duration_secs + 12s`、`both => duration_secs * 2 + 16s`；
     - 在 `server.rs` 执行 `NetSpeedtest` 时，用 `tokio::select!` 并行监测 `reader.fill_buf()`：
       - 若 `fill_buf()` 返回 `Ok(&[])`（客户端 EOF 断连）或 `Err`：立即 drop/取消在途 `NetSpeedtest` future（释放 `speedtest_lock` 与所有子流任务）并关闭连接；
       - 若 `fill_buf()` 返回非空字节（客户端提前管道化了下一条请求）：**不消费字节、不取消测速**，待测速完成写回响应后由下一轮 `read_request` 正常读取。
   - **客户端超时对齐**：
     - `znet-cli/src/client.rs`：保持连接/认证/写超时不变，仅对 `Request::NetSpeedtest` 放宽读响应超时至 `daemon_deadline + 5s`；区分旧 daemon 未知命令与对端端口拒连。
     - `apps/flutter/lib/daemon_client.dart`：`netSpeedtest(...)` 传入 `requestTimeout: Duration(seconds: daemonDeadlineSecs + 5)`。

---

## 5. CLI 与 Flutter UI 设计

- **CLI**（`crates/znet-cli`）：
  `znet-cli net speedtest <vip|hostname> [--duration 3] [--streams 4] [--mode both|upload|download|ping] [--json]`
- **Flutter UI**（`apps/flutter`）：
  - `DaemonClient` + `MockDaemonClient` 新增 `netSpeedtest(...)`；
  - `_DashboardState` 独立维护 `_speedtestRunningKey`、`_speedtestSeq`、`_speedtestResults`（按 `peer_id|vip` 关联，不复用全局 `_busy`，回调严格校验 `mounted && seq == _speedtestSeq && identical(client, _client)`）；
  - `network_page.dart` 对端设备卡片增加「测速」按钮（`Key('peer-speedtest-$vip')`）及内联结果条（`↑ xx.x Mbps · ↓ xx.x Mbps · RTT x.x ms (±x.x)`）与错误提示。

---

## 6. 任务拆解与验收清单

| 任务 | 范围 | 核心产出与单测要求 |
|---|---|---|
| **Task 1** | `znet-core` + 保留端口校验 | 新增 `DEFAULT_SPEEDTEST_PORT = 10799`；更新 `api.rs::SharedExitUpsert`、`args.rs`、`network_page.dart`、`mock_daemon_client.dart` 校验与单测（保留旧配置可加载） |
| **Task 2** | `znet-daemon` 测速引擎 + 监听生命周期 | 实现 `speedtest.rs`（含 `GO` 同步起跑、`instance_id` 会话锁与过期取消、`JoinSet` 回收、已知 peer 校验 + 全量单测）；`main.rs` 接入独立 `SpeedtestServerManager` |
| **Task 3** | `znet-daemon` 控制面 + 断连取消 | `state.rs` / `api.rs` / `server.rs` 接入 `net-speedtest`、绕过 `COMMANDS` 4 槽、`try_acquire_owned`、`daemon_deadline`、`fill_buf()` 断连取消与单测（含 `COMMANDS` 满载测试） |
| **Task 4** | `znet-cli` | 新增 `net speedtest` 子命令、仅放宽响应读超时、文本/JSON 渲染与单测 |
| **Task 5** | `apps/flutter` | `DaemonClient` / `MockDaemonClient` / `app.dart` / `network_page.dart` 测速 UI 与 widget 测试 |
| **Task 6** | 全量回归 + Codex 审查 | `cargo test --workspace`、`cargo clippy --workspace`、`flutter test` 及最终 diff review |
