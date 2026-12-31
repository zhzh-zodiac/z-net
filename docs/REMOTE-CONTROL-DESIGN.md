# z-net 对端设备远程管理设计方案（v2.1 · 定稿）

> 状态：已完成两轮 Codex 源码级联合评审并闭环全部阻塞项，已纳入「远程一键触发 Linux 节点升级重启」，进入拆解开发
> 目标范围：`znet-core` + `znet-transport` + `znet-overlay` + `znet-daemon` + `znet-cli` + `apps/flutter`

---

## 1. 背景与目标

Linux / NAS 节点以 **Headless Exit Node** 形态运行 `znetd`，具备完整的订阅拉取、多协议代理出站、`URLTest`、多端口共享出口（`shared_exits`）、`ExitAcl` 与流量监控能力，但没有本地 GUI。日常运维（新增/刷新订阅、切换订阅节点、调整共享出口端口与 ACL、查看对端流量与诊断日志）目前只能 SSH 登录节点执行 `znet-cli` 或手改 `znet.toml`。

本方案在现有 **EasyTier 虚拟内网 + JSON-Lines 控制面 + HMAC-SHA256 双向鉴权** 架构之上，实现 **桌面 App 内点击对端设备直接远程管理**：

1. **零新协议、高复用**：复用 `znetd` 现有的 `api::Request` / `Response` JSON-Lines 协议与单次随机 Challenge + HMAC-SHA256 双向鉴权；客户端经**本机 `znetd` 的 `OverlayOsTransport` 强绑定转发**拨号对端 VIP，确保传输机密性严格建立在 EasyTier 加密隧道之上，出接口失效时直接 fail-closed。
2. **默认关闭、显式开启（Fail-Closed）**：远程管理默认 `enabled = false`；仅当被管理节点显式配置 32 字节 hex 密钥与 `allowed_peers` 白名单（无 `allow_any`）时，才在 EasyTier 原生 TUN 的实时 VIP 上启动监听，绝不暴露到公网网卡。
3. **自动发现、独立工作台**：扩展对端发现目录（`VIP:10800`），仅对通过管理 ACL 的对端通告 `remote_control_port`；桌面 App 在「组网 → 对端设备」卡片的「测速」旁展示「管理」入口，打开与本机 `Dashboard` 状态完全隔离的 `RemotePeerConsolePage`。
4. **最小权限与防自锁**：遵循 **「允许管理共享线路与节点升级，禁止间接改变受保护的宿主机选路与授权上限」**，在 `server::dispatch` 统一入口执行 `ControlScope::Remote` 命令与参数级白名单校验，并分离本机/远程资源预算。

### 本次实现范围与安全边界（不做项）
- **本次完整实现**：安全登录、脱敏状态/连接/流量/诊断/只读日志查询、完整订阅管理与节点选择、`URLTest`、共享出口管理、受控共享 ACL 管理、更新检查/预下载、以及 **Linux 节点远程一键升级重启（带独立会话健康检查与自动回滚）**。
- **安全边界（不做项）**：
  - 不做浏览器可编辑 Web 后台（`web_metrics.rs` 保持只读监控）；
  - 不开放远程 `CreateOutbound` / `UpsertOutbound` / `DeleteOutbound`、`ExitSet`、`NetSpeedtest`、`PeerExitsDiscover`、场景规则编辑、`AddFakeIpFilter`、`SetLogging`、`MetricsReset`、`MetricsConfigSet`；
  - 不开放系统接管（`SetTakeover` / `PauseTakeover`）、基础组网变更（`NetJoin` / `SetOverlay` / `enable_exit_node` / `subnets`）、`Reload`、`ImportSnapshot` / `ExportSnapshot`、`Shutdown`、`ResetNetwork`；
  - 不开放远程 `UpdateConfigSet`、`UpdateIgnore`（禁止远程篡改更新源）；
  - 不做 `znet-cli --remote` 通用远程 CLI。

---

## 2. 端口常量与防自锁策略

### 2.1 默认保留端口：`DEFAULT_REMOTE_CONTROL_PORT = 10798`

- 现状核查（`crates/znet-core/src/outbound.rs`）：
  - `DEFAULT_SPEEDTEST_PORT = 10799`
  - `DEFAULT_EXIT_DISCOVERY_PORT = 10800`
  - `DEFAULT_PEER_EXIT_PORT = 10801`
  - `10802+` 为用户共享出口常用起始端口
- 选用 **`DEFAULT_REMOTE_CONTROL_PORT: u16 = 10798`**，在 `crates/znet-core/src/outbound.rs` 定义并经 `znet-core/src/lib.rs` 导出。

### 2.2 端口冲突与防自锁（区分本地与远程）

与测速端口（`10799`）不同，远程管理端口承载控制通道本身，**必须防止远程配置写入导致当前管理监听器被关闭而永久失联**：

| 操作 | 本地控制面（`Local`） | 远程控制面（`Remote`） |
| --- | --- | --- |
| 启动加载历史冲突配置 | 允许并上报 `remote_control_error` | 不适用 |
| 修改历史冲突出口名称 | 允许 | 不产生新冲突时允许 |
| 禁用冲突共享出口 | 允许 | 允许 |
| **启用将占用 `10798` 或当前 `remote_control.port` 的出口** | 显式处理冲突 | **必须拒绝** |
| **新增或迁移出口到 `10798` 或当前 `remote_control.port`** | 拒绝 | **必须拒绝** |
| 将 `remote_control.port` 设为 `0` / `10799` / `10800` / `10801` | 拒绝 | 禁止远程修改管理配置 |

硬性约束：
1. 在 `DaemonState::update_config` 的 **mutation 锁内** 对完整候选配置做冲突校验，确保单次远程写入绝不会关闭原本可用的远程管理监听器。
2. 参照 `main.rs::reconcile_speedtest_and_exits()` 建立明确的端口交接与任务回收顺序（释放旧端口后再绑定新任务）。
3. `znet-cli share add` 及 Flutter 共享出口表单校验与自动选号均避开 `10798`（以及节点当前 `remote_control.port`）。

---

## 3. 配置模型、密钥隔离与降级兼容

### 3.1 `znet.toml` 配置项（`[daemon.remote_control]`）

在 `crates/znet-daemon/src/config.rs` 的 `DaemonConfig` 下新增（使用 `#[serde(default, skip_serializing_if = "RemoteControlConfig::is_default")]`）：

```toml
[daemon.remote_control]
# 默认 false；显式开启才在 EasyTier VIP 上监听
enabled = false
# 默认 10798；拒绝 0 及 10799/10800/10801；仅绑定 EasyTier 实时 VIP
port = 10798
# 64 位 hex（32 字节高熵密钥），支持 env:ZNET_REMOTE_CONTROL_TOKEN 间接引用
secret = ""
# 允许连接远程管理的对端 VIP / CIDR 列表（Fail-Closed：非空且拒绝 0.0.0.0/0 / ::/0 等全网放行）
allowed_peers = ["10.144.144.10/32", "10.144.144.12/32"]
# 可选：远程修改共享出口 ACL（全局或单出口）时不可突破的本地授权上限（空表示仅允许在现有本地 ACL 范围内收紧，不得扩大）
max_sharing_peers = ["10.144.144.0/24"]
```

### 3.2 校验入口与降级兼容

- **校验入口**：写入 `ZnetConfig::validate()` 实际调用的 `DaemonConfig::validate_targets()`（而非未接入主流程的孤立方法）。
- **强校验（Fail-Closed）**：
  - `enabled = true` 时：解析后的密钥必须为 64 位 hex（32 字节）；`allowed_peers` 必须非空且拒绝 `0.0.0.0/0`、`::/0` 等全网放行 CIDR；`port` 非 `0` 且不与保留端口冲突。
- **降级兼容**：
  - 因 `DaemonConfig` 带有 `#[serde(deny_unknown_fields)]`，仅当 `RemoteControlConfig::is_default()`（全部字段均为默认值，未配置密钥与 ACL）时省略序列化，保证**未启用/未配置远程管理的新版配置可直接降级到旧版 daemon**；
  - 严禁仅因 `enabled = false` 就省略序列化（否则会丢失已保存的密钥与 ACL）；若已配置过该段，降级旧版前须备份并手动移除 `[daemon.remote_control]`。

### 3.3 密钥防泄漏与多视图脱敏

1. **配置层与运行层分离**：
   - 配置层 `RemoteControlConfig::secret` 始终保存原始字面量（如 `"env:ZNET_REMOTE_CONTROL_TOKEN"`），`update_config` / `save_atomic` 落盘时绝不把环境变量解析后的明文写回 TOML；
   - 运行层持有包装类型 `SecretToken`（自定义 `Debug` 输出 `"[REDACTED]"`，禁止 `Serialize`）。
2. **子进程环境清洗**：
   - `crates/znet-overlay/src/subprocess.rs` 中启动 `easytier-core` 与 `easytier-cli` 两处均清除 `ZNET_CONTROL_TOKEN`、`ZNET_REMOTE_CONTROL_TOKEN` 及配置中 `env:` 引用的自定义环境变量名。
3. **三视图状态脱敏（避免 Web 监控面板泄露管理元数据）**：

| 调用来源 | `Status` / `UpdateStatus` 返回内容 |
| --- | --- |
| **本地控制面（`Local`）** | 完整脱敏摘要：`remote_control: { enabled, running, port, allowed_peers, max_sharing_peers, has_secret, error }`（绝不含 `secret`） |
| **已认证远程控制面（`Remote`）** | 当前会话能力视图：`{ headless, platform, capabilities }` + 脱敏后的 `UpdateStatus`（裁剪本机绝对路径），不回传 `allowed_peers` / `secret` |
| **只读 Web 监控（`web_metrics.rs`）** | **完全不包含 `remote_control` 配置块与管理 ACL** |

4. **配置快照与文件权限**：
   - `ConfigSnapshot`（`snapshot.rs`）不含有 `DaemonConfig`，补充回归测试确保导入导出均不触碰 `remote_control`；
   - `write_text_atomic()` 对敏感配置写入支持强制权限模式：创建临时文件时即限定 Unix `0600`（Windows 对应 ACL），不沿用宽松旧权限。

---

## 4. 服务端架构、强绑定转发与安全设计（`znet-daemon` / `znet-overlay`）

### 4.1 被管理端监听架构（`RemoteControlManager`）

限定 **EasyTier 原生 TUN 模式（`no_tun = false`）**：

- **不强套 `BoxStreamConn`**：`RemoteControlManager` 在 `supervise_overlay` 中独立协调，按以下严格准入条件决定是否监听：
  ```text
  remote_control.enabled == true
    + 解析后 32 字节密钥有效
    + Overlay 正在运行（非停止/重启中）
    + 实时 live_vip 已绑定到当前活跃 EasyTier TUN 接口（核查接口存在且匹配）
    + Peer 快照有效且未过期
    + 端口未被活跃 shared_exits 占用
  ```
- **原生 `TcpListener` + 复用协议核心**：绑定 `(live_vip, port)` 得到原生 `tokio::net::TcpListener`，直接将 `tokio::net::TcpStream` 交给 `server.rs` 抽出的通用协议函数 `serve_tcp_with_options(stream, state, token, ControlScope::Remote, limits)`。
- **即时生效通知**：在 `DaemonState` 中新增独立的 `remote_control_notify` 通道（区别于 `overlay_reprobe_notify`），本地调用 `RemoteControlInit/Set` 修改密钥、ACL 或开关时，**无需重启 EasyTier** 即可立即重建/停止远程监听器，并撤销旧密钥与旧 ACL 的后续连接。
- **生命周期覆盖**：DHCP VIP 变化/消失、同 VIP 接口重建、EasyTier RPC 持续失败（peer 快照过期即停止接受新远程连接）、ACL 撤销、密钥轮换、服务关闭时均立即同步。

### 4.2 独立资源隔离与防爆破

远程控制面与本地控制面完全分离资源池，防止远程异常连接或大请求挤占本机控制与紧急网络恢复：

- **独立信号量与预算**：
  - `MAX_REMOTE_CONNECTIONS = 8`
  - `REMOTE_COMMANDS = Semaphore::new(2)`（与本地 `COMMANDS` 隔离）
  - `REMOTE_TCP_BUFFER_BUDGET = 16 MiB`（与本地 `64 MiB` 隔离）
  - 单来源 IP 并发上限 `2` + 建连速率限制
- **全生命周期防爆破（按 `peer_ip` 跟踪，带 LRU/TTL 淘汰）**：
  - 连接接入先查 `DaemonState::peers()`（必须是当前在线 EasyTier peer）+ 命中 `remote_control.allowed_peers`，未命中直接静默断开不发 Challenge；
  - 分别统计：**请求 HMAC 鉴权失败**、**发 Challenge 后客户端直接断连（客户端校验服务端 Challenge 失败，即输错密钥的常见表现）**、**读超时/畸形帧**；
  - 同一 `peer_ip` 连续触发鉴权失败或 Challenge 后异常断连累计达 **5 次**，退避锁定 **60 秒**并写入审计日志（普通单次网络抖动不立即封锁，成功认证后清零计数；ACL 变更或网络重启时清空旧表）。

### 4.3 统一授权入口：`server::dispatch` + `ControlScope`

**强制将授权检查前移到 `server::dispatch`**：

```text
监听器确定 ControlScope (Local / Remote，绝不从 JSON 读取)
  → 身份认证（Unix peer_cred / 本地回环 HMAC / 远程 VIP+ACL+HMAC）
  → decode_request
  → authorize(scope, &request, &state)   ← 统一拦截入口（覆盖全部 61 个变体及参数级约束）
  → 审计日志（拒绝必记录）
  → 特殊命令分流 / 对应作用域 Semaphore 调度
```

#### `ControlScope::Remote` 完整白名单（Default-Deny，其余全部拒绝）

| 分类 | 允许的 `Request` 变体 | 附加参数与安全约束 |
| --- | --- | --- |
| **存活与状态** | `Ping`、`Status`、`NetRoutes`、`Conns`、`ClosedConns`、`Diagnostics` | `Status` 返回远程裁剪视图 |
| **只读流量与日志** | `MetricsOverview`、`MetricsBreakdown`、`MetricsHistory`、`Logs` | `Logs` **强制 `clear == false`**，否则拒绝（保护审计日志） |
| **订阅管理** | `SubscriptionList`、`SubscriptionUpsert`、`SubscriptionDelete`、`SubscriptionRefresh`、`SubscriptionSelect`、`SubscriptionImportText` | 见下方「订阅与共享线路间接写入保护」；禁止远程开启 `import_rules` |
| **线路查询与测速** | `OutboundList`、`UrlTest` | 仅读线路列表 |
| **共享出口与 ACL** | `SharedExitUpsert`、`SharedExitDelete`、`SharingAclSet` | 见下方「防自锁与 ACL 上限保护」 |
| **在线更新与 Linux 升级重启** | `UpdateStatus`、`UpdateCheck`、`UpdateDownload`、`UpdateCancel`、`UpdateApply` | `UpdateDownload` 强制按目标自身平台下载；`UpdateStatus` 裁剪本机路径；**`UpdateApply` 仅限 Linux 节点且须已通过校验处于 `ready` 状态，通过独立 cgroup/session 异步拉起 `znet-cli update apply --yes` 执行原子替换、重启、30s 健康自检与失败自动回滚** |

**核心边界约束（必选验收条件）：**
1. **订阅间接写入保护**（在 `state.rs::update_subscriptions` 的 mutation 锁内校验）：
   - 远程 `SubscriptionUpsert` / `SubscriptionImportText` 默认强制 `import_rules = false`，且拒绝远程开启 `import_rules`；
   - 禁止远程订阅删除/停用/节点变更间接修改宿主机正在使用的非共享 `default_exit` 或受保护本地场景（如桌面端正开启接管时）；
   - 统一 SSRF 防护策略覆盖远程订阅 URL、重定向、解析后 IP、代理回退与后台定时刷新（含 `refresh = false` 保存后触发的定时刷新），禁止访问被管理节点本机回环、链路本地、物理内网与 Overlay 网段。
2. **共享 ACL 授权上限保护**：
   - `SharingAclSet` 禁止远程开启 `allow_any = true`，禁止远程取消已有密码凭据要求（保留 `keep_password` 语义）；
   - 全局 `sharing.acl.peers` 以及单出口 `SharedExitConfig::allowed_peers` 均不得突破本地配置的 `remote_control.max_sharing_peers` 上限（未配置上限时，只允许在现有本地授权范围内收紧，不得扩大）。
3. **Linux 远程一键升级重启安全护栏（`Request::UpdateApply`）**：
   - **平台限制**：非 Linux 平台直接返回错误；`Status` 远程视图通过 `can_remote_apply: cfg!(target_os = "linux")` 告知 App 是否展示「安装并重启节点」按钮。
   - **先校验后执行**：要求当前 updater 状态为 `ready` 且已存在经过 Ed25519 + SHA-256 校验的 staged 安装包，触发前再次执行 `znet_updater::verify::file` 复验；并发防重入锁防止重复触发。
   - **脱离当前 systemd cgroup 防误杀**：`znetd` 绝不能在自身进程内同步执行 `systemctl restart znetd`（否则会被 systemd 立即 SIGTERM 中断回滚逻辑）；优先通过 `systemd-run --unit znet-remote-update-<pid> --collect <znet-cli> --socket <sock> update apply --yes`（不可用时回退独立会话 `setsid`/分离进程）拉起升级器，立即返回 `ok: true, data: { applying: true, version }`，由独立升级器完成备份、原子替换、重启、30 秒健康检查与失败自动回滚。
   - **App 端重启重连体验**：点击「安装并重启节点」弹出二次确认；触发后进入「节点正在升级重启（约 10–45 秒）」状态，静默容忍短暂断连并轮询 `Status`，新版本号上线后提示升级成功，若版本未变则提示已自动回滚。

### 4.4 控制端强绑定转发（Flutter → 本机 `znetd` → `OverlayOsTransport` → 对端）

为彻底消除 EasyTier 重启、休眠恢复或局域网网段重叠时 `Socket.connect()` 走错物理网卡/代理 TUN 导致明文 JSON+HMAC 外泄的风险，采用**本机 daemon 强绑定转发**：

1. **修复 `OverlayOsTransport` 接口绑定竞态**：
   - 修正 `crates/znet-overlay/src/transport.rs::require_bound()` 与 `crates/znet-transport/src/os.rs::index_for()` 分两次读取的竞态，改为单次原子获取**不可变接口绑定快照**，缺失或接口已失效时直接返回错误（Fail-Closed）。
2. **新增仅 `ControlScope::Local` 可调用的受限转发 RPC（`RemoteControlExchange`）**：
   - 请求参数：`{ peer_vip, port, token, request_json, connect_timeout_ms, request_timeout_ms }`（仅限 `Local` 调用，绝不允许 `Remote` 链式跳板！）；
   - 本机 `znetd` 校验：
     - `overlay_running == true` 且 `peer_vip` 属于当前有效 `DaemonState::peers()`；
     - `port != 0` 且为合法管理端口；
     - 通过 `OverlayOsTransport::dial(Endpoint::overlay(peer_vip, port))` 强绑定 EasyTier TUN 拨号；
     - 在本机 `znetd` 内完成单次 Challenge 校验 + 请求签名发送 + 响应签名校验，返回结构化结果或明确错误分类（`AuthFailed` / `PeerOffline` / `InterfaceUnbound` / `Timeout` / `RemoteDenied`）；
   - **安全增益**：
     - Flutter 端 `TcpDaemonClient` 保持 100% 回环限制不变，无需在 Dart 侧做平台 socket 绑定；
     - `token` 仅在本机 UDS/回环 HMAC 通道内单次传递，本机 `znetd` 用完即销毁，**绝不落盘、绝不进审计日志**。

### 4.5 对端发现扩展（`exit_server.rs` & `main.rs` & `api/dispatch.rs`）

1. **两层启动条件同步修改**：
   - `main.rs::exit_listeners()` 与 `ExitServerManager::apply()` 同步调整：只要 `advertise_any || remote_control_running` 即启动 `10800` 发现服务（即使节点尚未配置任何共享出口，App 也能发现并管理）。
   - 向 `serve_discovery` 传入共享的 `Arc<RwLock<Option<RemoteControlDiscoveryInfo>>>`（含实时 `port` 与 `allowed_peers`），ACL 或运行态变更立即生效，无需重启 `10800` 监听器。
2. **向后兼容的目录与 API 格式**：
   - `exit_server.rs::ExitCatalog` 新增 `#[serde(default, skip_serializing_if = "Option::is_none")] remote_control_port: Option<u16>`，仅对命中 `remote_control.allowed_peers` 的请求方填充；注意 `MAX_CATALOG_SIZE = 16 KiB` 边界测试。
   - `exit_server.rs::discover_peer_exits()` 返回结构包含 `exits`、`remote_control_port`（及 `hostname`），`api/dispatch.rs::handle_async()` 保持顶层 `peer` / `exits` 不变，仅在 `remote_control_port` 为 `Some` 时同级追加 `"remote_control_port": 10798`（为 `None` 时省略字段，完全兼容现有 `api/tests/routing.rs` 精确 JSON 断言）。
   - 区分发现失败（超时/断连）与对端确实无出口，不再用 `unwrap_or_default()` 吞掉发现错误。

---

## 5. CLI 初始化与配置一致性（`znet-cli` & `znet-daemon`）

1. **在线优先（仅 `ControlScope::Local` RPC）**：
   - 新增本地专用命令 `RemoteControlInit`（幂等：已有密钥时保留，显式 `--rotate` 才轮换密钥）与 `RemoteControlSet`（更新 `enabled` / `port` / `allowed_peers` / `max_sharing_peers`）；
   - daemon 运行时，`znet-cli remote-control init --allow <ip/cidr>... [--port 10798] [--rotate]` 通过本地控制面调用 RPC，由 daemon 在 mutation 锁内更新内存、**验证 `config_path` 存在并实际以 `0600` 原子落盘**（修复 `persist()` 无路径时静默成功的隐患），并触发 `remote_control_notify` 立即生效；返回中区分「配置已保存」与「监听已启动/待组网就绪」。
2. **离线互斥与防覆盖**：
   - 仅当本地控制 socket 明确 `ConnectionRefused` / `NotFound`（确认 daemon 未运行）时，CLI 才走离线模式改写指定配置文件；遇到**认证失败、超时、旧版不支持 RPC** 时直接报错退出，**禁止自动退回离线写文件**；
   - daemon 与离线 CLI 共用配置文件级进程锁（`flock` / Windows file lock），杜绝写盘竞态。
3. **纳入 `HostSettings` 保护**：
   - 将 `daemon.remote_control` 纳入 `state.rs::HostSettings`，防止本地 `Reload` 意外冲掉宿主机远程管理密钥与 ACL。

---

## 6. 高延迟链路（744ms RTT）与帧大小/超时预算

针对跨区中继（如 744ms RTT、2 Mbps 带宽）与大订阅场景，统一收口以下参数：

| 参数 | 定稿值 | 说明 |
| --- | --- | --- |
| 订阅原文上限 | `4 MiB` | 与 `znet-sub/src/parser.rs` 一致 |
| 远程请求帧上限 | **`6 MiB`**（后续可增 Base64 导入字段，4 MiB 原文 Base64 仅 ~5.33 MiB） | 客户端发送前按完整 UTF-8 编码帧校验，超限即在本地给出明确提示 |
| 远程响应帧上限 | **`8 MiB`** | 服务端与客户端（解码前按字节计数）双向限流，防止 `LineSplitter` 内存放大 |
| 服务端远程读超时 | **`30s`** | 覆盖慢速链路上传大订阅，低带宽超时给出明确提示 |
| 服务端远程写超时 | **`45s`**（区分本地 `5s`） | 覆盖高延迟链路回传大状态/订阅列表 |
| 发现超时 `discover_peer_exits` | **`5s`**（外层 Flutter/CLI 超时 **`10s`**） | 同步调整 Flutter `daemon_client.dart` 与 CLI `timeout_for` |
| 远程转发拨号超时 | **`8s`** | 覆盖高 RTT TCP 建连 |
| 分级请求超时（Flutter → 本机转发 → 远端） | 常规 **`15s`** / 单订阅刷新与导入 **`45s`** / 批量刷新 **`150s`** / `URLTest` **`90s`**（大订阅提示耗时，后续演进为后台任务） | 保留现有专项超时，禁止退化为统一短超时 |

**远程页面轮询策略（绝不照搬 `Dashboard` 的 5s 全量并发轮询）**：
- 仅轮询当前可见 Tab 所需的最少接口；
- 采用**「上一次完成后再等待间隔（如 8s–10s）」的串行调度**，高延迟时自动退避，页面销毁或切换 Tab 时取消/丢弃过期响应。

---

## 7. 客户端架构与交互设计（`apps/flutter`）

### 7.1 `RemoteDaemonClient`（独立客户端实现）

保留 `TcpDaemonClient` 的严格回环限制，新增独立 `RemoteDaemonClient implements DaemonClient`：
- 底层通过本机 `DaemonClient.remoteControlExchange(...)` 经 `OverlayOsTransport` 转发；
- 强制要求显式非空 `token`，禁止回退本机 `ZNET_CONTROL_TOKEN`，禁止无鉴权模式；
- 提供结构化异常分类（`RemoteAuthException`、`RemoteDeniedException`、`RemoteUnreachableException`），鉴权失败时立即停止自动重试并提示重输密钥；
- 响应接收前按 `8 MiB` 字节上限保护。

### 7.2 凭据与探测缓存

- **探测缓存键**：按 `(network_name, peer_id, peer_vip, overlay_generation)` 区分；网络切换、VIP 冲突或节点离网时主动失效。
- **凭据策略**：
  - 默认**仅内存会话级保存**（关闭管理页或退出 App 即清除）；
  - 可选勾选「记住此节点密钥」：存入用户私有目录 `remote_tokens.json`（Unix 强制 `0600`，Windows `%APPDATA%\z-net\`，并预留系统 Keychain / DPAPI 演进接口），按配对标识索引并提供一键清除。

### 7.3 组件抽取与 `RemotePeerConsolePage`

因 `network_page.dart` / `connections_page.dart` / `console_page.dart` / `settings_page.dart` 当前均为 `app.dart` 的 `part` 扩展（`extension on _DashboardState`），无法直接挂载到新页面，需先做独立组件抽取：

```text
ZnetApp
├── Dashboard（本机 DaemonClient / Launcher / 系统服务 / 接管）
│   └── NetworkPage（对端卡片「测速」旁增加「管理」按钮）
└── RemotePeerConsolePage（独立全屏模态页 / 抽屉）
    ├── 顶部醒目远程横幅（节点名、VIP、RTT、Headless 标识、[断开并返回本机]）
    ├── RemoteSessionController（RemoteDaemonClient、能力裁剪、按 Tab 串行轮询、操作锁）
    ├── SharedExitsPanel          ← 从 network_page.dart 抽取为独立组件
    ├── SubscriptionSection       ← 复用 subscription_ui.dart，传入远程能力开关（隐藏 import_rules / 设为默认出口）
    ├── OutboundReadOnlyList      ← 复用 outbound_panel.dart（只读展示 + 触发 URLTest）
    ├── TrafficPanel              ← 从 connections_page.dart 抽取为独立只读监控面板（隐藏重置统计）
    └── RemoteDiagnostics & Update← 只读日志（隐藏清空）、只读告警（隐藏 AddFakeIpFilter）、更新检查/下载与 Linux 一键安装重启（带二次确认与重启重连轮询）
```

**本机联动体验（显式确认，不静默改本机配置）**：
- 在远程管理页新增/修改共享出口后返回本机，自动刷新对该对端的 `PeerExitsDiscover`；
- 如有新发现的可用出口，在界面展示提示条与 **「一键添加为本机线路」** 快捷按钮，由用户确认后调用本机 `createOutbound()`。后台在写入前检查重名，冲突时保留原线路。旧后台不支持此命令时提示升级。

---

## 8. 详细改造清单（按阶段与模块）

### 阶段 1：契约、配置与传输层基础
- [ ] `crates/znet-core/src/outbound.rs` & `lib.rs`：定义并导出 `DEFAULT_REMOTE_CONTROL_PORT = 10798`。
- [ ] `crates/znet-overlay/src/transport.rs` & `crates/znet-transport/src/os.rs`：修复 `require_bound()` 与 `index_for()` 两次读取竞态，改为单次获取不可变接口绑定快照。
- [ ] `crates/znet-daemon/src/config.rs`：
  - 新增 `RemoteControlConfig`（`default` + `skip_serializing_if = "is_default"`）、`SecretToken` 包装类型；
  - 在 `DaemonConfig::validate_targets()` 实现强校验；
  - `write_text_atomic()` 支持强制 `0600`（Windows ACL）创建权限；
  - 增加配置文件级进程锁供 daemon 与离线 CLI 共用。
- [ ] `crates/znet-overlay/src/subprocess.rs`：在 `easytier-core` 与 `easytier-cli` 两处子进程环境变量中清除远程管理密钥变量。
- [ ] `crates/znet-daemon/src/state.rs` & `snapshot.rs`：
  - `DaemonState` 新增 `remote_control_running` / `remote_control_error` / `remote_control_notify`；
  - 纳入 `HostSettings`；`persist()` 校验 `config_path` 真实落盘；
  - 拆分本地 / 远程 / Web 三视图状态（`web_metrics.rs` 不输出 `remote_control`）。

### 阶段 2：服务端监听、统一授权、转发与发现
- [ ] `crates/znet-daemon/src/api/mod.rs` & `dispatch.rs` & `handlers.rs`：
  - 引入 `ControlScope { Local, Remote }`；
  - 在 `server::dispatch` 的 `decode_request` 之后、任何分支之前执行 `authorize(scope, &request, &state)`；
  - 新增仅 `Local` 可调用的 `RemoteControlInit`、`RemoteControlSet`、`RemoteControlExchange`；
  - 落实订阅间接写入保护、SSRF 统一约束、共享出口防自锁校验与 `max_sharing_peers` 上限保护；
  - 新增 `Request::UpdateApply`（仅 Linux 生效，通过 `systemd-run` / 独立会话异步拉起 `znet-cli update apply --yes`，带重入锁与 SHA-256 复验），`UpdateStatus` / `UpdateDownload` 适配远程视图与目标端自动选平台。
- [ ] `crates/znet-daemon/src/server.rs`：
  - 拆分通用 `serve_tcp_with_options`（支持作用域、独立 `REMOTE_COMMANDS` / `REMOTE_TCP_BUFFER_BUDGET`、远程 `30s` 读 / `45s` 写超时、`6 MiB` 请求帧 / `8 MiB` 响应帧）；
  - 实现每 IP 全生命周期防爆破状态机（含 Challenge 后断连统计与 5 次/60s 退避）。
- [ ] `crates/znet-daemon/src/main.rs` & `exit_server.rs`：
  - 新增 `RemoteControlManager` 接入 `supervise_overlay` 与 `remote_control_notify`；
  - 同步更新 `exit_listeners()` 与 `ExitServerManager::apply()`，使 `10800` 在 `advertise_any || remote_control_running` 时启动，实时读取远程管理授权；
  - 扩展 `ExitCatalog` 与 `discover_peer_exits`（`5s` 超时、区分错误与空目录、`None` 时省略 `remote_control_port`）。

### 阶段 3：CLI 与示例配置
- [ ] `crates/znet-cli/src/args.rs` & `lib.rs`：
  - 新增 `znet-cli remote-control init [--allow ...] [--port 10798] [--rotate]` 与 `status`；
  - `share add` 校验避开 `10798`；`timeout_for` 为 `discover` 配置 `10s` 超时。
- [ ] `examples/znet.linux-exit.example.toml`：补充 `[daemon.remote_control]` 注释示例。

### 阶段 4：Flutter 远程工作台与组件抽取
- [ ] `apps/flutter/lib/daemon_client.dart`：新增 `remoteControlExchange` 与 `RemoteDaemonClient`（结构化异常、分级超时、`8 MiB` 响应字节限制、发现超时 `10s`）。
- [ ] `apps/flutter/lib/remote_credentials.dart`：实现默认会话级、可选 `0600` 持久化的凭据管理与探测缓存失效策略。
- [ ] 从 `pages/network_page.dart` 与 `pages/connections_page.dart` 抽取独立可复用组件 `SharedExitsPanel`、`TrafficPanel`；给 `subscription_ui.dart` 与 `diagnostics` 增加远程只读/能力开关。
- [ ] `apps/flutter/lib/pages/network_page.dart` & `remote_peer_console_page.dart`：
  - 对端卡片增加「管理」按钮；
  - 实现 `RemotePeerConsolePage`（远程横幅、按 Tab 串行轮询、鉴权弹窗、返回本机后刷新发现并提供「一键添加为本机线路」）。
- [ ] `apps/flutter/lib/mock_daemon_client.dart`：补齐远程转发与双 `MockDaemonClient` 隔离测试支持。

---

## 9. 专项验收门槛

| 验收项 | 必须验证的结果 |
| --- | --- |
| **统一授权** | 覆盖全部 61 个 `Request` 变体及特殊分流路径，未放行命令均在 `server::dispatch` 拒绝并审计 |
| **参数与间接写入保护** | `Logs(clear=true)` 拒绝；`SharingAclSet(allow_any=true)` 及超上限单出口 ACL 拒绝；远程订阅操作不改变宿主机受保护选路 |
| **密钥与三视图脱敏** | `Status`、Web `/api/status`、`Snapshot`、日志、错误、子进程环境与 `env:` 落盘均不泄漏密钥或管理 ACL |
| **防自锁** | 历史 `10798` 冲突出口重新启用、新增/迁移出口到当前管理端口、端口 `0` 均被远程拒绝，不断开当前会话 |
| **出接口强绑定** | 本机 `OverlayOsTransport` 缺失或 EasyTier 断连时，远程转发直接 fail-closed，绝不走物理网卡或代理 TUN |
| **监听生命周期与离线互斥** | DHCP 换址、接口重建、RPC 持续失败、ACL 撤销、密钥轮换（不重启 EasyTier）均即时生效；daemon 运行时 CLI 认证失败/超时不退回离线写文件 |
| **本地可用性** | 远程连接与订阅刷新满载时，本机 UDS/回环控制与紧急网络恢复不受阻塞 |
| **高延迟与大帧** | 744ms RTT 下完成发现、登录、订阅刷新与共享出口变更；超 `6 MiB` 请求与超 `8 MiB` 响应均有明确错误且无内存放大 |
| **版本兼容** | 新旧 App、本机 daemon、对端 daemon 混用及未启用配置降级均正常 |
| **Flutter 隔离与联动** | 双 `MockDaemonClient` 下远程操作不影响本机状态；对端发布 → 本机发现 → 用户一键添加 → 代理可用四步闭环 |
| **Linux 远程一键升级** | 非 Linux 节点调用 `UpdateApply` 明确拒绝；未 `ready` 或并发触发拒绝；Linux 节点通过脱离 cgroup 的 `znet-cli update apply --yes` 触发并立即返回，App 端容忍重启断连并验证新版本上线 |
| **真实双机联调** | Linux Headless（如 `znet-linux-sg`）与 macOS/Windows 桌面端经真实 EasyTier 中继端到端跑通 |
