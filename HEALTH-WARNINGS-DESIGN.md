# z-net 系统接管自发现与自动预警方案（融合定稿）

> 状态：设计定稿（待分期实施）
> 适用仓库：`z-net`（`znet-daemon`、`znet-platform`、`apps/flutter`）
> 相关文档：[CONE-UDP-NAT-DESIGN.md](./CONE-UDP-NAT-DESIGN.md) · [UDP-AND-WAKE-RECOVERY-DESIGN.md](./UDP-AND-WAKE-RECOVERY-DESIGN.md)

---

## 1. 设计原则与核心架构

本方案综合了“轻量实用、可一键修复”与“严格去噪、状态机收敛、根因关联”两方面考量，核心目标是在不阻塞转发数据面的前提下，让用户无需翻查日志即可回答三个问题：**哪里出错、影响几条流、是否已自愈/恢复**。

```text
数据面 / 平台巡检（非阻塞 try_send / 原子计数）
   │  ├─ TUN / DirectConePool（路径、容量、ADF 丢包原因、Fake-IP 缺失）
   │  ├─ LineRouter / Forward（Direct 拨号结果、目标桶、错误类别）
   │  └─ Macos / Windows 路由与 DNS 巡检（修复前 → 修复 → 修复后验证）
   ▼
DaemonState::diagnostics（DiagnosticsAggregator，带代际隔离与时间窗口聚合）
   │  └─ 状态机：observing → active → recovered（独立记录 severity 与 confidence）
   ▼
StatusReport.diagnostics（随现有 status 5s 轮询输出摘要） + diagnostics 详情命令
   ▼
Flutter 控制台（顶部状态条 / 徽标 / 一键修复建议） & znet-cli
```

### 1.1 关键约束
- **数据面零阻塞**：高频转发路径仅更新原子计数器或通过有界 `try_send` 发送轻量事件样本（丢弃数单独计数），绝不阻塞收发包循环。
- **接管世代隔离**：所有观测事件携带 `takeover_epoch` 和 `network_generation`。切网、休眠唤醒期间仅记录观测，等恢复进入稳定期后再升级告警；旧 worker 迟到事件不触发新告警。
- **向后兼容**：在 `state.rs` 的 `StatusReport` 中增加可选 `diagnostics` 摘要字段（不改动配置导入导出用的 `ConfigSnapshot`）；旧版 UI 忽略新字段，新版 UI 连旧 daemon 时优雅降级。

---

## 2. 核心数据结构与生命周期

### 2.1 状态模型
- **状态流转**：`observing`（初现症状，仅内部累积） → `active`（达到连续窗口/次数阈值，对外告警） → `recovered`（连续 2 个健康窗口通过或验证修复成功，自动恢复）。
- **冷却与去重**：按 `code + scope` 合并同类告警；同类 Toast 通知默认 `5 分钟` 冷却，仅在**新出现**或 **`severity` 升级**时再次提醒。
- **双维度评估**：
  - `severity`（`info` / `warn` / `error`）：反映受影响流量或范围大小；
  - `confidence`（`suspected` / `confirmed`）：反映根因证据充分程度。

```rust
pub struct DiagnosticsSummary {
    pub observed_at_millis: u64,
    pub health: DiagnosticsHealth, // Healthy / Degraded / Unhealthy
    pub active_count: usize,
    pub top_alerts: Vec<AlertSummary>, // 最多返回 3 条最高影响告警
}

pub struct AlertSummary {
    pub id: String,
    pub code: AlertCode,
    pub severity: AlertSeverity,
    pub confidence: AlertConfidence,
    pub state: AlertState,         // Observing / Active / Recovered
    pub scope: String,             // 如 "en8" / "process:CrossDesk" / "dns"
    pub occurrences: u32,
    pub first_seen_millis: u64,
    pub last_seen_millis: u64,
    pub summary: String,           // 结构化摘要（供 UI 本地化渲染）
    pub suggested_action: Option<SuggestedAction>, // 如 AddFakeIpFilter("stun.*")
    pub related_alert_id: Option<String>,          // 关联根因（如路由漂移关联超时）
}
```

---

## 3. 六类异常自发现规则与防误报策略

| 编号 | 异常场景 | 检测点与采集信号 | 判定与防误报/降噪规则 | 建议动作 / 展示 |
|---|---|---|---|---|
| **#1** | **域名型 STUN/TURN 导致 NAT 分裂** | 在 `RoutedUdpTable` 中记录同一 `network_generation`、同一 TUN `client` 下：<br>1) `fake-ip -> Routed`（含域名、端口）；<br>2) `real-ip -> DirectCone`（含物理 socket ID）。 | 同一 `client` 活跃期重叠，且两条路径**均已成功发送**；若命中常见 STUN/TURN 端口（`3478/5349/19302`）或域名特征（`stun`/`turn`）或 STUN 报文头，提升为 `confirmed`。 | 提示「`<进程>` 的 STUN 域名 `<domain>` 走了 fake-ip，可能影响 P2P 打洞」，提供**一键加入 `fake_ip_filter`** 操作。 |
| **#2** | **`DirectConePool` 上限/淘汰压力** | 在 `get_or_bind` 统计 `pending_limit`、`pool_no_idle`、`bind_error`、`bind_timeout`；在 `allowed_ips`（1024 上限）记录淘汰数及被淘汰 IP 后续回包丢失数。 | 瞬时满载、自然过期、空闲回收只计数；**连续窗口持续拒绝新建**，或**淘汰有效权限后真的丢弃了关联回包**，才升为 `active`。 | 提示「高并发 UDP 流量触及 Cone 池上限，部分新连接可能受限」。 |
| **#3** | **ADF 拦截回包（疑似需要 Full-Cone）** | 在 `ConeSocketWorker::run` 下行准入分支细分：`exact_cancelled`、`permission_expired`、`recently_evicted`、`source_ip_unpermitted`。 | 先排除已取消/刚过期/刚淘汰的流；仅当同一活跃 `ConeKey` 下出现 `source_ip_unpermitted`，且 **3 秒内收到来自同一陌生 IP 的 ≥3 个连续回包**时才告警。 | 提示「疑似有应用需要接收未预先授权来源的 UDP 回包（当前受 ADF 保护拦截）」。 |
| **#4** | **外部工具抢占系统路由或 DNS** | 复用 `macos_mode.rs` / `windows_mode.rs` 的 2 秒巡检与 `netmon` 变更事件，记录**预期状态 → 修复前状态 → 修复尝试 → 修复后验证**。 | 单次自愈成功记为 `recovered`（不打扰用户）；**连续 2 轮失配或短时内反复被覆盖**，升级为 `active` 告警，并附带抢占接口/策略名（有明确进程证据才具名）。 | 提示「系统路由/DNS 反复被外部工具覆盖，请检查其他 VPN/代理是否同时开启」。 |
| **#5** | **物理出口周期性断流 / 大面积 Direct 超时** | 在 `forward.rs` TCP 拨号结果记录线路、物理出口、目标桶、错误类别；窗口聚合 `30s` / `2m` / `10m`。 | `30s` 内 `Direct` 有效尝试 `≥10` 次、覆盖 `≥3` 个独立目标桶、超时率 `≥60%` 且连续 2 个窗口触发；**关联归因**：若同期存在 #4 路由/DNS 漂移，挂为关联症状而非误报物理网断。10 分钟内 ≥3 次故障-恢复交替标为「反复断流」。 | 提示「物理出口网络异常（Direct 大面积超时）」或「物理网络反复断流」。 |
| **#6** | **App 缓存过期 Fake-IP 映射丢失** | TCP/UDP 还原 `fake-ip` 时命中 `mapping missing`；由 `SharedDns`/地址池记录近期淘汰与过期历史（有界环形队列）。 | 忽略 `443` 端口（QUIC 正常回落）；仅当属于生效池且非 443 端口反复缺失（尤其能关联到近期淘汰/重启事件）时升为 `active`。 | 提示「`<进程>` 疑似缓存了过期 Fake-IP，建议重启该应用或刷新 DNS」。 |

---

## 4. 分期落地路线

| 阶段 | 交付内容 | 核心价值 |
|---|---|---|
| **P0（基础骨架 + 高确定性告警）** | 1. `DaemonState::diagnostics` 聚合器与 `StatusReport.diagnostics` 摘要；<br>2. 落地 **#4（路由/DNS 漂移与反复覆盖）**、**#2（Cone 池拒绝/淘汰）**、**#6（Fake-IP 映射缺失）**；<br>3. Flutter 控制台状态条与 `znet-cli status` 摘要展示。 | 立即解决外部 VPN 抢路由、池上限、过期 Fake-IP 盲区，验证状态机与前后端兼容。 |
| **P1（链路诊断 + 根因关联）** | 1. 落地 **#5（大面积 Direct 超时聚合、物理断流识别及与 #4 的关联归因）**；<br>2. 落地 **#3（ADF 丢包原因细分与降噪告警）**；<br>3. 新增 `{"cmd":"diagnostics"}` 详情查询接口与历史证据面板。 | 精准区分“物理网络断了”还是“z-net 故障”，支撑离线与实机复盘。 |
| **P2（P2P 深度自诊断 + 一键自愈）** | 1. 落地 **#1（域名 STUN 与真实 IP P2P 路径分裂检测 + STUN 事务/端口辅助识别）**；<br>2. Flutter UI 支持一键将告警域名加入 `dns.fake_ip_filter` 并热重载。 | 彻底闭环类似 CrossDesk / WebRTC 域名型 STUN 导致的穿透失败问题。 |
