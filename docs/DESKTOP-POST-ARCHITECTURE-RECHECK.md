# 桌面端新架构完成后复验清单

**状态更新于 2026-12-29。** 五项均已接入桌面候选实现，受控回归通过。macOS 与 Windows 实际接管下的复验仍待执行。下表单独记录两端实机状态，自动化证据见文末。

保留 `v0.0.38`（`26f73a3`）当日排查记录。各问题中的原始现象和旧版行为只描述当时的版本。当前逻辑见[桌面方案](DESKTOP-SYNC-AND-RECOVERY-DESIGN.md)和[实施计划](../PLAN.md)。

| 编号 | 优先级 | 问题 | 原版本证据 | macOS 复验 | Windows 复验 |
| --- | --- | --- | --- | --- | --- |
| D1 | P1 | DNS 否定答复被拖到总超时 | Windows 真机复现 | 待验 | 待验 |
| D2 | P1 | DNS 失败在诊断中不可见 | Windows 真机复现 | 待验 | 待验 |
| D3 | P1 | EasyTier 快照过期后仍可能显示在线 | 代码风险，未注入故障 | 待验 | 待验 |
| D4 | P2 | 共享出口早于虚拟地址就绪开始监听 | Windows 启动日志，已自行恢复 | 待验 | 待验 |
| D5 | P2 | 多地址回退与短 TTL 缓存 | 代码行为已确认，连接超时原因未定 | 待验 | 待验 |

## D1　DNS 否定答复与超时

Windows 访问 `pti.store.microsoft.com` 和 `ipv6.msftncsi.com` 时分别等待 3013 ms 和 3016 ms 后连接关闭。对照查询中，三个上游对前者返回 NXDOMAIN，对后者只返回 CNAME、没有 IPv4 A 记录。另一个已配置上游 `1.1.1.1:53` 在 Windows 上连续三次等到 4 秒仍未响应。Mac 独立查询该上游收到连接拒绝，未走 Mac 接管链路复现这两次等待。

旧版 [DNS 查询调度与响应解析](../crates/znet-daemon/src/dns_resolver.rs) 在没有成功 A 记录时可能等到全部查询结束或用尽总预算，且把 NXDOMAIN 归入报文异常。

**复验**　使用受控 DNS 应答分别覆盖 NXDOMAIN、无 A 记录、部分上游无响应、全部超时，以及首个上游否定但另一个可信上游返回有效地址。检查结果分类、耗时和分流行为，确保已按线路策略确定的否定结果能及时返回，同时保留必要的备用解析能力。现场域名和上游响应可能变化。

## D2　诊断看不到 DNS 失败

D1 的两次失败均写入 Windows 日志，诊断仍显示健康，直连 10 分钟窗口前后均为 30 次成功、0 次超时、0 次其他错误。旧版 [直连拨号](../crates/znet-daemon/src/forward/line.rs) 在解析失败时提前返回，未进入 [TCP 拨号统计](../crates/znet-diagnostics/src/lib.rs)。

**复验**　分别注入 DNS 否定答复、DNS 超时和 TCP 连接超时。对照日志、CLI 与桌面诊断，确认能识别失败阶段、同一失败不会重复计算，正常否定答复不会误触发网络故障告警。

## D3　EasyTier 进程存活但快照持续失败

旧版 [子进程检查](../crates/znet-overlay/src/subprocess.rs) 判断进程是否退出。[组网监督循环](../crates/znet-daemon/src/main.rs) 在快照查询失败时保留旧状态。[状态报告](../crates/znet-daemon/src/state.rs) 仍可返回上次节点和路由，而远程管理已有 10 秒新鲜度检查。持续失败可能导致两处对在线状态的判断不一致。现场未观察到实际卡死。

**复验**　在隔离环境保持进程存活，分别模拟单次 RPC 失败、持续无响应和恢复。确认短暂抖动不会引起反复重启，长期失联时能标明快照过期，恢复后节点、路由和远程管理状态重新一致。

## D4　共享出口启动时序

Windows 升级启动时，17:21:31 至 17:21:34（Windows 本机时间）共享出口端口 10802 连续出现 9 次绑定失败，系统错误码 10049。随后确认正式 znetd 正在监听，`share list` 显示运行中。现象符合同步启动时虚拟地址尚不可用的情况，未直接采集地址就绪时刻。

旧版入口为 [组网监督与共享出口管理](../crates/znet-daemon/src/main.rs)。

**复验**　覆盖冷启动、升级重启、切网和虚拟地址延迟就绪。对齐地址生效、监听成功和对外发布的时间，确认未就绪时不会发布不可用出口，地址可用后能自动恢复，并从对端验证实际连接。

## D5　多地址回退与短 TTL

Mac 日志中 `us.aws.cdn.hf.co:443` 有 273 次连接成功、12 次拨号超时。独立 DNS 查询返回多个 IPv4 地址，曾观察到 6 秒 TTL。旧版 [解析与缓存](../crates/znet-daemon/src/dns_resolver.rs) 只返回首个 A 记录，缓存时间限制在 30 至 600 秒。[直连线路](../crates/znet-daemon/src/forward/line.rs) 单次解析后只拨该地址。现有证据无法把这 12 次超时归因于地址选择或缓存。

**复验**　使用可控的多 A 记录，令首地址不可用、后续地址可用，再让短 TTL 记录到期并变更地址。检查连接是否能在总时限内回退、过期地址是否及时更新，以及切换网卡后是否错误复用旧线路的解析结果。

## 复验记录

本轮在 macOS arm64 对 `26f73a3` 之后的本地候选代码执行。受控测试使用模拟网络、可控时间、状态注入和本机回环。原始现场域名及对端没有参与，不能据此确认旧版所有超时的根因。

| 问题 | 受控回归通过的内容 | 实机复验还需确认 |
| --- | --- | --- |
| D1 | [解析器](../crates/znet-daemon/src/dns_resolver.rs) 的 `negative_answers_do_not_wait_for_a_silent_server` 分别验证 NXDOMAIN 和无 A 应答，另一个上游无响应时在模拟时钟 260 毫秒内结束。`nxdomain_immediately_advances_to_next_upstream` 验证备用有效应答。`a_valid_negative_survives_short_or_expiring_dns_budgets` 验证短时限或接近超时时仍保留有效否定结果 | 原 Windows 网络与 macOS 代理接管时的实际耗时，全部超时和分线路结果 |
| D2 | [直连测试](../crates/znet-daemon/src/forward/tests.rs) `direct_dns_negative_and_timeout_are_visible_without_dial_failure` 注入一次否定、一次解析超时，DNS 两类各一次，TCP 三类计数均为零，无活动告警。已核对 [CLI](../crates/znet-cli/src/render.rs) 和[界面](../apps/flutter/lib/pages/console/diagnostics.dart)的字段 | 两端真实请求的日志、CLI、界面同时间窗对照与纯 TCP 超时对照 |
| D3 | [状态测试](../crates/znet-daemon/src/state.rs) `stale_snapshot_hides_routes_and_recovers_without_restart` 将快照变旧至 11 秒，保留进程运行标识，隐藏过期对端和路由，拒绝按旧快照判断远控在线。刷新后恢复，重启时换会话 | 真实子进程持续 RPC 故障、短暂抖动、恢复耗时及两端界面状态 |
| D4 | [监听测试](../crates/znet-daemon/src/main.rs) `desktop_exits_wait_for_a_live_vip_and_withdraw_when_it_disappears` 拒绝回环地址冒充 TUN，在监听入口注入 VIP 不可用、可用、撤回与重新可用，用真实本机 TCP 端口核对发布和释放。`shared_exit_reconciliation_preserves_unaffected_listeners` 验证绑定冲突时不公布失败端口 | Windows 冷启动的 10049、真实 VIP 生效时刻、升级与切网后的跨机建连 |
| D5 | [解析测试](../crates/znet-daemon/src/dns_resolver.rs) `multiple_answers_share_shortest_ttl_and_expire` 覆盖 45 秒和 6 秒同答及过期换址。[连接测试](../crates/znet-daemon/src/forward/tests.rs) `direct_multi_a_retries_only_within_selected_line_and_deadline` 让首地址无响应，同一线路的第二地址在模拟时钟 2 秒时成功。另测网络代次隔离 | 同名异答、实机切网和原 CDN 的真实超时分布。不能将原 12 次超时全部归因于旧缓存 |

在仓库根目录执行下列两条命令，分别通过 39 项和 2 项，覆盖上述回归及相邻测试。这些用例也包含在[桌面 Rust 全量结果](../PLAN.md)中。

```bash
cargo test --locked --offline -p znet-daemon --lib -- --test-threads=1 dns_resolver::tests forward::tests stale_snapshot desktop_links::tests
cargo test --locked --offline -p znet-daemon --bin znetd -- --test-threads=1 desktop_exits_wait shared_exit_reconciliation
```

实机记录应补充系统和构建版本、接管方式、脱敏网络条件、前后对照、耗时、原始证据位置与结论。保留“未测”“未复现”和“通过”三种不同结论。
