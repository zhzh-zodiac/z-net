# z-net 任务拆解与并行开发分配（Codex / atomcode-z）

配套文档：[ARCHITECTURE.md](./ARCHITECTURE.md) · [PLAN.md](./PLAN.md)

## 1. 并行协作原则（防冲突）

1. **先锁契约、再并行**：Wave 0 先落盘 `z-net/Cargo.toml` 与 `znet-core` / `znet-transport` 的公共 trait 签名并通过 `cargo check`，之后 Wave 1 两个开发代理按 crate 目录严格隔离并行，**不得修改对方负责的 crate**。
2. **参考不抄袭、纯 Rust 实现**：可参考 `../surge/surge-rs/crates/` 以及开源项目（`sing-box`、`anytls-go`、Mihomo）的协议与逻辑，一律用 Rust 自行实现，不引入 GPL Go 内核。
3. **每项任务自带单测验收**：每个 crate 交付时必须通过 `cargo test -p <crate>`，不靠“目测能跑”。

---

## 2. Wave 0：Workspace 与公共契约初始化（前置，串行执行）

- **建议执行方**：Codex（或由你先让我生成空骨架）
- **负责范围**：`z-net/Cargo.toml` + 8 个 crate 的 `Cargo.toml` / `src/lib.rs` 骨架 + `znet-core` 核心类型 + `znet-transport` 的 trait 定义
- **交付物**：
  - `znet-core`：`Endpoint`（`Overlay` / `Direct`）、`Target`（IP / Domain + Port）、`Outbound`（Direct / Socks5 / Http / AnyTls / PeerExit）、`SceneRuleGroup`（含 `enabled: bool`）、统一错误类型。
  - `znet-transport`：`StreamConn`（支持 `split_conn` 双向并发，参考 `../surge/surge-rs/crates/rea-net`）、`StreamAcceptor`、`Datagram`、`Transport` trait。
- **验收**：在 `z-net/` 下执行 `cargo check --workspace` 零错误通过。

---

## 3. Wave 1（M0 + M1）：核心模块并行开发

Wave 0 完成后，**Codex** 与 **atomcode-z** 按以下边界并行开发，零文件冲突：

### 分组 A：Codex（协议栈 + 传输层 + 代理引擎）

| 任务 | 负责 Crate | 具体内容 | 验收标准 |
| --- | --- | --- | --- |
| **C1** | `znet-transport` | 实现 `OsTransport`（TCP/UDP 拨号与监听，支持 macOS `IP_BOUND_IF` 物理接口绑定与回环直连）及内存 `MockTransport`（供脱离 EasyTier 做全链路测试） | 单元/集成测试验证 `OsTransport` 回环收发与 `MockTransport` 双向转发 |
| **C2** | `znet-stack` | 参考 `../surge/surge-rs/crates/rea-tcpip`，重写 **完整四元组** `smoltcp + AnyIP` TCP 终结器（修复原实现按 `(dst_ip, dst_port)` 去重导致并发同目标丢 SYN 的缺陷）+ UDP NAT 会话表 | 单测覆盖：同一目标 IP:Port 并发发起 10 条 TCP SYN 全部握手成功；UDP 双向编解码与超长包显式报错 |
| **C3** | `znet-proxy` | 参考 `../surge/surge-rs/crates/rea-proto-socks5` 与 `rea-proto-http`，实现**完全基于 `Transport` / `StreamConn`** 的 SOCKS5（TCP `CONNECT` + UDP `ASSOCIATE`）客户端/服务端、HTTP CONNECT 客户端/服务端，以及出口多端口分发骨架 | 用 `MockTransport` 跑通「SOCKS5 客户端 → SOCKS5 服务端 → 目标回显」TCP 与 UDP 端到端测试 |

### 分组 B：atomcode-z（EasyTier 覆盖网 + macOS 平台层 + 守护进程/CLI）

| 任务 | 负责 Crate | 具体内容 | 验收标准 |
| --- | --- | --- | --- |
| **A1** | `znet-overlay` | 引入锁定 commit 的 EasyTier 2.7（`easytier-core`，启用 `proxy-smoltcp-stack`、`no-tun`），封装实例生命周期、读取对端列表与子网路由、实现 `OverlayTransport`（对接 `data_plane_*` 虚拟 TCP/UDP socket） | 启动后系统不新增 EasyTier 自带 utun；能加入已有网络并读出对端 VIP 与旁路由发布的子网 CIDR |
| **A2** | `znet-platform` | 参考 `../surge/surge-rs/crates/rea-tun` 与 `rea-privhelper`，实现 macOS `utun` 帧读写、路由下发（虚拟网 CIDR > 家庭子网 > `0.0.0.0/1 + 128.0.0.0/1`）、DNS 接管与**退出逐项还原** | 启动接管后退出，`netstat -rn` 与 `scutil --dns` 与启动前逐项 diff 一致（除 utun 自身） |
| **A3** | `znet-daemon` + `znet-cli` | 组装单 TUN 收发循环、按目的地址分流（虚拟网/家庭子网走 EasyTier，互联网走 `znet-stack` → `znet-proxy`）、本地 UDS 控制 API、`znet-cli`（`status` / `net join` / `exit set` / `bench`） | `cargo check` 通过，待 Wave 1 合并后直接进入 macOS ↔ macOS 联调 |

---

## 4. Wave 2（M2）：多线路分流与替代 Clash（已完成，456 passed）

- Wave 2 + Wave 2.5 已全部验收通过（`cargo test --workspace`：456 passed / 0 failed / 1 ignored，零警告）。

---

## 5. Wave 3（M3）：Flutter 3 端 UI + Windows 平台层 + 无中心同步（并行拆解）

严格按目录隔离，三个任务包可完全并行、零文件冲突：

| 任务 | 负责目录 | 具体交付 | 验收标准 |
| --- | --- | --- | --- |
| **M3-A** | `z-net/apps/flutter/` | Flutter 3 端工程（macOS/Windows/iOS）、对接 `znetd` UDS JSON-Lines 协议客户端 + `MockDaemonClient`、4 块极简主视图（组网状态、场景一键开关卡片、出口与 `URLTest`、实时连接） | `flutter analyze` 零问题 + `flutter test` 全绿 |
| **M3-B** | `z-net/crates/znet-platform/` | Windows 平台层（Wintun 抽象、IP Helper 路由下发与逆序回滚、NRPT DNS 接管与还原、`IP_UNICAST_IF` / `NotifyIpInterfaceChange`、Windows 进程路径识别），全逻辑可在 macOS 宿主机单测验证 | `cargo test -p znet-platform` 全绿零警告 |
| **M3-C** | `z-net/crates/znet-daemon/` + `z-net/crates/znet-cli/` | 将 `SubprocessEasyTierProvider` 正式接进 `znetd` 启动与退出清理链路；实现无中心配置快照导出/导入同步（`export-snapshot` / `import-snapshot`）与共享线路发现元数据 | `cargo test -p znet-daemon -p znet-cli` 全绿零警告 |

---

## 6. Wave 3.5（方案 B）：Windows 真机单 TUN 闭环（串行锁接口 → 并行验收）

| 任务 | 负责目录 | 具体交付 | 验收标准 |
| --- | --- | --- | --- |
| **B1** | `z-net/crates/znet-platform/` + `znet-transport/` | 纯 Rust 动态加载 `wintun.dll`（Wintun 0.14.1 C ABI，零 C/bindgen 依赖）创建真实适配器与收发 IP 包；`znet-transport` 补齐 Windows `IP_UNICAST_IF` 物理网卡防环路绑定（大端序索引，回环跳过） | macOS & Windows `cargo test -p znet-platform -p znet-transport` 全绿零警告 |
| **B2** | `z-net/crates/znet-daemon/` + `apps/flutter/` | `znetd` 接通 Windows 真实 Wintun 主循环（探测物理网卡防环路 → 建 Wintun → 下发路由与 NRPT DNS → UDP:53 `FakeIpDns` + TCP/UDP `SceneRouter` 转发并写入 `ConnectionRegistry` → 退出逆序回滚还原）；Flutter 启动器支持真实 TUN 模式（有 `wintun.dll` + 管理员权限自动开真 TUN，否则回退空跑并明示） | `AtomCodeDev` 管理员运行 `znetd.exe` + 刷网页在「实时连接」看到真实连接，退出后 `route print` 与 NRPT 干净还原 |

---

## 7. 历史 Wave 0/1 提示词归档

### 发给 Wave 0 执行方（先跑这一条）
```text
阅读 z-net/ARCHITECTURE.md、z-net/PLAN.md、z-net/TASKS.md，只执行 Wave 0：
1. 在 z-net/ 下初始化 Cargo Workspace，创建 znet-core、znet-transport、znet-overlay、znet-platform、znet-stack、znet-proxy、znet-daemon、znet-cli 共 8 个 crate。
2. 在 znet-core 中定义好 Endpoint、Target、Outbound、SceneRuleGroup（含 enabled 字段）与核心错误类型。
3. 在 znet-transport 中定义好 StreamConn（含 split_conn，参考 ../surge/surge-rs/crates/rea-net）、StreamAcceptor、Datagram 与 Transport trait。
4. 其余 6 个 crate 仅保留最小编译骨架，不要提前实现业务逻辑。
5. 确保 `cargo check --workspace` 在 z-net/ 下完全通过。
```

### 发给 Codex（Wave 0 完成后执行）
```text
阅读 z-net/ARCHITECTURE.md、z-net/PLAN.md、z-net/TASKS.md，你是分组 A，只负责修改以下三个 crate：
- znet-transport（任务 C1）：实现 OsTransport（支持 macOS IP_BOUND_IF 绑定物理接口）与内存 MockTransport。
- znet-stack（任务 C2）：参考 ../surge/surge-rs/crates/rea-tcpip，重写完整四元组 smoltcp+AnyIP TCP 终结器（禁止按 dst_ip:dst_port 去重，必须支持同目标并发多连接）与 UDP NAT 会话表。
- znet-proxy（任务 C3）：参考 ../surge/surge-rs/crates/rea-proto-socks5 与 rea-proto-http，基于 Transport/StreamConn 实现 SOCKS5（TCP CONNECT + UDP ASSOCIATE）客户端与服务端、HTTP CONNECT 客户端与服务端。

约束：
- 严格不要修改 znet-overlay、znet-platform、znet-daemon、znet-cli。
- 不直接引入 GPL Go 代码，全部纯 Rust 实现。
- 为每个 crate 补齐单元与端到端测试，交付前确保 `cargo test -p znet-transport -p znet-stack -p znet-proxy` 全部通过。
```

### 发给 atomcode-z（Wave 0 完成后与 Codex 并行执行）
```text
阅读 z-net/ARCHITECTURE.md、z-net/PLAN.md、z-net/TASKS.md，你是分组 B，只负责修改以下四个 crate：
- znet-overlay（任务 A1）：引入锁定 commit 的 EasyTier 2.7（easytier-core，开启 proxy-smoltcp-stack 与 no-tun），封装实例管理、对端与子网路由读取，并实现 znet-transport 的 OverlayTransport。
- znet-platform（任务 A2）：参考 ../surge/surge-rs/crates/rea-tun 与 rea-privhelper，实现 macOS utun 读写、路由下发（虚拟网 > 家庭子网 > 0.0.0.0/1 + 128.0.0.0/1）、DNS 接管与退出完整还原。
- znet-daemon 与 znet-cli（任务 A3）：实现单 TUN 主循环、本地 UDS 控制 API，以及 status / net join / exit set / bench 子命令（与 znet-stack / znet-proxy 对接处先按公共 trait 编排）。

约束：
- 严格不要修改 znet-transport、znet-stack、znet-proxy 的内部实现。
- 严格验证 EasyTier 启动后不会创建系统 utun。
- 交付前确保 `cargo check --workspace` 与负责 crate 的单测通过。
```
