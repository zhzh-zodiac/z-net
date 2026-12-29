# z-net 系统架构

> 2026-12-29 对照 `v0.0.38`（`26f73a3`）之后的本地桌面候选代码。第 2 节说明实际转发路径，第 4 节说明同步、恢复和升级。自动化结果和仍需实机验收的项目分列在[实施计划](./PLAN.md)。

## 1. 平台分工与当前边界

z-net 让一台设备同时访问组网对端、家庭 NAS、本机服务和外部代理。桌面端由操作系统在两张虚拟网卡之间选路，移动端在一个隧道内按目标分流。Linux 可提供共享出口，也可作为手机接入家庭网络的网关。

| 平台 | 运行形态 | 已实现 | 尚未覆盖或待验收 |
| --- | --- | --- | --- |
| macOS arm64 | Flutter、`znetd`、CLI | EasyTier 原生 TUN、代理 `utun`、特权 helper、`libproc` 进程分流 | 双机出口、切网、异常退出后的路由与 DNS 还原待实机验收 |
| Windows x64 | Flutter、`znetd`、CLI | EasyTier 原生 TUN、Wintun、SCM 服务、IP Helper、NRPT | 与 macOS 双向共享、服务重启及覆盖升级待实机验收 |
| Linux x86_64 | 无头 `znetd`、CLI、可选只读 Web 面板 | 组网、共享出口、远程管理、可选 MobileGateway | 无本机代理接管。WireGuard 与 EasyTier 并行转发待实机验收 |
| iOS / iPadOS 17+ | Flutter Runner、PacketTunnel、两套 Rust XCFramework | 单隧道分类、WireGuard、基础 TCP 代理、订阅导入、原生控制入口 | 代理能力部分实现。签名、网关联调、混合模式和长稳待验收 |

Android 仅有接口与资源配额预留。当前不提供多个 EasyTier 网络同时在线、将 `peer-exit` 再次共享为出口、MITM、HTTP 脚本改写、规避检测功能或自营公共中继。

## 2. 桌面与 Linux 的网络路径

**规则只选一个逻辑出口，线路决定如何解析和连接。** 例如访问 `git.company.com` 命中“办公”。Mac 可以把“办公”配置成本机 SOCKS5，Windows 可以把它映射为指定有线网卡的直连。两个场景都只引用“办公”，无需在规则里写协议、网卡或 DNS。

### 2.1 系统选路与代理接管

[守护进程入口](./crates/znet-daemon/src/main.rs) 读取一份 `znet.toml`，可参考[桌面配置](./examples/znet.example.toml)和 [Linux 出口配置](./examples/znet.linux-exit.example.toml)。[配置模型](./crates/znet-daemon/src/config.rs) 校验网络、线路、规则引用和端口，再由 [Runtime](./crates/znet-daemon/src/runtime.rs) 装配规则、拨号器、订阅和测速组。桌面上的“组网”和“系统接管”各有独立生命周期。

```mermaid
flowchart TB
    OS["系统路由表"] -->|"组网 VIP 或已发布子网"| ET["EasyTier 原生 TUN"]
    OS -->|"本地更具体路由"| LAN["物理局域网"]
    OS -->|"代理接管路由"| T["z-net 代理 TUN"]
    T -->|"普通 A 查询"| F["本机分配 Fake-IP"]
    F -.->|"连接时还原域名"| I["识别连接目标与进程"]
    T -->|"TCP / UDP 业务"| I
    I --> R["规则按顺序匹配"]
    R -->|"一个线路名或组名"| P["LineRouter 取得具体线路"]
    P -->|"直连域名"| D["线路解析器查询真实 IP"]
    D --> O["物理传输或本机回环"]
    P -->|"直连已知 IP"| O
    P -->|"支持透传的外部代理"| X["将目标域名交给代理"]
    X --> O
    P -->|"PeerExit 经组网交给对端"| ET
    ET <--> M["组网对端 / 家庭旁路由"]
    ET -->|"对端请求共享端口"| E["校验授权，使用端口指定的线路"]
    E --> O
```

- **组网路径**由 `supervise_overlay` 托管 `easytier-core` 子进程。桌面包使用[配套内核](./patches/easytier/README.md)，将 EasyTier 底层连接与引导 DNS 约束到主物理出口，通过专属管道感知父进程退出。Linux 沿用原有启动方式。默认使用原生网卡（`no_tun = false`、`bind_device = true`）。默认监听端口为 `11010`，管理 RPC 位于 `127.0.0.1:15888`。EasyTier 管理虚拟 IP（VIP）、对端、直连或中继以及子网路由。
- **桌面接管路径**由 [tun_runner](./crates/znet-daemon/src/tun_runner.rs) 管理。代理网卡使用 `100.127.255.1/30`，接管 Fake-IP 地址段 `198.18.0.0/15` 和 IPv4 互联网路由 `0.0.0.0/1`、`128.0.0.0/1`。匹配更具体组网路由的 SSH、SMB 等流量直接走 EasyTier。暂停接管时可保留组网。
- **Linux 无头节点**使用 [LinuxHeadlessBackend](./crates/znet-daemon/src/linux_mode.rs)，不创建代理 TUN，不接管宿主机默认路由和系统 DNS。接管状态为 `Paused` 时组网和共享服务仍可工作。EasyTier 自行维护组网路由，可选的 WireGuard 网关另行配置接口和转发规则。

### 2.2 从连接到线路

下表按处理顺序列出已有职责。新增物理出口时，变化集中在线路装配与底层传输，保留规则语法和匹配顺序。

| 层次 | 输入与输出 | 现有实现与边界 |
| --- | --- | --- |
| 流量入口 | 接管到的报文 → TCP 连接或 UDP 会话 | [tun_runner](./crates/znet-daemon/src/tun_runner.rs) 将 DNS 查询与业务分开。系统直接送往 NAS 的流量不会经过这里 |
| 连接识别 | 目标地址 → `Target::Domain` 或 `Target::Ip`，必要时补进程信息 | [SceneRouter](./crates/znet-daemon/src/pipeline.rs) 使用本机 Fake-IP 映射恢复域名。此时无需探测出口或向上游查地址 |
| 规则匹配 | 已知的域名、IP、进程 → 一个 `outbound` | [RuleTable](./crates/znet-rules/src/lib.rs) 取首个命中项，未命中沿用默认出口。匹配不做网络 I/O，不读网卡、代理或 DNS 状态 |
| 线路选择 | 逻辑出口名 → 具体 `Line` | [LineRouter](./crates/znet-daemon/src/forward/router.rs) 查找命名线路或选择组成员。组内尝试其他节点沿用组策略，已选普通线路失败不重新匹配规则 |
| 解析与传输 | 具体线路 + 原始目标 → 连接或数据报 | [Line](./crates/znet-daemon/src/forward/line.rs) 按协议保留域名或调用解析器，再由 [Transport](./crates/znet-transport/src/transport.rs) 建立实际连接 |

### 2.3 一条线路如何组合

**线路由出口协议、底层传输和目标解析方式组合而成。** [Runtime](./crates/znet-daemon/src/runtime.rs) 在装配时为它确定协议、传输方式和目标解析方式。多个场景可以引用同一条线路，多条线路也可以复用相同的底层传输。

| 线路示例 | 出口协议 | 底层传输 | 业务目标如何解析 | 状态 |
| --- | --- | --- | --- | --- |
| 自动直连 | Direct | 当前主物理出口 | 直连解析器 | 已接入 |
| 办公 | Direct | 指定有线网卡 | 该接口的 DNS | 已接入，双网卡待实测 |
| 无线上网 | Direct | 指定 Wi-Fi | 该接口的 DNS | 已接入，双网卡待实测 |
| 公司 VPN | SOCKS5 | 回环 `127.0.0.1:1080` | 目标域名交给本机代理 | 已接入 |
| 外部代理 | HTTP CONNECT 或订阅协议 | 当前物理出口 | 支持透传时交给代理，具体能力取决于协议 | 已接入 |
| 家庭出口 | PeerExit（SOCKS5） | EasyTier 对端 VIP 与端口 | 域名交给对端线路处理 | 已接入，双机待验收 |

用家庭旁路由访问 NAS 依赖其发布的子网路由。借用它代理出网还需要共享端口与授权。两者分别验收。桌面首版只给 IPv4 直连增加指定网卡能力，范围限于进入代理 TUN 的流量。更具体的系统路由、未接管的 IPv6 和应用自行加密的 DNS 需分别判断。

[本机接口表](./crates/znet-daemon/src/desktop_links.rs) 将 `type = "direct-interface"` 的 `interface_id` 解析为当前物理接口、绑定传输和专用 DNS 解析器。接口可以没有默认网关。线路离线、绑定失败或缺少所需 DNS 时返回错误，其他出口不接替。命名线路可以共享同一绑定，严格线路不能加入跨出口重试组。旧 `direct.bind_interface` 保留原自动行为，需在本机重新选卡才能启用严格绑定。

### 2.4 分流后解析目标域名

**先保留域名，选定线路后再决定是否查询真实地址。** 对进入代理 TUN、适用 Fake-IP 的普通 IPv4 A 查询，[DNS 模块](./crates/znet-stack/src/dns/mod.rs) 只返回本机映射。应用随后连接该地址，[TCP](./crates/znet-daemon/src/forward/tcp_relay.rs) 和 [UDP](./crates/znet-daemon/src/tun_common.rs) 恢复域名，再匹配场景。直连线路调用装配时传入的解析器，支持域名的代理直接传递域名。代理服务器自身若需要解析，使用到达代理的底层网络。

- **已知真实 IP** 直接按现有信息选路，跳过目标解析。不会为了匹配 IP 规则提前查询域名，解析结果也不触发第二轮选路。
- **提前需要真实地址** 命中 `fake-ip-filter` 等例外时，DNS 转发先于业务连接。后续可能只剩 IP，无法依赖原域名或未来的进程。指定网卡直连只允许显式指定的精确域名提前解析。返回的 IPv4 地址必须单独命中同一场景，写回前再确认该网卡的 DNS 仍有效。详见[专项方案](./docs/DESKTOP-SYNC-AND-RECOVERY-DESIGN.md)第 1.3 节。
- **直连解析与重试** [解析器](./crates/znet-daemon/src/dns_resolver.rs) 按出口和上游代次隔离缓存与在途请求。有效的 NXDOMAIN 或无 A 记录单独分类，给同一策略的备选应答短暂机会。多 A 应答按记录链的最短 TTL 缓存，零 TTL 不缓存。TCP 在同一次拨号预算内按序尝试地址，仍使用选中的线路。诊断区分 DNS 否定、解析超时和 TCP 失败。
- **组网域名** 默认 `et.net` 走 EasyTier MagicDNS（`100.100.100.101:53`），保持独立。

### 2.5 分流、防环路与共享出口

- **旁路与分流** 通过 [旁路规则](./crates/znet-daemon/src/bypass.rs) 处理回环、Docker vpnkit 和 aTrust 网关等目标。场景按启用状态匹配域名、IP、进程名或路径。规则、场景或出口变更后，连接注册表负责关闭受影响的连接，并按需刷新 DNS 缓存。启用严格私网规则时保留更具体的手工旁路。若需改变系统大网段旁路，接管会重建，预览会提示连接全部中断。
- **订阅与测速** 由 [订阅管理](./crates/znet-daemon/src/subscriptions.rs) 维护。订阅已启用、允许导入规则且缓存有可用规则时，生成托管场景组。订阅场景组互斥，可单独开关组内规则。节点、地区、筛选结果和场景入口共享延迟数据。手动测速与切换当前出口是两个操作。
- **TCP 与 UDP** 分别使用四元组 `smoltcp` TCP 终结器和 UDP 转发。直连真实 IP 的 UDP 可复用 Cone NAT 映射并进行地址过滤与端口扇出限制。代理 UDP 取决于线路能力，例如 SOCKS5 UDP ASSOCIATE、AnyTLS UoT。HTTP CONNECT 仅提供 TCP。
- **共享线路** 由 `daemon.shared_exits` 等配置驱动 [出口服务](./crates/znet-daemon/src/exit_server.rs)。每个端口映射一条线路，全局 ACL 默认只允许回环。单出口指定对端清单时使用该清单，并继承全局 SOCKS5 凭据。真实原生 TUN 需核实 VIP 已在本机接口生效，发现服务只公布已监听出口。后台快照超过 10 秒未刷新时停止沿用旧的在线列表与路由，撤回依赖该快照的服务，恢复后重新核对。

## 3. Rust 工作区与依赖边界

[Cargo 工作区](./Cargo.toml) 包含 19 个 crate。默认禁止 `unsafe_code`，平台、传输和两套 FFI 在各自清单中显式放开，并要求 `unsafe_op_in_unsafe_fn = "deny"`。

### 3.1 传输、协议与规则

| Crate | 当前职责 |
| --- | --- |
| [`znet-core`](./crates/znet-core) | 目标、端点、线路、场景、错误及端口常量 |
| [`znet-transport`](./crates/znet-transport) | `Transport` 流与数据报接口、`OsTransport`、测试传输和平台网络接口 |
| [`znet-stack`](./crates/znet-stack) | TCP 终结、UDP 包编解码、Fake-IP DNS、按平台配置内存与 MTU 上限 |
| [`znet-rules`](./crates/znet-rules) | 无 I/O 的规则编译、匹配和热替换。进程归属与 DNS 由调用方提供 |
| [`znet-proxy`](./crates/znet-proxy) | 出站协议、转发、出口准入、URLTest 与节点延迟缓存。Hysteria2 由 feature 控制 |
| [`znet-sub`](./crates/znet-sub) | 订阅拉取、格式解析、节点与规则缓存模型，运行时装配由 daemon 负责 |

桌面接管的普通直连共用当前物理接口，macOS 使用 `IP_BOUND_IF`，Windows 使用 `IP_UNICAST_IF`。Linux 无头模式保留宿主机选路，以兼容多网卡和策略路由。

**现状限制**　[示例配置](./examples/znet.example.toml) 的 `bind_interface` 能被读取，但 [Runtime](./crates/znet-daemon/src/runtime.rs) 仍给直连线路传入相同的传输对象和解析器，[直连构造](./crates/znet-daemon/src/forward/line.rs) 未应用该字段。真实 IP 直连 UDP 的套接字复用也还未区分物理出口。按线路装配及隔离资源是本次改动重点，规则语法保持不变。

### 3.2 组网、平台与服务

| Crate | 当前职责 |
| --- | --- |
| [`znet-overlay-api`](./crates/znet-overlay-api) | EasyTier 配置、对端和路由模型、Provider 与数据面契约，含预留的 `OverlayPacketPlane` |
| [`znet-overlay`](./crates/znet-overlay) | 子进程生命周期、CLI 状态解析、组网传输实现 |
| [`znet-platform`](./crates/znet-platform) | 系统网卡、路由与 DNS、进程识别、网络变化监听、恢复和服务支持 |
| [`znet-daemon`](./crates/znet-daemon) | `znetd` 运行时、接管与组网监督、转发、控制 API、共享、远程管理、移动网关、监控与更新调度 |
| [`znet-cli`](./crates/znet-cli) | 本机控制、配置检查、网络与线路管理、测速、诊断、统计和升级 |

默认原生 TUN 路径下，`refresh_overlay_transport` 根据实时 VIP 查找接口索引，使用 `OverlayOsTransport` 定向拨号。绑定不可用时阻断该组网路径，避免流量回到代理 TUN。Provider 若提供独立数据面则使用 `OverlayTransport`。仓库保留兼容接口，桌面和 Linux 的常规启动不依赖 `no-tun` 门户。

### 3.3 观测、更新与移动端

| Crate | 当前职责 |
| --- | --- |
| [`znet-telemetry`](./crates/znet-telemetry) | 轻量计数器、统计模型、流量增量环，不依赖 SQLite |
| [`znet-metrics`](./crates/znet-metrics) | 采样、波形、历史连接、SQLite WAL 分层存储、保留期限与配额 |
| [`znet-diagnostics`](./crates/znet-diagnostics) | 有界事件采集、故障聚合、告警与恢复状态 |
| [`znet-updater`](./crates/znet-updater) | 更新清单、版本判断、签名与摘要校验、下载、Linux 替换与回滚 |
| [`znet-engine`](./crates/znet-engine) | 单隧道 IP 分类、DNS 分派、批次与资源预算、可选 WireGuard 引擎。宿主负责 I/O |
| [`znet-profile`](./crates/znet-profile) | 移动配置校验、网段冲突检查、密钥引用、配置代际编解码与完整性检查 |
| [`znet-host-ffi`](./crates/znet-host-ffi) | 主应用的 C 接口，提供订阅解析、配置编译与校验、历史指标查询 |
| [`znet-mobile-ffi`](./crates/znet-mobile-ffi) | 隧道扩展的 C 接口，管理引擎、包批次所有权、WireGuard 收发、TCP 和 DNS 处理 |

## 4. 控制、运维与退出恢复

[Flutter 客户端](./apps/flutter/lib) 共享界面和业务控制器。桌面通过 [DaemonClient](./apps/flutter/lib/daemon_client.dart) 与本机服务交换逐行 JSON。移动端通过 [MobileDaemonAdapter](./apps/flutter/lib/application/mobile_daemon_adapter.dart) 和原生通道驱动 PacketTunnel。本机命令仅覆盖隧道启停、线路切换、订阅列表与导入、连接查询等子集。CLI 使用本机控制接口，可选 Web 面板只提供监控。

| 入口 | 默认位置 | 职责与限制 |
| --- | --- | --- |
| 本机控制 | Unix 域套接字或 Windows 回环 TCP | Unix 检查套接字权限和调用方身份，TCP 使用 HMAC 挑战应答 |
| 移动管理 | WireGuard 网关地址 TCP `10797` | Linux 显式启用，按已登记设备、管理权限和目标清单授权 |
| 对端管理 | EasyTier VIP TCP `10798` | 按配置启用，校验对端、密钥和[远程命令白名单](./crates/znet-daemon/src/api/remote.rs)。远程应用更新仅支持 Linux |
| 组网测速 | VIP `10799` | 已知对端之间测 RTT、抖动和上下行带宽，独立于订阅节点测速 |
| 出口发现与共享 | VIP `10800`、默认出口 `10801` | 发现服务公布出口与远控能力，实际端口和授权取决于运行配置 |

- **跨设备配置**　[同步模块](./crates/znet-daemon/src/sync/mod.rs) 从白名单生成 v2 包，支持文件、已授权设备的一次性只读拉取与[旧快照](./crates/znet-daemon/src/snapshot.rs)兼容输入。只允许接收端本机执行预览、提交和撤销。旧版已过滤的内容无法恢复。旧快照整份导入与新同步入口分开。
- **网络恢复**　[网络循环](./crates/znet-daemon/src/tun_runner.rs) 按物理出口和组网会话失效范围处理连接、UDP 与 DNS。宿主机接管前先写[恢复记录](./crates/znet-daemon/src/recovery.rs)，恢复时按身份和当前值逆序核对。启动和独立修复先于业务配置与驱动加载。未能确认归属时保留记录并阻止新接管。
- **观测与更新**　CLI `top`、Flutter 和只读 Web 展示指标。桌面独立服务与界面可分别自启。更新器核对版本、清单、摘要及已配置的验签公钥。[客户端](./apps/flutter/lib/desktop_upgrade.dart)区分只换界面、替换自管后台与服务安装。[后台交接](./crates/znet-daemon/src/handoff.rs)核对实例、配置、接管和组网状态。Linux 保留原有升级机制。

### 4.1 桌面端如何管理线路

以下能力只面向 macOS 和 Windows。配置变更、物理网络变化、系统还原和升级分别处理。每条业务连接只走第 2 节的路径。

| 操作 | 负责的部分 | 保持不变的部分 |
| --- | --- | --- |
| 同步规则 | 本机预览 v2 文件或获准拉取的内容，映射逻辑线路，核对引用和 DNS 依赖。启用分组时逐项检查子场景。原子保存后可撤销最近一次，撤销前复核原线路及成员定义 | 不复制网卡标识、DNS、凭据、组网身份和共享权限 |
| 换网或拔线 | 平台通知和巡检更新物理接口。自动线路跟随主出口，严格直连只用指定接口。按受影响范围清理连接、UDP 复用和真实 DNS 缓存。离线等待时可取消自动恢复，重连后核对路由和 DNS。切网或唤醒检查被新配置打断时重新检查 | 不改场景、线路引用和持久开关。只有重建整个接管时才允许全局中断 |
| 异常退出 | 核对受管进程及宿主机 DNS、NRPT、路由归属，串行还原。重试只处理尚未恢复的项，恢复完成前阻止重复接管 | 保留第三方变更，避免覆盖网络偏好 |
| 客户端或服务升级 | 升级与回退均核对操作号、归属、目标版本和实际状态。其他操作占用交接时拒绝确认。离线时保留备份，待联网后复核 | 只升级界面时保留独立服务。不能把严格线路降级为自动直连 |

严格网卡线路与授权拉取是桌面能力。上一版缺少交接协议，不能自动停掉无法核实的旧后台或把严格线路静默降级。系统恢复、服务迁移和双机转发仍需独立验收。见[桌面专项设计](./docs/DESKTOP-SYNC-AND-RECOVERY-DESIGN.md)、[五项复验记录](./docs/DESKTOP-POST-ARCHITECTURE-RECHECK.md)和[实施计划](./PLAN.md)第 3.1 节。

## 5. iOS / iPadOS 与 Linux MobileGateway

### 5.1 应用与隧道的职责

```mermaid
flowchart TB
    APP["Flutter Runner + Swift"] --> HOST["Host FFI 解析订阅并编译配置"]
    HOST --> STORE["App Group 配置与 Keychain 密钥引用"]
    STORE -.-> NE["PacketTunnel 扩展"]
    IP["系统 IP 包"] --> NE
    NE --> ENG["Mobile FFI + znet-engine 分类"]
    ENG -->|"受保护网段 / 内网 DNS"| WG["WireGuard 隧道"]
    WG --> GW["Linux MobileGateway"]
    GW --> LAN["家庭 LAN / EasyTier VIP"]
    GW --> MGMT["网关管理 / 授权对端管理"]
    ENG -->|"代理流量"| PROXY["本地 DNS 与 TCP 处理"]
    PROXY --> TCP["SOCKS5 / HTTP CONNECT"]
```

图中网关路径已接线，手机到 Linux 的真实转发仍待验收。移动端没有本地 EasyTier 子进程。

1. **主应用** 通过 [ProfileImporter](./apps/flutter/ios/Runner/ProfileImporter.swift) 解析订阅并编译配置。在线订阅使用 HTTPS。代理凭据保存在共享钥匙串，管理令牌由主应用单独保管。首次导入且没有已有配置时使用 `proxy-only`，不会自动创建网关配置。
2. **配置切换** 经过 [ConfigTransaction](./apps/flutter/ios/ZNetAppleControlKit/ConfigTransaction.swift) 的 `desired → prepared → applied → committed` 四阶段。离线变更先写期望配置，扩展应用网络设置后提交生效指针，并保留可回退的上一代配置。
3. **隧道扩展** 通过 [PacketTunnelProvider](./apps/flutter/ios/PacketTunnel/PacketTunnelProvider.swift) 和 [PacketFlowBridge](./apps/flutter/ios/PacketTunnel/PacketFlowBridge.swift) 读写 IP 包。Rust 做分类、WireGuard 封装、TCP 和 DNS 处理，Swift 负责系统网络设置和实际连接。扩展与主应用分开构建，[依赖检查](./scripts/check-mobile-deps.sh) 限制 SQLite、订阅、更新及 QUIC/H3 等依赖进入扩展。

### 5.2 三种模式的实现范围

| 模式 | 已接入的处理路径 | 当前限制 |
| --- | --- | --- |
| `gateway-only` | 受保护网段经 WireGuard 到 Linux。可配置默认流量也走网关 | 需预置网关、设备隧道地址、密钥和目标路由。家庭网段、内网 DNS 与 VIP 待联调 |
| `proxy-only` | 本地 Fake-IP DNS、TCP 终结、单条 SOCKS5 或 HTTP CONNECT 线路 | 能导入订阅不代表所有节点可用。通用 UDP、更多协议及订阅规则执行待开发 |
| `hybrid` | 共用一个隧道，受保护目标优先走网关，其余交给轻代理。分类器在网关不可用时丢弃受保护流量 | 继承轻代理限制。网关真实失联时的行为、并发、切网与内存峰值待实测 |

`mesh-native` 仅预留特性开关和接口。移动端的完整历史遥测、旧配置回收、Widget 与控制中心入口仍待开发。原生控制器已有按需连接方法，应用入口尚未接通。

### 5.3 网关部署与联调边界

[部署脚本](./scripts/setup-linux-mobile-gateway.sh) 配置 Linux 内核 WireGuard、nftables 转发及回程 SNAT。未指定目标网段时只开放管理与内网 DNS。三层转发按出口和目标网段配置，对所有未撤销的设备生效。[网关服务](./crates/znet-daemon/src/mobile_gateway.rs) 默认关闭，启用后检查接口及设备公钥与 AllowedIPs 映射，处理内网 DNS 和管理请求。管理其他节点时，网关检查设备权限和目标在线状态，手机再独立校验目标对端的 HMAC。

**待解决的默认配置差异**

[移动代理](./crates/znet-mobile-ffi/src/proxy.rs) 识别 UDP 目的端口 `53`，内网查询交给 WireGuard 时保留原包。[网关默认配置](./crates/znet-daemon/src/config.rs) 和[部署示例](./docs/IOS-TASKS.md) 使用 UDP `5353`，脚本按配置端口放行，未见 `53 → 5353` 映射。按默认配置存在内网域名解析失败的风险，尚未实机复现。端口对齐与回归要求见实施计划。

## 6. 相关文档

- [实施计划与验收记录](./PLAN.md) · [桌面同步、多网卡与恢复设计](./docs/DESKTOP-SYNC-AND-RECOVERY-DESIGN.md) · [界面设计](./UI-DESIGN.md) · [历史设计归档](./docs/archive/README.md)
- [远程管理](./docs/REMOTE-CONTROL-DESIGN.md) · [组网测速](./docs/SPEEDTEST-DESIGN.md) · [开机自启](./docs/AUTO-START-DESIGN.md)
- [在线更新设计](./docs/ONLINE-UPDATE-DESIGN.md) · [更新实现与验收范围](./docs/ONLINE-UPDATE-IMPLEMENTATION.md)
- [移动架构与量化目标](./docs/IOS-ARCHITECTURE-PLAN.md) · [移动工作包与本地记录](./docs/IOS-TASKS.md) · [Flutter 原生通道](./apps/flutter/MOBILE-BRIDGE.md)
- [未决事项与历史决策](./OPEN-QUESTIONS.md) 中较早的方案以当前代码和对应专题的后续决策为准。
