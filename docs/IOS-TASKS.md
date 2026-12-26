# z-net iOS / iPadOS 研发任务拆解与验收看板

> 配套方案：[`docs/IOS-ARCHITECTURE-PLAN.md`](./IOS-ARCHITECTURE-PLAN.md)\
> 执行策略：按 Wave 增量推进，每个 Wave 必须通过 **编译 + 单元/集成测试 + 桌面零回归 + 依赖树红线审计** 后再进入下一 Wave。

---

## Wave 总览

| Wave | 名称 | 对应里程碑 | 状态 | 验收门禁 |
| --- | --- | --- | --- | --- |
| **WP1** | Rust 内存配额参数化、协议 Feature 隔离与 `PlatformNetwork` 接缝 | M0 / M1 基础 | `DONE` | `cargo test --workspace`（1016 passed, 0 failed）；`znet-proxy --no-default-features` 无 `quinn`/`h3` |
| **WP2** | 抽离 `znet-rules`、`znet-telemetry`、`znet-overlay-api`（切断重型依赖） | M1 | `DONE` | `znet-telemetry` 仅依赖 `serde`；`znet-sub` 零 `quinn`/`h3`；`cargo test --workspace`（1020 passed, 0 failed） |
| **WP3** | 落地 `znet-engine`（含 `boringtun` + Hybrid L3 分类器 + DNS Dispatcher）、`znet-profile` 与双 FFI（`znet-mobile-ffi` / `znet-host-ffi`）+ `XCFramework` 构建 | M0 / M1 | `DONE` | `scripts/check-mobile-deps.sh` 全绿；两套 iOS `.xcframework` 真机+模拟器实测构建通过且 Extension 零 `sqlite3_` 符号；`cargo test --workspace`（1036 passed, 0 failed） |
| **WP4** | Linux `MobileGateway` 角色：WireGuard 内网管理入口、DNS 转发器与网关部署脚本 | M0 / M1 | `DONE` | WP4 专项 7 项通过，全量 1043 通过、0 失败、3 忽略。Linux 实机 L3 验收待执行 |
| **WP5** | `apps/flutter` 桌面/移动解耦（`bootstrap` / `application` / `services` / `CredentialStore`）与四档响应式布局 | M1 / M3 | `DONE` | `flutter analyze` 0 问题；`flutter test` 195/195 全绿（桌面 185 零回归 + 移动 10）；零新增依赖 |
| **WP6** | iOS `PacketTunnel` Extension、`ZNetAppleControlKit`、App Group 四阶段事务、真机 M0 Spike（S0–S8）与 Apple 原生入口 | M0 / M2 / M3 | `DONE (本地构建验收)` | `PacketTunnel.appex` 真机+模拟器 `xcodebuild` 双 `BUILD SUCCEEDED` 且零 `Flutter`/`sqlite3_` 符号；`Runner` Swift/OC 编译与符号导出通过（仅剩本机 Xcode 下载 `iOS 26.5` Platform 编译 storyboard）；真机 M0/M2 实测待组织签名后执行 |

---

## WP1 详细任务清单（已验收完成）

- [x] **WP1-1**：`crates/znet-stack` 内存与 MTU 参数化
  - 新增 `StackLimits`（`socket_buf_bytes`、`max_established_conns`、`max_pending_listeners`、`device_queue_depth`、`dns_max_entries`、`udp_mtu`），内置 `desktop_default()`、`ios_proxy_only()`、`ios_hybrid()`、`android_default()` 预设；
  - `QueueDevice::with_limits`、`TcpTerminator::with_limits`、`FakeIpDns::with_limits` 接入参数化上限，保持既有 `new()` / `with_local()` 100% 向后兼容；
  - 补齐 `udp.rs` 动态 MTU 接口与参数化限额单元测试。
- [x] **WP1-2**：`crates/znet-daemon/src/forward/tcp_relay.rs` 全局信号量实例化
  - 将进程级静态 `TCP_BYTES`（64 MiB）改造为每实例可注入的 `RelayBudget`（含 `max_bytes`、`queue_depth`、`reader_buf_bytes`，且将 Reader 缓冲计入预算），提供 `desktop_default()`、`ios_proxy_only()`、`ios_hybrid()` 预设；
  - 新增多实例隔离与 drop 释放许可单元测试。
- [x] **WP1-3**：`crates/znet-proxy` 协议 Feature 隔离 + `znet-transport` `PlatformNetwork` 接缝 + `[profile.mobile-release]`
  - 将 `hysteria2`（`quinn`、`quinn-proto`、`h3`、`h3-quinn`、`blake2`、`bytes`）改为 `znet-proxy` 可选 feature（`default = ["hysteria2"]` 保持桌面零破坏），`cargo check -p znet-proxy --no-default-features` 编译通过且依赖树不含 `quinn`/`h3`；
  - 在 `crates/znet-transport` 新增 `trait PlatformNetwork`（预留 `protect_raw_fd`、`network_generation`）及 `NoopPlatformNetwork` 实现；
  - 在根 `Cargo.toml` 新增 `[profile.mobile-release]`。

---

## WP3 详细任务清单（当前执行中）

- [x] **WP3-A**：落地 `crates/znet-engine` 与 `crates/znet-profile`
  - `znet-engine`：默认 feature 为空，支持 `gateway`（`boringtun::noise::Tunn`）、`proxy-lite`、`mesh-native`、`hysteria2`；落地 `EngineMode`（`GatewayOnly` / `ProxyOnly` / `Hybrid`）、`EngineLimits`、`L3Classifier`（受保护内网 fail-closed）、`DnsDispatcher`（MagicDNS/内网后缀/Bootstrap/Fake-IP）、`WireGuardTunnel`（含双向握手与加解密回环测试）、`ZnetEngine` 批次收发与生命周期状态机；
  - `znet-profile`：Host 侧移动配置模型（仅存 `key_refs` 不存明文密钥）、CIDR 合并去重与 128 条软限校验、进程规则兼容性硬阻断、网段冲突检测与带 SHA-256 校验的 `CompiledGeneration`（`generation-N.bin`）编解码。
- [x] **WP3-B**：落地 `crates/znet-mobile-ffi`、`crates/znet-host-ffi` 与 iOS `XCFramework` 构建脚本
  - `znet-mobile-ffi`：Extension 专用 C ABI（`include/znet_mobile.h`、显式批次所有权、`engine_id` 隔离、`stopping` 排空），依赖树严禁含 `rusqlite`/`znet-sub`/`znet-updater`/`quinn`/`h3`；
  - `znet-host-ffi`：Host App 专用 C ABI / `dart:ffi`（封装 `znet-profile` / `znet-sub` / `znet-metrics` SQLite）；
  - 安装 `aarch64-apple-ios` & `aarch64-apple-ios-sim` Rust targets，落地 `scripts/build-ios-xcframework.sh` 并实测真机+模拟器交叉编译。

## WP4 Linux MobileGateway

### 配置与运行

默认关闭且省略整个配置段。启用前准备一个与 EasyTier、LAN、Fake-IP 均不重叠的隧道网段。以下示例需替换手机公钥，并向 znetd 提供包含 64 位十六进制字符的环境变量。设备私钥只留在设备上。非默认配置由 daemon 以 0600 保存，快照和 Web 指标不导出设备清单或密钥。

```toml
[daemon.mobile_gateway]
enabled = true
interface = "wg-znet0"
listen_ip = "10.250.0.1"
tunnel_cidr = "10.250.0.0/24"
control_port = 10797
dns_port = 5353
secret = "env:ZNET_MOBILE_GATEWAY_SECRET"
dns_internal_suffixes = ["et.net"]
magic_dns_upstream = "100.100.100.101:53"
lan_dns_suffixes = ["home.arpa"]
lan_dns_upstreams = ["192.168.1.1:53"]

[[daemon.mobile_gateway.devices]]
id = "phone"
name = "Phone"
public_key = "<手机的 WireGuard base64 公钥>"
tunnel_ip = "10.250.0.2"
revoked = false
allow_remote_control = true
allowed_forward_peers = ["10.144.0.8"]
```

Linux 需要内核 WireGuard、wg、iproute2、nftables、flock、Python 3.11+、可写 /run 和 CAP_NET_ADMIN。使用已启动的 EasyTier 原生 TUN。无特权容器、仅 --no-tun 和无公网入口的纯 CGNAT 不在首版直连支持范围。提前配置可达的外层 UDP 端口、宿主机防火墙和目标网段路由。开启三层转发时需预先启用对应 IP 协议族的 forwarding，脚本只检查全局开关，避免改变其他接口的行为。

```bash
# 参数依次为配置、0600 的网关私钥文件、EasyTier TUN、外层 UDP 端口、可选的出口与目标网段
sudo scripts/setup-linux-mobile-gateway.sh /etc/znet/znet.toml /etc/znet/wg.key tun0 51820 tun0=10.144.0.0/24 eth0=192.168.1.0/24
sudo scripts/teardown-linux-mobile-gateway.sh wg-znet0
```

- 不传目标网段时只开放网关管理和内网 DNS。传入的三层转发范围对所有未撤销设备生效，按出口与目的网段限制并做回程 SNAT。禁止直接转发 TCP 10798。脚本保留宿主机其他防火墙策略，不接管默认路由或系统 DNS。重复部署会短暂中断自有接口，卸载按接口别名和 nft 表标记核验所有权。
- 新增、撤销、换钥或复用地址时先停用旧入口，再重跑 setup 并重启 daemon，确保内核与配置同步。Linux 监听前通过 `wg show ... allowed-ips` 核验每个活动设备的公钥与 /32 或 /128 映射，TCP 和 UDP 均绑定指定接口与 IP。
- UDP DNS 仅接收已登记且未撤销设备的单问题 IN 查询。内部后缀优先，家庭域名仅用配置的 LAN DNS，其他域名返回 REFUSED，上游不可用返回 SERVFAIL。未授权来源静默丢弃。
- 管理入口要求设备管理权限及网关 HMAC，复用 Admission 和 Remote 白名单。转发时首个签名请求体为 `{"mobile_forward":"10.144.0.8:10798"}`。网关检查设备目标清单、在线状态和端口，经 overlay-os 拨号，成功后直接透传 Peer challenge、一条签名请求和一条签名响应（6 MiB / 8 MiB）。手机独立验证 Peer HMAC，目标 Peer 仍需允许网关的 EasyTier VIP。网关不接收目标密钥。拒绝转发时关闭连接。

### WP4 验收记录（2026-12-22）

- macOS 上 `cargo test -p znet-daemon mobile_gateway` 7 项通过，覆盖保存权限、配置校验、公钥与地址映射、来源与管理 ACL、在线 Peer 授权、双 HMAC 透明转发及 UDP 回环。Peer 使用模拟传输，DNS 使用本地模拟上游。
- `cargo test --workspace` 1043 通过，0 失败，3 忽略（Hysteria2 外部服务、真实 utun、VLESS Vision 实网）。原有远控认证、限流、重绑和快照测试通过。未改动 `remote_peer_online()`、`serve_remote` 或 LinuxHeadlessBackend 实现。
- Linux x86_64 musl 交叉 `cargo check -p znet-daemon`、移动依赖审计、两份脚本的 `bash -n`、WP4 Rust 文件格式检查及 `git diff --check` 通过。继承 workspace 的 unsafe 禁令。脚本配置生成离线核验通过。
- Linux 实机待验收。连续执行两次 setup，核对内核 peer、独立 nft 规则、手机管理与内网 DNS、LAN 和 EasyTier 回程 SNAT、撤销与换钥，再连续 teardown 两次核对接口和规则已清除。对照部署前后的宿主机默认路由及系统 DNS。尚未实测 LinuxHeadlessBackend 与真实 WireGuard 并行运行。

## WP5–WP6 后续任务预览

- **WP2**：从 `znet-proxy` 拆出 `znet-rules`；从 `znet-metrics` 拆出无 SQLite/无 `znet-platform` 的 `znet-telemetry`；从 `znet-overlay` 拆出 `znet-overlay-api`（新增 `OverlayPacketPlane` trait）；切断 `znet-sub` 对 `quinn`/`h3` 的传递依赖。
- **WP3**：新建 `znet-engine`（L3 分类器 + `gateway-only`/`proxy-only`/`hybrid` + `boringtun::noise::Tunn` + DNS Dispatcher）、`znet-profile`、`znet-mobile-ffi`（显式批次所有权 + `engine_id` + stopping 排空）、`znet-host-ffi`（`dart:ffi`）及 `scripts/build-ios-xcframework.sh`。
- **WP5**：重构 `apps/flutter/lib/`（`bootstrap/`、`application/`、`services/`、`CredentialStore`、`RemoteControlTransport`）并实现 Compact / Medium / Expanded / Large 四档响应式 UI。
- **WP6**：在 `apps/flutter/ios/` 接入 `PacketTunnel` Extension、`ZNetAppleControlKit`、App Group 四阶段配置事务、`NWPathMonitor`、Widget / Control Center / App Intents，并执行真机 M0/M2 量化门禁测试。

## WP6 本地记录（2026-12-22，IN_PROGRESS）

### 工程与控制面

- Runner、PacketTunnel 和共享静态库 ZNetAppleControlKit 以 iOS 17 为基线。工程保留 SwiftPM 和单 Scene，Runner 依赖并嵌入 PacketTunnel。共享库及扩展启用 APPLICATION_EXTENSION_API_ONLY。Flutter 四通道和三个 App Intents 使用同一协调器。
- 订阅导入通过 Host FFI 编译并回读校验，代理凭据按不可变引用写入共享 Keychain，管理密钥限定在 Runner 私有组。离线只发布 desired，启动或热应用时由 Provider 独占提交 active。旧引擎保留到网络设置和提交成功，回退前复核撤销标记。
- 原有 drain_outbound 返回待处理的路由任务。补充移动 FFI 对接 boringtun、smoltcp 和 Fake-IP DNS，禁止把原始出站包作为响应写回。可选 gateway.client_ipv4、client_ipv6 和 management 由 Host 校验，管理网关必须在非默认 WireGuard 网段内，管理 Peer 必须在 EasyTier 网段内。

### 本地验收

| 检查 | 结果 |
| --- | --- |
| bash scripts/build-ios-xcframework.sh --profile dev | 两套 arm64 真机和模拟器 XCFramework 已同步到 apps/flutter/ios/Frameworks，git check-ignore 已确认忽略 |
| plutil、git diff --check | 工程、Info.plist 和 entitlements 语法检查通过 |
| flutter analyze --no-fatal-infos、flutter test | 无分析问题，195 通过，0 失败。使用临时可写的同版本 Flutter SDK，Flutter 测试使用模拟通道 |
| cargo test --offline --locked -p znet-profile -p znet-host-ffi -p znet-mobile-ffi --features znet-mobile-ffi/gateway,znet-mobile-ffi/proxy-lite | 14 通过，0 失败，含批次所有权、WG 握手首包、DNS 响应和管理地址校验 |
| Xcode SDK 独立编译链接 | swiftc、clang 分别针对 arm64-apple-ios17.0 和 arm64-apple-ios17.0-simulator 链接共享库、PacketTunnel 和 Runner。两组独立 Mach-O 经 otool -L、nm -gU 和 nm -u 检查，扩展无 Flutter、sqlite3_、znet_host_，Runner 导出 znet_host_parse_subscription 和 znet_host_string_free |
| flutter build ios --simulator --no-codesign | 未通过。沙箱内 CoreSimulator 不可用，SwiftPM 解析报 sandbox_apply: Operation not permitted |
| xcodebuild 真机 Debug 无签名 | 未通过。沙箱内 Xcode 报 Runner.xcworkspace is not a workspace file，加载 project 也受 SwiftPM 沙箱限制。未确认完整构建、资源打包、App Intents 元数据及嵌套 appex |

具备 Xcode 服务权限后，从仓库根执行以下门禁。每次均对本次产出的应用包检查，独立 Mach-O 检查不能替代此步骤。

```bash
set -e
bash scripts/build-ios-xcframework.sh --profile dev
(cd apps/flutter && flutter build ios --simulator --no-codesign)
bash scripts/check-ios-products.sh apps/flutter/build/ios/iphonesimulator/Runner.app
xcodebuild -workspace apps/flutter/ios/Runner.xcworkspace -scheme Runner -sdk iphoneos -configuration Debug CODE_SIGNING_ALLOWED=NO build
```

再将上述真机构建日志中的 Runner.app 路径传给 bash scripts/check-ios-products.sh，检查 Runner 和 PlugIns/PacketTunnel.appex/PacketTunnel。

### 尚未闭环

- 当前代理路径支持 SOCKS5、HTTP CONNECT 的 TCP 及 UDP Fake-IP DNS。其他代理协议、通用 UDP、订阅规则实际执行、完整遥测环和旧代际清理仍待实现。在线订阅要求 HTTPS。网关需要预先配置数字 IP 端点、设备隧道地址和共享密钥，订阅导入不会创建网关。Widget 和 Control Center 留在 M3。
- S0–S2 需组织账号替换示例 Bundle ID、配置 NetworkExtension、App Group、共享 Keychain 和签名，检查 Host 私钥隔离、真机启停、批次背压与排空、Release Archive 和 ASC 上传。
- S3–S5 需真机与 Linux 网关联合验证 WG 互通、撤销、重握手、IPv6、家庭 LAN、EasyTier VIP 和网关及另一 Peer 的双 HMAC 鉴权。
- S6–S8 和 M2 需实测 64 并发 TCP/UDP、DNS 与规则、Hybrid 网关断开防泄漏、内存、32 到 1024 条路由、IPv6-only/NAT64、切网与睡眠恢复。补测事务失败回滚、杀进程与撤销、On Demand、App Intents、iPad 分屏及外接键盘。
