# z-net

z-net 将 **虚拟组网（EasyTier）** 与 **多线路分流代理（全 Rust 自研协议栈）** 整合进统一体验，覆盖 **macOS / Windows 桌面客户端** 与 **Linux 无头出口节点（Headless Exit Node）**。

## 核心能力

- **双 TUN 解耦架构**：桌面端托管带物理出口约束的 `easytier-core` 原生虚拟网卡承载 P2P 互访与子网路由；独立的 `z-net` 代理 TUN（`100.127.255.1/30`）承载 Fake-IP DNS 与多线路分流，两者生命周期完全独立，零双层 `smoltcp` 损耗。
- **多线路并行分流与场景开关**：支持同时挂载 `Direct`、本机服务（如 `docker-atrust`）、组网对端/旁路由代理及外部代理订阅（SOCKS5 / HTTP / AnyTLS / Shadowsocks / Trojan / VMess / Hysteria2 / VLESS + `URLTest`），按域名 / IP / 进程路径分流，并支持一键场景热切换与存量连接收敛。
- **共享出口与组网测速**：支持将本机线路共享给组网内其他设备（带 `ExitAcl` 白名单与 RFC 1929 凭据校验），并内置虚拟内网节点间测速（`VIP:10799`）。
- **可观测、自愈与在线更新**：内置 SQLite WAL 流量指标、CLI `top` 与只读 Web 监控面板、分层健康自诊断预警、切网/休眠自动恢复、开机自启管控及 Ed25519 签名校验的跨平台在线更新。

## 平台支持

| 平台 | 形态 | 说明 |
| --- | --- | --- |
| **macOS (arm64)** | Flutter App + `znetd` + `znet-cli`（`.dmg` / `.tar.gz`） | `utun` + 特权 helper + `libproc` 进程分流 |
| **Windows (x64)** | Flutter App + `znetd` + `znet-cli`（Inno Setup 安装器 / 便携 `.zip`） | Wintun + SCM SYSTEM 服务 + NRPT DNS |
| **Linux (x86_64)** | Headless 出口节点（`znetd` + `znet-cli` + 只读 Web 面板） | 不接管宿主机路由，专注组网与共享出口 |
| **iOS / iPadOS 17+ (arm64)** | Flutter App + PacketTunnel 扩展（开发中） | [手动构建无签名 IPA](#ios-与-ipados-无签名打包) |

## 使用场景模板

桌面端首次生成配置时只创建直连线路，场景列表为空。已有配置会保留，包括先前创建的示例场景和线路。

在「新增场景 → 模板库」选择「AI 专线」或「常规出海」，核对匹配规则并选择目标线路后保存。场景默认关闭，可以在编辑时或保存后开启。常规出海只匹配列出的域名，未匹配的流量仍按其他规则和默认出口处理。

模板随客户端打包，维护 [templates.json](apps/flutter/assets/scenes/templates.json) 即可调整名称、ID 和规则。修改模板不会更新已保存的场景。演示模式使用单独的 [demo.json](apps/flutter/assets/scenes/demo.json)。

## 从 0.0.38 升级桌面后台

从 0.0.38 升级，或已显示 **App 0.0.39 / Daemon 0.0.38** 时，无需卸载或清空配置。已发布的 0.0.39 客户端可能无法继续在线安装，请先用含修复的完整包覆盖安装客户端。

打开新客户端，进入「同步与设置」，选择「更新后台服务」。如显示未连接，选择「安装 / 重装后台服务」。授权后连接会短暂中断。完成后检查 App 与 Daemon 版本是否一致，并核对主控台接管开关。

无法打开客户端时，可使用同一完整包中的独立修复工具。macOS 打开 DMG 中的 `repair-macos-helper.command`，Windows 运行安装目录或解压目录中的 `repair-windows-service.bat`。修复工具只更新后台，仍需安装配套客户端。如果提示网络尚未还原或无法确认服务归属，请保留备份，先核对服务及网络状态。

## macOS 菜单栏和退出

点击右上角的 **Z** 查看本机代理接管、组网和默认出口。可直接开启或暂停代理，也可在「默认出口」中切换直连、代理线路、订阅地区或固定节点。切换出口保留已有场景规则，暂停代理不影响组网。演示模式和后台不可用时不提供代理操作。

| 操作 | 客户端与网络行为 |
| --- | --- |
| 红色关闭按钮、⌘W | 收起主窗口，菜单栏、代理和组网继续运行。点击 Dock 图标或菜单栏「打开主窗口」可恢复原窗口。 |
| ⌘M、⌘H | 分别最小化窗口、隐藏应用。网络保持不变。 |
| ⌘Q、Dock「退出」、应用菜单或菜单栏「退出 z-net」 | 退出客户端。已安装的系统服务暂停本次代理，等待路由和 DNS 还原，组网继续。再次打开客户端可手动开启代理，系统服务重启时沿用原接管偏好。 |
| 菜单栏「完全退出并停止后台服务…」 | 经确认和管理员授权后停止系统服务及其管理的 EasyTier，断开共享出口，退出客户端。取消授权保留连接。服务仍安装，开机自启设置保留，重新启动服务可能需要授权。 |
| 注销、重启、关机 | 由系统管理会话和服务结束，不弹授权框，不改自启或接管偏好。 |
| 强制退出或崩溃 | 客户端无法保证执行清理，独立系统服务及代理可能继续运行。重新打开客户端可查看状态。 |

客户端自行启动的后台在正常退出和完全退出时都会停止。通过 `ZNET_SOCKET` 接入的外部实例由其所有者管理。若退出时无法确认网络恢复，可返回检查或选择仅退出客户端。在线更新沿用独立的升级交接流程。

## 快速开始（开发与验证）

### 环境要求

- Rust `1.85+`（Edition 2021）
- Flutter `3.44+`（桌面端和移动端 UI 开发需要）

### 构建桌面端 EasyTier 核心

macOS 和 Windows 需要 [带出口约束的 EasyTier 2.6.4](patches/easytier/README.md)。在 macOS 终端或 Windows Git Bash 中运行 `bash scripts/build-easytier.sh`，另备同版本官方 `easytier-cli` 及平台运行库。构建核心需要 Rust 1.95+、protoc 和 libclang。桌面端打包会检查核心兼容性。Linux 仍使用原版核心。

### 常用命令

```bash
# 校验配置
cargo run -p znet-cli -- validate --config examples/znet.example.toml

# 非特权空跑（不改系统路由/DNS）
cargo run -p znet-daemon -- --config examples/znet.example.toml --dry-run

# 运行 Rust 工作区测试
cargo test --workspace

# 运行 Flutter 静态分析与测试
cd apps/flutter && flutter analyze --no-fatal-infos && flutter test
```

各平台打包与服务安装脚本位于 [`scripts/`](./scripts/)，配置示例见 [`examples/znet.example.toml`](./examples/znet.example.toml) 与 [`examples/znet.linux-exit.example.toml`](./examples/znet.linux-exit.example.toml)。

### iOS 与 iPadOS 无签名打包

在 GitHub 的 **Actions → iOS Unsigned Build → Run workflow** 中选择分支并运行。完成后，从该次运行的 **Artifacts** 下载 `z-net-ios-arm64-unsigned`，解压得到 iPhone 和 iPad 共用的 Release 版 `.ipa`。

[工作流](.github/workflows/ios-build.yml) 仅手动触发，不发布到 GitHub Release。构建无需 Apple 签名凭据。真机安装前需为主应用和 PacketTunnel 扩展配置匹配的签名与描述文件，包含 Network Extension、App Groups 和共享钥匙串权限。

## 文档索引

- 系统架构（唯一真相）：[`ARCHITECTURE.md`](./ARCHITECTURE.md)
- 整体实施规划：[`PLAN.md`](./PLAN.md)
- UI / UX 设计规范：[`UI-DESIGN.md`](./UI-DESIGN.md)
- 在线更新设计：[`docs/ONLINE-UPDATE-DESIGN.md`](./docs/ONLINE-UPDATE-DESIGN.md)
- 组网节点测速设计：[`docs/SPEEDTEST-DESIGN.md`](./docs/SPEEDTEST-DESIGN.md)
- 开机自启设计：[`docs/AUTO-START-DESIGN.md`](./docs/AUTO-START-DESIGN.md)
- 未决事项与合规边界：[`OPEN-QUESTIONS.md`](./OPEN-QUESTIONS.md)

## 使用边界与免责声明

- 本软件定位为**个人/团队合法私有组网与多线路网络管理工具**，明确**不提供任何抗检测、流量混淆或规避网络监管的特性**，也不内置公共商业中继服务。
- **严禁在政务外网、涉密网络、受管企业内网或明确禁止私有隧道的校园网/专网环境中使用本软件**。使用者须严格遵守所在国家/地区法律法规及所属机构的网络安全管理规定，因违规使用产生的法律与合规责任由使用者自行承担。
