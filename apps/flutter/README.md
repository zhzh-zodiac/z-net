# z-net Flutter 控制台

macOS、Windows、iOS 共用的四视图原型：主控台、组网与设备、实时连接、同步与设置。窗口宽度达到 700px 时显示 184px 桌面侧栏，窄屏切换为底部四 Tab。浅色、深色及跟随系统主题均可在设置中切换。

## 连接方式

macOS 和 Linux 优先连接已安装的系统 daemon，否则使用临时目录下的 `znet-daemon.sock`。系统安装时会授权发起安装的本地用户。Windows 默认连接 `tcp://127.0.0.1:17777`，服务安装后，授权用户的 Flutter 和 CLI 会从 Program Files 下的受保护目录读取控制令牌。

可通过 `ZNET_SOCKET` 指定其他控制地址。手动运行 TCP daemon 时，请通过 `ZNET_CONTROL_TOKEN` 为 daemon 和客户端配置同一个随机的 32 字节令牌，以 64 个十六进制字符表示。iOS 默认使用演示数据。连接失败时可点击「体验演示」。

客户端使用 `api.rs` 的 JSON Lines 命令名：`status`、`scene-list`、`scene-toggle`、`conns`、`net-routes`、`exit-set`、`url-test`、`reload`、`export-snapshot`、`import-snapshot`。场景编辑通过导出快照、修改场景、导入快照完成；daemon 的导入命令本身会热重载。快照由 daemon 脱敏，界面支持显示、复制与粘贴 JSON。

## 开发与验证

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d macos
```

## macOS 本地打包与测试

在仓库根目录执行打包脚本 `scripts/package-macos.sh`，会自动编译 Rust 后端（`znetd`、`znet-cli`）与 Flutter macOS Release，将二进制内置到 `z-net.app/Contents/MacOS/` 并完成 ad-hoc 重签：

```sh
# 一键构建便携包（输出到 dist/z-net-macos-<arch>/），加 --dmg 同时生成 .dmg
./scripts/package-macos.sh --dmg
```

运行测试：

```sh
# 方式 A：直接打开便携版（无 root 权限，默认以 --dry-run 空跑模式启动，仅控制面）
open dist/z-net-macos-arm64/z-net.app

# 方式 B：测试真实单 TUN 接管（需 root 权限），先安装系统 launchd helper 再打开应用
sudo dist/z-net-macos-arm64/install-macos-helper.sh dist/z-net-macos-arm64/znetd
open dist/z-net-macos-arm64/z-net.app

# 卸载 macOS 系统 helper
sudo dist/z-net-macos-arm64/uninstall-macos-helper.sh
```

> 说明：Windows 打包使用 `powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1`，产物输出到 `dist\z-net-windows-x64\`。

无需第三方运行时包。`MockDaemonClient` 提供四个场景、对端设备、家庭子网、连接和快照同步示例数据。
