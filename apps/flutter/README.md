# z-net Flutter 控制台

macOS、Windows、iOS 共用的四视图原型：主控台、组网与设备、实时连接、同步与设置。窗口宽度达到 700px 时显示 184px 桌面侧栏，窄屏切换为底部四 Tab。浅色、深色及跟随系统主题均可在设置中切换。

## 连接方式

macOS 默认连接系统临时目录下的 `znet-daemon.sock`，可用 `ZNET_SOCKET` 指定 daemon 的 `--socket` 路径。Windows 默认连接本机 `127.0.0.1:17890`，也可通过 `ZNET_SOCKET=tcp://127.0.0.1:端口` 指定。iOS 默认使用演示数据。连接失败时可点击「体验演示」。

客户端使用 `api.rs` 的 JSON Lines 命令名：`status`、`scene-list`、`scene-toggle`、`conns`、`net-routes`、`exit-set`、`url-test`、`reload`、`export-snapshot`、`import-snapshot`。场景编辑通过导出快照、修改场景、导入快照完成；daemon 的导入命令本身会热重载。快照由 daemon 脱敏，界面支持显示、复制与粘贴 JSON。

## 开发与验证

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d macos
```

无需第三方运行时包。`MockDaemonClient` 提供四个场景、对端设备、家庭子网、连接和快照同步示例数据。
