# z-net Flutter 控制台

macOS、Windows、iOS 共用的四页控制台：总览、场景、出口与测速、实时连接。桌面宽屏使用侧边栏，窄屏使用底部导航。

## 连接方式

macOS 默认连接系统临时目录下的 `znet-daemon.sock`，也可设置 `ZNET_SOCKET` 指向 daemon 启动时的 `--socket` 路径。连接失败时界面会显示错误，并可进入演示模式。Windows 和 iOS 当前使用演示模式；这两个平台的真实控制通道需要后续接入 Named Pipe / MethodChannel。

`UdsDaemonClient` 按 `api.rs` 的 JSON-Lines 协议逐条发送请求并解析 `ok/data/error` 响应。支持 `status`、`scene-list`、`scene-toggle`、`conns`、`net-routes`、`exit-set`、`urltest`、`reload`。场景开关结果中的 `connections_cancelled` 用于显示收敛提示。

## 开发与验证

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d macos
```

无需第三方运行时包。`MockDaemonClient` 可供预览和测试，包含公司内网、AI 专线、常规出海、家庭网段、对端设备和活跃连接。
