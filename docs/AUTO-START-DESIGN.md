# z-net 开机自启（Launch at Startup）设计方案（v3）

> 本版已结合 Codex 两轮审查意见完成收敛，解决 B1–B3、M1–M10 及 N1–N4 全部问题。

## 1. 背景与目标

当前 z-net 仅在安装后台服务 `znetd` 时硬编码启用了系统服务自启（macOS LaunchDaemon `RunAtLoad=true`、Windows Service `StartupType=Automatic`、Linux systemd `enable`），存在以下不足：

1. **桌面 GUI 客户端（Flutter `z-net`）没有登录自启能力**，重启后不会自动打开控制面板。
2. **缺少独立的「开机自启」开关**，用户只能通过「卸载后台服务」才能取消 `znetd` 自启，且设置页未直观展示当前自启状态。
3. **重装或升级后台服务时无法保留自启偏好**，每次安装都会强制重置为开机自启。

### 目标

- 在桌面端（**macOS**、**Windows**）设置页提供统一的 **「开机启动」** 管控卡片：
  - **总开关**：一键同时开启或关闭 `znetd` 与 GUI 的开机自启，并在标题旁以清晰状态标签标明 `全部开启` / `部分开启` / `全部关闭` / `状态异常`。
  - **分项开关**：可分别独立查看并控制 **后台服务（`znetd`）** 与 **桌面界面（GUI）**，兼容已有用户（`znetd` 已自启但 GUI 未自启）以及「仅后台自启、不弹窗口」的使用习惯。
- **零新增第三方依赖**（保持 `apps/flutter/pubspec.yaml` 仅依赖 `crypto`），沿用仓库现有的 Dart + 系统命令模式，所有核心逻辑可被 `flutter test` 单元测试覆盖。
- **零 Rust 后端改动**：完全复用 `znetd --service` 现有的服务模式与 `daemon.auto_takeover` 持久化逻辑。
- **以操作系统真实状态为唯一事实来源（Single Source of Truth）**，并显式建模 `unknown` 状态，不把查询失败误判为「未安装」或「已启用」。
- **不中断当前会话**：关闭 `znetd` 开机自启仅修改启动策略，**不会**停止正在运行的 `znetd` 或断开当前网络。

### 非目标（Out of Scope）

- **保持现有窗口生命周期**：Windows 已实现系统托盘（`apps/flutter/windows/runner/flutter_window.cpp` 通过 `Shell_NotifyIconW` 拦截 `WM_CLOSE` 并隐藏窗口，托盘菜单提供恢复与显式退出）；macOS 保持关闭最后一个窗口后退出（`AppDelegate.swift`）。本期不新增静默/最小化登录启动模式。
- **保持现有 `shutdownGracefully()` 与 `auto_takeover` 语义**：开机自启与自动接管是两个独立概念。当前 `shutdownGracefully()` 在 GUI 显式退出或在线更新（`UpdaterApplier.apply` 的 `beforeExit`）时会向外部服务发送 `setTakeover(false)`，Rust 端会持久化写入 `auto_takeover = false`（Windows 关闭窗口到托盘不会退出 GUI，不触发该行为）。本期保持该契约不变，在 UI 底部予以明确说明。
- **不支持 Linux 桌面 GUI**：当前仓库无 `apps/flutter/linux/`，Linux 仅为无头出口节点，继续使用 `scripts/install-linux-service.sh`。
- **不重构既有安装器，也不由自启开关自动触发安装（B1）**：`installMacosHelper` / `installWindowsService` 的既有临时脚本提权机制与 `_findDaemonBinary()` 保持向后兼容，但**本功能的自启开关仅管理已安装的服务**；未安装时在卡片内提供独立「安装后台服务」入口跳转复用现有 `_installService()`，绝不由自启开关自动触发安装。新增的「切换自启策略」提权操作全部使用固定内联命令，绝不写入用户可写临时脚本。

---

## 2. 平台支持矩阵与底层机制

| 平台 | 组件 | 底层机制 | 路径 / 标识 | 是否需要管理员权限 |
| --- | --- | --- | --- | --- |
| macOS | `znetd` | System LaunchDaemon + `launchctl enable/disable` | `/Library/LaunchDaemons/com.znet.daemon.plist`（`system/com.znet.daemon`） | 读取否；修改是（内联 `osascript`） |
| macOS | GUI | User LaunchAgent | `~/Library/LaunchAgents/com.znet.app.plist`（`gui/<uid>/com.znet.app`） | 否（严禁进入提权上下文） |
| Windows | `znetd` | Windows Service + `sc.exe config` | `ZNetDaemon`（`sc.exe qc` / `sc.exe config`） | 读取否；修改是（UAC 直调 `sc.exe`） |
| Windows | GUI | 用户注册表 `Run` 键 | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 值名 `z-net` | 否（严禁进入提权上下文） |

### 2.1 macOS GUI 选用 LaunchAgent 与沙盒说明

1. `MACOSX_DEPLOYMENT_TARGET` 为 `10.15`，采用用户级 LaunchAgent 可覆盖 macOS 10.15+，且无需新增 Swift/Objective-C 平台通道或 `pubspec` 依赖。
2. 仓库中 `DebugProfile.entitlements` 与 `Release.entitlements` **均**开启了 `com.apple.security.app-sandbox`，但 `scripts/package-macos.sh` 最终会执行 `codesign --force --deep --sign -` 重签且不附带 entitlement，因此正式分发产物（`dist/z-net-macos-*/z-net.app`）为**无沙盒**，可直接读写 `~/Library/LaunchAgents`。原始 Flutter Debug/Release 构建目录中的 `.app` 仍受沙盒限制，不属于正式分发形态。
3. ad-hoc 签名下 `SMAppService.mainApp` 存在兼容性风险（尚未在本仓库真机验证）；本期使用 LaunchAgent，并在 3.2 中将 macOS 13+ 系统设置登录项授权探测标明为尽力检测（best-effort）。

---

## 3. 各平台详细实现设计

### 3.1 macOS — `znetd`

1. **状态探测（无需提权，支持 `unknown`）**：
   - 使用绝对路径 `/Library/LaunchDaemons/com.znet.daemon.plist` 检查存在性（捕获 `FileSystemException` → `ServiceInstallState.unknown`）。
   - 未安装 → `ServiceInstallState.notInstalled`，`daemonState = AutoStartState.disabled`。
   - 已安装 → 执行 `/bin/launchctl print-disabled system`（`runInShell: false`）：
     - 退出码非 0 → `daemonState = AutoStartState.unknown`（记录 `daemonError`）。
     - 输出不包含 `disabled services` 头部 → `AutoStartState.unknown`（记录 `daemonError`）。
     - `"com.znet.daemon" => disabled` 或 `true` → `AutoStartState.disabled`。
     - `"com.znet.daemon" => enabled` 或 `false` → `AutoStartState.enabled`。
     - 合法块内未出现 `"com.znet.daemon"` → `AutoStartState.enabled`。
   - 注：因为 plist 中有 `KeepAlive=true`，仅改 `RunAtLoad=false` 无法阻止开机启动；`launchctl disable` 持久化在 `disabled.plist` 中，既能阻止下次开机加载，又不会停止当前正在运行的服务。

2. **切换自启（已安装时，固定内联命令，不写临时文件）**：
   - 仅允许执行两条预定义常量命令（无任何用户变量插值），通过 `/usr/bin/osascript -e` 内联传递给 `/bin/bash -c`（与 `UpdaterApplier` 同等提权边界）：
     - 开启：`test -f /Library/LaunchDaemons/com.znet.daemon.plist && /bin/launchctl enable system/com.znet.daemon`
     - 关闭：`test -f /Library/LaunchDaemons/com.znet.daemon.plist && /bin/launchctl disable system/com.znet.daemon`
   - 不执行 `bootstrap` / `bootout`，不改变当前运行状态。
   - 捕获 stderr 结尾 `(-128)` 作为用户取消授权。

3. **首次安装 / 重装 / 升级保留偏好（事务性 `trap` 恢复）**：
   - `DaemonLauncher.macosHelperInstallScript(daemonPath, configPath, {int? controlUid, bool autoStart = true})`（默认 `true`，兼容现有调用与测试）。
   - 当 `autoStart == false` 时：
     - 在调用 `/bin/launchctl enable` **之前**注册 `trap`：
       ```bash
       restore_disabled=0
       cleanup_autostart() {
         local rc=$?
         trap - EXIT
         if [[ $restore_disabled -eq 1 ]]; then
           if ! /bin/launchctl disable system/com.znet.daemon; then
             echo 'Failed to restore disabled auto-start state' >&2
             exit 1
           fi
         fi
         exit "$rc"
       }
       trap cleanup_autostart EXIT
       restore_disabled=1
       ```
     - 将 `/bin/launchctl enable system/com.znet.daemon` 改为检查退出码（不再吞错 `|| true`）。
     - 无论 `bootstrap` 失败、`socket` 等待超时还是成功 `exit 0`，`EXIT` trap 都会确保恢复 `disabled`；若恢复失败则打印错误并以非零退出。
   - `uninstall` 移除 plist 后，系统 `disabled.plist` 中可能残留 `disabled` 记录；由于 `install` 始终先显式 `launchctl enable` 再 `bootstrap`，且新装默认 `autoStart = true`，再次安装可正常工作。

### 3.2 macOS — GUI

1. **Bundle 路径解析与安全校验**：
   - 从 `Platform.resolvedExecutable` 查找 `.app/Contents/MacOS/` 截取 `.app` 路径。
   - 校验：
     - 不在 `.app` 包内 → 拒绝：`请从 z-net.app 运行后再开启桌面端开机自启`。
     - 位于 `/Volumes/` → 拒绝：`请先将 z-net.app 拖入「应用程序」文件夹后再开启开机自启`。
     - 包含 `/AppTranslocation/`（Gatekeeper 随机隔离路径）→ 拒绝：`请先将 z-net.app 移动到「应用程序」文件夹后再开启开机自启`。
     - 包含 XML 1.0 禁止字符（`0x00–0x08`, `0x0B–0x0C`, `0x0E–0x1F`, `0x7F`）→ 拒绝。
   - 写入 plist 前对 `&`, `<`, `>`, `"`, `'` 做 XML 转义。

2. **LaunchAgent Plist 内容**（`~/Library/LaunchAgents/com.znet.app.plist`）：
   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0">
   <dict>
     <key>Label</key>
     <string>com.znet.app</string>
     <key>ProgramArguments</key>
     <array>
       <string>/usr/bin/open</string>
       <string>/Applications/z-net.app</string>
     </array>
     <key>RunAtLoad</key>
     <true/>
     <key>LimitLoadToSessionType</key>
     <string>Aqua</string>
   </dict>
   </plist>
   ```
   - 使用 `/usr/bin/open <exact-bundle-path>`（不加 `-a`），不设 `KeepAlive`，`LimitLoadToSessionType = Aqua`。

3. **原子写入与符号链接防护（无需提权）**：
   - 检查 `~/Library/LaunchAgents` 若存在不得为符号链接（`FileSystemEntity.isLinkSync`）；不存在则创建。
   - 检查目标 plist 若存在不得为符号链接（拒绝跟随 symlink）。
   - 写入同目录唯一临时文件 `.com.znet.app.plist.tmp.<pid>.<rand>`，调用 `/usr/bin/plutil -lint` 校验（失败则删除临时文件并报错），再通过 `File.rename` 原子替换目标 plist。
   - 执行 `/bin/launchctl enable gui/<uid>/com.znet.app`（仅清理用户域禁用标记，不执行 `bootstrap/load`，避免立刻重复启动）。
   - 关闭：检查目标 plist 非符号链接后删除（若不存在则忽略）；不执行 `bootout`。

4. **状态探测（无需提权）**：
   - 若 plist 不存在 → `guiRegistered = false`。
   - 若存在（且为符号链接 → 报错/返回 `unknown`）：
     - 若为二进制 plist 或非 UTF-8，通过 `/usr/bin/plutil -convert xml1 -o - <path>` 转为 XML 读取；结构化提取 `ProgramArguments` 数组并反转义 XML 实体，校验为 `['/usr/bin/open', '<path>']`。与当前解析的 `.app` 路径比对得 `guiPathMismatch`（格式异常也标记 `guiPathMismatch = true`）。
     - 尽力检测（best-effort）：查询 `/bin/launchctl print-disabled gui/<uid>`；若 `com.znet.app` 为 `disabled`/`true`，设 `guiDisabledBySystem = true`。

### 3.3 Windows — `znetd`

1. **状态探测（无需 UAC，准确区分不存在与权限失败）**：
   - 使用系统绝对路径 `C:\Windows\System32\sc.exe`（基于 `Platform.environment['SystemRoot']`）执行 `sc.exe qc ZNetDaemon`（`runInShell: false`）：
     - 退出码 `1060`（`ERROR_SERVICE_DOES_NOT_EXIST`）→ `ServiceInstallState.notInstalled`。
     - 退出码 `0` → `ServiceInstallState.installed`；解析 `START_TYPE` 数值 `^\s*START_TYPE\s*:\s*([0-4])\b`：
       - `2`（Automatic）→ `daemonState = AutoStartState.enabled`。
       - `3`（Manual）→ `daemonState = AutoStartState.disabled`。
       - `4`（Disabled）→ `daemonState = AutoStartState.disabled`，`daemonSystemDisabled = true`。
       - 若未匹配到数值，回退查询 `reg.exe query HKLM\SYSTEM\CurrentControlSet\Services\ZNetDaemon /v Start`（`0x2`/`0x3`/`0x4`）；仍无法解析则 `AutoStartState.unknown`。
     - 其他退出码（如 `5` 拒绝访问）→ `ServiceInstallState.unknown`（记录 `daemonError`）。

2. **切换自启（已安装时，UAC 直调 `sc.exe`，不写临时脚本，并显式透传退出码）**：
   - 使用 `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`（`runInShell: false`）执行内联命令，显式 `exit $p.ExitCode` 并捕获 UAC 取消（`1223`）：
     ```powershell
     $ErrorActionPreference = 'Stop';
     try {
       $p = Start-Process "$env:SystemRoot\System32\sc.exe" -Verb RunAs -WindowStyle Hidden -PassThru -Wait -ArgumentList @('config','ZNetDaemon','start=','auto');
       exit $p.ExitCode
     } catch {
       for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
         if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223) { exit 1223 }
       }
       throw
     }
     ```
     （关闭时将 `'auto'` 替换为 `'demand'`，设为手动而非禁用，不停止当前服务。）
   - 返回码 `0` 表示成功；`1223` 表示用户取消 UAC；其余非零退出码抛出 `DaemonException`。

3. **首次安装 / 重装 / 升级保留偏好**：
   - `DaemonLauncher.windowsServiceInstallScript(daemonPath, configPath, {bool autoStart = true})`：`-StartupType ${autoStart ? 'Automatic' : 'Manual'}`。
   - 重装时若原服务为 `Disabled (4)`，保留 `autoStart = false` 并转换为 `Manual (3)` 以便后续可正常启停（在文档与 UI 中明确说明）。

### 3.4 Windows — GUI

1. **注册表项**：
   - 路径：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
   - 值名：`z-net`，类型：`REG_SZ`，数据：`"<Platform.resolvedExecutable>"`。
   - 均使用 `%SystemRoot%\System32\reg.exe` 与 `runInShell: false`。

2. **路径校验**：
   - 必须为绝对路径、以 `.exe` 结尾（不区分大小写）、不含 `\x00` / `\r` / `\n` / `"`。
   - 完整命令行 `"$exePath"` 长度不得超过 **260** 个字符（Windows `Run` 值限制）。

3. **开启 / 关闭（无需 UAC）**：
   - 开启：`reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v z-net /t REG_SZ /d '"$exePath"' /f`（Dart 的 `_windowsArgumentEscape` 会按 Windows CRT 规则转义双引号，且路径以 `.exe` 结尾无尾部反斜杠）。
   - **不自动删除** `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run\z-net`，尊重用户在任务管理器/系统设置中的显式禁用决定。
   - 关闭：`reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v z-net /f`（若值不存在则忽略）。

4. **状态探测（无需 UAC）**：
   - 查询 `reg.exe query HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v z-net`：
     - 退出码 0 → `guiRegistered = true`；解析 `REG_SZ` 值，若格式为 `"<path>"`（无额外参数或畸形引号），与 `Platform.resolvedExecutable` 做大小写不敏感比对得 `guiPathMismatch`；含额外参数或无法解析的值同样标记 `guiPathMismatch = true`。
     - 退出码非 0 → 若为找不到键/值（结合 `reg.exe` 查询父键 `Run` 验证父键可读，或 `stderr` 含错误），父键可读且无 `z-net` → `guiRegistered = false`；否则返回 `guiState = unknown`。
   - 尽力检测（best-effort）`StartupApproved\Run\z-net`：仅当返回 `REG_BINARY` 且前两字符为 `03` 或 `07` 时标记 `guiDisabledBySystem = true`；为 `02` 时标记 `false`；其他未知格式或查询失败不报错、不误删。

5. **卸载归属校验（`scripts/z-net-installer.iss`）**：
   - 在 `[Code]` 的 `CurUninstallStepChanged(CurUninstallStep: TUninstallStep)`（`usUninstall`）中读取 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\z-net`，仅当其值（去首尾空白、大小写不敏感）等于 `ExpandConstant('"{app}\z-net.exe"')` 时才删除该值，避免卸载安装版时误删便携版的自启项。不清理 `StartupApproved\Run`。

---

## 4. 跨平台启动竞态与防竞争重连（M3 / M4）

### 4.1 开机登录时的 IPC 就绪等待与防竞争

在 `DaemonLauncher` 中新增 `Future<bool> waitForServiceReadyIfExpected(DaemonClient client)`，并**直接收敛到 `DaemonLauncher.ensureRunning(client)` 内部**（位于 `_isAlive(client)` 之后、`_findDaemonBinary()` 之前；仅当构造 `DaemonLauncher` 时 `isCustomEndpoint == false` 即未显式设置 `ZNET_SOCKET` 时执行），确保 `main.dart` 启动、`Dashboard.initState() -> _refresh() -> onEnsureDaemon()` 与手动重试均执行同一防竞争保护。返回值表示「系统服务当前处于已加载/启动中/运行中，调用方**不应**再启动竞争的本地 `znetd`」：

- **macOS**：若 `/Library/LaunchDaemons/com.znet.daemon.plist` 存在，且 `/bin/launchctl print system/com.znet.daemon` 返回 `0`（已加载/正在启动），且 `client` 为 `UdsDaemonClient`：将 `endpoint` 与 `client.path` 指向 `/var/run/znetd.sock`，每 250ms 轮询 `_isAlive(client)`（最多 5 秒）。无论超时前是否就绪，均返回 `true`（超时后不启动 `/tmp/znet-daemon.sock` 空跑副本，保持指向 `/var/run/znetd.sock`，由 `Dashboard` 现有的 5 秒 `_poll` 自动重连）。若未加载（已禁用或用户主动停止），**0ms 返回 `false`**。
- **Windows**：执行 `%SystemRoot%\System32\sc.exe query ZNetDaemon`，若返回 `0` 且 `STATE` 为 `2`（`START_PENDING`）或 `4`（`RUNNING`）：每 250ms 轮询 `_isAlive(client)`（最多 5 秒）。无论超时前是否就绪，均返回 `true`（超时后不抢先在 `tcp://127.0.0.1:17777` 启动竞争的普通用户 `znetd.exe`，由 `Dashboard` 现有的 5 秒 `_poll` 自动重连）。若服务已停止（`1`）或未安装，**0ms 返回 `false`**。
- 若服务已就绪，首次 `_isAlive(client)` 立即成功，无额外启动延迟。
- 若用户显式设置了 `ZNET_SOCKET`（自定义 endpoint），跳过 `waitForServiceReadyIfExpected`，保持原有自定义连接行为；`AutoStartManager` 仍仅管理系统启动策略，不修改自定义 endpoint。

### 4.2 重装/升级时的偏好保留

- `AutoStartManager` 复用 `main.dart` 创建的**同一个** `DaemonLauncher`；由于自启开关不再自动触发安装，无需引入额外的客户端切换逻辑。
- 现有 `installMacosHelper(client, {bool? autoStart})` 与 `installWindowsService(client, {bool? autoStart})` 在 `autoStart == null` 时先探测现有服务：
  - 若明确 `installed` 且 `daemonState == disabled` → 传入 `autoStart: false` 保留禁用偏好（Windows `Disabled (4)` 会转为 `Manual (3)`）。
  - 其余情况（未安装、已启用或探测 `unknown`）→ 传入 `autoStart: true`（不阻断用户显式点击的修复/重装）。

---

## 5. 状态模型与操作编排（`apps/flutter/lib/auto_start.dart`）

```dart
enum ServiceInstallState { installed, notInstalled, unknown }
enum AutoStartState { enabled, disabled, unknown }

@immutable
class AutoStartStatus {
  const AutoStartStatus({
    required this.daemonInstallState,
    required this.daemonState,
    required this.guiRegistered,
    required this.guiState,
    this.daemonSystemDisabled = false,
    this.guiPathMismatch = false,
    this.guiDisabledBySystem = false,
    this.guiTargetPath,
    this.daemonError,
    this.guiError,
  });

  final ServiceInstallState daemonInstallState;
  final AutoStartState daemonState;
  final bool daemonSystemDisabled;
  final bool guiRegistered;
  final AutoStartState guiState;
  final bool guiPathMismatch;
  final bool guiDisabledBySystem;
  final String? guiTargetPath;
  final String? daemonError;
  final String? guiError;

  bool get daemonInstalled => daemonInstallState == ServiceInstallState.installed;
  bool get daemonEnabled => daemonInstalled && daemonState == AutoStartState.enabled;
  bool get guiEffective =>
      guiRegistered && guiState == AutoStartState.enabled && !guiPathMismatch && !guiDisabledBySystem;
  bool get hasUnknown =>
      daemonInstallState == ServiceInstallState.unknown ||
      daemonState == AutoStartState.unknown ||
      guiState == AutoStartState.unknown;
  bool get allEnabled => !hasUnknown && daemonEnabled && guiEffective;
  bool get anyEnabled => daemonEnabled || guiEffective;
  bool get isPartial => anyEnabled && !allEnabled;
}
```

### 5.1 组合操作顺序（全量预检，防半变更）

`guiState` 语义约定：探测成功且未注册 → `disabled`；已注册且未被系统禁用 → `enabled`；已注册但被系统禁用 → `disabled`；探测失败（如符号链接、权限错误、注册表异常）→ `unknown`。

1. 探测真实状态 `current`。
2. **全量预检查（在执行任何写入前完成，M10）**：
   - 若 `daemon != null` 且 `current.daemonInstallState == notInstalled` → 拒绝并返回提示（`请先安装后台服务`）。
   - 若 `daemon != null` 且 (`current.daemonInstallState == unknown` 或 `current.daemonState == unknown`) → 拒绝并返回错误。
   - 若 `gui != null` 且 `current.guiState == unknown` → 拒绝并返回错误（绝不在无法确认状态时覆盖或删除 GUI 启动项）。
3. **先执行需要提权的 `znetd` 变更**（仅当 `daemon != null && daemon != current.daemonEnabled`）：
   - 调用 `launcher.setDaemonAutoStart(enabled: daemon)`（无临时脚本的固定提权命令）。
   - 若 `cancelled` 或失败 → **立即中止**，不修改 GUI，重新探测真实状态并返回。
4. **再执行无需提权的 GUI 变更**（仅当 `gui != null && (gui != current.guiRegistered || (gui && current.guiPathMismatch))`）：
   - `gui == true` 且 `current.guiDisabledBySystem` 时，若尚未注册则写入注册项，并提示用户在系统设置中解除禁用。
   - 若失败 → 重新探测真实状态，返回明确的部分成功/失败提示。
5. 无论成功或失败，均返回重新探测的真实 `AutoStartStatus`。

---

## 6. UI 交互与并发控制

### 6.1 `settings_page.dart`（「开机启动」卡片）

位于「软件更新」下方、「诊断日志」上方，仅当 `widget.onLoadAutoStart != null` 时渲染：

1. **主行：开机自动启动**（`Key('autostart-master-switch')`）+ 状态标签（`Key('autostart-status-badge')`：`全部开启` / `部分开启` / `全部关闭` / `状态异常` / `检查中`）。
   - 加载失败或 `hasUnknown` 时展示错误与重试按钮（`Key('autostart-retry')`），并禁用总开关。
   - 若 `!daemonInstalled`：禁用总开关，副标题提示 `需先安装后台服务后才能一键管控两者（可单独开启下方桌面界面自启）`。
   - 点击行为：`allEnabled == false` 时设为 `daemon: true, gui: true`；`allEnabled == true` 时设为 `daemon: false, gui: false`。
2. **子行 1：后台服务（`znetd`）**（`Key('autostart-daemon-switch')`）+ 标签（`已安装` / `未安装` / `未知`）。
   - 区分显示未安装、已启用、已安装（手动）、已安装（系统中禁用）与查询失败。
   - 若 `notInstalled`：禁用该分项开关，并提供独立按钮 **`安装后台服务`**（`Key('autostart-install-daemon')`），直接复用现有 `_installService()`。
3. **子行 2：桌面界面（GUI）**（`Key('autostart-gui-switch')`）。
   - 开关值反映 `guiRegistered`（保证即便 `guiDisabledBySystem` 或 `guiPathMismatch`，用户也能一键关闭清理残留注册项）。
   - 若 `guiPathMismatch == true`：显示当前指向路径，并提供独立按钮 **`使用当前应用路径`**（`Key('autostart-gui-repair-path')`），仅调用 `onSetAutoStart(gui: true)`，不触发后台服务提权。
   - 若 `guiDisabledBySystem == true`：显示 amber 提示，并提供按钮 **`打开系统设置`**（`Key('autostart-open-system-settings')`）。
4. **底部小注**：`开机自启仅控制程序随系统启动；是否自动恢复流量接管由主控台总开关（auto_takeover）决定。显式退出应用或在线更新会暂停外部服务接管；Windows 关闭窗口至托盘不受影响。`

### 6.2 并发与异步版本控制（M7）

- `_DashboardState` 使用独立递增版本号 `_autoStartGeneration` 丢弃过期探测结果。
- 统一复用 `_busy` 作为所有服务变更与自启变更的互斥锁（`finally` 中释放），避免与安装、卸载、停止、接管触发安装并发；当 `_busy == true` 或正在安装软件更新时，同时禁用自启开关与演示模式切换开关（演示模式下同样允许管理本机自启，但切换演示模式与自启操作互斥）。
- 刷新时机：
  - `initState()`
  - 侧栏与窄屏底部导航切换到 `_page == 3`
  - `_installService()`、`_uninstallService()`、`_stopService()` 及 `_toggleTakeover()` 触发安装完成后
  - `AppLifecycleListener.onResume` 且当前处于 `_page == 3` 时（感知用户在系统设置/任务管理器中的外部修改）。

---

## 7. 变更文件清单与任务拆解

为保证每步可独立验证且范围清晰，拆分为 **3 个原子任务**：

- **Task 1（Core & DaemonLauncher）**：
  - 修改 `apps/flutter/lib/daemon_launcher.dart`：新增 `isCustomEndpoint`（默认 `false`）、固定内联提权 `setDaemonAutoStart`（返回 `bool`，`true` 成功、`false` 取消、失败抛 `DaemonException`）、`macosHelperSetAutoStartCommand`（固定命令常量）、`windowsServiceSetAutoStartCommand`（显式 `exit $p.ExitCode`）、`waitForServiceReadyIfExpected`（防竞争返回 `bool`，直接在 `ensureRunning` 内部调用）；为 `macosHelperInstallScript`（带 `EXIT` trap 恢复）和 `windowsServiceInstallScript` 增加可选 `bool autoStart = true` 参数，并在 `installMacosHelper` / `installWindowsService` 重装时保留禁用偏好。
  - 新增 `apps/flutter/lib/auto_start.dart`：实现 `ServiceInstallState`、`AutoStartState`、`AutoStartStatus`、`AutoStartChangeResult`、`AutoStartManager`（macOS/Windows 探测、plist 原子写入与符号链接检查、XML 转义/反转义与 `plutil` 校验、Windows `sc.exe`/`reg.exe` 读写与 `StartupApproved` 尽力检测、打开系统设置、全量预检组合操作编排）。
  - 修改 `scripts/z-net-installer.iss`：在 `[Code]` 卸载阶段增加归属校验，仅删除指向当前 `{app}\z-net.exe` 的 `Run\z-net`。
  - 新增 `apps/flutter/test/auto_start_test.dart` 并补充 `apps/flutter/test/daemon_launcher_test.dart`。

- **Task 2（App Wiring & Settings UI）**：
  - 修改 `apps/flutter/lib/main.dart`：构造 `DaemonLauncher` 时传入 `isCustomEndpoint: configured != null && configured.trim().isNotEmpty`，构造 `AutoStartManager` 并注入 `ZnetApp`。
  - 修改 `apps/flutter/lib/app.dart`：增加 `onLoadAutoStart` / `onSetAutoStart` / `onOpenAutoStartSettings` 回调、`_autoStartGeneration` 版本控制、`_busy` 互斥、状态刷新（含 `onResume` 与所有服务变更点及 `_toggleTakeover` 安装）。
  - 修改 `apps/flutter/lib/pages/settings_page.dart`：新增「开机启动」卡片（总开关 + 状态标签 + `znetd`/GUI 分项开关 + `使用当前应用路径` + `打开系统设置` + 错误重试）。
  - 补充 `apps/flutter/test/app_test.dart` widget 测试。

- **Task 3（验证与收尾）**：
  - 修复/刷新 `apps/flutter/.dart_tool/package_config.json`（`flutter pub get --offline`），运行 `flutter analyze` 与 `flutter test`（覆盖新增及全部既有回归测试），验证 `git diff` 干净。
