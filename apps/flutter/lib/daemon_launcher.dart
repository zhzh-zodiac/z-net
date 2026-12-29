import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:io';

import 'daemon_client.dart';

typedef DaemonCommandRunner =
    Future<ProcessResult> Function(String executable, List<String> arguments);

/// Automatically locates and launches the bundled/local `znetd` backend on
/// desktop platforms so double-clicking the app works out of the box.
class DaemonLauncher {
  DaemonLauncher({
    required this.endpoint,
    this.isCustomEndpoint = false,
    DaemonCommandRunner? commandRunner,
    bool? isMacOS,
    bool? isWindows,
    Map<String, String>? environment,
    this.macosDaemonPlistPath = '/Library/LaunchDaemons/com.znet.daemon.plist',
  }) : commandRunner = commandRunner ?? Process.run,
       isMacOS = isMacOS ?? (isWindows != true && Platform.isMacOS),
       isWindows = isWindows ?? (isMacOS != true && Platform.isWindows),
       environment = environment ?? Platform.environment;

  String endpoint;
  final bool isCustomEndpoint, isMacOS, isWindows;
  final String macosDaemonPlistPath;
  final Map<String, String> environment;
  final DaemonCommandRunner commandRunner;
  DaemonCommandRunner get _commandRunner => commandRunner;

  String systemCommand(String name) {
    final root = environment['SystemRoot'] ?? r'C:\Windows';
    if (name == 'explorer.exe') return '$root\\explorer.exe';
    final path = name == 'powershell.exe'
        ? r'WindowsPowerShell\v1.0\powershell.exe'
        : name;
    return '$root\\System32\\$path';
  }

  static String macosHelperSetAutoStartCommand({required bool enabled}) =>
      'test -f /Library/LaunchDaemons/com.znet.daemon.plist && '
      '/bin/launchctl ${enabled ? "enable" : "disable"} system/com.znet.daemon';

  static String windowsServiceSetAutoStartCommand({required bool enabled}) =>
      r'''
$ErrorActionPreference = 'Stop';
try {
  $p = Start-Process "$env:SystemRoot\System32\sc.exe" -Verb RunAs -WindowStyle Hidden -PassThru -Wait -ArgumentList @('config','ZNetDaemon','start=','MODE');
  exit $p.ExitCode
} catch {
  for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
    if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223) { exit 1223 }
  }
  throw
}
'''
          .replaceFirst('MODE', enabled ? 'auto' : 'demand');

  Future<bool> setDaemonAutoStart({required bool enabled}) async {
    try {
      final ProcessResult result;
      if (isMacOS) {
        final command = macosHelperSetAutoStartCommand(enabled: enabled);
        result = await _commandRunner('/usr/bin/osascript', [
          '-e',
          'do shell script "/bin/bash -c ${_shQuote(command)}" with administrator privileges',
        ]);
      } else if (isWindows) {
        result = await _commandRunner(systemCommand('powershell.exe'), [
          '-NoProfile',
          '-Command',
          windowsServiceSetAutoStartCommand(enabled: enabled),
        ]);
      } else {
        throw const DaemonException('当前平台不支持开机自启');
      }
      if (result.exitCode == 0) return true;
      if (isMacOS
          ? result.stderr.toString().trimRight().endsWith('(-128)')
          : result.exitCode == 1223) {
        return false;
      }
      throw DaemonException(
        '后台服务自启设置失败 (${result.exitCode}): ${result.stderr}',
      );
    } on DaemonException {
      rethrow;
    } catch (e) {
      throw DaemonException('后台服务自启设置失败: $e');
    }
  }

  static bool launchDisabled(String output, String label) {
    final block = RegExp(
      r'^\s*disabled services\s*=\s*\{([^{}]*)\}\s*$',
    ).firstMatch(output);
    if (block == null) throw const FormatException('无法识别 launchctl 输出');
    bool? disabled;
    for (final line in const LineSplitter().convert(block[1]!)) {
      if (line.trim().isEmpty) continue;
      final entry = RegExp(
        r'^\s*"([^"]+)"\s*=>\s*(enabled|disabled|true|false)\s*$',
      ).firstMatch(line);
      if (entry == null) throw const FormatException('无效的 launchctl 状态');
      if (entry[1] == label) {
        if (disabled != null) throw const FormatException('重复的 launchctl 状态');
        disabled = entry[2] == 'disabled' || entry[2] == 'true';
      }
    }
    return disabled ?? false;
  }

  // Null means the corresponding query failed, even if installation was confirmed.
  Future<({bool? installed, bool? enabled, bool systemDisabled, String? error})>
  probeDaemonAutoStart() async {
    bool? installed;
    const absent = (
      installed: false,
      enabled: false,
      systemDisabled: false,
      error: null,
    );
    try {
      if (isMacOS) {
        final type = await FileSystemEntity.type(
          macosDaemonPlistPath,
          followLinks: false,
        );
        if (type == FileSystemEntityType.notFound) return absent;
        if (type != FileSystemEntityType.file) {
          throw const DaemonException('后台服务 plist 文件异常');
        }
        installed = true;
        final result = await _commandRunner('/bin/launchctl', [
          'print-disabled',
          'system',
        ]);
        if (result.exitCode != 0) {
          throw DaemonException(
            'launchctl (${result.exitCode}): ${result.stderr}',
          );
        }
        return (
          installed: true,
          enabled: !launchDisabled(result.stdout.toString(), 'com.znet.daemon'),
          systemDisabled: false,
          error: null,
        );
      }
      if (!isWindows) throw const DaemonException('当前平台不支持开机自启');
      final result = await _commandRunner(systemCommand('sc.exe'), [
        'qc',
        'ZNetDaemon',
      ]);
      if (result.exitCode == 1060) return absent;
      if (result.exitCode != 0) {
        throw DaemonException('sc qc (${result.exitCode}): ${result.stderr}');
      }
      installed = true;
      var mode = RegExp(
        r'^\s*START_TYPE\s*:\s*([0-4])\b',
        multiLine: true,
      ).firstMatch(result.stdout.toString())?[1];
      if (mode == null) {
        final reg = await _commandRunner(systemCommand('reg.exe'), [
          'query',
          r'HKLM\SYSTEM\CurrentControlSet\Services\ZNetDaemon',
          '/v',
          'Start',
        ]);
        if (reg.exitCode == 0) {
          mode = RegExp(
            r'^\s*Start\s+REG_DWORD\s+0x0*([234])\s*$',
            multiLine: true,
            caseSensitive: false,
          ).firstMatch(reg.stdout.toString())?[1];
        }
      }
      if (!const ['2', '3', '4'].contains(mode)) {
        throw const DaemonException('无法识别后台服务启动类型');
      }
      return (
        installed: true,
        enabled: mode == '2',
        systemDisabled: mode == '4',
        error: null,
      );
    } catch (e) {
      return (
        installed: installed,
        enabled: null,
        systemDisabled: false,
        error: e.toString(),
      );
    }
  }

  Future<bool> probeDaemonDisabledForReinstall() async {
    final state = await probeDaemonAutoStart();
    return state.installed == true && state.enabled == false;
  }

  Future<bool> waitForServiceReadyIfExpected(
    DaemonClient client, {
    Duration timeout = const Duration(seconds: 5),
    Duration pollInterval = const Duration(milliseconds: 250),
  }) async {
    if (isCustomEndpoint) return false;
    try {
      if (isMacOS) {
        if (client is! UdsDaemonClient) return false;
        final installed = await File(macosDaemonPlistPath).exists();
        final loaded = installed &&
            (await _commandRunner('/bin/launchctl', [
              'print',
              'system/com.znet.daemon',
            ])).exitCode == 0;
        if (!loaded) {
          // A stopped helper may leave its socket. The user-mode preview
          // cannot claim /var/run and must never unlink the helper socket.
          if (endpoint == macosHelperSocket) {
            client.path = endpoint =
                '${Directory.systemTemp.path}/znet-daemon.sock';
          }
          return false;
        }
        client.path = endpoint = macosHelperSocket;
      } else if (isWindows) {
        final result = await _commandRunner(systemCommand('sc.exe'), [
          'query',
          'ZNetDaemon',
        ]);
        if (result.exitCode != 0 ||
            !RegExp(
              r'^\s*STATE\s*:\s*[24]\b',
              multiLine: true,
            ).hasMatch(result.stdout.toString())) {
          return false;
        }
      } else {
        return false;
      }
    } on ProcessException {
      return false;
    }
    final timer = Stopwatch()..start();
    while (timer.elapsed < timeout) {
      if (await _isAlive(
        client,
      ).timeout(timeout - timer.elapsed, onTimeout: () => false)) {
        break;
      }
      final remaining = timeout - timer.elapsed;
      if (remaining <= Duration.zero) break;
      await Future<void>.delayed(
        remaining < pollInterval ? remaining : pollInterval,
      );
    }
    return true;
  }

  static const _restoreAutoStart = r'''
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
''';

  Process? _ownedProcess;
  TcpDaemonClient? _ownedTcpClient;

  static const String macosHelperSocket = '/var/run/znetd.sock';
  static const String macosHelperBinary = '/usr/local/libexec/znet/znetd';
  static const String macosHelperLogPath = '/Library/Logs/z-net/znetd.log';
  static const List<String> macosHelperCompanionBinaries = [
    'easytier-core',
    'easytier-cli',
  ];

  /// Computes `<size>:<mtime_secs>` for the bundled `znetd` binary.
  String? bundledDaemonFingerprint() {
    final bundledPath = _findDaemonBinary();
    if (bundledPath == null) return null;
    final bundled = File(bundledPath);
    if (!bundled.existsSync()) return null;
    try {
      final stat = bundled.statSync();
      final mtimeSecs = stat.modified.toUtc().millisecondsSinceEpoch ~/ 1000;
      return '${stat.size}:$mtimeSecs';
    } catch (_) {
      return null;
    }
  }

  /// Cross-platform check: returns true when the running background daemon
  /// differs from the bundled `znetd` (prefers `status['daemon_fingerprint']`,
  /// falling back to the macOS helper file stat check for older daemons).
  bool isServiceOutdated(Map<String, dynamic> status) {
    final runningFp = status['daemon_fingerprint']?.toString().trim() ?? '';
    final bundledFp = bundledDaemonFingerprint();
    if (runningFp.isNotEmpty && bundledFp != null) {
      // 比较大小即可兼容 `install` 复制后 mtime 变化的情况；若大小不同一定版本不一致。
      final runningSize = runningFp.split(':').first;
      final bundledSize = bundledFp.split(':').first;
      if (runningSize != bundledSize) return true;
      if (Platform.isMacOS) return isMacosHelperOutdated();
      return false;
    }
    return isMacosHelperOutdated();
  }

  /// Returns true when a macOS root helper is installed but differs from the
  /// newer `znetd` (or its bundled companion binaries) shipped with this app
  /// (so the UI can prompt a 1-click update).
  bool isMacosHelperOutdated() {
    if (!Platform.isMacOS) return false;
    final bundledPath = _findDaemonBinary();
    if (bundledPath == null || bundledPath == macosHelperBinary) return false;
    return isMacosHelperOutdatedAt(
      bundledDaemonPath: bundledPath,
      installedDaemonPath: macosHelperBinary,
    );
  }

  /// Testable core of [isMacosHelperOutdated]: compares the installed `znetd`
  /// and any bundled companion binaries (`easytier-core`, `easytier-cli`)
  /// against the copies beside [installedDaemonPath].
  static bool isMacosHelperOutdatedAt({
    required String bundledDaemonPath,
    required String installedDaemonPath,
  }) {
    final installed = File(installedDaemonPath);
    if (!installed.existsSync()) return false;
    final bundled = File(bundledDaemonPath);
    if (!bundled.existsSync()) return false;
    try {
      if (_isBinaryOutdated(bundled: bundled, installed: installed)) {
        return true;
      }
      final bundledDir = bundled.parent.path;
      final installedDir = installed.parent.path;
      for (final name in macosHelperCompanionBinaries) {
        final bundledCompanion = File('$bundledDir/$name');
        if (!bundledCompanion.existsSync()) continue;
        final installedCompanion = File('$installedDir/$name');
        if (!installedCompanion.existsSync()) return true;
        if (_isBinaryOutdated(
          bundled: bundledCompanion,
          installed: installedCompanion,
        )) {
          return true;
        }
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  static bool _isBinaryOutdated({
    required File bundled,
    required File installed,
  }) {
    final installedStat = installed.statSync();
    final bundledStat = bundled.statSync();
    return bundledStat.size != installedStat.size ||
        bundledStat.modified.isAfter(installedStat.modified);
  }

  static String _psQuote(String value) => value.replaceAll("'", "''");

  static String _shQuote(String value) =>
      "'${value.replaceAll("'", "'\\''")}'";

  /// Script run by the single elevated shell child process on macOS.
  static String macosHelperInstallScript(
    String daemonPath,
    String configPath, {
    int? controlUid,
    bool autoStart = true,
    bool migrateNewerConfig = false,
  }) {
    final daemon = _shQuote(daemonPath);
    final config = _shQuote(configPath);
    return '''
#!/bin/bash
set -euo pipefail
source_bin=$daemon
source_cfg=$config
source_dir="\$(dirname "\$source_cfg")"
helper=/usr/local/libexec/znet/znetd
target_dir='/Library/Application Support/z-net'
target_cfg="\$target_dir/znet.toml"
log_dir='/Library/Logs/z-net'
plist=/Library/LaunchDaemons/com.znet.daemon.plist

[[ -x "\$(dirname "\$source_bin")/znet-cli" ]] || { echo 'Missing znet-cli' >&2; exit 1; }
install -d -m 755 "\$(dirname "\$helper")" "\$target_dir" "\$log_dir"

$_stopMacHelper
# 先删除旧文件再安装，确保 Apple Silicon 使用全新 inode 避免 AMFI 缓存冲突
rm -f "\$helper"
install -m 755 "\$source_bin" "\$helper"

# 一并同步同目录下的 EasyTier 兄弟二进制，供 launchd 下的 znetd 直接解析
source_bin_dir="\$(dirname "\$source_bin")"
helper_dir="\$(dirname "\$helper")"
for companion in easytier-core easytier-cli; do
  if [[ -f "\$source_bin_dir/\$companion" ]]; then
    rm -f "\$helper_dir/\$companion"
    install -m 755 "\$source_bin_dir/\$companion" "\$helper_dir/\$companion"
  fi
done

if [[ ! -f "\$target_cfg" || ( $migrateNewerConfig == true && -f "\$source_cfg" && "\$source_cfg" -nt "\$target_cfg" ) ]]; then
  install -m 600 "\$source_cfg" "\$target_cfg"
  if [[ -d "\$source_dir/subscriptions" ]]; then
    install -d -m 700 "\$target_dir/subscriptions"
    cp -R "\$source_dir/subscriptions/." "\$target_dir/subscriptions/" 2>/dev/null || true
  fi
fi

cat > "\$plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.znet.daemon</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/libexec/znet/znetd</string><string>--service</string>
    <string>--config</string><string>/Library/Application Support/z-net/znet.toml</string>
    <string>--socket</string><string>/var/run/znetd.sock</string>
  </array>
  ${controlUid == null ? '' : '<key>EnvironmentVariables</key><dict><key>ZNET_CONTROL_UID</key><string>$controlUid</string></dict>'}
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>SoftResourceLimits</key><dict>
    <key>NumberOfFiles</key><integer>65536</integer>
  </dict>
  <key>HardResourceLimits</key><dict>
    <key>NumberOfFiles</key><integer>65536</integer>
  </dict>
  <key>StandardOutPath</key><string>/Library/Logs/z-net/znetd.log</string>
  <key>StandardErrorPath</key><string>/Library/Logs/z-net/znetd.log</string>
</dict></plist>
PLIST
chown root:wheel "\$plist"
chmod 644 "\$plist"

${autoStart ? '' : _restoreAutoStart}/bin/launchctl enable system/com.znet.daemon
bootstrapped=0
for ((i=0; i<6; i++)); do
  if launchctl bootstrap system "\$plist" 2>/dev/null; then
    bootstrapped=1
    break
  fi
  sleep 1
done
if [[ \$bootstrapped -eq 0 ]]; then
  launchctl bootstrap system "\$plist"
fi

for ((i=0; i<30; i++)); do
  if [[ -S /var/run/znetd.sock ]] && "\$source_bin_dir/znet-cli" --socket /var/run/znetd.sock status >/dev/null 2>&1; then exit 0; fi
  sleep 0.5
done
echo 'Helper did not answer a status request on /var/run/znetd.sock' >&2
exit 1
''';
  }

  /// Installs or repairs the macOS root launchd helper after one admin prompt.
  Future<bool> installMacosHelper(
    DaemonClient client, {
    bool? autoStart,
  }) async {
    if (!Platform.isMacOS) return false;
    final daemonPath = _findDaemonBinary();
    if (daemonPath == null) return false;
    // Only a UI-owned daemon uses the user config. During a service upgrade
    // _ensureConfigFile may create a newer file containing just defaults.
    final owned = _ownedProcess != null;
    final configPath = await _ensureConfigFile();
    if (owned) await shutdownGracefully();

    try {
      final script = macosHelperInstallScript(
        daemonPath,
        configPath,
        migrateNewerConfig: owned,
        autoStart: autoStart ?? !await probeDaemonDisabledForReinstall(),
        controlUid: int.parse(
          (await _commandRunner('/usr/bin/id', [
            '-u',
          ])).stdout.toString().trim(),
        ),
      );
      if (await _runMacosElevated(script)) {
        final previousEndpoint = endpoint;
        endpoint = macosHelperSocket;
        if (client is UdsDaemonClient) {
          client.path = macosHelperSocket;
        }
        final deadline = DateTime.now().add(const Duration(seconds: 15));
        while (DateTime.now().isBefore(deadline)) {
          if (await _isAlive(client)) return true;
          await Future<void>.delayed(const Duration(milliseconds: 250));
        }
        endpoint = previousEndpoint;
        if (client is UdsDaemonClient) {
          client.path = previousEndpoint;
        }
      }
    } catch (_) {
      // Prompt cancellation or osascript errors fall back to the unprivileged daemon.
    }
    try {
      await ensureRunning(client);
    } catch (_) {}
    return false;
  }

  /// Script run by the single elevated PowerShell child process.
  static String windowsServiceInstallScript(
    String daemonPath,
    String configPath, {
    bool autoStart = true,
    bool migrateNewerConfig = false,
  }) {
    final daemon = _psQuote(daemonPath);
    final config = _psQuote(configPath);
    return '''
param(
  [string]\$ControlUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value,
  [string]\$ErrorLogPath = ''
)
\$ErrorActionPreference = 'Stop'
try {
\$sourceDaemon = '$daemon'
\$DistDir = Split-Path -Parent \$sourceDaemon
\$source = '$config'
$_windowsInstallRoot\$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
\$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
\$userSid = [Security.Principal.SecurityIdentifier]::new(\$ControlUserSid)
\$privateAcl = [Security.AccessControl.DirectorySecurity]::new()
\$privateAcl.SetOwner(\$adminsSid)
\$privateAcl.SetAccessRuleProtection(\$true, \$false)
foreach (\$sid in @(\$systemSid, \$adminsSid)) {
  \$privateAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    \$sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
# Prevent a split-token administrator from receiving implicit WRITE_DAC as a file owner.
\$ownerRights = [Security.Principal.SecurityIdentifier]::new('S-1-3-4')
\$privateAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  \$ownerRights, 'ReadPermissions', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
\$installAcl = [Security.AccessControl.DirectorySecurity]::new()
\$installAcl.SetSecurityDescriptorSddlForm(\$privateAcl.GetSecurityDescriptorSddlForm('All'))
\$installAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
  \$userSid, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))

function Open-ProtectedDirectory(\$path, \$security) {
  if (-not (Test-Path -LiteralPath \$path)) {
    [IO.Directory]::CreateDirectory(\$path, \$security) | Out-Null
  }
  \$item = Get-Item -LiteralPath \$path -Force
  if (-not \$item.PSIsContainer -or (\$item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "Unexpected owner, ACL or reparse point at \$path"
  }
  \$actual = Get-Acl -LiteralPath \$path
  \$properties = @('IdentityReference', 'FileSystemRights', 'AccessControlType',
    'InheritanceFlags', 'PropagationFlags', 'IsInherited')
  \$expectedRules = \$security.GetAccessRules(\$true, \$true, [Security.Principal.SecurityIdentifier])
  \$actualRules = \$actual.GetAccessRules(\$true, \$true, [Security.Principal.SecurityIdentifier])
  if (\$actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @(\$adminsSid.Value, \$systemSid.Value) -or
      -not \$actual.AreAccessRulesProtected -or -not \$actualRules.Count -or
      (Compare-Object \$expectedRules \$actualRules -Property \$properties)) {
    Set-Acl -LiteralPath \$path -AclObject \$security
    \$actual = Get-Acl -LiteralPath \$path
    \$actualRules = \$actual.GetAccessRules(\$true, \$true, [Security.Principal.SecurityIdentifier])
    if (\$actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @(\$adminsSid.Value, \$systemSid.Value) -or
        -not \$actual.AreAccessRulesProtected -or -not \$actualRules.Count -or
        (Compare-Object \$expectedRules \$actualRules -Property \$properties)) {
      throw "Unexpected owner, ACL or reparse point at \$path"
    }
  }
}
Open-ProtectedDirectory \$installRoot \$installAcl
\$configDir = Join-Path \$installRoot 'config'
Open-ProtectedDirectory \$configDir \$installAcl
\$target = Join-Path \$configDir 'znet.toml'
\$binDir = Join-Path \$installRoot ('bin-' + [Guid]::NewGuid().ToString('N'))
Open-ProtectedDirectory \$binDir \$installAcl
foreach (\$name in @('znetd.exe', 'znet-cli.exe', 'wintun.dll', 'easytier-core.exe', 'easytier-cli.exe', 'Packet.dll')) {
  \$inputFile = if (\$name -eq 'znetd.exe') { \$sourceDaemon } else { Join-Path \$DistDir \$name }
  if (Test-Path -LiteralPath \$inputFile -PathType Leaf) {
    # Copy bytes into a newly created file so the destination inherits its ACL.
    [IO.File]::WriteAllBytes((Join-Path \$binDir \$name), [IO.File]::ReadAllBytes(\$inputFile))
  } elseif (\$name -in @('znetd.exe', 'znet-cli.exe', 'wintun.dll')) {
    throw "Missing \$inputFile"
  }
}
\$daemon = Join-Path \$binDir 'znetd.exe'
\$cli = Join-Path \$binDir 'znet-cli.exe'
$_windowsInvokeSc$_stopWindowsService
\$legacy = 'C:\\ProgramData\\z-net\\znet.toml'
if (-not (Test-Path -LiteralPath \$target) -and (Test-Path -LiteralPath \$legacy) -and
    (-not (Test-Path -LiteralPath \$source) -or ((Get-Item -LiteralPath \$legacy).LastWriteTimeUtc -gt (Get-Item -LiteralPath \$source).LastWriteTimeUtc))) {
  \$source = \$legacy
}
if (-not (Test-Path -LiteralPath \$target) -or (\$$migrateNewerConfig -and (Test-Path -LiteralPath \$source) -and ((Get-Item -LiteralPath \$source).LastWriteTimeUtc -gt (Get-Item -LiteralPath \$target).LastWriteTimeUtc))) {
  if (Test-Path -LiteralPath \$target) {
    Set-ItemProperty -LiteralPath \$target -Name IsReadOnly -Value \$false -ErrorAction SilentlyContinue
  }
  [IO.File]::WriteAllBytes(\$target, [IO.File]::ReadAllBytes(\$source))
  \$sourceSubs = Join-Path (Split-Path -Parent \$source) 'subscriptions'
  if (Test-Path -LiteralPath \$sourceSubs) {
    \$targetSubs = Join-Path \$configDir 'subscriptions'
    New-Item -ItemType Directory -Force -Path \$targetSubs | Out-Null
    Get-ChildItem -LiteralPath \$sourceSubs -Force -ErrorAction SilentlyContinue | ForEach-Object {
      Copy-Item -LiteralPath \$_.FullName -Destination \$targetSubs -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}
if (\$service) {
  Invoke-Sc @('delete', 'ZNetDaemon')
  for (\$i = 0; \$i -lt 30 -and (Get-Service ZNetDaemon -ErrorAction SilentlyContinue); \$i++) { Start-Sleep -Seconds 1 }
  if (Get-Service ZNetDaemon -ErrorAction SilentlyContinue) { throw 'Service is still pending deletion' }
}
\$secret = New-Object byte[] 32
\$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { \$rng.GetBytes(\$secret) } finally { \$rng.Dispose() }
\$tokenPath = Join-Path \$installRoot 'control.token'
\$tokenStage = Join-Path \$installRoot ('token-' + [Guid]::NewGuid().ToString('N'))
[IO.File]::WriteAllText(\$tokenStage, [BitConverter]::ToString(\$secret).Replace('-', '').ToLowerInvariant())
if (Test-Path -LiteralPath \$tokenPath) {
  Set-ItemProperty -LiteralPath \$tokenPath -Name IsReadOnly -Value \$false -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath \$tokenPath -Force
}
[IO.File]::Move(\$tokenStage, \$tokenPath)
\$binPath = '"{0}" --service --config "{1}" --socket tcp://127.0.0.1:17777' -f \$daemon, \$target
# The default SCM account for New-Service is LocalSystem.
New-Service -Name ZNetDaemon -BinaryPathName \$binPath -DisplayName 'z-net daemon' -StartupType ${autoStart ? 'Automatic' : 'Manual'} | Out-Null
Invoke-Sc @('failure', 'ZNetDaemon', 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000')
foreach (\$rule in @(
  @{ Name = 'z-net daemon (znetd)'; Program = \$daemon },
  @{ Name = 'z-net EasyTier (easytier-core)'; Program = (Join-Path \$binDir 'easytier-core.exe') }
)) {
  if (Test-Path -LiteralPath \$rule.Program) {
    \$existing = Get-NetFirewallRule -DisplayName \$rule.Name -ErrorAction SilentlyContinue
    if (\$existing) {
      \$existing | Set-NetFirewallRule -Program \$rule.Program -Action Allow -Direction Inbound -Profile Any -ErrorAction SilentlyContinue | Out-Null
    } else {
      New-NetFirewallRule -DisplayName \$rule.Name -Direction Inbound -Action Allow -Program \$rule.Program -Profile Any -ErrorAction SilentlyContinue | Out-Null
    }
  }
}
Invoke-Sc @('start', 'ZNetDaemon')
(Get-Service ZNetDaemon).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
\$servicePid = (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop).ProcessId
\$listener = Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 17777 -ErrorAction Stop
if (-not \$servicePid -or \$listener.OwningProcess -ne \$servicePid) { throw 'Wrong z-net control listener owner' }
\$ready = \$false
for (\$i = 0; \$i -lt 30; \$i++) {
  & \$cli --socket tcp://127.0.0.1:17777 status | Out-Null
  if (\$LASTEXITCODE -eq 0) { \$ready = \$true; break }
  Start-Sleep -Seconds 1
}
if (-not \$ready) { throw 'Service started but status request failed' }
\$cutoff = (Get-Date).ToUniversalTime().AddMinutes(-5)
Get-ChildItem -LiteralPath \$installRoot -Directory -Filter 'bin-*' -ErrorAction SilentlyContinue |
  Where-Object { \$_.FullName -ne \$binDir -and \$_.LastWriteTimeUtc -lt \$cutoff } |
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
$_windowsErrorHandler
''';
  }

  /// Installs or repairs the SYSTEM daemon after one UAC approval.
  Future<bool> installWindowsService(
    DaemonClient client, {
    bool? autoStart,
  }) async {
    if (!Platform.isWindows) return false;
    final daemonPath = _findDaemonBinary();
    if (daemonPath == null) return false;
    final owned = _ownedProcess != null;
    final configPath = await _ensureConfigFile();
    if (owned) await shutdownGracefully();

    DaemonException? installError;
    try {
      if (await _runWindowsElevated(
        windowsServiceInstallScript(
          daemonPath,
          configPath,
          migrateNewerConfig: owned,
          autoStart: autoStart ?? !await probeDaemonDisabledForReinstall(),
        ),
        passControlUserSid: true,
      )) {
        if (client is TcpDaemonClient) {
          client.runtimeToken = null;
        }
        final deadline = DateTime.now().add(const Duration(seconds: 15));
        while (DateTime.now().isBefore(deadline)) {
          if (await _isAlive(client)) return true;
          await Future<void>.delayed(const Duration(milliseconds: 250));
        }
      }
    } on DaemonException catch (error) {
      installError = error;
    } catch (_) {
      // Fall back to the unprivileged daemon.
    }
    try {
      await ensureRunning(client);
    } catch (_) {}
    if (installError != null) {
      throw installError;
    }
    return false;
  }

  static const _windowsInvokeSc = r'''
function Invoke-Sc {
  param([string[]]$ScArgs)
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $out = (& sc.exe @ScArgs 2>&1 | Out-String).Trim()
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prev
  }
  if ($code -ne 0) {
    throw "sc.exe $($ScArgs -join ' ') failed ($code): $out"
  }
}
''';

  static const _windowsErrorHandler = r'''
} catch {
  if ($ErrorLogPath) {
    try { [IO.File]::WriteAllText($ErrorLogPath, $_.Exception.Message) } catch {}
  }
  throw
}
''';

  static const _stopWindowsService = r'''
$registered = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
$service = if ($registered) { Get-Service -Name ZNetDaemon -ErrorAction Stop }
if ($service) {
  $service.Refresh()
  if ($service.Status -ne 'Stopped') {
    $oldPid = (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop).ProcessId
    $oldProcess = if ($oldPid) { Get-Process -Id $oldPid -ErrorAction SilentlyContinue }
    if ($oldProcess) { $null = $oldProcess.Handle } # Pin this process before SCM stop.
    if ($service.Status -ne 'StopPending') {
      Invoke-Sc @('stop', 'ZNetDaemon')
    }
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    if ($oldProcess -and -not $oldProcess.WaitForExit(30000)) {
      throw "ZNetDaemon PID $oldPid did not exit"
    }
  }
  $service.Dispose()
}
# Refuse to overlap an orphan in our protected installation. Do not
# terminate a portable copy or an independent EasyTier by image name.
$remaining = Get-Process -Name znetd, easytier-core -ErrorAction SilentlyContinue |
  Where-Object { $_.Path -and $_.Path.StartsWith(($installRoot + '\'), [StringComparison]::OrdinalIgnoreCase) }
if ($remaining) { throw "z-net managed process still running: $($remaining.Id -join ',')" }
''';

  static const _windowsInstallRoot = r'''
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { [Environment]::GetFolderPath('ProgramFiles') }
$installRoot = Join-Path $programFiles 'z-net'
''';

  static String windowsServiceStopScript() =>
      _windowsServiceRemovalScript(uninstall: false);

  static String windowsServiceUninstallScript() =>
      _windowsServiceRemovalScript(uninstall: true);

  static String _windowsServiceRemovalScript({required bool uninstall}) => [
    r'''
param([string]$ErrorLogPath = '')
$ErrorActionPreference = 'Stop'
try {
''',
    _windowsInvokeSc,
    _windowsInstallRoot,
    _stopWindowsService,
    if (uninstall)
      r'''
if ($service) {
  Invoke-Sc @('delete', 'ZNetDaemon')
  $deadline = [DateTime]::UtcNow.AddSeconds(30)
  while ((Get-Service -Name ZNetDaemon -ErrorAction SilentlyContinue) -and
         [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 250
  }
  if (Get-Service -Name ZNetDaemon -ErrorAction SilentlyContinue) {
    throw 'Service is still pending deletion'
  }
}
''',
    if (uninstall) ...[
      r'''
Get-NetFirewallRule |
  Where-Object { $_.DisplayName -in @('z-net daemon (znetd)', 'z-net EasyTier (easytier-core)') } |
  Remove-NetFirewallRule
if (Test-Path -LiteralPath $installRoot) {
  $tokenPath = Join-Path $installRoot 'control.token'
  if (Test-Path -LiteralPath $tokenPath) {
    Remove-Item -LiteralPath $tokenPath -Force
  }
  Get-ChildItem -LiteralPath $installRoot -Directory -Filter 'bin-*' -Force |
    Remove-Item -Recurse -Force
}
''',
    ],
    _windowsErrorHandler,
  ].join();

  static const _stopMacHelper = r'''
# Only the root helper installed by z-net is in scope. A missing launchd
# label alone cannot prove that an earlier generation has stopped.
managed_pids() {
  /bin/ps -axww -o uid=,pid=,comm= | /usr/bin/awk -v exe="/usr/local/libexec/znet/$1" '$1 == 0 && $3 == exe {print $2}'
}
helper_loaded() {
  local result=0
  launchctl print system/com.znet.daemon >/dev/null 2>&1 || result=$?
  case "$result" in
    0) return 0 ;;
    113) return 1 ;; # launchd did not find this service
    *) echo "Cannot query z-net service (launchctl $result)" >&2; exit 1 ;;
  esac
}
old_pids=$(managed_pids znetd)
if helper_loaded; then
  launchctl bootout system/com.znet.daemon
fi
for ((i=0; i<60; i++)); do
  if ! helper_loaded; then break; fi
  sleep 0.5
done
if helper_loaded; then
  echo 'z-net service is still loaded' >&2
  exit 1
fi
# Detached pre-lock helpers can survive a previous bootout. Recheck each
# captured identity before TERM. Never force-kill or unlink on timeout.
for pid in $old_pids; do
  if [[ "$(/bin/ps -ww -p "$pid" -o uid=,comm= | /usr/bin/awk '$1 == 0 {print $2}' || true)" == /usr/local/libexec/znet/znetd ]]; then
    kill -TERM "$pid" 2>/dev/null || true
  fi
done
for ((i=0; i<60; i++)); do
  live=$(managed_pids znetd)
  core=$(managed_pids easytier-core)
  if [[ -z "$live$core" ]]; then break; fi
  sleep 0.5
done
if [[ -n "$live$core" ]] || helper_loaded; then
  echo "z-net shutdown incomplete (daemon: $live, core: $core); refusing to replace the helper" >&2
  exit 1
fi
''';

  static String macosHelperStopScript() => '''
#!/bin/bash
set -euo pipefail
$_stopMacHelper
''';

  static String macosHelperUninstallScript() =>
      macosHelperStopScript() +
      r'''
rm -f /Library/LaunchDaemons/com.znet.daemon.plist
rm -rf /usr/local/libexec/znet
''';

  Future<bool> stopBackgroundService(DaemonClient client) =>
      _removeBackgroundService(client, uninstall: false);

  Future<bool> uninstallBackgroundService(DaemonClient client) =>
      _removeBackgroundService(client, uninstall: true);

  Future<bool> _removeBackgroundService(
    DaemonClient client, {
    required bool uninstall,
  }) async {
    if (!Platform.isWindows && !Platform.isMacOS) return false;
    if (_ownedProcess != null) {
      await shutdownGracefully();
    } else {
      try {
        await client.setTakeover(false).timeout(const Duration(seconds: 2));
      } catch (_) {
        // The service may already be stopped or unreachable.
      }
    }
    if (Platform.isWindows) {
      return _runWindowsElevated(
        uninstall
            ? windowsServiceUninstallScript()
            : windowsServiceStopScript(),
      );
    }
    return _runMacosElevated(
      uninstall ? macosHelperUninstallScript() : macosHelperStopScript(),
    );
  }

  /// Keep the script as data until the elevated PowerShell receives it.
  static String windowsElevationCommand(
    String source, {
    bool passControlUserSid = false,
    String? errorLogPath,
  }) {
    final body = [
      '& {\n$source\n}',
      if (errorLogPath != null) " -ErrorLogPath '${_psQuote(errorLogPath)}'",
    ].join();
    final payload = base64Encode(utf8.encode(body));
    return [
      r"$ErrorActionPreference = 'Stop';",
      r'$body = [Text.Encoding]::UTF8.GetString('
          "[Convert]::FromBase64String('$payload'));",
      if (passControlUserSid)
        r"$body += ' -ControlUserSid ' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value;",
      r'$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body));',
      r"try { $p = Start-Process (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden "
          r"-PassThru -Wait -ArgumentList @('-NoProfile','-EncodedCommand',$encoded); } catch { "
          r'for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) { '
          r'if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223) { exit 1223 } '
          r'}; throw }; exit $p.ExitCode',
    ].join();
  }

  Future<bool> _runWindowsElevated(
    String source, {
    bool passControlUserSid = false,
    bool passErrorLog = true,
  }) async {
    final tempDir = await Directory.systemTemp.createTemp('znet-service-');
    try {
      final errorLog = File('${tempDir.path}\\service-error.txt');
      final command = windowsElevationCommand(
        source,
        passControlUserSid: passControlUserSid,
        errorLogPath: passErrorLog ? errorLog.path : null,
      );
      final result = await _commandRunner(systemCommand('powershell.exe'), [
        '-NoProfile',
        '-Command',
        command,
      ]);
      if (result.exitCode == 0) return true;
      final error = await errorLog.exists()
          ? (await errorLog.readAsString()).trim()
          : '';
      if (error.isNotEmpty) throw DaemonException(error);
      if (result.exitCode == 1223) return false;
      final stderr = result.stderr.toString().trim();
      throw DaemonException(
        stderr.isEmpty
            ? 'PowerShell exited with code ${result.exitCode}'
            : stderr,
      );
    } finally {
      await _deleteElevationDirectory(tempDir);
    }
  }

  Future<bool> _runMacosElevated(String source) async {
    const appleScript = '''
on run argv
  do shell script "/bin/bash -c " & quoted form of (item 1 of argv) with administrator privileges
end run
''';
    final result = await _commandRunner('/usr/bin/osascript', [
      '-e',
      appleScript,
      source,
    ]);
    if (result.exitCode == 0) return true;
    final stderr = result.stderr.toString().trim();
    if (stderr.endsWith('(-128)')) return false;
    throw DaemonException(
      stderr.isEmpty ? 'osascript exited with code ${result.exitCode}' : stderr,
    );
  }

  Future<void> _deleteElevationDirectory(Directory tempDir) async {
    try {
      await tempDir.delete(recursive: true);
    } on FileSystemException {
      // Temporary file cleanup must not mask the operation result.
    }
  }

  /// Elevated Windows PowerShell script used as an offline fallback when
  /// `znetd` is unreachable or wedged. Stops the service/processes, removes
  /// z-net NRPT rules and residual routes, and flushes the DNS cache.
  static String windowsNetworkResetScript() => '''
\$ErrorActionPreference = 'Continue'
Stop-Service -Name ZNetDaemon -Force -ErrorAction SilentlyContinue
Get-Process -Name znetd, easytier-core -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { \$_.Comment -eq 'z-net-managed' } | ForEach-Object { Remove-DnsClientNrptRule -Name \$_.Name -Force -ErrorAction SilentlyContinue }
& route delete 0.0.0.0 mask 128.0.0.0 2>\$null | Out-Null
& route delete 128.0.0.0 mask 128.0.0.0 2>\$null | Out-Null
& route delete 198.18.0.0 mask 255.254.0.0 2>\$null | Out-Null
& route delete 10.144.144.0 mask 255.255.255.0 2>\$null | Out-Null
& ipconfig /flushdns | Out-Null
exit 0
''';

  /// Elevated macOS shell script used as an offline fallback when `znetd` is
  /// unreachable or wedged.
  static String macosNetworkResetScript() => r'''
#!/bin/bash
set +e
launchctl bootout system/com.znet.daemon 2>/dev/null || true
pkill -9 -x znetd 2>/dev/null || true
pkill -9 -x easytier-core 2>/dev/null || true
for attempt in 1 2 3 4 5; do
  pgrep -x znetd >/dev/null || break
  sleep 0.2
done
if pgrep -x znetd >/dev/null; then
  echo "znetd is still running; network reset aborted." >&2
  exit 1
fi
route -n delete -net 0.0.0.0/1 2>/dev/null || true
route -n delete -net 128.0.0.0/1 2>/dev/null || true
route -n delete -net 198.18.0.0/15 2>/dev/null || true
route -n delete -net 10.144.144.0/24 2>/dev/null || true
/usr/local/libexec/znet/znetd --restore-macos-dns || exit 1
dscacheutil -flushcache 2>/dev/null || true
killall -HUP mDNSResponder 2>/dev/null || true
exit 0
''';

  /// Runs an elevated local cleanup script directly (without relying on
  /// `znetd` RPC) so the user can recover connectivity even if the daemon is
  /// hung or crashed.
  Future<bool> emergencyResetNetworkElevated() async {
    try {
      if (isWindows) {
        return await _runWindowsElevated(
          windowsNetworkResetScript(),
          passErrorLog: false,
        );
      }
      if (isMacOS) {
        return await _runMacosElevated(macosNetworkResetScript());
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  /// Derives a safe default EasyTier `instance_name` from the OS hostname.
  static String defaultInstanceName({String? rawHostname}) {
    var name = (rawHostname ?? Platform.localHostname).trim();
    if (name.toLowerCase().endsWith('.local')) {
      name = name.substring(0, name.length - 6).trim();
    }
    name = name.replaceAll(RegExp(r'["\\\r\n\t]'), '').trim();
    return name.isEmpty ? 'znet-desktop' : name;
  }

  /// Builds the initial `znet.toml` populated with the local machine hostname.
  static String buildDefaultConfig({String? instanceName}) {
    final safeName = defaultInstanceName(rawHostname: instanceName);
    return defaultConfigTemplate.replaceFirst(
      'instance_name = "znet-desktop"',
      'instance_name = "$safeName"',
    );
  }

  static const String defaultConfigTemplate = '''
[network]
instance_name = "znet-desktop"
network_name = "znet-home"
network_secret = "change-me"
virtual_ipv4 = "10.144.0.3/24"
peers = []

[dns]
enabled = true
listen = "127.0.0.1:1053"
fake_ip_range = "198.18.0.0/15"
ttl_secs = 3
fake_ip_filter = ["*.local", "*.lan", "*.home.arpa"]

[bypass]
include_defaults = true
no_resolve = true
cidrs = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]

[[outbounds]]
name = "direct"
type = "direct"

[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"

[[scenes]]
id = "company-vpn"
name = "公司内网"
enabled = false
outbound = "atrust"
rules = ["DOMAIN-SUFFIX,corp.internal"]

[[scenes]]
id = "home-lan"
name = "家庭网段"
enabled = false
outbound = "direct"
rules = ["IP-CIDR,192.168.50.0/24,no-resolve"]

[daemon]
default_exit = "direct"
auto_takeover = false
''';

  /// Ensures `znetd` is reachable on [endpoint]. If it is already running, does
  /// nothing; otherwise spawns the local `znetd` binary and waits for readiness.
  Future<void> ensureRunning(DaemonClient client) async {
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) return;
    if (await _isAlive(client)) return;
    if (!isCustomEndpoint && await waitForServiceReadyIfExpected(client)) {
      return;
    }

    final executable = _findDaemonBinary();
    if (executable == null) return;

    final configPath = await _ensureConfigFile();
    final realMode =
        Platform.isWindows &&
        Platform.environment['ZNET_DRY_RUN'] != '1' &&
        File(
          '${File(executable).parent.path}${Platform.pathSeparator}wintun.dll',
        ).existsSync();
    if (realMode) {
      final started = await _startAndWait(
        client,
        executable,
        configPath,
        dryRun: false,
      );
      if (started) return;
    }
    await _startAndWait(client, executable, configPath, dryRun: true);
  }

  Future<bool> _startAndWait(
    DaemonClient client,
    String executable,
    String configPath, {
    required bool dryRun,
  }) async {
    final args = <String>[
      '--config',
      configPath,
      if (dryRun) '--dry-run',
      '--socket',
      endpoint,
    ];
    final tcpClient = client is TcpDaemonClient ? client : null;
    final random = Random.secure();
    final runtimeToken = tcpClient == null
        ? null
        : Platform.environment['ZNET_CONTROL_TOKEN'] ??
            List.generate(32, (_) => random.nextInt(256)
                .toRadixString(16).padLeft(2, '0')).join();
    final process = await Process.start(
      executable,
      args,
      runInShell: false,
      environment: runtimeToken == null ? null : {'ZNET_CONTROL_TOKEN': runtimeToken},
      mode: ProcessStartMode.normal,
    );
    _ownedProcess = process;
    _ownedTcpClient = tcpClient;
    tcpClient?.runtimeToken = runtimeToken;
    unawaited(process.stdout.drain<void>());
    unawaited(process.stderr.drain<void>());

    int? exitCode;
    final exited = process.exitCode.then((code) {
      exitCode = code;
    });
    final deadline = DateTime.now().add(Duration(seconds: dryRun ? 4 : 12));
    while (DateTime.now().isBefore(deadline)) {
      if (exitCode != null) {
        _ownedProcess = null;
        _ownedTcpClient = null;
        tcpClient?.runtimeToken = null;
        return false;
      }
      if (await _isAlive(client)) return true;
      await Future.any<void>([
        Future<void>.delayed(const Duration(milliseconds: 120)),
        exited,
      ]);
    }
    if (exitCode == null) {
      process.kill();
      await exited;
    }
    _ownedProcess = null;
    _ownedTcpClient = null;
    tcpClient?.runtimeToken = null;
    return false;
  }

  /// Stops an owned daemon or pauses takeover on an external service.
  void dispose() => unawaited(shutdownGracefully());

  static Future<void> _waitForStableNetwork(
    Future<Map<String, dynamic>> Function() status, {
    required bool allowRunning,
  }) async {
    final elapsed = Stopwatch()..start();
    while (elapsed.elapsed < const Duration(seconds: 45)) {
      final current = await status();
      final error = current['restore_error'];
      if (error != null || current['phase'] == 'restore-failed') {
        throw DaemonException('网络恢复失败 ${error ?? ''}');
      }
      if (allowRunning &&
          (current['phase'] == 'running' || current['phase'] == 'degraded')) {
        return;
      }
      if (current['takeover'] == false &&
          (current['phase'] == 'paused' || current['phase'] == 'stopped')) {
        return;
      }
      await Future<void>.delayed(const Duration(milliseconds: 150));
    }
    throw TimeoutException('等待后台服务恢复网络超时');
  }

  /// A runtime-only pause preserves auto_takeover for the next launch.
  static Future<void> stopOwnedDaemon(
    Future<Object?> Function(String) request, {
    bool forUpdate = false,
  }) async {
    try {
      await request('pause-takeover');
      await _waitForStableNetwork(
        () async => DaemonProtocol.object(await request('status')),
        allowRunning: false,
      );
    } catch (_) {
      // An update requires positive confirmation. On normal exit an older
      // daemon can still restore on shutdown within the longer exit window.
      if (forUpdate) rethrow;
    }
    await request('shutdown');
  }

  Future<void> shutdownGracefully({bool forUpdate = false}) async {
    final process = _ownedProcess;
    final tcpClient = _ownedTcpClient;
    if (process == null) {
      try {
        final client = createDaemonClient(
          endpoint,
          timeout: const Duration(seconds: 2),
        );
        if (forUpdate) {
          // The service outlives the app update. Even a runtime-only pause
          // would leave it paused when the new client reconnects.
          await _waitForStableNetwork(client.status, allowRunning: true);
        } else {
          await client.setTakeover(false);
        }
      } catch (_) {
        if (forUpdate) rethrow;
        // The external service may already be stopped.
      }
      return;
    }
    final request = tcpClient?.request ?? UdsDaemonClient(endpoint).request;
    try {
      await stopOwnedDaemon(
        (command) => request(command, const {}, const Duration(seconds: 3)),
        forUpdate: forUpdate,
      );
    } catch (_) {
      if (forUpdate) rethrow;
      // Shutdown may close the socket before the response arrives.
    }
    try {
      await process.exitCode.timeout(const Duration(seconds: 45));
    } on TimeoutException {
      if (forUpdate) rethrow;
      process.kill();
    }
    tcpClient?.runtimeToken = null;
    _ownedProcess = null;
    _ownedTcpClient = null;
  }

  Future<bool> _isAlive(DaemonClient client) async {
    try {
      await client.status().timeout(const Duration(milliseconds: 600));
      return true;
    } catch (_) {
      return false;
    }
  }

  String? _findDaemonBinary() {
    final envBin = Platform.environment['ZNET_DAEMON_BIN'];
    if (envBin != null && envBin.trim().isNotEmpty) {
      if (File(envBin.trim()).existsSync()) return envBin.trim();
    }
    final binName = Platform.isWindows ? 'znetd.exe' : 'znetd';
    final sep = Platform.pathSeparator;
    final exeDir = File(Platform.resolvedExecutable).parent;

    final candidates = <String>[
      '${exeDir.path}$sep$binName',
      '${Directory.current.path}$sep$binName',
    ];

    // Also walk up from executable/current directory to find `target/release/znetd`.
    Directory dir = exeDir;
    for (int i = 0; i < 8; i++) {
      candidates.add('${dir.path}${sep}target${sep}release$sep$binName');
      candidates.add('${dir.path}${sep}target${sep}debug$sep$binName');
      final parent = dir.parent;
      if (parent.path == dir.path) break;
      dir = parent;
    }

    for (final path in candidates) {
      if (File(path).existsSync()) return path;
    }
    return null;
  }

  Future<String> _ensureConfigFile() async {
    final envConfig = Platform.environment['ZNET_CONFIG'];
    if (envConfig != null && envConfig.trim().isNotEmpty) {
      return envConfig.trim();
    }

    final sep = Platform.pathSeparator;
    final Directory dataDir;
    if (Platform.isWindows) {
      final appData =
          Platform.environment['APPDATA'] ?? Directory.systemTemp.path;
      dataDir = Directory('$appData${sep}z-net');
    } else if (Platform.isMacOS) {
      final home = Platform.environment['HOME'] ?? Directory.systemTemp.path;
      dataDir = Directory('$home/Library/Application Support/z-net');
    } else {
      final home = Platform.environment['HOME'] ?? Directory.systemTemp.path;
      dataDir = Directory('$home/.config/z-net');
    }

    if (!dataDir.existsSync()) {
      await dataDir.create(recursive: true);
    }
    final configFile = File('${dataDir.path}${sep}znet.toml');
    if (Platform.isWindows) {
      final installed = windowsServiceDirectory();
      final installedConfig = installed == null
          ? null
          : File('$installed${sep}config${sep}znet.toml');
      final serviceConfig = installedConfig?.existsSync() == true
          ? installedConfig!
          : File(r'C:\ProgramData\z-net\znet.toml');
      final serviceDir = serviceConfig.parent;
      if (serviceConfig.existsSync()) {
        final serviceNewer =
            !configFile.existsSync() ||
            serviceConfig.lastModifiedSync().isAfter(
              configFile.lastModifiedSync(),
            );
        if (serviceNewer) {
          await serviceConfig.copy(configFile.path);
          final serviceSubs = Directory('${serviceDir.path}${sep}subscriptions');
          if (serviceSubs.existsSync()) {
            final userSubs = Directory('${dataDir.path}${sep}subscriptions');
            await userSubs.create(recursive: true);
            await for (final entity in serviceSubs.list()) {
              if (entity is File) {
                final name = entity.uri.pathSegments.last;
                await entity.copy('${userSubs.path}$sep$name');
              }
            }
          }
        }
      }
    }
    if (!configFile.existsSync()) {
      final initial = Platform.isWindows
          ? '\uFEFF${buildDefaultConfig()}'
          : buildDefaultConfig();
      await configFile.writeAsString(initial);
    }
    return configFile.path;
  }
}
