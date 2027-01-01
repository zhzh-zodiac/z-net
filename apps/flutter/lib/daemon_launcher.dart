import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:io';

import 'daemon_client.dart';
import 'desktop_maintenance.dart';
import 'update_widgets.dart' show isVersionNewer;

typedef DaemonCommandRunner =
    Future<ProcessResult> Function(String executable, List<String> arguments);

/// Automatically locates and launches the bundled/local `znetd` backend on
/// desktop platforms so double-clicking the app works out of the box.
class DaemonLauncher {
  DaemonLauncher({
    required this.endpoint,
    this.isCustomEndpoint = false,
    DesktopMaintenance? maintenance,
    DaemonCommandRunner? commandRunner,
    bool? isMacOS,
    bool? isWindows,
    Map<String, String>? environment,
    this.macosDaemonPlistPath = '/Library/LaunchDaemons/com.znet.daemon.plist',
  }) : maintenance = isCustomEndpoint
           ? null
           : maintenance ??
                 (commandRunner == null ? DesktopMaintenance.bundled() : null),
       commandRunner = commandRunner ?? Process.run,
       isMacOS = isMacOS ?? (isWindows != true && Platform.isMacOS),
       isWindows = isWindows ?? (isMacOS != true && Platform.isWindows),
       environment = environment ?? Platform.environment;

  String endpoint;
  final DesktopMaintenance? maintenance;
  String? serviceVersion;
  bool? maintenanceRegistered;
  bool maintenanceNeedsRecovery = false;
  bool serviceStopped = false;

  Future<MaintenanceMap?> maintenanceStatus() async {
    MaintenanceMap? status;
    try {
      status = await maintenance?.request('status');
    } on RecoveryRequired {
      maintenanceRegistered = true;
      maintenanceNeedsRecovery = true;
      rethrow;
    }
    maintenanceRegistered = status != null;
    if (status != null) acceptServiceStatus(status);
    return status;
  }

  void acceptServiceStatus(MaintenanceMap status) {
    maintenanceNeedsRecovery = false;
    maintenanceRegistered = true;
    serviceVersion = status['version'] as String;
    serviceStopped = status['running'] == false;
    verificationPendingStart = status['pending_start'] == true;
    serviceProblem = null;
  }

  Future<bool> _manage(String verb) async {
    final status = await maintenance?.request(verb);
    if (status == null) {
      if (maintenanceRegistered == true) {
        throw const DaemonException('维护登记已变化，请先检查系统设置');
      }
      return false;
    }
    acceptServiceStatus(status);
    if ((verb == 'stop' && !serviceStopped) ||
        ((verb == 'start' || verb == 'restart') && serviceStopped) ||
        (verb == 'enable' && status['auto_start'] != true) ||
        (verb == 'disable' && status['auto_start'] != false)) {
      throw const DaemonException('维护后的服务状态与请求不一致');
    }
    return true;
  }

  Future<bool> restartBackgroundService(DaemonClient client) async {
    if (!await _manage('restart')) throw const DaemonException('请先登记维护服务');
    return _confirmService(client, true);
  }

  Future<bool> recoverBackgroundService(DaemonClient client) async {
    if (!await _manage('recover')) throw const DaemonException('请先登记维护服务');
    return serviceStopped || await _confirmService(client, true);
  }

  bool verificationPendingStart = false;
  String? serviceProblem;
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
      if (await _manage(enabled ? 'enable' : 'disable')) return true;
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

  Future<bool?> _windowsServiceLoaded({bool forRepair = false}) async {
    final result = await _commandRunner(systemCommand('sc.exe'), [
      'query',
      'ZNetDaemon',
    ]);
    if (result.exitCode == 1060) return null;
    if (result.exitCode != 0) {
      throw DaemonException('无法确认后台服务状态（sc ${result.exitCode}）');
    }
    var status = RegExp(
      r'^\s*STATE\s*:\s*([1-7])\b',
      multiLine: true,
    ).firstMatch(result.stdout.toString())?[1];
    if (status == null) {
      // sc.exe can localize the field names. Ask SCM for the numeric
      // ServiceControllerStatus instead of guessing from translated text.
      final query = await _commandRunner(systemCommand('powershell.exe'), [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        '[int](Get-Service -Name ZNetDaemon -ErrorAction Stop).Status',
      ]);
      status = query.stdout.toString().trim();
      if (query.exitCode != 0 || !RegExp(r'^[1-7]$').hasMatch(status)) {
        throw const DaemonException('无法识别后台服务状态');
      }
    }
    // StopPending, Paused and other transitions still reserve the endpoint.
    if (forRepair && status != '1' && status != '4') {
      throw const DaemonException('后台仍在切换中，请稍后重试');
    }
    return status != '1';
  }

  Future<bool> waitForServiceReadyIfExpected(
    DaemonClient client, {
    Duration timeout = const Duration(seconds: 45),
    Duration pollInterval = const Duration(milliseconds: 250),
  }) async {
    if (isCustomEndpoint) return false;
    serviceStopped = false;
    serviceProblem = null;
    try {
      if (isMacOS) {
        if (client is! UdsDaemonClient) return false;
        final kind = await FileSystemEntity.type(
          macosDaemonPlistPath,
          followLinks: false,
        );
        if (kind != FileSystemEntityType.notFound &&
            kind != FileSystemEntityType.file) {
          throw const DaemonException('后台 plist 文件异常，已停止启动自管后台');
        }
        final installed = kind == FileSystemEntityType.file;
        final code = installed
            ? (await _commandRunner('/bin/launchctl', [
                'print',
                'system/com.znet.daemon',
              ])).exitCode
            : 113;
        // launchctl returns 113 only for a missing service. A failed query
        // must not give another daemon ownership of this machine.
        if (code != 0 && code != 113) {
          throw DaemonException('无法确认后台服务状态（launchctl $code），已停止启动自管后台');
        }
        if (installed && code == 113) {
          client.path = endpoint = macosHelperSocket;
          serviceStopped = true;
          return true;
        }
        if (code == 113) {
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
        final loaded = await _windowsServiceLoaded();
        if (loaded == null) return false;
        if (!loaded) {
          serviceStopped = true;
          return true;
        }
      } else {
        return false;
      }
    } on ProcessException {
      throw const DaemonException('无法查询系统服务，已停止启动自管后台');
    }
    final timer = Stopwatch()..start();
    while (timer.elapsed < timeout) {
      if (await _isAlive(
        client,
      ).timeout(timeout - timer.elapsed, onTimeout: () => false)) {
        return true;
      }
      final remaining = timeout - timer.elapsed;
      if (remaining <= Duration.zero) break;
      await Future<void>.delayed(
        remaining < pollInterval ? remaining : pollInterval,
      );
    }
    serviceProblem = '后台已登记，控制接口尚未响应。请检查服务启动状态和本机认证。';
    return true;
  }

  Process? _ownedProcess;
  Future<void>? _starting;
  Timer? _restart;
  bool _stopping = false;
  bool updatingClient = false;
  int _recentCrashes = 0;
  String? _ownedInstance;

  void _watchOwner(Process process, DaemonClient client) {
    final lifetime = Stopwatch()..start();
    unawaited(
      process.exitCode.then((code) {
        if (!identical(_ownedProcess, process)) return;
        _ownedTcpClient?.runtimeToken = null;
        _ownedTcpClient = null;
        _ownedProcess = null;
        _ownedInstance = null;
        if (code == 0 || _stopping || updatingClient) return;
        // Only a confirmed, previously ready child may trigger a restart.
        if (lifetime.elapsed >= const Duration(minutes: 1)) _recentCrashes = 0;
        if (++_recentCrashes > 3) return;
        _restart = Timer(Duration(seconds: _recentCrashes), () async {
          if (_ownedProcess != null || _stopping || updatingClient) return;
          try {
            await ensureRunning(client);
          } catch (_) {
            // The user can retry once configuration or permissions are repaired.
          }
        });
      }),
    );
  }

  bool ownsDaemon(Map<String, dynamic> status) =>
      _ownedProcess != null &&
      _ownedProcess!.pid == status['pid'] &&
      _ownedInstance != null &&
      _ownedInstance == status['instance_id'];
  bool get ownsProcess => _ownedProcess != null;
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
    // A custom socket can point to a different installation. Updating the
    // machine service would not update the daemon behind that socket.
    if (isCustomEndpoint) return false;
    const clientVersion = String.fromEnvironment('ZNET_VERSION');
    final version = status['version'];
    if (version is String && version.isNotEmpty && clientVersion.isNotEmpty) {
      if (isVersionNewer(version, clientVersion)) return false;
      if (isVersionNewer(clientVersion, version)) return true;
    }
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
    if (isCustomEndpoint || !Platform.isMacOS) return false;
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

  static String _shQuote(String value) => "'${value.replaceAll("'", "'\\''")}'";

  /// The package contains one installer implementation. Keep the elevated
  /// invocation small and avoid maintaining two versions of the recovery code.
  static String macosHelperInstallScript(
    String daemonPath,
    String configPath, {
    int? controlUid,
    bool? autoStart,
    bool startOnly = false,
    bool repairOnly = false,
  }) =>
      '''
#!/bin/bash
set -euo pipefail
daemon=${_shQuote(daemonPath)}
installer="\$("\$daemon" --print-service-installer)"
test -n "\$installer"
exec /bin/bash -c "\$installer" znet-install "\$daemon" ${_shQuote(configPath)} ${controlUid ?? 0} ${autoStart == null
          ? 'preserve'
          : autoStart
          ? 'automatic'
          : 'manual'} ${startOnly ? 'start' : 'install'}${repairOnly ? ' repair' : ''}
''';

  Future<bool> _prepareServiceInstall(
    DaemonClient client,
    String executable,
    String profile,
  ) async {
    if (isCustomEndpoint) {
      throw const DaemonException('自定义后台请使用独立安装脚本');
    }
    if (maintenance != null ||
        const String.fromEnvironment('ZNET_VERSION').isNotEmpty) {
      final suffix = isWindows ? '.exe' : '';
      final file = File(
        '${File(executable).parent.path}/znet-maintainer$suffix',
      );
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const DaemonException('缺少配套维护程序，请使用完整安装包');
      }
    }
    final owned = _ownedProcess != null;
    final macService =
        isMacOS &&
        !owned &&
        client is UdsDaemonClient &&
        client.path == endpoint &&
        endpoint == macosHelperSocket;
    final windowsService =
        isWindows &&
        !owned &&
        client is TcpDaemonClient &&
        client.host == '127.0.0.1' &&
        client.port == 17777 &&
        endpoint == 'tcp://127.0.0.1:17777';
    final Map<String, dynamic> current;
    try {
      current = await client.status();
    } on Exception catch (error) {
      // Only transport failures on the managed endpoint qualify. A running
      // job permits recovery of a proven interrupted operation, never install.
      final code = error is SocketException ? error.osError?.errorCode : null;
      final timeout = error is TimeoutException;
      if (windowsService && (code == 10061 || timeout || code == 10060)) {
        final loaded = await _windowsServiceLoaded(forRepair: true);
        if (loaded != true && code != 10061) rethrow;
        serviceStopped = loaded == false;
        return loaded == true;
      }
      if (!macService || (!timeout && !const [2, 61, 60].contains(code))) {
        rethrow;
      }
      final job = await _commandRunner('/bin/launchctl', [
        'print',
        'system/com.znet.daemon',
      ]);
      if (job.exitCode == 0) return true;
      if (job.exitCode != 113 || timeout || code == 60) {
        throw const DaemonException('无法确认后台服务已停止，请稍后重试');
      }
      serviceStopped = await File(macosDaemonPlistPath).exists();
      return false;
    }
    // 0.0.38 predates launch_mode and upgrade-status. Only the installer
    // can verify the registered system process and its executable.
    if ((macService || windowsService) &&
        current['version'] == '0.0.38' &&
        !current.containsKey('launch_mode') &&
        !current.containsKey('instance_id') &&
        !current.containsKey('pid')) {
      return false;
    }
    if (owned && !ownsDaemon(current) ||
        !owned && current['launch_mode'] != 'service') {
      throw const DaemonException('无法确认后台归属。旧版请先正常停止并核对网络还原，再使用独立安装脚本。');
    }
    if (!owned) {
      serviceStopped = false;
      return false;
    }
    final suffix = Platform.isWindows ? '.exe' : '';
    final folder = File(executable).parent;
    for (final name in [
      'znet-cli$suffix',
      'easytier-core$suffix',
      'easytier-cli$suffix',
      if (Platform.isWindows) 'wintun.dll',
      if (Platform.isWindows) 'Packet.dll',
    ]) {
      if (!await File('${folder.path}/$name').exists()) {
        throw DaemonException('缺少配套文件 $name，请重新安装完整包');
      }
    }
    final check = await _commandRunner(executable, ['--check-config', profile]);
    if (check.exitCode != 0) {
      throw const DaemonException('服务配置预检失败');
    }
    if ((await _commandRunner('${folder.path}/easytier-core$suffix', [
          '--znet-underlay-index',
          '1',
          '--znet-owner-stdin',
          '--version',
        ])).exitCode !=
        0) {
      throw const DaemonException('EasyTier 版本不兼容');
    }
    await shutdownGracefully(forUpdate: true);
    return false;
  }

  Future<bool> startBackgroundService(DaemonClient client) async {
    if (await _manage('start')) {
      if (isMacOS && client is UdsDaemonClient) {
        client.path = endpoint = macosHelperSocket;
      }
      return _confirmService(client, true);
    }
    return isWindows
        ? installWindowsService(client, startOnly: true)
        : installMacosHelper(client, startOnly: true);
  }

  Future<bool> _confirmService(DaemonClient client, bool startOnly) async {
    // Authorization may outlive a service transition or an interrupted
    // upgrade. Only report pending start after a fresh OS check.
    if (!startOnly) {
      if (isWindows) {
        serviceStopped = await _windowsServiceLoaded() == false;
      } else if (isMacOS && await File(macosDaemonPlistPath).exists()) {
        final job = await _commandRunner('/bin/launchctl', [
          'print',
          'system/com.znet.daemon',
        ]);
        if (job.exitCode != 0 && job.exitCode != 113) {
          throw const DaemonException('无法确认维护后的后台运行状态');
        }
        serviceStopped = job.exitCode == 113;
      } else {
        serviceStopped = false;
      }
      if (serviceStopped) {
        verificationPendingStart = true;
        return true;
      }
    }
    final timer = Stopwatch()..start();
    while (timer.elapsed < const Duration(seconds: 45)) {
      if (await _installedServiceReady(client, startOnly: startOnly)) {
        serviceStopped = verificationPendingStart = false;
        serviceProblem = null;
        return true;
      }
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    throw const DaemonException('系统操作已结束，45 秒内未确认后台版本或控制接口，请检查服务和本机认证');
  }

  /// Installs or repairs the macOS root launchd helper after one admin prompt.
  Future<bool> installMacosHelper(
    DaemonClient client, {
    bool? autoStart,
    bool startOnly = false,
  }) async {
    if (!isMacOS) return false;
    final daemonPath = _findDaemonBinary();
    if (daemonPath == null) throw const DaemonException('找不到随应用安装的 znetd');
    // Only a UI-owned daemon uses the user config. During a service upgrade
    // _ensureConfigFile may create a newer file containing just defaults.
    final owned = _ownedProcess != null;
    final configPath = await _ensureConfigFile();
    final repairOnly = await _prepareServiceInstall(
      client,
      daemonPath,
      configPath,
    );

    try {
      final script = macosHelperInstallScript(
        daemonPath,
        configPath,
        autoStart: autoStart,
        startOnly: startOnly,
        repairOnly: repairOnly,
        controlUid: int.parse(
          (await _commandRunner('/usr/bin/id', [
            '-u',
          ])).stdout.toString().trim(),
        ),
      );
      if (await _runMacosElevated(script)) {
        endpoint = macosHelperSocket;
        if (client is UdsDaemonClient) {
          client.path = macosHelperSocket;
        }
        return await _confirmService(client, startOnly);
      }
    } catch (error) {
      if (owned) {
        try {
          await ensureRunning(client);
        } catch (_) {}
      }
      throw DaemonException('后台安装未确认，请保留备份并核对网络。$error');
    }
    if (owned) {
      try {
        await ensureRunning(client);
      } catch (_) {}
    }
    return false;
  }

  /// The UAC command line stays below the Windows command-line length limit.
  static String windowsServiceInstallScript(
    String daemonPath,
    String configPath, {
    bool autoStart = true,
    bool startOnly = false,
    bool repairOnly = false,
  }) {
    final daemon = _psQuote(daemonPath), config = _psQuote(configPath);
    return '''
param([string]\$ControlUserSid,[string]\$ErrorLogPath)
\$ErrorActionPreference='Stop'
try {
  \$sourceDaemon='$daemon'
  \$body=& \$sourceDaemon --print-service-installer
  if (\$LASTEXITCODE -ne 0 -or !\$body) { throw 'Missing packaged installer' }
  \$install=[scriptblock]::Create((\$body -join [Environment]::NewLine))
  & \$install -DistDir (Split-Path -Parent \$sourceDaemon) -ConfigPath '$config' -ControlUserSid \$ControlUserSid -AutoStart ${autoStart ? 'Automatic' : 'Manual'}${startOnly ? ' -StartOnly' : ''}${repairOnly ? ' -RepairOnly' : ''}
$_windowsErrorHandler
''';
  }

  /// Installs or repairs the SYSTEM daemon after one UAC approval.
  Future<bool> installWindowsService(
    DaemonClient client, {
    bool? autoStart,
    bool startOnly = false,
  }) async {
    if (!isWindows) return false;
    final daemonPath = _findDaemonBinary();
    if (daemonPath == null) throw const DaemonException('找不到随应用安装的 znetd');
    final owned = _ownedProcess != null;
    final configPath = await _ensureConfigFile();
    final repairOnly = await _prepareServiceInstall(
      client,
      daemonPath,
      configPath,
    );

    DaemonException? installError;
    try {
      if (await _runWindowsElevated(
        windowsServiceInstallScript(
          daemonPath,
          configPath,
          startOnly: startOnly,
          repairOnly: repairOnly,
          autoStart: autoStart ?? !await probeDaemonDisabledForReinstall(),
        ),
        passControlUserSid: true,
      )) {
        if (client is TcpDaemonClient) {
          client.runtimeToken = null;
        }
        return await _confirmService(client, startOnly);
      }
    } on DaemonException catch (error) {
      installError = error;
    } catch (error) {
      installError = DaemonException('后台维护失败：$error');
    }
    if (owned) {
      try {
        await ensureRunning(client);
      } catch (_) {}
    }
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
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))
    if ($oldProcess -and -not $oldProcess.WaitForExit(45000)) {
      throw "ZNetDaemon PID $oldPid did not exit"
    }
  }
  $service.Dispose()
}
# Refuse to overlap an orphan in our protected installation. Do not
# terminate a portable copy or an independent EasyTier by image name.
$remaining = Get-Process -Name @('znetd','easytier-core') -ErrorAction SilentlyContinue |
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
    "\$tool = '${_psQuote('${File(Platform.resolvedExecutable).parent.path}\\znetd.exe')}'\n",
    r'''
$lease = [IO.File]::Open((Join-Path $installRoot 'service.lock'),'OpenOrCreate','ReadWrite','None')
$profilePath = Join-Path $installRoot 'config\znet.toml'
$operation = 'idle'
if ((Test-Path -LiteralPath "$profilePath.handoff-v1.json") -or (Test-Path -LiteralPath "$profilePath.service-upgrade.json")) {
  $operation = & $tool --record-service-stop $profilePath
  if ($LASTEXITCODE -ne 0 -or $operation -notin @('pending','idle')) { throw 'Cannot record service stop' }
}
''',
    _stopWindowsService,
    if (uninstall)
      r'''
if ($operation -eq 'pending') {
  & $tool --retire-service $profilePath
  if ($LASTEXITCODE -ne 0) { throw 'Cannot retire service upgrade. Registration and backup preserved.' }
}
$maintenance = Get-CimInstance Win32_Service -Filter "Name='ZNetMaintenance'" -ErrorAction Stop
if ($maintenance) {
  $expected = '"{0}\maintenance\znet-maintainer.exe" --serve' -f $installRoot
  if ($maintenance.PathName -cne $expected -or $maintenance.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) { throw 'Unrecognized maintenance service' }
  Invoke-Sc @('delete', 'ZNetMaintenance')
}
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
  # An interrupted rollback still references the old binaries in its backup.
  if ($operation -eq 'idle') {
    Get-ChildItem -LiteralPath $installRoot -Directory -Filter 'bin-*' -Force |
      Remove-Item -Recurse -Force
  }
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
for ((i=0; i<90; i++)); do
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
for ((i=0; i<90; i++)); do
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

  static String macosHelperStopScript() =>
      '''
#!/bin/bash
set -euo pipefail
tool=${_shQuote('${File(Platform.resolvedExecutable).parent.path}/znetd')}
'''
      r'''
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
lock=/usr/local/libexec/.znet-install.lock
/usr/bin/shlock -p "$$" -f "$lock" || { echo '另一个后台维护操作仍在运行' >&2; exit 1; }
trap 'rm -f "$lock"' EXIT
profile='/Library/Application Support/z-net/znet.toml'
operation=idle
if [[ -e "$profile.handoff-v1.json" || -e "$profile.service-upgrade.json" ]]; then
  operation=$("$tool" --record-service-stop "$profile")
  [[ "$operation" == pending || "$operation" == idle ]] || exit 1
fi
'''
      '$_stopMacHelper';

  static String macosHelperUninstallScript() =>
      macosHelperStopScript() +
      r'''
if [[ "$operation" == pending ]]; then "$tool" --retire-service "$profile"; fi
m=/Library/LaunchDaemons/com.znet.maintainer.plist
if [[ -f "$m" ]]; then
  result=0
  /bin/launchctl print system/com.znet.maintainer >/dev/null 2>&1 || result=$?
  case "$result" in 0) /bin/launchctl bootout system/com.znet.maintainer ;; 113) ;; *) exit 1 ;; esac
  rm -f "$m" '/Library/Application Support/z-net-maintenance/znet-maintainer'
fi
rm -f /Library/LaunchDaemons/com.znet.daemon.plist
rm -rf /usr/local/libexec/znet
''';

  Future<bool> stopBackgroundService(DaemonClient client) async {
    if (await _manage('stop')) return true;
    return _removeBackgroundService(client, uninstall: false);
  }

  Future<bool> uninstallBackgroundService(DaemonClient client) =>
      _removeBackgroundService(client, uninstall: true);

  Future<bool> _removeBackgroundService(
    DaemonClient client, {
    required bool uninstall,
  }) async {
    if (!Platform.isWindows && !Platform.isMacOS) return false;
    if (_ownedProcess != null) {
      await shutdownGracefully();
    }
    // System shutdown runs the daemon's restore hook. Never persist a new
    // preference before the user has even answered the authorization prompt.
    final success = Platform.isWindows
        ? await _runWindowsElevated(
            uninstall
                ? windowsServiceUninstallScript()
                : windowsServiceStopScript(),
          )
        : await _runMacosElevated(
            uninstall ? macosHelperUninstallScript() : macosHelperStopScript(),
          );
    if (success) {
      if (uninstall) {
        maintenanceRegistered = false;
        maintenanceNeedsRecovery = false;
        serviceVersion = null;
      }
      serviceStopped = !uninstall;
      verificationPendingStart = false;
    }
    return success;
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
  }) async {
    final tempDir = await Directory.systemTemp.createTemp('znet-service-');
    try {
      final errorLog = File('${tempDir.path}\\service-error.txt');
      final command = windowsElevationCommand(
        source,
        passControlUserSid: passControlUserSid,
        errorLogPath: errorLog.path,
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

  // Offline recovery uses the same lease and structured record as normal shutdown.
  static String windowsNetworkResetScript() {
    final bundled = _psQuote(
      '${File(Platform.resolvedExecutable).parent.path}\\znetd.exe',
    );
    const reset = r'''
$ErrorActionPreference = 'Stop'
function Test-RecoveryTool($file) {
  if (!(Test-Path -LiteralPath $file -PathType Leaf)) { return $false }
  if ((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
  $usage = & $file --help
  return ($LASTEXITCODE -eq 0 -and ($usage -match '--recover-network'))
}
$service = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
$helper = $bundled
if ($service) {
  $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { [Environment]::GetFolderPath('ProgramFiles') }
  $root = Join-Path $programFiles 'z-net'
  if ($service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
      $service.PathName -notmatch '^"([^"]+\\znetd\.exe)" --service --config "([^"]+)" --socket tcp://127\.0\.0\.1:17777$') { throw 'Unexpected service registration' }
  $installed = [IO.Path]::GetFullPath($Matches[1])
  if ($Matches[2] -ne (Join-Path $root 'config\znet.toml') -or
      $installed -notmatch ('^'+[regex]::Escape($root)+'\\bin-[0-9a-f]{32}\\znetd\.exe$')) { throw 'Unexpected recovery helper path' }
  foreach ($directory in @($root, (Split-Path -Parent $installed))) {
    if ((Test-Path -LiteralPath $directory) -and
        ((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Unexpected recovery directory link'
    }
  }
  if (Test-RecoveryTool $installed) { $helper = $installed }
}
if (!(Test-RecoveryTool $helper)) { throw 'Missing compatible z-net recovery tool. Reinstall the full package.' }
if ($service -and $service.State -ne 'Stopped') {
  $live = Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop
  if ($live.PathName -cne $service.PathName -or $live.ProcessId -ne $service.ProcessId -or
      $live.StartName -ne $service.StartName) { throw 'Service owner changed' }
  Stop-Service -Name ZNetDaemon -ErrorAction Stop
  (Get-Service ZNetDaemon).WaitForStatus('Stopped',[timespan]::FromSeconds(45))
}
& $helper --recover-network
if ($LASTEXITCODE -ne 0) { throw 'Unresolved network recovery. Check for a running daemon or pending restore.' }
& ipconfig /flushdns | Out-Null
''';
    return '''
param([string]\$ErrorLogPath)
try {
  \$bundled = '$bundled'
$reset$_windowsErrorHandler''';
  }

  static String macosNetworkResetScript() =>
      r'''
#!/bin/bash
# The helper takes the machine lease before touching any recorded resources.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [[ $EUID -ne 0 ]]; then echo 'Administrator privileges required' >&2; exit 1; fi
helper=/usr/local/libexec/znet/znetd
# The installed binary may be absent or predate --recover-network.
bundled=__BUNDLED_DAEMON__
can_recover() {
  [[ -f "$1" && -x "$1" && ! -L "$1" ]] &&
    "$1" --help 2>&1 | grep -q -- '--recover-network'
}
if ! can_recover "$helper"; then
  can_recover "$bundled" || { echo "找不到网络还原工具，请重新安装完整应用" >&2; exit 1; }
  helper="$bundled"
fi
result=0
/bin/launchctl print system/com.znet.daemon >/dev/null 2>&1 || result=$?
case "$result" in
  0) /bin/launchctl bootout system/com.znet.daemon ;;
  113) ;;
  *) echo "无法确认后台服务状态 ($result)" >&2; exit 1 ;;
esac
for attempt in {1..45}; do
  if "$helper" --recover-network; then exit 0; fi
  if ! pgrep -x znetd >/dev/null; then exit 1; fi
  sleep 1
done
echo 'z-net network owner has not released its lease' >&2
exit 1
'''
          .replaceFirst(
            '__BUNDLED_DAEMON__',
            _shQuote('${File(Platform.resolvedExecutable).parent.path}/znetd'),
          );

  /// Runs an elevated local cleanup script directly (without relying on
  /// `znetd` RPC) so the user can recover connectivity even if the daemon is
  /// hung or crashed.
  Future<bool> emergencyResetNetworkElevated() async {
    if (isMacOS) {
      return _runMacosElevated(macosNetworkResetScript());
    }
    if (isWindows) {
      return _runWindowsElevated(windowsNetworkResetScript());
    }
    return false;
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
  Future<void> ensureRunning(DaemonClient client) {
    final current = _starting;
    if (current != null) return current;
    _restart?.cancel();
    _stopping = false;
    return _starting = _ensureRunning(
      client,
    ).whenComplete(() => _starting = null);
  }

  Future<void> _ensureRunning(DaemonClient client) async {
    if (_ownedProcess != null) return;
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) return;
    if (await _isAlive(client)) {
      serviceStopped = false;
      serviceProblem = null;
      return;
    }
    if (!isCustomEndpoint && await waitForServiceReadyIfExpected(client)) {
      return;
    }

    final executable = _findDaemonBinary();
    if (executable == null || _stopping) return;

    final configPath = await _ensureConfigFile();
    final realMode =
        Platform.isWindows &&
        environment['ZNET_DRY_RUN'] != '1' &&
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
              List.generate(
                32,
                (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
              ).join();
    if (_stopping || _ownedProcess != null) return false;
    final process = await Process.start(
      executable,
      args,
      runInShell: false,
      environment: {
        'ZNET_DESKTOP_OWNER_STDIN': '1',
        'ZNET_CONTROL_TOKEN': ?runtimeToken,
      },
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
    final deadline = DateTime.now().add(const Duration(seconds: 50));
    while (DateTime.now().isBefore(deadline)) {
      if (exitCode != null) {
        _ownedProcess = null;
        _ownedTcpClient = null;
        tcpClient?.runtimeToken = null;
        return false;
      }
      if (_stopping) break;
      try {
        final live = await client.status().timeout(
          const Duration(milliseconds: 600),
        );
        final instance = live['instance_id'];
        if (live['pid'] == process.pid &&
            instance is String &&
            instance.isNotEmpty &&
            live['launch_mode'] == (dryRun ? 'dry-run' : 'standalone')) {
          _ownedInstance = instance;
          _watchOwner(process, client);
          return true;
        }
        // A service claimed the address between probe and spawn.
        await process.stdin.close();
        await exited.timeout(const Duration(seconds: 45));
        _ownedProcess = null;
        _ownedTcpClient = null;
        tcpClient?.runtimeToken = null;
        return true;
      } on TimeoutException {
        if (exitCode != null) continue;
      } catch (_) {
        // The control socket is not ready yet.
      }
      await Future.any<void>([
        Future<void>.delayed(const Duration(milliseconds: 120)),
        exited,
      ]);
    }
    if (exitCode == null) {
      // The owned daemon also observes EOF. Leave the full restoration budget
      // and do not launch a second process if the first is still recovering.
      await process.stdin.close();
      await exited.timeout(const Duration(seconds: 45));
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

  /// Cmd-Q releases the TUN without changing auto_takeover. Only an explicit
  /// full quit may boot out the system service. Never target a custom socket
  /// or stop an unrelated user daemon that happens to share our endpoint.
  Future<bool> quitMac({required bool stopService}) async {
    if (!isMacOS || updatingClient) return false;
    _restart?.cancel();
    _stopping = true;
    try {
      try {
        await _starting;
      } catch (_) {
        // A failed startup may still have left a managed service running.
      }
      final owned = _ownedProcess;
      if (owned != null) {
        await _stopOwned(owned, verify: true);
        return true;
      }
      if (isCustomEndpoint) return true;
      final result = await _commandRunner('/bin/launchctl', [
        'print',
        'system/com.znet.daemon',
      ]);
      if (result.exitCode == 113) return true;
      if (result.exitCode != 0) {
        throw DaemonException('无法查询系统服务（launchctl ${result.exitCode}）');
      }
      if (stopService) {
        if (await _manage('stop')) return true;
        // Authorize before changing any live state. The stop script waits for
        // both the helper and its managed EasyTier process to exit.
        return await _runMacosElevated(macosHelperStopScript());
      }
      final client = UdsDaemonClient(
        macosHelperSocket,
        timeout: const Duration(seconds: 3),
      );
      await pauseMacService(client);
      return true;
    } finally {
      _stopping = false;
    }
  }

  static Future<void> pauseMacService(DaemonClient client) async {
    await client.desktopRequest('pause-takeover');
    await _waitForStableNetwork(client.status, allowRunning: false);
  }

  Future<void> shutdownGracefully({bool forUpdate = false}) async {
    if (!forUpdate && updatingClient) return;
    _restart?.cancel();
    _stopping = true;
    try {
      await _starting;
    } catch (_) {}
    final process = _ownedProcess;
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
          if (!isCustomEndpoint && !serviceStopped) {
            await client.desktopRequest('pause-takeover');
            await _waitForStableNetwork(client.status, allowRunning: false);
          }
        }
      } catch (_) {
        if (forUpdate) rethrow;
        // The external service may already be stopped.
      }
      return;
    }
    await _stopOwned(process, verify: forUpdate);
  }

  Future<void> _stopOwned(Process process, {required bool verify}) async {
    final tcpClient = _ownedTcpClient;
    final request = tcpClient?.request ?? UdsDaemonClient(endpoint).request;
    try {
      final live = DaemonProtocol.object(
        await request('status', const {}, const Duration(seconds: 3)),
      );
      if (!ownsDaemon(live)) throw const DaemonException('后台实例已改变，停止交接');
      await stopOwnedDaemon(
        (command) => request(command, const {}, const Duration(seconds: 3)),
        forUpdate: verify,
      );
    } catch (_) {
      if (verify) {
        _stopping = false;
        rethrow;
      }
      // Signal only the process whose pipe we still own.
      await process.stdin.close();
    }
    try {
      await process.exitCode.timeout(const Duration(seconds: 45));
    } on TimeoutException {
      if (verify) {
        _stopping = false;
        rethrow;
      }
      await process.stdin.close();
      return;
    }
    tcpClient?.runtimeToken = null;
    _ownedProcess = null;
    _ownedInstance = null;
    _ownedTcpClient = null;
  }

  Future<bool> _installedServiceReady(
    DaemonClient client, {
    required bool startOnly,
  }) async {
    try {
      final s = DaemonProtocol.object(
        await client.desktopRequest('upgrade-status'),
      );
      const version = String.fromEnvironment('ZNET_VERSION');
      return s['launch_mode'] == 'service' &&
          s['handoff'] == null &&
          (s['service_protocol'] == 2
              ? s['service_ready'] == true
              : (s['service_protocol'] == null || s['service_protocol'] == 1) &&
                    s['service_ready'] != false &&
                    ['paused', 'running', 'offline'].contains(s['state'])) &&
          (startOnly ||
              version.isEmpty ||
              s['version'] == version.replaceFirst(RegExp('^v'), ''));
    } catch (_) {
      return false;
    }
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
    final envBin = environment['ZNET_DAEMON_BIN'];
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
    final envConfig = environment['ZNET_CONFIG'];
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
        if (!configFile.existsSync()) {
          await serviceConfig.copy(configFile.path);
          final serviceSubs = Directory(
            '${serviceDir.path}${sep}subscriptions',
          );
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
