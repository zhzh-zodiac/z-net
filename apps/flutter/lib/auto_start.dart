import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart' show immutable;

import 'daemon_client.dart';
import 'daemon_launcher.dart';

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

  bool get daemonInstalled =>
      daemonInstallState == ServiceInstallState.installed;
  bool get daemonEnabled =>
      daemonInstalled && daemonState == AutoStartState.enabled;
  bool get guiEffective =>
      guiRegistered &&
      guiState == AutoStartState.enabled &&
      !guiPathMismatch &&
      !guiDisabledBySystem;
  bool get hasUnknown =>
      daemonInstallState == ServiceInstallState.unknown ||
      daemonState == AutoStartState.unknown ||
      guiState == AutoStartState.unknown;
  bool get allEnabled => !hasUnknown && daemonEnabled && guiEffective;
  bool get anyEnabled => daemonEnabled || guiEffective;
  bool get isPartial => anyEnabled && !allEnabled;
}

@immutable
class AutoStartChangeResult {
  const AutoStartChangeResult(
    this.status, {
    this.cancelled = false,
    this.error,
    this.message,
  });
  final AutoStartStatus status;
  final bool cancelled;
  final String? error;
  final String? message;
  bool get success => !cancelled && error == null;
}

typedef _Gui = ({bool registered, String? target, bool blocked});

class AutoStartManager {
  AutoStartManager({
    DaemonLauncher? launcher,
    DaemonCommandRunner? commandRunner,
    String? resolvedExecutable,
    String? homeDir,
    Map<String, String>? environment,
    bool? isMacOS,
    bool? isWindows,
    String? macosDaemonPlistPath,
  }) : _launcher = launcher,
       _system =
           launcher != null &&
               commandRunner == null &&
               environment == null &&
               isMacOS == null &&
               isWindows == null &&
               macosDaemonPlistPath == null
           ? launcher
           : DaemonLauncher(
               endpoint: launcher?.endpoint ?? '',
               commandRunner: commandRunner ?? launcher?.commandRunner,
               environment: environment ?? launcher?.environment,
               isMacOS:
                   isMacOS ?? (isWindows == true ? false : launcher?.isMacOS),
               isWindows:
                   isWindows ?? (isMacOS == true ? false : launcher?.isWindows),
               macosDaemonPlistPath:
                   macosDaemonPlistPath ??
                   launcher?.macosDaemonPlistPath ??
                   '/Library/LaunchDaemons/com.znet.daemon.plist',
             ),
       _exe = resolvedExecutable ?? Platform.resolvedExecutable,
       _home =
           homeDir ??
           (environment ??
               launcher?.environment ??
               Platform.environment)['HOME'];

  final DaemonLauncher? _launcher;
  final DaemonLauncher _system;
  final String _exe;
  final String? _home;
  DaemonCommandRunner get _run => _system.commandRunner;

  Future<String> _checked(String command, List<String> args) async {
    final result = await _run(command, args);
    if (result.exitCode != 0) {
      throw DaemonException(
        '$command ${args.first} (${result.exitCode}): ${result.stderr}',
      );
    }
    return result.stdout.toString();
  }

  Future<AutoStartStatus> loadStatus() async {
    final service = await _system.probeDaemonAutoStart();
    _Gui? gui;
    String? error;
    if (_system.isMacOS || _system.isWindows) {
      try {
        gui = _system.isMacOS ? await _readMac() : await _readWindows();
      } catch (e) {
        error = e.toString();
      }
    } else {
      error = '当前平台不支持开机自启';
    }
    final registered = gui?.registered ?? false;
    final blocked = gui?.blocked ?? false;
    return AutoStartStatus(
      daemonInstallState: switch (service.installed) {
        true => ServiceInstallState.installed,
        false => ServiceInstallState.notInstalled,
        null => ServiceInstallState.unknown,
      },
      daemonState: switch (service.enabled) {
        true => AutoStartState.enabled,
        false => AutoStartState.disabled,
        null => AutoStartState.unknown,
      },
      daemonSystemDisabled: service.systemDisabled,
      daemonError: service.error,
      guiRegistered: registered,
      guiDisabledBySystem: blocked,
      guiError: error,
      guiState: gui == null
          ? AutoStartState.unknown
          : registered && !blocked
          ? AutoStartState.enabled
          : AutoStartState.disabled,
      guiTargetPath: gui?.target,
      guiPathMismatch:
          registered &&
          (gui?.target == null ||
              (_system.isMacOS
                  ? gui?.target != _bundle
                  : gui?.target?.toLowerCase() != _exe.toLowerCase())),
    );
  }

  Future<AutoStartChangeResult> setAutoStart({bool? daemon, bool? gui}) async {
    final current = await loadStatus();
    bool cancelled = false, changed = false;
    String? error;
    try {
      if (daemon != null) {
        if (current.daemonInstallState == ServiceInstallState.notInstalled) {
          throw const DaemonException('请先安装后台服务');
        }
        if (!current.daemonInstalled ||
            current.daemonState == AutoStartState.unknown) {
          throw DaemonException(current.daemonError ?? '后台服务状态未知');
        }
      }
      if (gui != null && current.guiState == AutoStartState.unknown) {
        throw DaemonException(current.guiError ?? '桌面端自启状态未知');
      }
      final writeGui =
          gui != null &&
          (gui != current.guiRegistered || (gui && current.guiPathMismatch));
      if (writeGui && gui) _validatePath();
      if (daemon != null && daemon != current.daemonEnabled) {
        changed = await (_launcher ?? _system).setDaemonAutoStart(
          enabled: daemon,
        );
        cancelled = !changed;
      }
      if (!cancelled && writeGui) {
        if (_system.isMacOS) {
          await _writeMac(gui);
        } else {
          await _writeWindows(gui);
        }
      }
    } catch (e) {
      error = changed ? '后台服务已更新，桌面端自启设置失败: $e' : e.toString();
    }
    final status = await loadStatus();
    return AutoStartChangeResult(
      status,
      cancelled: cancelled,
      error: error,
      message:
          !cancelled &&
              error == null &&
              gui == true &&
              status.guiDisabledBySystem
          ? '请在系统设置中解除桌面端自启禁用'
          : null,
    );
  }

  Future<void> openSystemSettings() async {
    if (_system.isMacOS) {
      await _checked('/usr/bin/open', [
        'x-apple.systempreferences:com.apple.LoginItems-Settings.extension',
      ]);
    } else if (_system.isWindows) {
      await _checked(_system.systemCommand('explorer.exe'), [
        'ms-settings:startupapps',
      ]);
    } else {
      throw const DaemonException('当前平台不支持开机自启');
    }
  }

  String? get _bundle {
    final index = _exe.lastIndexOf('.app/Contents/MacOS/');
    return index > 0 && _exe.startsWith('/')
        ? _exe.substring(0, index + 4)
        : null;
  }

  static bool _validWindowsPath(String path) =>
      RegExp(r'^(?:[a-zA-Z]:[\\/]|\\\\[^\\/]+\\[^\\/]+\\)').hasMatch(path) &&
      !RegExp(r'[\x00\r\n"]').hasMatch(path) &&
      path.toLowerCase().endsWith('.exe');

  void _validatePath() {
    if (_system.isWindows) {
      if (!_validWindowsPath(_exe)) {
        throw const DaemonException('需要有效的 .exe 绝对路径');
      }
      if ('"$_exe"'.length > 260) {
        throw const DaemonException('开机启动命令不能超过 260 个字符');
      }
      return;
    }
    final path = _bundle;
    if (path == null) throw const DaemonException('请从 z-net.app 运行后再开启桌面端开机自启');
    if (path.startsWith('/Volumes/')) {
      throw const DaemonException('请先将 z-net.app 拖入「应用程序」文件夹后再开启开机自启');
    }
    if (path.contains('/AppTranslocation/')) {
      throw const DaemonException('请先将 z-net.app 移动到「应用程序」文件夹后再开启开机自启');
    }
    if (RegExp(
      r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uFFFE\uFFFF]',
    ).hasMatch(path)) {
      throw const DaemonException('应用路径包含非法 XML 字符');
    }
  }

  File get _plist {
    if (_home == null || !Directory(_home).isAbsolute) {
      throw const DaemonException('无法确定用户目录');
    }
    return File('$_home/Library/LaunchAgents/com.znet.app.plist');
  }

  Future<bool> _checkAgent(File file) async {
    for (final entity in [file.parent, file]) {
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (type == FileSystemEntityType.notFound) return false;
      if (type !=
          (entity is File
              ? FileSystemEntityType.file
              : FileSystemEntityType.directory)) {
        throw DaemonException('启动项路径类型异常或为符号链接: ${entity.path}');
      }
    }
    return true;
  }

  Future<String> _domain() async {
    final uid = (await _checked('/usr/bin/id', ['-u'])).trim();
    if (!RegExp(r'^\d+$').hasMatch(uid)) {
      throw const DaemonException('无法获取用户 ID');
    }
    return 'gui/$uid';
  }

  static String? _parseTarget(String xml) {
    final clean = xml.replaceAll(RegExp(r'<!--.*?-->', dotAll: true), '');
    final keys = RegExp(r'<key>\s*ProgramArguments\s*</key>').allMatches(clean);
    if (keys.length != 1) return null;
    final args = RegExp(
      r'^\s*<array>\s*<string>/usr/bin/open</string>\s*<string>([^<]+)</string>\s*</array>',
    ).firstMatch(clean.substring(keys.single.end));
    return args?[1]
        ?.replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&apos;', "'")
        .replaceAll('&#13;', '\r')
        .replaceAll('&amp;', '&');
  }

  Future<_Gui> _readMac() async {
    final file = _plist;
    final registered = await _checkAgent(file);
    String? target;
    if (registered) {
      final bytes = await file.readAsBytes();
      String? xml;
      try {
        xml = utf8.decode(bytes);
      } on FormatException {
        /* plutil handles other encodings. */
      }
      if (xml == null || xml.startsWith('bplist') || xml.contains('\x00')) {
        xml = await _checked('/usr/bin/plutil', [
          '-convert',
          'xml1',
          '-o',
          '-',
          file.path,
        ]);
      }
      target = _parseTarget(xml);
    }
    var blocked = false;
    try {
      final output = await _checked('/bin/launchctl', [
        'print-disabled',
        await _domain(),
      ]);
      blocked = DaemonLauncher.launchDisabled(output, 'com.znet.app');
    } on Exception {
      /* Login item approval is best effort. */
    }
    return (registered: registered, target: target, blocked: blocked);
  }

  Future<void> _writeMac(bool enabled) async {
    final file = _plist;
    final exists = await _checkAgent(file);
    if (!enabled) {
      if (exists) await file.delete();
      return;
    }
    final domain = await _domain();
    await file.parent.create(recursive: true);
    await _checkAgent(file);
    final tmp = File(
      '${file.parent.path}/.com.znet.app.plist.tmp.$pid.${Random.secure().nextInt(1 << 32)}',
    );
    await tmp.create(exclusive: true);
    try {
      final path = _bundle!
          .replaceAll('&', '&amp;')
          .replaceAll('<', '&lt;')
          .replaceAll('>', '&gt;')
          .replaceAll('"', '&quot;')
          .replaceAll("'", '&apos;')
          .replaceAll('\r', '&#13;');
      await tmp.writeAsString('''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.znet.app</string>
  <key>ProgramArguments</key>
  <array><string>/usr/bin/open</string><string>$path</string></array>
  <key>RunAtLoad</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
''');
      await _checked('/usr/bin/plutil', ['-lint', tmp.path]);
      await _checkAgent(file);
      await tmp.rename(file.path);
    } catch (_) {
      if (await tmp.exists()) await tmp.delete();
      rethrow;
    }
    await _checked('/bin/launchctl', ['enable', '$domain/com.znet.app']);
  }

  static const _runKey = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run';
  static const _approval =
      r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run';
  String get _reg => _system.systemCommand('reg.exe');

  Future<_Gui> _readWindows() async {
    final result = await _run(_reg, ['query', _runKey, '/v', 'z-net']);
    final registered = result.exitCode == 0;
    String? target;
    if (registered) {
      final match = RegExp(
        r'^\s*z-net\s+REG_SZ\s+"([^"\r\n]+)"\s*$',
        caseSensitive: false,
        multiLine: true,
      ).firstMatch(result.stdout.toString());
      if (match != null && _validWindowsPath(match[1]!)) target = match[1];
    } else {
      final parent = await _checked(_reg, ['query', _runKey]);
      if (RegExp(
        r'^\s*z-net(?:\s|$)',
        caseSensitive: false,
        multiLine: true,
      ).hasMatch(parent)) {
        throw DaemonException('无法确认 z-net 启动项: ${result.stderr}');
      }
    }
    var blocked = false;
    try {
      final output = await _checked(_reg, ['query', _approval, '/v', 'z-net']);
      blocked = RegExp(
        r'^\s*z-net\s+REG_BINARY\s+0[37](?:[a-f0-9]{2})*\s*$',
        caseSensitive: false,
        multiLine: true,
      ).hasMatch(output);
    } on Exception {
      /* StartupApproved may be absent or inaccessible. */
    }
    return (registered: registered, target: target, blocked: blocked);
  }

  Future<void> _writeWindows(bool enabled) async {
    if (enabled) {
      await _checked(_reg, [
        'add',
        _runKey,
        '/v',
        'z-net',
        '/t',
        'REG_SZ',
        '/d',
        '"$_exe"',
        '/f',
      ]);
    } else {
      try {
        await _checked(_reg, ['delete', _runKey, '/v', 'z-net', '/f']);
      } on DaemonException {
        if ((await _readWindows()).registered) rethrow;
      }
    }
  }
}
