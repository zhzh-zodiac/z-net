import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'daemon_client.dart';
import 'update_widgets.dart' show isUpdateVersion;

typedef MaintenanceMap = Map<String, dynamic>;

/// Only the unprivileged executable beside the app sees the cache path.
/// The system copy accepts fixed verbs, a signed manifest and bounded bytes.
class DesktopMaintenance {
  DesktopMaintenance(this.binary, this.run);
  final String binary;
  final Future<ProcessResult> Function(String, List<String>) run;

  static DesktopMaintenance? bundled() {
    if (!Platform.isWindows && !Platform.isMacOS) return null;
    final path = tool('znet-maintainer');
    if (const String.fromEnvironment('ZNET_VERSION').isEmpty &&
        !File(path).existsSync()) {
      return null;
    }
    return DesktopMaintenance(
      path,
      (path, args) =>
          Process.run(path, args, stdoutEncoding: utf8, stderrEncoding: utf8),
    );
  }

  static String tool(String name) =>
      '${File(Platform.resolvedExecutable).parent.path}/$name${Platform.isWindows ? '.exe' : ''}';

  Future<MaintenanceMap?> request(
    String action, [
    List<String> args = const [],
  ]) async {
    final result = await run(binary, [action, ...args]).timeout(
      Duration(seconds: action == 'status' ? 50 : 480),
      onTimeout: () => throw const DaemonException('等待维护服务超时。请先核对当前操作和后台版本。'),
    );
    final reply = DaemonProtocol.object(jsonDecode(result.stdout as String));
    if (result.exitCode != 0 || reply['result'] != 'done') {
      final error = reply['error'];
      if (error == 'not_registered' && result.exitCode != 0) return null;
      if (error == 'service recovery required') throw const RecoveryRequired();
      throw DaemonException('维护服务未确认操作。${error ?? '请检查系统登记和用户权限'}');
    }
    if (!isUpdateVersion(reply['version']) ||
        reply['running'] is! bool ||
        reply['auto_start'] is! bool ||
        reply['pending_start'] is! bool ||
        (reply['pending_start'] == true && reply['running'] == true)) {
      throw const DaemonException('维护服务回执无效');
    }
    return reply;
  }

  Future<MaintenanceMap> apply(
    String id,
    String target,
    String platform,
    String path,
  ) async {
    final result = await request('apply', [id, platform, path]);
    if (result == null ||
        result['operation'] != id ||
        result['version'] != target) {
      throw const DaemonException('后台版本或升级操作号不匹配');
    }
    return result;
  }
}

class RecoveryRequired implements Exception {
  const RecoveryRequired();
  @override
  String toString() => '后台升级中断，请继续恢复';
}

/// An explicit local check also works with a stopped service. Never initialize
/// a daemon or change the service's saved update settings here.
class LocalDesktopUpdate {
  Process? _child;
  bool _cancelled = false;
  void cancel() {
    _cancelled = true;
    _child?.kill();
  }

  static Future<String> platformKey() async {
    if (Platform.isMacOS) return 'macos-arm64';
    if (!Platform.isWindows) throw UnsupportedError('不支持此平台');
    return await File(
          '${File(Platform.resolvedExecutable).parent.path}/unins000.exe',
        ).exists()
        ? 'windows-x64-installer'
        : 'windows-x64-portable';
  }

  Future<MaintenanceMap> fetch(String version, {String? digest}) async {
    final platform = await platformKey();
    if (_cancelled) throw const DaemonException('已取消下载');
    final child = await Process.start(DesktopMaintenance.tool('znet-cli'), [
      'update',
      if (digest == null) 'check' else 'download',
      '--local',
      '--platform',
      platform,
      '--client-version',
      version,
      if (digest != null) ...['--sha256', digest],
      '--json',
    ]);
    _child = child;
    if (_cancelled) child.kill();
    final out = child.stdout.transform(utf8.decoder).join();
    final errors = child.stderr
        .transform(const Utf8Decoder(allowMalformed: true))
        .join();
    try {
      final code = await child.exitCode.timeout(
        const Duration(minutes: 10),
        onTimeout: () {
          child.kill();
          return -1;
        },
      );
      final raw = await out;
      final error = await errors;
      if (_cancelled) throw const DaemonException('已取消下载');
      if (code != 0) throw DaemonException('更新器未完成操作。$error');
      final data = DaemonProtocol.object(jsonDecode(raw));
      if (data['signature_verified'] != true ||
          data['manifest']?['channel'] != 'stable' ||
          data['platform'] != platform ||
          (digest != null &&
              (data['state'] != 'ready' ||
                  data['manifest']['platforms'][platform]['sha256'] !=
                      digest))) {
        throw const DaemonException('安装包签名、平台或版本核验失败');
      }
      return {
        ...data,
        'local': true,
        'config': {'channel': 'stable', 'feed_url': stableUpdateFeed},
      };
    } finally {
      _child = null;
    }
  }
}
