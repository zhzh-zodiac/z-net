import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:flutter/foundation.dart';

import 'daemon_client.dart';
import 'daemon_launcher.dart';
import 'desktop_maintenance.dart';
import 'update_widgets.dart' show isUpdateVersion, isVersionNewer;

typedef UpgradeSnapshot = Map<String, dynamic>;

/// A new app acknowledges the current installation only after its first frame
/// and an authenticated local handshake. No token or install command is saved.
class DesktopUpgrade {
  DesktopUpgrade._(this.client, this.launcher, this.dir, this.record);
  final DaemonClient client;
  final DaemonLauncher launcher;
  final Directory dir;
  final UpgradeSnapshot record;
  String get id => record['id'];
  String get target => record['target'];
  String get previous => record['client'];
  bool get managed => record['managed'] == true;
  bool get usesMaintenance => managed || record['serviceCurrent'] == true;
  bool get owned => record['owned'];
  String get prefix => '${dir.path}/$id';
  static final notice = ValueNotifier<String?>(null);
  static DesktopUpgrade? _pending;
  static final serviceBusy = ValueNotifier<bool>(false);
  static final retryService = ValueNotifier<DesktopUpgrade?>(null);

  static Future<UpgradeSnapshot> _before(
    DaemonClient client,
    DaemonLauncher launcher,
    bool managed,
  ) async {
    if (!managed) return _status(client);
    final state = await launcher.maintenanceStatus();
    if (state == null || state['pending_start'] == true) {
      throw StateError('请先登记维护程序或完成上次启动验证');
    }
    if (state['running'] == false) {
      return {
        'launch_mode': 'service',
        'state': 'stopped',
        'version': state['version'],
        'requested': false,
        'auto_takeover': false,
      };
    }
    final live = await _status(client);
    if (live['version'] != state['version'] ||
        live['launch_mode'] != 'service' ||
        live['service_protocol'] != 2 ||
        live['service_ready'] != true) {
      throw StateError('无法确认已登记后台，需用可信安装包迁移');
    }
    return live;
  }

  static DesktopUpgrade? _active;
  Future<void>? _writingStop;

  // The OS worker serializes requests. Record the user's intent locally
  // before acknowledging it, including while the worker is switching files.
  static Future<void> queueStop(DaemonClient client) async {
    final op = _active;
    if (op == null || !identical(client, op.client)) {
      throw StateError('正在核对维护结果，请稍后重新停止后台');
    }
    await (op._writingStop ??= _write('${op.prefix}.stop-service', op.id));
  }

  Future<void> _checkCurrent() async {
    if ((await File('${dir.path}/current').readAsString()).trim() != id ||
        await readMarker('stage') != 'verified' ||
        await readMarker('go') != id ||
        await readMarker('ack') != '$id $target verified') {
      throw StateError('客户端交接未确认');
    }
  }

  Future<void> _finishStop() async {
    if (await readMarker('stop-service') != id) return;
    await _checkCurrent();
    final result = await launcher.maintenance?.request('stop');
    if (result == null || result['running'] != false) {
      throw StateError('系统尚未确认停止后台');
    }
    launcher.acceptServiceStatus(result);
    await _write('$prefix.stop-service', 'stopped');
    notice.value = retryService.value == null
        ? '后台已停止。'
        : '${notice.value} 后台已停止。';
  }

  // An application receipt belongs to the UI executor only. It must have
  // committed the new application before the first service mutation.
  Future<void> continueService({bool retry = false}) async {
    if (serviceBusy.value || !managed || owned || launcher.isCustomEndpoint) {
      return;
    }
    _active = this;
    serviceBusy.value = true;
    retryService.value = null;
    final clock = Stopwatch()..start();
    final timer = Timer.periodic(const Duration(seconds: 1), (_) {
      notice.value = _writingStop != null
          ? '已请求停止后台，等待本次切换结束。'
          : '客户端 $target 已就绪，正在核验并更新后台，已用时 ${clock.elapsed.inSeconds} 秒。';
    });
    try {
      await _checkCurrent();
      // Resume an interrupted stop before any new replacement.
      await _finishStop();
      final maintenance = launcher.maintenance;
      if (maintenance == null) throw StateError('缺少维护程序，请使用可信安装包修复');
      UpgradeSnapshot? status;
      try {
        status = await launcher.maintenanceStatus();
      } on RecoveryRequired {
        status = await maintenance.request('recover');
      }
      if (status == null) throw StateError('维护程序未登记，请先迁移');
      if (status['operation'] != id || status['version'] != target) {
        if (!retry && await readMarker('service') != null) {
          throw StateError('上次切换未确认，请核对后台后重试');
        }
        final before = record['before'] as UpgradeSnapshot;
        if (status['version'] != before['version']) {
          throw StateError('后台版本已变化，已停止自动替换');
        }
        await _checkCurrent();
        await _write('$prefix.service', 'switching');
        status = await maintenance.apply(
          id,
          target,
          record['platform'] as String,
          '$prefix.payload',
        );
      }
      launcher.acceptServiceStatus(status);
      await _write(
        '$prefix.service',
        status['pending_start'] == true ? 'pending-start' : 'complete',
      );
      notice.value = status['pending_start'] == true
          ? '客户端和后台文件已更新至 $target，服务保持停止，启动后验证。'
          : status['running'] == false
          ? '客户端和后台已更新至 $target，后台已停止。'
          : '客户端和后台已更新至 $target。接管和组网状态请查看主控台。';
    } catch (error) {
      notice.value = '客户端 $target 已安装，后台更新未确认。$error';
      retryService.value = this;
    } finally {
      timer.cancel();
      _active = null;
      try {
        await _writingStop;
        await _finishStop();
      } catch (error) {
        notice.value = '停止后台未确认，请重试。$error';
        retryService.value = this;
      } finally {
        _writingStop = null;
        serviceBusy.value = false;
      }
    }
  }

  // An explicit admin repair can replace a failed operation without its
  // installation witness. Retire only the UI retry, never forge a receipt.
  Future<void> supersedeAfterRepair(UpgradeSnapshot status, String app) async {
    if (!managed ||
        owned ||
        !identical(retryService.value, this) ||
        version(app) != target ||
        status['version'] != target ||
        (await File('${dir.path}/current').readAsString()).trim() != id ||
        await readMarker('stage') != 'verified' ||
        await readMarker('ack') != '$id $target verified') {
      return;
    }
    await _write('$prefix.service', 'superseded');
    if (identical(retryService.value, this)) {
      retryService.value = null;
      notice.value = status['pending_start'] == true
          ? '后台已由管理员修复至 $target，启动后验证。'
          : '后台已由管理员修复至 $target，已结束上次更新的重试。';
    }
  }

  Future<void> _afterClientAck() async {
    for (var i = 0; i < 60; i++) {
      final stage = await readMarker('stage');
      if (stage == 'verified') {
        await continueService();
        return;
      }
      if (stage != 'launched' && stage != '') break;
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    notice.value = '客户端执行器尚未确认安装，后台未更改。请保留备份并重新打开应用。';
  }

  static bool _checking = false;
  static final _sinceCheck = Stopwatch();

  // Resume on the existing local status refresh. No separate background loop
  // and no network probes when there is no pending installation.
  static Future<void> retryPending(
    DaemonClient client,
    String app, {
    bool force = false,
  }) async {
    final op = _pending;
    if (op == null ||
        !identical(op.client, client) ||
        _checking ||
        (!force &&
            _sinceCheck.isRunning &&
            _sinceCheck.elapsed.inSeconds < 5)) {
      return;
    }
    _checking = true;
    _sinceCheck
      ..reset()
      ..start();
    try {
      if ((await File('${op.dir.path}/current').readAsString()).trim() !=
          op.id) {
        _pending = null;
        return;
      }
      final stage = await op.readMarker('stage');
      final rollback = stage == 'rollback-pending';
      if (!rollback && stage != 'pending') return;
      final live = await _status(client);
      if (op.owned != op.launcher.ownsDaemon(live) ||
          assess(op.record, app, live, rollback: rollback, afterFinish: true) !=
              'verified') {
        return;
      }
      await _write('${op.prefix}.stage', rollback ? 'rolled-back' : 'verified');
      notice.value = rollback
          ? '已恢复原版本 $app，网络已重新核对。'
          : '客户端 $app 已安装，网络已重新核对。';
      _pending = null;
    } catch (_) {
      // A transient control outage must not turn a pending update into success.
    } finally {
      _checking = false;
    }
  }

  static Directory _root() {
    final env = Platform.environment;
    final home = env[Platform.isWindows ? 'APPDATA' : 'HOME'];
    if (home == null || home.isEmpty) {
      throw StateError('无法确定用户数据目录');
    }
    return Directory(
      Platform.isWindows
          ? '$home/z-net/app-updates'
          : '$home/Library/Application Support/z-net/app-updates',
    );
  }

  static Future<void> _write(String path, String value) async {
    // An interrupted writer must not reserve the next attempt's filename.
    final nonce = Random.secure().nextInt(1 << 32).toRadixString(16);
    final file = await File('$path.$pid.$nonce.new').create(exclusive: true);
    try {
      if (!Platform.isWindows &&
          (await Process.run('/bin/chmod', ['600', file.path])).exitCode != 0) {
        throw StateError('无法保护升级记录');
      }
      await file.writeAsString(value, flush: true);
      await file.rename(path);
    } finally {
      if (await file.exists()) {
        await file.delete();
      }
    }
  }

  static Future<UpgradeSnapshot> _status(DaemonClient client) async =>
      DaemonProtocol.object(await client.desktopRequest('upgrade-status'));
  static String version(String value) => value.replaceFirst(RegExp('^v'), '');
  static bool _stable(UpgradeSnapshot data) =>
      const ['running', 'paused', 'dry-run', 'offline'].contains(data['state']);

  static Future<DesktopUpgrade> create(
    DaemonClient client,
    DaemonLauncher launcher,
    String current,
    String next,
    String platform, {
    Directory? root,
    String? serviceArchive,
    bool serviceCurrent = false,
  }) async {
    if (launcher.isCustomEndpoint || !isVersionNewer(next, current)) {
      throw StateError('无法确认本机版本与后台归属，禁止自动替换');
    }
    final managed = serviceArchive != null;
    final status = await _before(client, launcher, managed || serviceCurrent);
    final owned = launcher.ownsDaemon(status);
    if ((!_stable(status) &&
            !((managed || serviceCurrent) && status['state'] == 'stopped')) ||
        (serviceCurrent &&
            (owned ||
                managed ||
                version(next) != version(status['version']))) ||
        (managed && (owned || !isVersionNewer(next, status['version']))) ||
        !isUpdateVersion(status['version']) ||
        status['handoff'] != null ||
        (!owned && status['launch_mode'] != 'service') ||
        (owned && status['launch_mode'] == 'service')) {
      throw StateError('请先确认后台归属和网络还原状态');
    }
    if (owned && isVersionNewer(status['version'], next)) {
      throw StateError('目标包会降级当前后台');
    }
    final dir = root ?? _root();
    await dir.create(recursive: true);
    if (await FileSystemEntity.isLink(dir.path)) {
      throw StateError('更新记录目录不能是链接');
    }
    if (!Platform.isWindows &&
        (await Process.run('/bin/chmod', ['700', dir.path])).exitCode != 0) {
      throw StateError('无法保护升级目录');
    }
    final rng = Random.secure();
    final id = List.generate(
      16,
      (_) => rng.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    final record = <String, dynamic>{
      'id': id,
      'time': DateTime.now().millisecondsSinceEpoch,
      'client': version(current),
      'target': version(next),
      'platform': platform,
      'owned': owned,
      'before': status,
      if (managed) 'managed': true,
      if (!owned) 'lockedPreflight': true,
      if (serviceCurrent) 'serviceCurrent': true,
    };
    final op = DesktopUpgrade._(client, launcher, dir, record);
    if (serviceArchive != null) {
      for (final suffix in ['.json', '.json.sig']) {
        final src = File('$serviceArchive$suffix');
        final limit = suffix == '.json' ? 1024 * 1024 : 4096;
        if (await FileSystemEntity.type(src.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await src.length() > limit) {
          throw StateError('缺少已验签的后台文件清单');
        }
        final bytes = await src
            .openRead(0, limit + 1)
            .fold<List<int>>([], (all, part) => all..addAll(part));
        if (bytes.isEmpty || bytes.length > limit) throw StateError('清单长度异常');
        await (await File(
          '${op.prefix}.payload$suffix',
        ).create(exclusive: true)).writeAsBytes(bytes, flush: true);
      }
    }
    return op;
  }

  Future<String?> readMarker(String name) async {
    final path = '$prefix.$name';
    if (await FileSystemEntity.type(path, followLinks: false) !=
        FileSystemEntityType.file) {
      return null;
    }
    return (await File(path).readAsString()).trim();
  }

  bool _executorClosed = false;
  void executorClosed() => _executorClosed = true;

  Future<void> _publishCurrent() async {
    final marker = File('${dir.path}/current');
    if (await marker.exists()) {
      final old = (await marker.readAsString()).trim();
      if (!RegExp(r'^[a-f0-9]{32}$').hasMatch(old)) {
        throw StateError('上次升级记录需要核对');
      }
      final stop = File('${dir.path}/$old.stop-service');
      if (await stop.exists() && (await stop.readAsString()).trim() == old) {
        throw StateError('请先核对上次停止后台的结果');
      }
      final step = File('${dir.path}/$old.stage');
      final stage = await step.exists()
          ? (await step.readAsString()).trim()
          : null;
      if (!const [
        'verified',
        'pending',
        'rollback-pending',
        'rolled-back',
        'cancelled',
      ].contains(stage)) {
        // The old UI held this same OS lock until it published go. A crash
        // before that point leaves an executor that cannot replace anything.
        // Never infer this for older clients or an owned daemon handoff.
        final prior = DesktopUpgrade._(
          client,
          launcher,
          dir,
          DaemonProtocol.object(
            jsonDecode(await File('${dir.path}/$old.json').readAsString()),
          ),
        );
        if (prior.id != old ||
            prior.previous != previous ||
            !await prior._canAbandon(stage)) {
          throw StateError('上次升级尚未确认，请先检查 ${dir.path} 中的修复说明');
        }
        await _write('${prior.prefix}.stop', old);
        await _write(step.path, 'cancelled');
      }
    }
    await _write('$prefix.json', jsonEncode(record));
    await _write(marker.path, id);
  }

  Future<bool> _canAbandon(String? stage) async =>
      record['lockedPreflight'] == true &&
      !owned &&
      (stage == null || stage == 'staging' || stage == 'failed') &&
      await FileSystemEntity.type('$prefix.go', followLinks: false) ==
          FileSystemEntityType.notFound;

  static bool _preparing = false;
  Future<void> run(Future<void> Function() launch) async {
    if (_preparing) throw StateError('已有客户端正在准备更新');
    _preparing = true;
    try {
      await _runLocked(launch);
    } finally {
      _preparing = false;
    }
  }

  Future<void> _runLocked(Future<void> Function() launch) async {
    final lock = await File(
      '${dir.path}/current.lock',
    ).open(mode: FileMode.append);
    try {
      await lock.lock();
      await _publishCurrent();
      await _prepareExecutor(launch);
    } finally {
      await lock.close();
    }
  }

  Future<void> _prepareExecutor(Future<void> Function() launch) async {
    bool prepared = false;
    launcher.updatingClient = true;
    try {
      await launch();
      final clock = Stopwatch()..start();
      while (await readMarker('ready') != id) {
        final stage = await readMarker('stage');
        final limit = Platform.isWindows && stage == null ? 20 : 90;
        final timeout = clock.elapsed > Duration(seconds: limit);
        if (stage == 'failed' || _executorClosed || timeout) {
          if (timeout && !_executorClosed && await readMarker('ready') == id) {
            break;
          }
          final detail = switch (await readMarker('reason')) {
            'archive' => '无法读取更新包或文件校验失败，请重新下载',
            'portable-staging' => '便携版解压或备份失败，请检查磁盘空间和目录权限',
            _ when stage == null && Platform.isWindows =>
              '未收到 PowerShell 更新脚本的启动确认，请检查系统策略或使用官方安装包',
            _ when timeout => '安装预检超时，请检查磁盘和更新目录',
            _ => '安装执行器在预检期间退出，请使用官方安装包',
          };
          throw StateError('$detail。后台保持原状。记录目录 ${dir.path}');
        }
        await Future<void>.delayed(const Duration(milliseconds: 200));
      }
      if (_executorClosed) {
        throw StateError('安装执行器已退出，后台保持原状');
      }
      final before = record['before'] as UpgradeSnapshot;
      final current = await _before(client, launcher, usesMaintenance);
      if ((!_stable(current) &&
              !(usesMaintenance && current['state'] == 'stopped')) ||
          (usesMaintenance &&
              (before['state'] == 'stopped') !=
                  (current['state'] == 'stopped')) ||
          owned != launcher.ownsDaemon(current) ||
          current['instance_id'] != before['instance_id'] ||
          current['version'] != before['version'] ||
          current['launch_mode'] != before['launch_mode'] ||
          current['strict'] != before['strict'] ||
          current['config'] != before['config'] ||
          current['handoff'] != null ||
          current['requested'] != before['requested'] ||
          current['auto_takeover'] != before['auto_takeover']) {
        throw StateError('后台或偏好已变化，请重新确认');
      }
      if (owned) {
        prepared = true;
        await client.desktopRequest('upgrade-prepare', {
          'id': id,
          'mode': current['launch_mode'],
          'version': target,
        });
        final paused = await _status(client);
        if (!launcher.ownsDaemon(paused) ||
            paused['handoff'] != id ||
            paused['instance_id'] != current['instance_id'] ||
            paused['config'] != current['config']) {
          throw StateError('后台升级交接已变化，停止替换');
        }
        await launcher.shutdownGracefully(forUpdate: true);
      }
      if (_executorClosed) throw StateError('安装执行器在交接前已退出');
      await _write('$prefix.go', id);
    } catch (_) {
      launcher.updatingClient = false;
      try {
        await _write('$prefix.stop', id);
      } finally {
        // If the go marker failed (for example the disk filled up), a failed
        // stop marker must not prevent recovery of the old daemon.
        if (prepared || (owned && !launcher.ownsProcess)) {
          await launcher.ensureRunning(client);
          final status = await _status(client);
          if (!launcher.ownsDaemon(status)) {
            throw StateError('无法确认原后台归属，请保留升级记录');
          }
          if (status['handoff'] == id) {
            await client.desktopRequest('upgrade-finish', {
              'id': id,
              'cancel': true,
            });
          }
        }
        await _write('$prefix.stage', 'cancelled');
      }
      rethrow;
    }
  }

  static String assess(
    UpgradeSnapshot record,
    String app,
    UpgradeSnapshot live, {
    bool rollback = false,
    bool afterFinish = false,
  }) {
    final old = record['before'] as UpgradeSnapshot;
    final owned = record['owned'] == true;
    final expected = rollback ? record['client'] : record['target'];
    if (version(app) != expected ||
        old['launch_mode'] != live['launch_mode'] ||
        live['version'] != (owned && !rollback ? expected : old['version']) ||
        live['handoff'] != (owned && !afterFinish ? record['id'] : null) ||
        (!owned && live['instance_id'] != old['instance_id']) ||
        old['strict'] != live['strict'] ||
        old['config'] != live['config'] ||
        live['state'] == 'restore-failed') {
      return 'mismatch';
    }
    if ((record['managed'] == true || record['serviceCurrent'] == true) &&
        !owned &&
        old['state'] == 'stopped') {
      return live['state'] == 'stopped' ? 'verified' : 'mismatch';
    }
    if (!_stable(live)) {
      return 'waiting';
    }
    if (live['auto_takeover'] == true && old['auto_takeover'] != true) {
      return 'mismatch';
    }
    // A new owner starts only if the saved preference still allows it.
    // An independent service keeps its current (possibly temporary) intent.
    final requested =
        old['requested'] == true &&
        (live['auto_takeover'] == true ||
            (!owned && old['auto_takeover'] == false));
    if (live['requested'] != requested) {
      return 'mismatch';
    }
    if (live['state'] == 'offline') {
      return requested ? 'pending' : 'mismatch';
    }
    if (requested &&
        live['state'] != 'running' &&
        !(old['state'] == 'dry-run' && live['state'] == 'dry-run')) {
      return 'mismatch';
    }
    if (!requested && live['state'] == 'running') {
      return 'mismatch';
    }
    if (old['overlay'] == true && live['overlay'] != true) {
      return 'pending';
    }
    return 'verified';
  }

  static Future<void> afterFirstFrame(
    DaemonClient client,
    DaemonLauncher launcher,
    String app, {
    Future<void>? startup,
    Directory? root,
  }) async {
    try {
      final dir = root ?? _root();
      final marker = File('${dir.path}/current');
      if (!await marker.exists()) {
        return;
      }
      final id = (await marker.readAsString()).trim();
      if (!RegExp(r'^[a-f0-9]{32}$').hasMatch(id)) {
        throw const FormatException();
      }
      final op = DesktopUpgrade._(
        client,
        launcher,
        dir,
        DaemonProtocol.object(
          jsonDecode(await File('${dir.path}/$id.json').readAsString()),
        ),
      );
      if (op.id != id) {
        throw const FormatException();
      }
      final stage = await op.readMarker('stage');
      if (version(app) == op.previous && await op._canAbandon(stage)) {
        notice.value = '上次更新预检尚未完成，后台保持原状。可重新发起更新。';
        return;
      }
      if (stage == 'verified' &&
          op.managed &&
          !op.owned &&
          version(app) == op.target &&
          !launcher.isCustomEndpoint &&
          (await op.readMarker('stop-service') == id ||
              !const [
                'complete',
                'superseded',
              ].contains(await op.readMarker('service')))) {
        await startup;
        await op.continueService();
        return;
      }
      if (stage == 'verified' ||
          stage == 'cancelled' ||
          stage == 'rolled-back') {
        return;
      }
      final rollback = stage == 'rollback' || stage == 'rollback-pending';
      final pending = stage == 'pending' || stage == 'rollback-pending';
      final elapsed =
          DateTime.now().millisecondsSinceEpoch - (op.record['time'] as int);
      if ((!pending && stage != 'launched' && stage != 'rollback') ||
          await op.readMarker('go') != id ||
          (!pending && (elapsed < 0 || elapsed > 600000))) {
        notice.value = '升级中断。请检查 ${dir.path} 中的修复说明，保留原备份。';
        return;
      }
      if (version(app) != (rollback ? op.previous : op.target)) {
        notice.value = '当前客户端版本与升级记录不符，已停止自动处理。';
        return;
      }
      if (!pending) {
        // Only suppress a redundant launch. A frame cannot confirm an upgrade.
        try {
          await _write('${op.prefix}.frame', '$id ${version(app)}');
        } on FileSystemException {
          // Older scripts do not require this optional marker.
        }
      }
      await startup;
      Future<bool> stillCurrent() async =>
          (await marker.readAsString()).trim() == id &&
          await op.readMarker('stage') == stage &&
          await op.readMarker('go') == id;
      if (!await stillCurrent()) return;
      if (pending) {
        _pending = op;
        notice.value = rollback ? '已恢复原版本，联网待验证。' : '已安装，联网待验证。保留上次应用备份。';
        await retryPending(client, app, force: true);
        return;
      }
      final watch = Stopwatch()..start();
      while (watch.elapsed < const Duration(seconds: 60)) {
        UpgradeSnapshot live;
        try {
          live = await _before(client, launcher, op.usesMaintenance);
        } catch (_) {
          await Future<void>.delayed(const Duration(seconds: 1));
          continue;
        }
        final result = assess(op.record, app, live, rollback: rollback);
        if (result == 'waiting' ||
            (result == 'pending' &&
                live['state'] != 'offline' &&
                watch.elapsed.inSeconds < 15)) {
          await Future<void>.delayed(const Duration(milliseconds: 500));
          continue;
        }
        if (result == 'mismatch' || op.owned != launcher.ownsDaemon(live)) {
          break;
        }
        if (!await stillCurrent()) return;
        var ack = result;
        if (op.owned) {
          final accepted = DaemonProtocol.object(
            await client.desktopRequest('upgrade-finish', {
              'id': id,
              'cancel': rollback,
            }),
          );
          if (accepted['id'] != id ||
              ![
                'pending',
                rollback ? 'cancelled' : 'verified',
              ].contains(accepted['state'])) {
            throw StateError('升级回执不匹配');
          }
          if (!await stillCurrent()) return;
          if (accepted['state'] == 'pending') ack = 'pending';
        }
        if (op.managed && !rollback) ack = 'verified';
        if (ack == 'pending') _pending = op;
        await _write('${op.prefix}.ack', '$id ${version(app)} $ack');
        if (op.managed && !rollback) {
          await op._afterClientAck();
          return;
        }
        notice.value = rollback
            ? (ack == 'pending' ? '已恢复原版本，联网待验证。' : '更新未完成，已恢复原版本')
            : ack == 'pending'
            ? '已安装，联网待验证。已保留备份。'
            : '客户端 $app 已安装，后台 ${live['version']} 已核对。';
        return;
      }
      // No further automatic replacement is possible during rollback.
      // Preserve the restored owner if its status cannot be confirmed.
      if (rollback) {
        throw StateError('无法核对回退版本');
      }
      if (!await stillCurrent()) return;
      // The EXE installer has no restorable directory. Sending "stopped"
      // here would close the only UI without any process to bring it back.
      if (op.record['platform'] == 'windows-x64-installer') {
        await _write('${op.prefix}.ack', '$id repair-required');
        notice.value = '客户端已启动，但后台未通过升级核对。请检查后台状态和版本，必要时重新运行安装包。';
        return;
      }
      // Never authorize replacing a live, unverified network owner.
      if (op.owned) {
        final live = await _status(client);
        if (!launcher.ownsDaemon(live) ||
            live['handoff'] != id ||
            live['state'] == 'restore-failed') {
          throw StateError('无法确认接管归属');
        }
        if (!await stillCurrent()) return;
        await launcher.shutdownGracefully(forUpdate: true);
      }
      try {
        // A slow network restore may outlive the installer. Only exit when
        // a current rollback operation can actually receive the stop receipt.
        if (!await stillCurrent()) {
          throw StateError('安装执行器已停止等待');
        }
        await _write('${op.prefix}.ack', '$id stopped');
      } catch (_) {
        if (op.owned) await launcher.ensureRunning(client);
        rethrow;
      }
      exit(1);
    } catch (_) {
      notice.value = '升级尚未确认。请先检查后台和网络还原状态，并保留应用备份。';
    }
  }
}
