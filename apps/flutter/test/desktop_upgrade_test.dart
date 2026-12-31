import 'dart:async';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/desktop_upgrade.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/daemon_launcher.dart';
import 'package:znet_flutter/update_widgets.dart';
import 'package:znet_flutter/updater_applier.dart';

class _Service with DaemonCommands {
  @override
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  }) => throw UnsupportedError('local only');
  final calls = <String>[];
  final live = <String, dynamic>{
    'instance_id': 'stable',
    'pid': 1,
    'launch_mode': 'service',
    'handoff': null,
    'version': '1.0.0',
    'state': 'running',
    'auto_takeover': true,
    'requested': true,
    'config': 'c',
    'strict': true,
    'overlay': true,
    'network_enabled': true,
  };
  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    calls.add(command);
    if (command != 'upgrade-status') throw StateError('unexpected $command');
    return Map<String, dynamic>.of(live);
  }
}

class _OwnedClient extends _Service {
  _OwnedClient() {
    live['launch_mode'] = 'standalone';
  }
  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    if (command == 'upgrade-prepare') {
      calls.add(command);
      live['handoff'] = fields['id'];
      return Map<String, dynamic>.of(live);
    }
    if (command == 'upgrade-finish') {
      calls.add(command);
      expect(fields['cancel'], true);
      expect(fields['id'], live['handoff']);
      live['handoff'] = null;
      return <String, dynamic>{
        'id': fields['id'],
        'state': live['state'] == 'offline' ? 'pending' : 'cancelled',
      };
    }
    return super.request(command, fields, requestTimeout);
  }
}

class _DelayedFinish extends _OwnedClient {
  final finishing = Completer<void>();
  final resume = Completer<void>();

  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    if (command == 'upgrade-finish') {
      finishing.complete();
      await resume.future;
    }
    return super.request(command, fields, requestTimeout);
  }
}

class _Owner extends DaemonLauncher {
  _Owner() : super(endpoint: 'unused');
  int stopped = 0, restarted = 0;
  @override
  bool get ownsProcess => stopped == restarted;
  @override
  bool ownsDaemon(Map<String, dynamic> status) => ownsProcess;
  @override
  Future<void> shutdownGracefully({bool forUpdate = false}) async {
    stopped++;
  }

  @override
  Future<void> ensureRunning(DaemonClient client) async {
    restarted++;
  }
}

void main() {
  for (final mode in ['ready', 'bad-hash', 'early-exit']) {
    test('Windows PowerShell GUI preflight $mode', () async {
      final root = await Directory.systemTemp.createTemp("z-net 测试' ");
      addTearDown(() => root.delete(recursive: true));
      final client = _Service();
      final op = await DesktopUpgrade.create(
        client,
        DaemonLauncher(endpoint: 'unused'),
        '1.0.0',
        '2.0.0',
        'windows-x64-installer',
        root: Directory('${root.path}/app-updates'),
      );
      final package = await File(
        '${root.path}/test.exe',
      ).writeAsString('fixture');
      final script = File('${op.prefix}.ps1');
      final body = UpdaterApplier.windowsScript(
        archive: package.path,
        directory: root.path,
        processId: pid,
        prefix: op.prefix,
        operation: op.id,
        targetVersion: op.target,
        previousVersion: op.previous,
        sha256: mode == 'bad-hash'
            ? '0' * 64
            : (await sha256.bind(package.openRead()).first).toString(),
        installed: true,
        owned: false,
      );
      // Stop before the old process wait. Never run the fixture as a program.
      final probe = mode == 'early-exit'
          ? 'exit 2'
          : body.replaceFirst(
              r"$step = 'waiting-for-exit'",
              r"Note 'done' $op; exit 0",
            );
      await script.writeAsString('\ufeff$probe', flush: true);
      final result = op.run(() => UpdaterApplier.launchWindows(op, script));
      if (mode == 'ready') {
        await result;
        expect(await op.readMarker('go'), op.id);
        for (var i = 0; i < 50 && await op.readMarker('done') == null; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(await op.readMarker('done'), op.id);
      } else {
        await expectLater(
          result,
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              contains(mode == 'bad-hash' ? '校验失败' : 'PowerShell'),
            ),
          ),
        );
        expect(await op.readMarker('go'), isNull);
        expect(await op.readMarker('stop'), op.id);
      }
      expect(client.calls, everyElement('upgrade-status'));
    }, skip: !Platform.isWindows);
  }

  test('a marker write failure cannot strand a stopped owned daemon', () async {
    final root = await Directory.systemTemp.createTemp('znet-marker-');
    addTearDown(() => root.delete(recursive: true));
    final client = _OwnedClient(), launcher = _Owner();
    final op = await DesktopUpgrade.create(
      client,
      launcher,
      '1.0.0',
      '2.0.0',
      'macos',
      root: root,
    );
    await expectLater(
      op.run(() async {
        await File('${op.prefix}.ready').writeAsString(op.id);
        for (final name in ['go', 'stop']) {
          await Directory('${op.prefix}.$name').create();
        }
      }),
      throwsA(isA<FileSystemException>()),
    );
    expect(launcher.stopped, 1);
    expect(launcher.restarted, 1);
    expect(launcher.updatingClient, isFalse);
    expect(client.live['handoff'], isNull);
    expect(await op.readMarker('go'), isNull);
    expect(await op.readMarker('stage'), 'cancelled');
  });

  for (final mismatch in [false, true]) {
    test(
      'rollback keeps the original owner and rechecks offline recovery (mismatch=$mismatch)',
      () async {
        final root = await Directory.systemTemp.createTemp('znet-back-');
        addTearDown(() => root.delete(recursive: true));
        final client = _OwnedClient(), launcher = _Owner();
        final op = await DesktopUpgrade.create(
          client,
          launcher,
          '1.0.0',
          '2.0.0',
          'macos',
          root: root,
        );
        await op.run(() async {
          await File('${op.prefix}.ready').writeAsString(op.id);
        });
        final restored = _Owner();
        final stage = File('${op.prefix}.stage');
        await stage.writeAsString('rollback');
        client.live['instance_id'] = 'restored';
        client.live['state'] = 'offline';
        if (mismatch) client.live['config'] = 'changed';
        await DesktopUpgrade.afterFirstFrame(
          client,
          restored,
          '1.0.0',
          root: root,
        );
        expect(restored.stopped, 0);
        if (mismatch) {
          expect(await op.readMarker('ack'), isNull);
          expect(client.live['handoff'], op.id);
        } else {
          expect(await op.readMarker('ack'), '${op.id} 1.0.0 pending');
          expect(client.live['handoff'], isNull);
          await stage.writeAsString('rollback-pending');
          client.live['state'] = 'running';
          await DesktopUpgrade.retryPending(client, '1.0.0', force: true);
          expect(await op.readMarker('stage'), 'rolled-back');
        }
        DesktopUpgrade.notice.value = null;
      },
    );
  }

  for (final owned in [false, true]) {
    test(
      'installed UI stays open on failed daemon verification (owned=$owned)',
      () async {
        final root = await Directory.systemTemp.createTemp('znet-installed-');
        addTearDown(() => root.delete(recursive: true));
        final client = owned ? _OwnedClient() : _Service();
        final launcher = owned ? _Owner() : DaemonLauncher(endpoint: 'unused');
        final op = await DesktopUpgrade.create(
          client,
          launcher,
          '1.0.0',
          '2.0.0',
          'windows-x64-installer',
          root: root,
        );
        await op.run(() => File('${op.prefix}.ready').writeAsString(op.id));
        final next = owned ? _Owner() : DaemonLauncher(endpoint: 'unused');
        client.live['config'] = 'changed';
        await File('${op.prefix}.stage').writeAsString('launched');
        await DesktopUpgrade.afterFirstFrame(client, next, '2.0.0', root: root);
        expect(await op.readMarker('ack'), '${op.id} repair-required');
        expect(client.calls, isNot(contains('upgrade-finish')));
        if (next is _Owner) expect(next.stopped, 0);
        expect(DesktopUpgrade.notice.value, contains('客户端已启动'));
        DesktopUpgrade.notice.value = null;
      },
    );
  }

  test(
    'a frame is not an acknowledgment and a superseded install cannot exit the UI',
    () async {
      final root = await Directory.systemTemp.createTemp('znet-late-');
      addTearDown(() => root.delete(recursive: true));
      final client = _Service(), launcher = DaemonLauncher(endpoint: 'unused');
      final op = await DesktopUpgrade.create(
        client,
        launcher,
        '1.0.0',
        '2.0.0',
        'macos-arm64',
        root: root,
      );
      await op.run(() => File('${op.prefix}.ready').writeAsString(op.id));
      final stage = File('${op.prefix}.stage');
      await stage.writeAsString('launched');
      await DesktopUpgrade.afterFirstFrame(
        client,
        launcher,
        '1.0.0',
        root: root,
      );
      expect(await op.readMarker('frame'), isNull);
      final gate = Completer<void>();
      final done = DesktopUpgrade.afterFirstFrame(
        client,
        launcher,
        '2.0.0',
        root: root,
        startup: gate.future,
      );
      try {
        final clock = Stopwatch()..start();
        while (await op.readMarker('frame') == null &&
            clock.elapsed.inSeconds < 5) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(await op.readMarker('frame'), '${op.id} 2.0.0');
        expect(await op.readMarker('ack'), isNull);
        await stage.writeAsString('repair-required');
      } finally {
        gate.complete();
        await done;
      }
      expect(await op.readMarker('ack'), isNull);
      DesktopUpgrade.notice.value = null;
    },
  );

  test('late finish cannot acknowledge an abandoned rollback', () async {
    final root = await Directory.systemTemp.createTemp('znet-late-finish-');
    addTearDown(() => root.delete(recursive: true));
    final client = _DelayedFinish(), launcher = _Owner();
    final op = await DesktopUpgrade.create(
      client,
      launcher,
      '1.0.0',
      '2.0.0',
      'macos-arm64',
      root: root,
    );
    await op.run(() => File('${op.prefix}.ready').writeAsString(op.id));
    final stage = File('${op.prefix}.stage');
    await stage.writeAsString('rollback');
    client.live['instance_id'] = 'restored';
    final done = DesktopUpgrade.afterFirstFrame(
      client,
      _Owner(),
      '1.0.0',
      root: root,
    );
    await client.finishing.future.timeout(const Duration(seconds: 5));
    await stage.writeAsString('repair-required');
    client.resume.complete();
    await done;
    expect(await op.readMarker('ack'), isNull);
    expect(await op.readMarker('stage'), 'repair-required');
    DesktopUpgrade.notice.value = null;
  });

  test(
    'failed rollback receipt restarts the owned daemon and keeps the UI',
    () async {
      final root = await Directory.systemTemp.createTemp('znet-stop-ack-');
      addTearDown(() => root.delete(recursive: true));
      final client = _OwnedClient(), launcher = _Owner();
      final op = await DesktopUpgrade.create(
        client,
        launcher,
        '1.0.0',
        '2.0.0',
        'macos-arm64',
        root: root,
      );
      await op.run(() => File('${op.prefix}.ready').writeAsString(op.id));
      await File('${op.prefix}.stage').writeAsString('launched');
      await Directory('${op.prefix}.ack').create();
      final next = _Owner();
      client.live['config'] = 'changed';
      await DesktopUpgrade.afterFirstFrame(client, next, '2.0.0', root: root);
      expect(await op.readMarker('ack'), isNull);
      expect(next.stopped, 1);
      expect(next.restarted, 1);
      expect(DesktopUpgrade.notice.value, contains('尚未确认'));
      DesktopUpgrade.notice.value = null;
    },
  );

  // Run the generated PowerShell against a throwaway archive and fake app.
  // Never start the machine's real installer or touch the real installation.
  const shell = String.fromEnvironment('ZNET_TEST_PWSH');
  if (shell.isNotEmpty && Platform.isMacOS) {
    for (final mode in [
      'installer',
      'installer-lock',
      'installer-early',
      'installer-crash',
      'installer-frame-exit',
      'installer-handshake',
      'installer-setup-fail',
      'installer-bad-files',
      'installer-delayed',
      'installer-no-ack',
      'portable',
      'portable-busy',
      'pending',
      'rollback',
      'rollback-pending',
      'bad-rollback',
    ]) {
      test('isolated PowerShell package and handshake: $mode', () async {
        final root = await Directory.systemTemp.createTemp("znet-升级-");
        addTearDown(() => root.delete(recursive: true));
        final prefix = '${root.path}/operation';
        final installed = mode.startsWith('installer');
        final target = await Directory("${root.path}/app's path").create();
        final source = installed
            ? target
            : await Directory('${root.path}/source').create();
        for (final name in [
          'z-net.exe',
          'znetd.exe',
          'znet-cli.exe',
          'easytier-core.exe',
          'easytier-cli.exe',
          'wintun.dll',
          'Packet.dll',
        ]) {
          final file = await File('${source.path}/$name').writeAsString(
            '#!/bin/bash\nif [[ "\$1" == --recover-network ]]; then echo recovered > "$prefix.recovered"; fi\necho "$name 2.0.0"\n',
          );
          await Process.run('/bin/chmod', ['+x', file.path]);
        }
        final archive = File(
          '${root.path}/package.${installed ? "exe" : "zip"}',
        );
        if (installed) {
          await archive.writeAsString('mock setup');
        } else {
          await File('${target.path}/z-net.exe').writeAsString('previous');
          final result = await Process.run('/usr/bin/zip', [
            '-qr',
            archive.path,
            '.',
          ], workingDirectory: source.path);
          expect(result.exitCode, 0);
        }
        await File('$prefix.go').writeAsString('test');
        final script = UpdaterApplier.windowsScript(
          archive: archive.path,
          directory: target.path,
          processId: 99999999,
          prefix: prefix,
          operation: 'test',
          previousVersion: '1.0.0',
          targetVersion: '2.0.0',
          sha256: sha256.convert(await archive.readAsBytes()).toString(),
          installed: installed,
          owned: mode.contains('rollback'),
        );
        final file = await File('$prefix.ps1').writeAsString(
          '\ufeff'
          r'''
function Expand-Archive($LiteralPath,$DestinationPath) {
  Microsoft.PowerShell.Archive\Expand-Archive -LiteralPath $LiteralPath -DestinationPath $DestinationPath
  & /bin/chmod +x (Get-ChildItem -LiteralPath $DestinationPath -Filter '*.exe').FullName
}
if ($env:ZNET_MODE -eq 'portable-busy') {
  function Get-Process { return [pscustomobject]@{Id=$oldPid} }
}
function Start-Process($FilePath,$ArgumentList,$WorkingDirectory,[switch]$PassThru,[switch]$Wait) {
  if ($FilePath -eq $archive) {
    if (!$ArgumentList.EndsWith('/DIR="' + $target + '"') -or !$Wait) { throw 'Wrong installation target or wait mode' }
    Note 'setup' 'called'
    if ($env:ZNET_MODE -eq 'installer-setup-fail') { return [pscustomobject]@{ExitCode=3} }
    if ($env:ZNET_MODE -eq 'installer-bad-files') { Remove-Item -LiteralPath (Join-Path $target 'Packet.dll') }
    return [pscustomobject]@{ExitCode=0}
  }
  $script:launches++
  Note 'launches' "$script:launches"
  if ($env:ZNET_MODE -eq 'installer-lock' -and $script:launches -eq 1) { throw 'temporarily locked' }
  $client = [pscustomobject]@{HasExited=$true}
  $client | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { return $true }
  if ($env:ZNET_MODE -eq 'installer-crash' -or ($env:ZNET_MODE -eq 'installer-early' -and $script:launches -eq 1)) { return $client }
  if ($env:ZNET_MODE -eq 'installer-frame-exit') { Note 'frame' "$op $version"; return $client }
  if ($env:ZNET_MODE -eq 'installer-handshake') { Note 'ack' "$op repair-required"; return $client }
  if ($env:ZNET_MODE -eq 'installer-no-ack') {
    $client.HasExited = $false
    $client | Add-Member -Force -MemberType ScriptMethod -Name WaitForExit -Value { return $false }
    return $client
  }
  if ($env:ZNET_MODE -eq 'installer-delayed') {
    Note 'frame' "$op $version"
    $client | Add-Member -Force -MemberType ScriptMethod -Name WaitForExit -Value {
      if (++$script:ticks -eq 160) { Note 'ack' "$op $version verified" }
      return $false
    }
    return $client
  }
  if ($env:ZNET_MODE -like '*rollback*') {
    if ([IO.File]::ReadAllText($FilePath) -eq 'previous') {
      if ($env:ZNET_MODE -eq 'bad-rollback') { Note 'ack' "$op 2.0.0 verified" }
      elseif ($env:ZNET_MODE -eq 'rollback-pending') { Note 'ack' "$op 1.0.0 pending" }
      else { Note 'ack' "$op 1.0.0 verified" }
    }
  } elseif ($env:ZNET_MODE -eq 'pending') { Note 'ack' "$op $version pending" }
  else { Note 'ack' "$op $version verified" }
  return $client
}
'''
          '$script',
        );
        final result = await Process.run(
          shell,
          ['-NoProfile', '-NonInteractive', '-File', file.path],
          environment: {
            'ZNET_MODE': mode,
            'POWERSHELL_TELEMETRY_OPTOUT': '1',
            'POWERSHELL_UPDATECHECK': 'Off',
            'HOME': root.path,
          },
        ).timeout(const Duration(seconds: 20));
        final rollback = mode.contains('rollback');
        final failure = const {
          'portable-busy': 'waiting-for-exit',
          'installer-no-ack': 'startup-confirmation',
          'installer-crash': 'client-exited',
          'installer-frame-exit': 'client-exited',
          'installer-handshake': 'handshake',
          'installer-setup-fail': 'replace',
          'installer-bad-files': 'check-files',
        }[mode];
        if (mode == 'portable-busy') {
          expect(await File('$prefix.launches').exists(), isFalse);
          expect(
            await File('${target.path}/z-net.exe').readAsString(),
            'previous',
          );
          expect(await File('$prefix.reason').readAsString(), failure);
        }
        if (installed) {
          final launches = File('$prefix.launches');
          expect(
            await launches.exists() ? await launches.readAsString() : '0',
            switch (mode) {
              'installer-setup-fail' || 'installer-bad-files' => '0',
              'installer-lock' || 'installer-early' || 'installer-crash' => '2',
              _ => '1',
            },
            reason: result.stderr.toString(),
          );
          if (failure != null) {
            expect(await File('$prefix.reason').readAsString(), failure);
          }
        }
        expect(
          result.exitCode,
          rollback || failure != null ? 1 : 0,
          reason: result.stderr.toString(),
        );
        expect(
          await File('$prefix.stage').readAsString(),
          failure != null
              ? 'repair-required'
              : switch (mode) {
                  'rollback' => 'rolled-back',
                  'bad-rollback' => 'repair-required',
                  'pending' || 'rollback-pending' => mode,
                  _ => 'verified',
                },
          reason: result.stderr.toString(),
        );
        expect(await File('$prefix.setup').exists(), installed);
        expect(await File('$prefix.recovered').exists(), rollback);
        expect(
          await File('${target.path}/znetd.exe').exists(),
          !rollback && mode != 'portable-busy',
        );
        expect(
          await Directory('$prefix.backup').exists(),
          rollback || mode == 'pending' || mode == 'portable-busy',
        );
      });
    }
  }
  test(
    'a failed preflight leaves the service running and the next install can start',
    () async {
      final dir = await Directory.systemTemp.createTemp('znet-preflight-');
      addTearDown(() => dir.delete(recursive: true));
      final client = _Service(), launcher = DaemonLauncher(endpoint: 'unused');
      final op = await DesktopUpgrade.create(
        client,
        launcher,
        '1.0.0',
        '2.0.0',
        'macos',
        root: dir,
      );
      await expectLater(
        op.run(() async {
          throw StateError('denied');
        }),
        throwsStateError,
      );
      expect(await op.readMarker('stage'), 'cancelled');
      expect(launcher.updatingClient, isFalse);
      final next = await DesktopUpgrade.create(
        client,
        launcher,
        '1.0.0',
        '2.0.0',
        'macos',
        root: dir,
      );
      await next.run(() async {
        await File('${next.prefix}.ready').writeAsString(next.id);
      });
      expect(await next.readMarker('go'), next.id);
      expect(client.calls, everyElement('upgrade-status'));
    },
  );

  test(
    'an external service remains read-only through an offline installation and later refresh',
    () async {
      final dir = await Directory.systemTemp.createTemp('znet-ack-');
      addTearDown(() => dir.delete(recursive: true));
      final client = _Service(), launcher = DaemonLauncher(endpoint: 'unused');
      final op = await DesktopUpgrade.create(
        client,
        launcher,
        '1.0.0',
        '2.0.0',
        'macos',
        root: dir,
      );
      await op.run(() async {
        await File('${op.prefix}.ready').writeAsString(op.id);
      });
      await File('${op.prefix}.stage').writeAsString('launched');
      client.live['state'] = 'offline';
      final next = DaemonLauncher(endpoint: 'unused');
      await DesktopUpgrade.afterFirstFrame(client, next, '2.0.0', root: dir);
      expect(await op.readMarker('ack'), '${op.id} 2.0.0 pending');
      await File('${op.prefix}.stage').writeAsString('pending');
      client.live['state'] = 'running';
      client.live['strict'] = false;
      await DesktopUpgrade.retryPending(client, '2.0.0', force: true);
      expect(await op.readMarker('stage'), 'pending');
      client.live['strict'] = true;
      client.live['instance_id'] = 'replaced';
      await DesktopUpgrade.retryPending(client, '2.0.0', force: true);
      expect(await op.readMarker('stage'), 'pending');
      client.live['instance_id'] = 'stable';
      await DesktopUpgrade.retryPending(client, '2.0.0', force: true);
      expect(await op.readMarker('stage'), 'verified');
      expect(client.calls, everyElement('upgrade-status'));
      DesktopUpgrade.notice.value = null;
    },
  );

  for (final auto in [false, true]) {
    test(
      'offline retry cannot turn a paused service back on (auto=$auto)',
      () async {
        final dir = await Directory.systemTemp.createTemp('znet-paused-');
        addTearDown(() => dir.delete(recursive: true));
        final client = _Service(),
            launcher = DaemonLauncher(endpoint: 'unused');
        client.live.addAll({
          'state': 'paused',
          'requested': false,
          'auto_takeover': auto,
        });
        final op = await DesktopUpgrade.create(
          client,
          launcher,
          '1.0.0',
          '2.0.0',
          'macos',
          root: dir,
        );
        await op.run(() => File('${op.prefix}.ready').writeAsString(op.id));
        await File('${op.prefix}.stage').writeAsString('pending');
        client.live.addAll({
          'requested': true,
          'auto_takeover': true,
          'state': 'running',
        });
        await DesktopUpgrade.afterFirstFrame(
          client,
          launcher,
          '2.0.0',
          root: dir,
        );
        expect(await op.readMarker('stage'), 'pending');
        client.live.addAll({
          'requested': false,
          'state': 'paused',
          'auto_takeover': auto,
        });
        await DesktopUpgrade.retryPending(client, '2.0.0', force: true);
        expect(await op.readMarker('stage'), 'verified');
        DesktopUpgrade.notice.value = null;
      },
    );
  }

  test('client version comparison matches daemon SemVer precedence', () {
    expect(isVersionNewer('1.2.0', '1.2.0-rc.1'), isTrue);
    expect(isVersionNewer('v1.2.0-rc.11', '1.2.0-rc.2'), isTrue);
    expect(isVersionNewer('v1.2.0+rebuilt', '1.2.0+older'), isFalse);
    expect(isVersionNewer('1.2.1', '1.2.0+desktop.check'), isTrue);
    expect(isVersionNewer('1.2.0-beta', '1.2.0'), isFalse);
    for (final invalid in [
      'dev',
      '2.0.0-01',
      '2.0.0-rc..1',
      '02.1.0',
      '2.0.0+',
    ]) {
      expect(isVersionNewer(invalid, '1.0.0'), isFalse, reason: invalid);
    }
  });

  test('an older backend cannot offer an unsupported client install', () {
    for (final state in ['available', 'ready', 'up-to-date']) {
      final status = clientUpdateStatus(
        {
          'state': state,
          'manifest': {'version': '1.2.0'},
        },
        '1.0.0',
        canDownload: false,
      );
      expect(status['state'], 'service-required');
    }
  });

  test('the local client and service versions can each be ahead or behind', () {
    for (final client in ['1.0.0', '2.0.0']) {
      for (final daemon in ['1.0.0', '2.0.0']) {
        final raw = {
          'state': daemon == '1.0.0' ? 'available' : 'up-to-date',
          'manifest': {'version': '2.0.0'},
        };
        expect(
          clientUpdateStatus(raw, client, canDownload: true)['state'],
          client == '1.0.0' ? 'available' : 'up-to-date',
        );
        if (client != daemon && daemon == '2.0.0') {
          expect(
            clientUpdateStatus(raw, client, canDownload: false)['state'],
            'service-required',
          );
        }
      }
    }
  });

  test('a new client cannot acknowledge the wrong backend or a dry run', () {
    final old = {
      'instance_id': 'old',
      'config': 'c',
      'version': '1.0.0',
      'state': 'running',
      'auto_takeover': true,
      'requested': true,
      'strict': true,
      'launch_mode': 'standalone',
      'overlay': true,
    };
    final record = {
      'before': old,
      'client': '1.0.0',
      'target': '2.0.0',
      'id': 'op',
      'owned': true,
    };
    final live = {
      ...old,
      'instance_id': 'new',
      'version': '2.0.0',
      'handoff': 'op',
    };
    String assess(Map<String, dynamic> change) =>
        DesktopUpgrade.assess(record, '2.0.0', {...live, ...change});
    expect(assess({}), 'verified');
    expect(
      DesktopUpgrade.assess(record, '2.0.0', live, afterFinish: true),
      'mismatch',
    );
    expect(
      DesktopUpgrade.assess(record, '2.0.0', {
        ...live,
        'handoff': null,
      }, afterFinish: true),
      'verified',
    );
    expect(assess({'overlay': false}), 'pending');
    expect(assess({'state': 'offline'}), 'pending');
    expect(
      assess({'state': 'paused', 'auto_takeover': false, 'requested': false}),
      'verified',
    );
    for (final change in [
      {'state': 'dry-run'},
      {'state': 'restore-failed'},
      {'launch_mode': 'service'},
      {'handoff': 'another'},
      {'version': '1.0.0'},
      {'config': 'other'},
      {'strict': false},
    ]) {
      expect(assess(change), 'mismatch');
    }
    final external = {...record, 'owned': false};
    expect(DesktopUpgrade.assess(external, '2.0.0', old), 'verified');
    expect(
      DesktopUpgrade.assess(external, '2.0.0', {...old, 'handoff': 'other'}),
      'mismatch',
    );
    expect(DesktopUpgrade.assess(external, '2.0.0', live), 'mismatch');
  });

  for (final mode in [
    'verified',
    'pending',
    'failure',
    'rollback-pending',
    'external-failure',
    'retry-open',
    'retry-no-frame',
    'slow-frame',
    'no-ack',
  ]) {
    test(
      'isolated app directory exchange preserves backup and handles $mode',
      () async {
        if (!Platform.isMacOS) {
          return;
        }
        final root = await Directory.systemTemp.createTemp('znet-apply-');
        addTearDown(() => root.delete(recursive: true));
        final prefix = '${root.path}/operation';
        final target = await Directory('${root.path}/app').create();
        final source = await Directory('${root.path}/test app.app').create();
        final binaries = await Directory(
          '${source.path}/Contents/MacOS',
        ).create(recursive: true);
        for (final name in [
          'z-net',
          'znetd',
          'znet-cli',
          'easytier-core',
          'easytier-cli',
        ]) {
          final f = await File(
            '${binaries.path}/$name',
          ).writeAsString('#!/bin/bash\necho "$name 2.0.0"\n');
          await Process.run('/bin/chmod', ['+x', f.path]);
        }
        await File('${target.path}/old').writeAsString('original');
        await File('$prefix.go').writeAsString('test');
        final rollback =
            mode == 'failure' ||
            mode == 'external-failure' ||
            mode == 'rollback-pending';
        final launch = switch (mode) {
          'no-ack' =>
            r'note frame "test 2.0.0"; note ack "another 2.0.0 verified"',
          'external-failure' =>
            r'if [[ -f "$target/old" ]]; then note ack "test 1.0.0 verified"; else /usr/bin/false; fi',
          'retry-open' =>
            r'if [[ -f "$prefix.attempt" ]]; then note ack "test 2.0.0 verified"; else touch "$prefix.attempt"; /usr/bin/false; fi',
          'retry-no-frame' =>
            r'if [[ -f "$prefix.attempt" ]]; then note ack "test 2.0.0 verified"; else touch "$prefix.attempt"; fi',
          'slow-frame' =>
            r'if [[ -f "$prefix.frame" ]]; then note attempt duplicate; fi; note frame "test 2.0.0"',
          _ =>
            rollback
                ? 'if [[ -f "\$target/old" ]]; then note ack "test 1.0.0 ${mode == 'failure' ? 'verified' : 'pending'}"; else return 1; fi'
                : 'test -f "\$backup/old" && note ack "test 2.0.0 $mode"',
        };
        final script =
            UpdaterApplier.macScript(
                  stagedApp: source.path,
                  targetApp: target.path,
                  processId: 99999999,
                  prefix: prefix,
                  previousVersion: '1.0.0',
                  targetVersion: '2.0.0',
                  operation: 'test',
                  launchCommand: launch,
                )
                .replaceAll(
                  RegExp(r'/usr/bin/codesign [^;]+;'),
                  '/usr/bin/true;',
                )
                .replaceFirst('set -euo pipefail', r'''set -euo pipefail
sleep() { if [[ "${n:-0}" == 160 && ! -f "$prefix.ack" ]]; then note ack "test 2.0.0 verified"; fi; }
''');
        final file = await File('$prefix.sh').writeAsString(script);
        final result = await Process.run('/bin/bash', [
          file.path,
        ]).timeout(const Duration(seconds: 12));
        expect(
          result.exitCode,
          rollback || mode == 'no-ack' ? 1 : 0,
          reason: result.stderr.toString(),
        );
        expect(
          (await File('$prefix.stage').readAsString()).trim(),
          switch (mode) {
            'no-ack' => 'repair-required',
            'failure' || 'external-failure' => 'rolled-back',
            'pending' || 'rollback-pending' => mode,
            _ => 'verified',
          },
        );
        if (mode == 'slow-frame') {
          expect(await File('$prefix.attempt').exists(), isFalse);
        }
        expect(await File('${target.path}/old').exists(), rollback);
        expect(
          await File('${target.path}.bak.test/old').exists(),
          mode == 'pending' || mode == 'no-ack',
        );
        expect(
          await File('${target.path}/Contents/MacOS/znetd').exists(),
          !rollback,
        );
      },
      timeout: const Timeout(Duration(seconds: 25)),
    );
  }
}
