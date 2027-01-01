import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_launcher.dart';
import 'package:znet_flutter/daemon_client.dart';

String installer(String name) => File(
  '../../scripts/install-$name',
).readAsStringSync().replaceAll('\r\n', '\n');

class _CustomLauncher extends DaemonLauncher {
  _CustomLauncher() : super(endpoint: 'isolated.sock', isCustomEndpoint: true);

  @override
  String? bundledDaemonFingerprint() =>
      throw StateError('unexpected local comparison');
}

void main() {
  test('custom endpoints never suggest replacing the system service', () {
    final launcher = _CustomLauncher();
    expect(launcher.isMacosHelperOutdated(), isFalse);
    expect(launcher.isServiceOutdated({'daemon_fingerprint': '1:2'}), isFalse);
    expect(launcher.isServiceOutdated({'version': '0.0.1'}), isFalse);
  });

  const testDaemon = String.fromEnvironment('ZNET_TEST_DAEMON');
  if (testDaemon.isNotEmpty && Platform.isMacOS) {
    test(
      'a killed private dry-run daemon restarts once and a requested stop stays stopped',
      () async {
        final temp = await Directory('/tmp').createTemp('znet-owner-');
        addTearDown(() => temp.delete(recursive: true));
        final profile = await File('${temp.path}/config.toml').writeAsString(
          '[network]\nenabled=false\ninstance_name="test"\nnetwork_name="offline"\nvirtual_ipv4="10.124.1.1/24"\n'
          '[[outbounds]]\ntype="direct"\nname="direct"\n[daemon]\nauto_takeover=false\n',
        );
        final endpoint = '${temp.path}/api.sock';
        final client = UdsDaemonClient(endpoint);
        final launcher = DaemonLauncher(
          endpoint: endpoint,
          isCustomEndpoint: true,
          environment: {
            'ZNET_DAEMON_BIN': testDaemon,
            'ZNET_CONFIG': profile.path,
            'ZNET_DRY_RUN': '1',
          },
        );
        addTearDown(() async {
          if (launcher.ownsProcess) await launcher.shutdownGracefully();
        });
        await Future.wait([
          launcher.ensureRunning(client),
          launcher.ensureRunning(client),
        ]);
        final first = await client.status();
        expect(first['launch_mode'], 'dry-run');
        expect(launcher.ownsDaemon(first), isTrue);
        expect(
          launcher.ownsDaemon({...first, 'instance_id': 'unrelated'}),
          isFalse,
        );
        expect(
          Process.killPid(first['pid'] as int, ProcessSignal.sigkill),
          isTrue,
        );
        var restarted = false;
        for (var n = 0; n < 80; n++) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
          try {
            final next = await client.status();
            if (next['pid'] != first['pid'] && launcher.ownsDaemon(next)) {
              restarted = true;
              break;
            }
          } catch (_) {}
        }
        expect(restarted, isTrue);
        await launcher.shutdownGracefully(forUpdate: true);
        await Future<void>.delayed(const Duration(milliseconds: 1400));
        expect(launcher.ownsProcess, isFalse);
        await expectLater(client.status(), throwsA(anything));
      },
    );
  }

  test('Windows service script installs the bundled daemon as SYSTEM', () {
    final script =
        installer('windows-service.ps1') +
        DaemonLauncher.windowsServiceInstallScript(
          r"C:\Portable App\znetd.exe",
          r"C:\Users\O'Brien\AppData\Roaming\z-net\znet.toml",
        );
    expect(
      script,
      contains(r'New-Service -Name ZNetDaemon -BinaryPathName $binPath'),
    );
    expect(script, contains('--service'));
    expect(script, contains(r'C:\ProgramData\z-net\znet.toml'));
    // Only binary fingerprinting may read mtimes. Profile migration never does.
    expect(script, isNot(contains(r'$source.LastWriteTimeUtc')));
    expect(script, contains(r'$file.LastWriteTimeUtc'));
    expect(script, contains('--print-service-installer'));
    expect(script, contains('upgrade-prepare'));
    expect(script, contains('upgrade-finish'));
    expect(script, contains('subscriptions'));
    expect(script, contains('127.0.0.1:17777'));
    expect(script, contains("O''Brien"));
    expect(script, contains('LocalSystem'));
    expect(script, contains("GetFolderPath('ProgramFiles')"));
    expect(script, contains('SetAccessRuleProtection'));
    expect(script, contains('S-1-3-4'));
    expect(script, contains(r'Open-ProtectedDirectory $binDir $installAcl'));
    expect(script, contains('ReparsePoint'));
    expect(script, contains(r"$daemon = Join-Path $binDir 'znetd.exe'"));
    expect(script, contains(r'-f $daemon, $target'));
    expect(
      script,
      contains("'easytier-core.exe', 'easytier-cli.exe', 'Packet.dll'"),
    );
    expect(script, contains("'wintun.dll'"));
    expect(script, contains('control.token'));
    expect(script, contains('RandomNumberGenerator'));
    expect(script, contains('ProgramW6432'));
    expect(script, contains('New-NetFirewallRule'));
    expect(script, contains(r'[IO.File]::Move($tokenStage, $tokenPath)'));
    // Only private operation metadata uses Replace, never the service token.
    expect(script, isNot(contains(r'File]::Replace($token')));
    expect(script, contains(r'File]::Replace("$file.new",$file,'));
    expect(
      script,
      contains(r'Set-Acl -LiteralPath $path -AclObject $security'),
    );
    expect(script, contains('ErrorLogPath'));
    expect(script, contains('Get-Process -Name @('));
    expect(script, isNot(contains('Stop-Process')));
    expect(script, contains(r'$oldProcess.WaitForExit(45000)'));
    expect(
      script.indexOf('WaitForExit('),
      lessThan(script.indexOf(r'Set-Program $binPath')),
    );
    expect(script, contains(r'$_.Path.StartsWith'));
    expect(script, contains("WaitForStatus('Running'"));
    expect(script, contains(r'$listener.OwningProcess -ne $servicePid'));
    expect(script, contains('--socket tcp://127.0.0.1:17777 upgrade-status'));
    expect(script, isNot(contains(r'"C:\Portable App\znetd.exe" --service')));
  });

  test('macOS helper script installs the bundled daemon via launchd', () {
    final script =
        installer('macos-helper.sh') +
        DaemonLauncher.macosHelperInstallScript(
          "/Applications/z-net.app/Contents/MacOS/znetd",
          "/Users/O'Brien/Library/Application Support/z-net/znet.toml",
          controlUid: 501,
          autoStart: true,
        );
    expect(script, contains('com.znet.daemon'));
    expect(script, contains('/usr/local/libexec/znet/znetd'));
    expect(script, contains('easytier-core'));
    expect(script, contains('easytier-cli'));
    expect(script, contains('/var/run/znetd.sock'));
    expect(script, contains('--service'));
    expect(script, contains('subscriptions'));
    expect(script, contains("O'\\''Brien"));
    expect(script, contains('launchctl bootstrap system'));
    expect(
      script,
      contains(r'<key>ZNET_CONTROL_UID</key><string>$control_uid</string>'),
    );
    expect(script, contains('501 automatic'));
    expect(script, contains('--print-service-installer'));
  });

  test(
    'helper upgrade keeps the service config even if defaults are newer',
    () async {
      if (Platform.isWindows) return;
      final temp = await Directory.systemTemp.createTemp('znet-upgrade-');
      addTearDown(() => temp.delete(recursive: true));
      final source = File('${temp.path}/user.toml');
      final target = File('${temp.path}/service.toml');
      await source.writeAsString('auto_takeover = false');
      await target.writeAsString('auto_takeover = true');
      await target.setLastModified(DateTime.utc(2020));

      final stage = await Directory(
        '${temp.path}/stage/new',
      ).create(recursive: true);
      await File('${stage.path}/znetd').writeAsString('#!/bin/sh\nexit 0\n');
      await Process.run('/bin/chmod', ['+x', '${stage.path}/znetd']);
      final script = installer('macos-helper.sh');
      final copy = script.substring(
        script.indexOf('migrate_profile() {'),
        script.indexOf(r'if [[ ! -f "$target_cfg"'),
      );
      Future<ProcessResult> migrate({
        bool cut = false,
      }) => Process.run('/bin/bash', [
        '-c',
        'set -eu\nstage="\$3/stage"\ncut=\$4\n$copy\n'
            r'mv() { command mv "$@" || exit 1; if [[ "$cut" == cut && "$1" == */subscriptions ]]; then exit 91; fi; }'
            '\nmigrate_profile "\$1" "\$2" "\$3/dest"',
        'migrate',
        source.path,
        target.path,
        temp.path,
        cut ? 'cut' : 'retry',
      ]);
      await Directory('${temp.path}/dest').create();
      expect((await migrate()).exitCode, 0);
      expect(await target.readAsString(), 'auto_takeover = true');
      await target.delete();
      final cache = await Directory('${temp.path}/subscriptions').create();
      final bad = await Link('${cache.path}/bad.json').create(source.path);
      expect((await migrate()).exitCode, isNot(0));
      expect(await target.exists(), isFalse);
      await bad.delete();
      await File('${cache.path}/public.json').writeAsString('{"version":1}');
      // v0.0.45 could leave only the final cache, without .pending-import.
      final orphan = File('${temp.path}/dest/subscriptions/public.json');
      await orphan.parent.create();
      await orphan.writeAsString('foreign');
      expect((await migrate()).exitCode, isNot(0));
      expect(await orphan.readAsString(), 'foreign');
      expect(
        await Directory('${temp.path}/dest/.pending-import').exists(),
        isFalse,
      );
      await orphan.writeAsString('{"version":1}');
      final link = await Link(
        '${orphan.parent.path}/extra',
      ).create(source.path);
      expect((await migrate()).exitCode, isNot(0));
      await link.delete();
      expect((await migrate()).exitCode, 0);
      expect(await target.readAsString(), 'auto_takeover = false');
      expect(await orphan.readAsString(), '{"version":1}');
      await target.delete();
      await orphan.parent.delete(recursive: true);
      expect((await migrate(cut: true)).exitCode, 91);
      expect(await target.exists(), isFalse);
      await source.writeAsString('auto_takeover = true');
      final imported = File('${temp.path}/dest/subscriptions/public.json');
      await imported.writeAsString('foreign');
      expect((await migrate()).exitCode, isNot(0));
      expect(await target.exists(), isFalse);
      expect(await imported.readAsString(), 'foreign');
      await imported.writeAsString('{"version":1}');
      final result = await migrate();
      expect(result.exitCode, 0, reason: result.stderr.toString());
      expect(await target.readAsString(), 'auto_takeover = false');
      expect(
        await File(
          '${temp.path}/dest/subscriptions/public.json',
        ).readAsString(),
        '{"version":1}',
      );
    },
  );

  test(
    'Windows never overwrites an installed profile and preserves SCM identity',
    () {
      final script = installer('windows-service.ps1');
      expect(
        script,
        contains(r'if (Test-Path -LiteralPath $target) { return }'),
      );
      expect(script, contains('Copy-ProfileFile'));
      expect(script, contains(r'Set-Program $registered.PathName'));
      expect(script, contains('Get-FileHash'));
      expect(script, isNot(contains('Remove-NetFirewallRule -DisplayName')));
    },
  );

  test('Windows stop waits for the service and rejects residual processes', () {
    final script = DaemonLauncher.windowsServiceStopScript();
    expect(script, contains("Invoke-Sc @('stop', 'ZNetDaemon')"));
    expect(
      script,
      contains("WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))"),
    );
    expect(script, contains(r"$ErrorActionPreference = 'Continue'"));
    expect(
      script,
      contains('Get-Process -Name @(\'znetd\',\'easytier-core\')'),
    );
    expect(script, isNot(contains('Stop-Process')));
    expect(script, contains('ErrorLogPath'));
    expect(script, isNot(contains("Invoke-Sc @('delete'")));
    expect(script, isNot(contains('Remove-Item')));
  });

  test('Windows uninstall removes the service and its runtime files', () {
    final script = DaemonLauncher.windowsServiceUninstallScript();
    expect(script, contains("WaitForStatus('Stopped'"));
    expect(script, contains("Invoke-Sc @('delete', 'ZNetDaemon')"));
    expect(script, contains('::UtcNow.AddSeconds(30)'));
    expect(
      script,
      contains('Get-Process -Name @(\'znetd\',\'easytier-core\')'),
    );
    expect(script, isNot(contains('Stop-Process')));
    expect(script, contains('Remove-NetFirewallRule'));
    expect(script, contains('z-net daemon (znetd)'));
    expect(script, contains('z-net EasyTier (easytier-core)'));
    expect(script, contains(r'$env:ProgramW6432'));
    expect(script, contains(r"Join-Path $installRoot 'control.token'"));
    expect(script, contains("-Filter 'bin-*'"));
    expect(script, isNot(contains("'config'")));
    expect(script, isNot(contains(r'Remove-Item -LiteralPath $installRoot')));
  });

  test(
    'stop and uninstall serialize with install and retire before deletion',
    () {
      for (final windows in [false, true]) {
        final stop = windows
            ? DaemonLauncher.windowsServiceStopScript()
            : DaemonLauncher.macosHelperStopScript();
        final uninstall = windows
            ? DaemonLauncher.windowsServiceUninstallScript()
            : DaemonLauncher.macosHelperUninstallScript();
        final filename = windows ? 'windows-service.ps1' : 'macos-helper.sh';
        final standalone = File(
          '../../scripts/uninstall-$filename',
        ).readAsStringSync();
        expect(stop, isNot(contains('--retire-service')));
        for (final script in [stop, uninstall, standalone]) {
          final lock = script.indexOf(
            windows ? 'service.lock' : '.znet-install.lock',
          );
          final record = script.indexOf('--record-service-stop');
          final shutdown = script.indexOf(
            windows ? r'$registered =' : 'old_pids=',
          );
          expect(lock, greaterThanOrEqualTo(0));
          expect(record, greaterThan(lock));
          expect(shutdown, greaterThan(record));
          if (script == stop) continue;
          final retire = script.indexOf('--retire-service');
          expect(
            retire,
            greaterThan(
              script.indexOf(
                windows
                    ? 'managed process still running'
                    : 'shutdown incomplete',
              ),
            ),
          );
          expect(
            script.indexOf(
              windows
                  ? (script == standalone
                        ? 'sc.exe delete'
                        : "Invoke-Sc @('delete'")
                  : 'rm -f ',
              retire,
            ),
            greaterThan(retire),
          );
        }
      }
    },
  );

  test('standalone installers keep the same shutdown checks as the app', () {
    String read(String name) =>
        File('../../scripts/$name').readAsStringSync().replaceAll('\r\n', '\n');
    final mac = DaemonLauncher.macosHelperStopScript();
    final macStop = mac.substring(mac.indexOf('# Only the root')).trim();
    final win = DaemonLauncher.windowsServiceStopScript();
    final winStop = win
        .substring(
          win.indexOf(r'$registered ='),
          win.indexOf('} catch {', win.indexOf(r'$remaining =')),
        )
        .trim();
    for (final action in ['install', 'uninstall']) {
      final macScript = read('$action-macos-helper.sh');
      expect(
        macScript,
        contains(macStop.substring(0, macStop.indexOf('old_pids='))),
      );
      final standalone = read('$action-windows-service.ps1');
      final beforeStop = winStop.split('Invoke-Sc').first.trim();
      if (action == 'install') {
        // Replacement also pins the original registration and PID. The
        // shutdown wait, process handle and orphan checks must stay shared.
        expect(macScript, contains(r'stop_owned "$original_plist" "$old_pid"'));
        expect(macScript, contains(r'old_pids=$(managed_pids znetd)'));
        expect(macScript, contains('launchctl bootout system/com.znet.daemon'));
        expect(
          macScript,
          contains(macStop.substring(macStop.indexOf('for ((i='))),
        );
        expect(
          standalone,
          contains(
            r'Stop-Owned (Read-Registration $registered.PathName $registered.ProcessId)',
          ),
        );
        final guardedStop = beforeStop
            .substring(beforeStop.indexOf(r'$service ='))
            .replaceFirst(
              RegExp(r'\$oldPid = .*\.ProcessId'),
              r'$oldPid = (Read-Registration $registered.PathName $registered.ProcessId).ProcessId',
            );
        expect(standalone, contains(guardedStop));
      } else {
        expect(
          macScript,
          contains(macStop.substring(macStop.indexOf('old_pids='))),
        );
        expect(standalone, contains(beforeStop));
      }
      expect(
        // The installer shares the orphan check with its stopped-state probe.
        // Verify the exact call site and body together, including the wait.
        standalone,
        contains(
          winStop
              .substring(winStop.indexOf(r'$service.WaitForStatus'))
              .replaceFirst(
                '# Refuse to overlap',
                action == 'install'
                    ? 'Assert-NoManagedProcess\n}\nfunction Assert-NoManagedProcess {\n# Refuse to overlap'
                    : '# Refuse to overlap',
              ),
        ),
      );
    }
  });

  test('macOS waits for the previous helper without unlinking IPC', () async {
    final stop = DaemonLauncher.macosHelperStopScript();
    final install = installer('macos-helper.sh');
    for (final script in [stop, install]) {
      expect(script, contains('old_pids='));
      expect(script, contains('kill -TERM'));
      expect(script, contains('z-net shutdown incomplete'));
      expect(script, isNot(contains('rm -f /var/run/znetd.sock')));
      expect(script, isNot(contains('pkill')));
      expect(script, isNot(contains('kickstart -k')));
      if (!Platform.isWindows) {
        final syntax = await Process.run('/bin/bash', ['-n', '-c', script]);
        expect(syntax.exitCode, 0, reason: syntax.stderr.toString());
      }
    }
    expect(
      install.indexOf('shutdown incomplete'),
      lessThan(install.indexOf('write_phase moving-old')),
    );
    expect(install, contains('--socket /var/run/znetd.sock'));
    expect(stop, isNot(contains('LaunchDaemons')));
  });

  test(
    'macOS bootout failure and orphan timeout prevent replacement',
    () async {
      if (Platform.isWindows) return;
      final stop = DaemonLauncher.macosHelperStopScript();
      for (final mode in [
        'query-failure',
        'bootout-failure',
        'orphan',
        'clean',
      ]) {
        final body = stop
            .substring(stop.indexOf('# Only the root'))
            .replaceAll('/bin/ps ', 'test_ps ')
            .replaceAll('/usr/bin/awk ', 'awk ');
        final mock = 'set -euo pipefail\n$body';
        final result = await Process.run(
          '/bin/bash',
          [
            '-c',
            r'''
launchctl() {
  if [[ "$mode" == query-failure || "$1" == bootout ]]; then return 1; fi
  if [[ "$mode" == bootout-failure ]]; then return 0; fi
  return 113
}
test_ps() {
  echo '0 55 /unrelated/easytier-core'
  if [[ "$mode" == orphan ]]; then echo '0 44 /usr/local/libexec/znet/znetd'; fi
}
kill() { echo "unexpected signal"; exit 99; }
sleep() { :; }
''' +
                mock,
          ],
          environment: {'mode': mode},
        );
        expect(result.exitCode == 0, mode == 'clean', reason: mode);
        expect(result.exitCode, isNot(99));
        if (mode == 'orphan') {
          expect(result.stderr, contains('shutdown incomplete'));
        }
      }
    },
  );

  test('macOS uninstall also removes the plist and helper binaries', () {
    final script = DaemonLauncher.macosHelperUninstallScript();
    expect(script, startsWith(DaemonLauncher.macosHelperStopScript()));
    expect(
      script,
      contains('rm -f /Library/LaunchDaemons/com.znet.daemon.plist'),
    );
    expect(script, contains('rm -rf /usr/local/libexec/znet'));
    expect(script, isNot(contains('rm -rf /Library/Application Support')));
  });

  test(
    'isMacosHelperOutdatedAt detects missing or stale EasyTier companions',
    () async {
      final temp = await Directory.systemTemp.createTemp('znet-helper-test-');
      addTearDown(() => temp.delete(recursive: true));

      final bundledDir = await Directory('${temp.path}/bundled').create();
      final installedDir = await Directory('${temp.path}/installed').create();

      final bundledZnetd = File('${bundledDir.path}/znetd')
        ..writeAsStringSync('znetd-v1');
      final installedZnetd = File('${installedDir.path}/znetd')
        ..writeAsStringSync('znetd-v1');
      final t0 = DateTime.utc(2026, 1, 1, 0, 0, 0);
      bundledZnetd.setLastModifiedSync(t0);
      installedZnetd.setLastModifiedSync(t0);

      // No bundled EasyTier companions -> up to date.
      expect(
        DaemonLauncher.isMacosHelperOutdatedAt(
          bundledDaemonPath: bundledZnetd.path,
          installedDaemonPath: installedZnetd.path,
        ),
        isFalse,
      );

      // Bundled easytier-core / easytier-cli exist, but installed copies are missing -> outdated.
      final bundledCore = File('${bundledDir.path}/easytier-core')
        ..writeAsStringSync('core-v1')
        ..setLastModifiedSync(t0);
      final bundledCli = File('${bundledDir.path}/easytier-cli')
        ..writeAsStringSync('cli-v1')
        ..setLastModifiedSync(t0);
      expect(
        DaemonLauncher.isMacosHelperOutdatedAt(
          bundledDaemonPath: bundledZnetd.path,
          installedDaemonPath: installedZnetd.path,
        ),
        isTrue,
      );

      // Copy both companions with matching size and mtime -> up to date.
      final installedCore = File('${installedDir.path}/easytier-core')
        ..writeAsStringSync('core-v1')
        ..setLastModifiedSync(t0);
      File('${installedDir.path}/easytier-cli')
        ..writeAsStringSync('cli-v1')
        ..setLastModifiedSync(t0);
      expect(
        DaemonLauncher.isMacosHelperOutdatedAt(
          bundledDaemonPath: bundledZnetd.path,
          installedDaemonPath: installedZnetd.path,
        ),
        isFalse,
      );

      // Newer or different-sized bundled easytier-core -> outdated.
      bundledCore
        ..writeAsStringSync('core-v2-longer')
        ..setLastModifiedSync(t0);
      expect(installedCore.existsSync(), isTrue);
      expect(bundledCli.existsSync(), isTrue);
      expect(
        DaemonLauncher.isMacosHelperOutdatedAt(
          bundledDaemonPath: bundledZnetd.path,
          installedDaemonPath: installedZnetd.path,
        ),
        isTrue,
      );
    },
  );

  for (final signResponse in [true, false]) {
    test(
      'TCP daemon checks the response proof (signed: $signResponse)',
      () async {
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        final token = 'ab' * 32;
        final challenge = 'cd' * 32;
        final mac = Hmac(sha256, utf8.encode(token));
        final serving = server.first.then((socket) async {
          try {
            final greeting = mac.convert(
              utf8.encode('challenge:$challenge\n$challenge'),
            );
            socket.writeln('$greeting $challenge');
            await socket.flush();
            final request = await socket
                .cast<List<int>>()
                .transform(utf8.decoder)
                .transform(const LineSplitter())
                .first;
            const status = '{"cmd":"status"}';
            final requestProof = mac.convert(
              utf8.encode('request:$challenge\n$status'),
            );
            expect(request, '$requestProof $status');
            const response = '{"ok":true,"data":{"phase":"ready"}}';
            final proof = mac.convert(
              utf8.encode('response:$challenge\n$response'),
            );
            socket.writeln(signResponse ? '$proof $response' : response);
            await socket.flush();
          } finally {
            await socket.close();
          }
        });
        final client = TcpDaemonClient('127.0.0.1', server.port)
          ..runtimeToken = token;
        if (signResponse) {
          expect((await client.status())['phase'], 'ready');
        } else {
          await expectLater(client.status(), throwsFormatException);
        }
        await serving;
      },
    );
  }

  test(
    'owned daemon waits for restoration without persisting takeover',
    () async {
      final commands = <String>[];
      var polls = 0;
      await DaemonLauncher.stopOwnedDaemon((command) async {
        commands.add(command);
        if (command == 'status') {
          return ++polls == 1
              ? {'phase': 'restoring', 'takeover': false}
              : {'phase': 'paused', 'takeover': false};
        }
        return {};
      });
      expect(commands, ['pause-takeover', 'status', 'status', 'shutdown']);
    },
  );

  test(
    'failed restoration keeps the owned daemon available for retry',
    () async {
      final commands = <String>[];
      await expectLater(
        DaemonLauncher.stopOwnedDaemon((command) async {
          commands.add(command);
          return {'phase': 'restore-failed', 'restore_error': 'NRPT'};
        }, forUpdate: true),
        throwsA(isA<DaemonException>()),
      );
      expect(commands, ['pause-takeover', 'status']);
    },
  );

  for (final phase in ['running', 'paused', 'restore-failed']) {
    test('client update only reads external service status ($phase)', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final commands = <String>[];
      var current = phase;
      server.listen((socket) async {
        final line = await socket
            .cast<List<int>>()
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first;
        final cmd = jsonDecode(line)['cmd'] as String;
        commands.add(cmd);
        if (cmd != 'status') current = 'paused';
        socket.writeln(
          jsonEncode({
            'ok': true,
            'data': {'phase': current, 'takeover': current == 'running'},
          }),
        );
        await socket.close();
      });
      final launcher = DaemonLauncher(
        endpoint: 'tcp://127.0.0.1:${server.port}',
      );
      final update = launcher.shutdownGracefully(forUpdate: true);
      if (phase == 'restore-failed') {
        await expectLater(update, throwsA(isA<DaemonException>()));
      } else {
        await update;
      }
      expect(commands, ['status']);
      expect(current, phase);
    });
  }

  test('external TCP daemon receives pause request on graceful exit', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final received = <String>[];
    addTearDown(server.close);
    server.listen((socket) async {
      received.add(
        await socket
            .cast<List<int>>()
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first,
      );
      socket.writeln('{"ok":true,"data":{"phase":"paused","takeover":false}}');
      await socket.close();
    });
    final launcher = DaemonLauncher(endpoint: 'tcp://127.0.0.1:${server.port}');
    await launcher.shutdownGracefully();
    expect(received, ['{"cmd":"pause-takeover"}', '{"cmd":"status"}']);
  });

  test('buildDefaultConfig uses sanitized hostname as instance_name', () {
    expect(
      DaemonLauncher.defaultInstanceName(rawHostname: 'My-MacBook.local'),
      'My-MacBook',
    );
    expect(
      DaemonLauncher.defaultInstanceName(rawHostname: '  "bad\\name"\n '),
      'badname',
    );
    expect(
      DaemonLauncher.defaultInstanceName(rawHostname: '   '),
      'znet-desktop',
    );
    final config = DaemonLauncher.buildDefaultConfig(
      instanceName: 'Office-PC.local',
    );
    expect(config, contains('instance_name = "Office-PC"'));
    expect(config, isNot(contains('instance_name = "znet-desktop"')));
    expect(config, isNot(contains('[[scenes]]')));
    expect(config, isNot(contains('[[scene_groups]]')));
    expect(config, isNot(contains('atrust')));
    expect(config, contains('default_exit = "direct"'));
  });

  test('offline macOS repair uses bundled recovery only when needed', () async {
    if (Platform.isWindows) return;
    final temp = await Directory.systemTemp.createTemp('znet-offline-');
    addTearDown(() => temp.delete(recursive: true));
    final script = DaemonLauncher.macosNetworkResetScript();
    final standalone = File(
      '../../scripts/reset-network-macos.sh',
    ).readAsStringSync().replaceAll('\r\n', '\n');
    expect(
      script.replaceFirst(
        RegExp(r'^bundled=.*$', multiLine: true),
        'bundled=/Applications/z-net.app/Contents/MacOS/znetd',
      ),
      standalone,
    );
    // Only run an isolated copy. Neither launchd nor the system helper may run.
    final harness = script
        .replaceFirst(r'if [[ $EUID -ne 0 ]]', 'if false')
        .replaceFirst(
          'helper=/usr/local/libexec/znet/znetd',
          'helper=./installed',
        )
        .replaceFirst(
          RegExp(r'^bundled=.*$', multiLine: true),
          'bundled=./bundled',
        )
        .replaceAll('/bin/launchctl', 'mock_launchctl')
        .replaceFirst('result=0', r'''
mock_launchctl() { [[ "$1" == print ]] || exit 12; return "$JOB"; }
result=0''');
    expect(harness, isNot(contains('/bin/launchctl')));
    expect(harness, isNot(contains('/usr/local/libexec')));
    expect(harness, contains('bundled=./bundled'));
    Future<void> tool(String name, {bool legacy = false}) async {
      final file = File('${temp.path}/$name');
      await file.writeAsString(
        legacy
            ? '#!/bin/bash\nexit 2\n'
            : r'''#!/bin/bash
case "$1" in
  --help) echo --recover-network ;;
  --recover-network) echo "$0" ;;
  *) exit 8 ;;
esac
''',
      );
      await Process.run('/bin/chmod', ['+x', file.path]);
    }

    Future<ProcessResult> run({int job = 113}) => Process.run(
      '/bin/bash',
      ['-c', harness],
      workingDirectory: temp.path,
      environment: {'JOB': '$job'},
    );
    expect((await run()).exitCode, isNot(0));
    await tool('bundled');
    expect((await run()).stdout, contains('bundled'));
    await tool('installed', legacy: true);
    expect((await run()).stdout, contains('bundled'));
    await tool('installed');
    expect((await run()).stdout, contains('installed'));
    expect((await run(job: 5)).exitCode, isNot(0));
  });

  test('offline recovery uses the owner lease, never broad cleanup', () {
    for (final script in [
      DaemonLauncher.windowsNetworkResetScript(),
      DaemonLauncher.macosNetworkResetScript(),
    ]) {
      expect(script, contains('--recover-network'));
      for (final unsafe in [
        'pkill',
        'Stop-Process',
        'route delete',
        'route -n delete',
        'Remove-DnsClientNrptRule',
      ]) {
        expect(script, isNot(contains(unsafe)));
      }
    }
  });

  test(
    'failed first install stops the job and checks recovery before removal',
    () async {
      if (Platform.isWindows) return;
      final source = installer('macos-helper.sh');
      final shutdown = source.substring(
        source.indexOf('stop_owned() {'),
        source.indexOf('start_owned() {'),
      );
      expect(shutdown, isNot(contains('/bin/launchctl')));
      final recovery = source.substring(
        source.indexOf('recover_service() {'),
        source.indexOf(r'repair_bin="$stage/new/znetd"'),
      );
      for (final mode in ['clean', 'unresolved', 'external']) {
        final root = await Directory.systemTemp.createTemp(
          'znet-first-install-',
        );
        addTearDown(() => root.delete(recursive: true));
        final result = await Process.run(
          '/bin/bash',
          [
            '-c',
            r'''
set -Eeuo pipefail
stage="$PWD/stage"
helper_dir=helper
helper=helper/znetd
plist=service.plist
prepared=1 stopped=1 loaded=0 verified_network=1
op=demo target_cfg=profile repair_bin="$stage/repair"
mkdir stage helper
echo expected > stage/service.plist
cp stage/service.plist service.plist
if [[ $1 == external ]]; then echo another > service.plist; fi
echo unchanged > profile
printf '%s\n' '#!/bin/bash' 'echo "$1" >> events' > "$helper"
chmod +x "$helper"
(cd helper && /usr/bin/shasum -a 256 znetd) > stage/candidate.sha
printf '%s\n' '#!/bin/bash' 'if [[ $1 == --service-receipt ]]; then exit 1; fi' 'echo "$1" >> events' '[[ "$test_mode" != unresolved ]]' > "$repair_bin"
chmod +x "$repair_bin"
job=1
: > events
managed_pids() { :; }
helper_loaded() { [[ $job == 1 ]]; }
launchctl() { [[ $1 == bootout ]] || exit 12; echo stopped >> events; job=0; }
write_phase() { echo "$1" > phase; }
'''
                '$shutdown\n${recovery}trap recover_service ERR\nfalse',
            'test',
            mode,
          ],
          workingDirectory: root.path,
          environment: {'test_mode': mode},
        );
        expect(result.exitCode, isNot(0));
        Future<String> read(String path) =>
            File('${root.path}/$path').readAsString();
        expect(await read('profile'), 'unchanged\n');
        expect(
          await read('events'),
          mode == 'external'
              ? ''
              : mode == 'clean'
              ? 'stopped\n--rollback-service\n--end-rollback\n'
              : 'stopped\n--rollback-service\n',
        );
        expect(
          await read('phase'),
          mode == 'clean' ? 'rolled-back\n' : 'repair-required\n',
        );
        expect(
          await File('${root.path}/helper/znetd').exists(),
          mode != 'clean',
        );
        expect(
          await File('${root.path}/service.plist').exists(),
          mode != 'clean',
        );
        if (mode == 'external') {
          expect(await read('service.plist'), 'another\n');
        }
      }
    },
  );

  test('manual installs restore disabled even on failing exits', () async {
    final script = installer('macos-helper.sh');
    final start = script.indexOf('start_owned() {');
    final enable = script.indexOf('prepared=0', start);
    expect(script, contains('trap cleanup_autostart EXIT'));
    expect(
      script.indexOf('trap cleanup_autostart EXIT'),
      lessThan(script.lastIndexOf('start_owned')),
    );
    expect(
      DaemonLauncher.macosHelperInstallScript('bin', 'cfg', autoStart: false),
      contains(' manual'),
    );
    expect(
      DaemonLauncher.macosHelperInstallScript('bin', 'cfg'),
      allOf(isNot(contains('cleanup_autostart')), contains(' preserve')),
    );
    expect(
      DaemonLauncher.windowsServiceInstallScript(
        'bin',
        'cfg',
        autoStart: false,
      ),
      contains('-AutoStart Manual'),
    );
    expect(
      DaemonLauncher.windowsServiceInstallScript('bin', 'cfg'),
      contains('-AutoStart Automatic'),
    );
    if (Platform.isWindows) return;
    final trap = script
        .substring(start, enable)
        .replaceAll('/bin/launchctl disable system/com.znet.daemon', 'restore')
        .replaceAll('/bin/launchctl enable system/com.znet.daemon', 'allow')
        .replaceAll(r'/bin/launchctl bootstrap system "$plist"', 'bootstrap');
    expect(trap, isNot(contains('launchctl')));
    const setup =
        'set -eu\nauto_start=manual\nmanual_marker=\$(mktemp)\nsame_plist() { :; }\n'
        'allow() { :; }\nbootstrap() { :; }\n';
    final preflight = await Process.run('/bin/bash', [
      '-c',
      '${setup}restore() { echo restored; }\n$trap\nexit 9',
    ]);
    expect(preflight.exitCode, 9);
    expect(
      preflight.stdout,
      isEmpty,
      reason: 'preflight did not enable the job',
    );
    final failedStart = await Process.run('/bin/bash', [
      '-c',
      '${setup}restore() { echo restored; }\nbootstrap() { return 8; }\n'
          '$trap\nstart_owned staged',
    ]);
    expect(failedStart.exitCode, 8);
    expect(failedStart.stdout, 'restored\n');
    for (final end in ['exit 0', 'false', 'exit 9']) {
      final result = await Process.run('/bin/bash', [
        '-c',
        '${setup}restore() { echo restored; }\n$trap\nstart_owned staged\n$end',
      ]);
      expect(result.stdout, 'restored\n');
      expect(
        result.exitCode,
        end == 'exit 0'
            ? 0
            : end == 'false'
            ? 1
            : 9,
      );
    }
    final failure = await Process.run('/bin/bash', [
      '-c',
      '${setup}restore() { return 1; }\n$trap\nstart_owned staged\nexit 0',
    ]);
    expect(failure.exitCode, 1);
    expect(failure.stderr, contains('Failed to restore'));
  });

  test('fixed inline elevation, cancellation and errors', () async {
    for (final mac in [true, false]) {
      var code = 0;
      var error = '';
      var enabled = true;
      final launcher = DaemonLauncher(
        endpoint: '',
        isMacOS: mac,
        isWindows: !mac,
        environment: {},
        commandRunner: (cmd, args) async {
          if (mac) {
            expect(cmd, '/usr/bin/osascript');
            expect(args.first, '-e');
            final expected =
                'test -f /Library/LaunchDaemons/com.znet.daemon.plist && /bin/launchctl ${enabled ? "enable" : "disable"} system/com.znet.daemon';
            expect(
              DaemonLauncher.macosHelperSetAutoStartCommand(enabled: enabled),
              expected,
            );
            expect(
              args.last,
              'do shell script "/bin/bash -c \'$expected\'" with administrator privileges',
            );
          } else {
            expect(
              cmd,
              r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
            );
            expect(args.take(2), ['-NoProfile', '-Command']);
            expect(args.last, contains(enabled ? "'auto'" : "'demand'"));
            expect(args.last, contains(r'exit $p.ExitCode'));
            expect(args.last, contains('NativeErrorCode -eq 1223'));
            expect(args.last, contains('exit 1223'));
            expect(args.last, isNot(contains('.ps1')));
          }
          return ProcessResult(1, code, '', error);
        },
      );
      expect(await launcher.setDaemonAutoStart(enabled: enabled), true);
      enabled = false;
      code = mac ? 1 : 1223;
      error = 'cancelled (-128)\n';
      expect(await launcher.setDaemonAutoStart(enabled: enabled), false);
      code = 5;
      error = '(-128) extra';
      await expectLater(
        launcher.setDaemonAutoStart(enabled: enabled),
        throwsA(isA<DaemonException>()),
      );
    }
  });

  test(
    'Windows pending and running reserve endpoint even at timeout',
    () async {
      for (final state in [1, 2, 3, 4, 5, 6, 7, 1060]) {
        final launcher = DaemonLauncher(
          endpoint: 'tcp',
          isWindows: true,
          commandRunner: (cmd, args) async {
            expect(args, ['query', 'ZNetDaemon']);
            return ProcessResult(
              1,
              state == 1060 ? 1060 : 0,
              ' STATE : $state',
              '',
            );
          },
        );
        final client = _ProbeClient();
        expect(
          await launcher.waitForServiceReadyIfExpected(
            client,
            timeout: Duration.zero,
          ),
          state != 1060,
        );
        expect(launcher.serviceStopped, state == 1);
        expect(client.calls, 0);
      }
    },
  );

  test(
    'localized Windows service output reserves endpoint even when stopped',
    () async {
      for (final state in ['1', '3', '4', 'unknown']) {
        final launcher = DaemonLauncher(
          endpoint: 'tcp',
          isWindows: true,
          commandRunner: (cmd, args) async {
            if (cmd.endsWith('sc.exe')) {
              return ProcessResult(1, 0, ' 状态 : 4', '');
            }
            expect(cmd, endsWith('powershell.exe'));
            expect(args.last, contains('Get-Service'));
            return ProcessResult(1, 0, state, '');
          },
        );
        final result = launcher.waitForServiceReadyIfExpected(
          _ProbeClient(),
          timeout: Duration.zero,
        );
        if (state == 'unknown') {
          await expectLater(result, throwsA(isA<DaemonException>()));
        } else {
          expect(await result, isTrue);
          expect(launcher.serviceStopped, state == '1');
        }
      }
    },
  );
  test('a service query error is not proof of stopped ownership', () async {
    final dir = await Directory.systemTemp.createTemp('znet-unknown-');
    addTearDown(() => dir.delete(recursive: true));
    final plist = await File('${dir.path}/service.plist').create();
    for (final mac in [true, false]) {
      final launcher = DaemonLauncher(
        endpoint: 'unused',
        isMacOS: mac,
        isWindows: !mac,
        macosDaemonPlistPath: plist.path,
        commandRunner: (cmd, args) async => ProcessResult(1, 5, '', 'denied'),
      );
      await expectLater(
        launcher.waitForServiceReadyIfExpected(
          _ProbeClient(),
          timeout: Duration.zero,
        ),
        throwsA(isA<DaemonException>()),
      );
    }
  });

  test(
    'Windows repairs 38 and stopped SCM services only on the local endpoint',
    () async {
      const old = {'version': '0.0.38'};
      const refused = SocketException(
        'refused',
        osError: OSError('refused', 10061),
      );
      Future<void> check(
        Object before, {
        int job = 1060,
        String state = '1',
        String? after,
        bool allow = false,
        int port = 17777,
        bool custom = false,
      }) async {
        var elevated = false;
        final app = DaemonLauncher(
          endpoint: 'tcp://127.0.0.1:$port',
          isWindows: true,
          isCustomEndpoint: custom,
          environment: {
            'ZNET_DAEMON_BIN': Platform.resolvedExecutable,
            'ZNET_CONFIG': 'unused',
          },
          commandRunner: (command, args) async {
            if (command.endsWith('sc.exe')) {
              expect(args, ['query', 'ZNetDaemon']);
              final observed = elevated ? after ?? state : state;
              return ProcessResult(1, job, 'STATE : $observed', '');
            }
            expect(command, endsWith('powershell.exe'));
            expect(args.last, contains('RunAs'));
            final encoded = RegExp(
              "FromBase64String\\('([^']+)'",
            ).firstMatch(args.last)![1]!;
            final body = utf8.decode(base64Decode(encoded));
            expect(
              body.contains(' -RepairOnly'),
              job == 0 && state == '4' && before is Exception,
            );
            elevated = true;
            return ProcessResult(1, 0, '', '');
          },
        );
        final attempt = app.installWindowsService(
          _WindowsRepairClient(port, before),
          autoStart: true,
        );
        if (allow) {
          expect(await attempt, isTrue);
          expect(
            app.verificationPendingStart,
            job == 0 && (after ?? state) == '1',
          );
        } else {
          await expectLater(
            attempt,
            throwsA(anyOf(isA<SocketException>(), isA<DaemonException>())),
          );
        }
        expect(elevated, allow);
      }

      await check(old, allow: true);
      await check({'launch_mode': 'service'}, allow: true);
      await check(refused, allow: true);
      await check(refused, job: 0, allow: true);
      await check(refused, job: 0, allow: true, after: '4');
      await check(old, job: 0, allow: true, state: '4', after: '1');
      await check(refused, job: 0, state: '4', allow: true);
      await check(TimeoutException('silent'), job: 0, state: '4', allow: true);
      await check(
        const DaemonException('authentication failed'),
        job: 0,
        state: '4',
      );
      for (final state in ['2', '3', '5', '6', '7']) {
        await check(refused, job: 0, state: state);
      }
      await check(refused, job: 5);
      await check(refused, port: 17778);
      await check(
        const SocketException('timeout', osError: OSError('timeout', 10060)),
      );
      await check(const DaemonException('authentication failed'));
      await check(old, custom: true);
      await check({...old, 'pid': 333});
      await check({...old, 'launch_mode': 'standalone'});
      await check({'version': '0.0.39'});
    },
  );

  test(
    'Windows offline repair uses the same checks as the standalone tool',
    () {
      final script = DaemonLauncher.windowsNetworkResetScript();
      final standalone = File(
        '../../scripts/reset-network-windows.ps1',
      ).readAsStringSync().replaceAll('\r\n', '\n');
      expect(
        script,
        contains(
          standalone.substring(
            standalone.indexOf(r"$ErrorActionPreference = 'Stop'"),
          ),
        ),
      );
      expect(
        script.indexOf(r'Test-RecoveryTool $helper'),
        lessThan(script.indexOf('Stop-Service')),
      );
      expect(script, contains('ErrorLogPath'));
    },
  );

  test(
    'macOS repair handles 0.0.38 and stopped jobs only on the managed socket',
    () async {
      const socket = DaemonLauncher.macosHelperSocket;
      const old = {'version': '0.0.38'};
      const refused = SocketException(
        'refused',
        osError: OSError('refused', 61),
      );
      const missing = SocketException(
        'missing',
        osError: OSError('missing', 2),
      );
      Future<void> check(
        Object before, {
        int job = 113,
        bool allow = false,
        String endpoint = socket,
        bool custom = false,
      }) async {
        final calls = <String>[];
        final app = DaemonLauncher(
          endpoint: endpoint,
          isCustomEndpoint: custom,
          isMacOS: true,
          environment: {
            'ZNET_DAEMON_BIN': Platform.resolvedExecutable,
            'ZNET_CONFIG': 'unused',
          },
          commandRunner: (cmd, args) async {
            calls.add(cmd);
            if (cmd == '/bin/launchctl') {
              expect(args, ['print', 'system/com.znet.daemon']);
              return ProcessResult(1, job, '', '');
            }
            if (cmd == '/usr/bin/id') return ProcessResult(1, 0, '501', '');
            expect(cmd, '/usr/bin/osascript');
            expect(args.last, contains('--print-service-installer'));
            expect(
              args.last.contains('install repair'),
              job == 0 && before is Exception,
            );
            return ProcessResult(1, 0, '', '');
          },
        );
        final client = _RepairClient(endpoint, before);
        final attempt = app.installMacosHelper(client);
        if (allow) {
          expect(await attempt, isTrue);
          expect(client.path, socket);
          expect(calls.last, '/usr/bin/osascript');
          expect(calls.contains('/bin/launchctl'), before is Exception);
        } else {
          await expectLater(
            attempt,
            throwsA(anyOf(isA<SocketException>(), isA<DaemonException>())),
          );
          expect(calls, isNot(contains('/usr/bin/osascript')));
        }
      }

      await check(old, allow: true);
      await check(refused, allow: true);
      await check(missing, allow: true);
      await check({'launch_mode': 'service'}, allow: true);
      await check(refused, job: 0, allow: true);
      await check(missing, job: 0, allow: true);
      await check(TimeoutException('silent'), job: 0, allow: true);
      await check(const DaemonException('authentication failed'), job: 0);
      await check(refused, job: 5);
      await check(refused, endpoint: '/tmp/other.sock');
      await check(
        const SocketException('denied', osError: OSError('denied', 13)),
      );
      await check(old, custom: true);
      await check(old, endpoint: '/tmp/other.sock');
      await check({...old, 'launch_mode': 'standalone'});
      await check({'version': '0.0.39'});
    },
  );

  test(
    'stopped macOS helper leaves its socket reserved for the next service',
    () async {
      final dir = await Directory.systemTemp.createTemp('znet-stopped-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final client = _ProbeClient()..path = DaemonLauncher.macosHelperSocket;
      final app = DaemonLauncher(
        endpoint: client.path,
        isMacOS: true,
        macosDaemonPlistPath: '${dir.path}/missing.plist',
      );
      expect(await app.waitForServiceReadyIfExpected(client), false);
      expect(client.path, '${Directory.systemTemp.path}/znet-daemon.sock');
      expect(app.endpoint, client.path);
    },
  );

  test(
    'loaded macOS service owns socket through timeout and ensureRunning',
    () async {
      final dir = Directory.systemTemp.createTempSync('znet-wait-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final plist = File('${dir.path}/service.plist')..createSync();
      var loaded = false;
      var queries = 0;
      DaemonLauncher launcher({bool custom = false}) => DaemonLauncher(
        endpoint: 'initial',
        isMacOS: true,
        isCustomEndpoint: custom,
        macosDaemonPlistPath: plist.path,
        commandRunner: (cmd, args) async {
          queries++;
          expect(args, ['print', 'system/com.znet.daemon']);
          return ProcessResult(1, loaded ? 0 : 113, '', '');
        },
      );
      final client = _ProbeClient();
      final app = launcher();
      expect(await app.waitForServiceReadyIfExpected(client), true);
      expect(app.serviceStopped, isTrue);
      loaded = true;
      expect(
        await launcher(custom: true).waitForServiceReadyIfExpected(client),
        false,
      );
      expect(queries, 1);
      expect(client.path, DaemonLauncher.macosHelperSocket);
      expect(
        await app.waitForServiceReadyIfExpected(client, timeout: Duration.zero),
        true,
      );
      expect(client.path, DaemonLauncher.macosHelperSocket);
      expect(app.endpoint, client.path);
      await launcher().ensureRunning(client);
      expect(client.calls, 2);
      expect(queries, 3);
      await app.ensureRunning(client);
      expect(queries, 3);
    },
  );
}

class _ProbeClient extends UdsDaemonClient {
  _ProbeClient() : super('initial');
  int calls = 0;
  @override
  Future<Map<String, dynamic>> status() async {
    if (++calls < 2) throw const DaemonException('starting');
    return {};
  }
}

class _RepairClient extends UdsDaemonClient with _RepairReplies {
  _RepairClient(super.path, this.before);
  @override
  final Object before;
}

class _WindowsRepairClient extends TcpDaemonClient with _RepairReplies {
  _WindowsRepairClient(int port, this.before) : super('127.0.0.1', port);
  @override
  final Object before;
}

mixin _RepairReplies on DaemonCommands {
  Object get before;
  @override
  Future<Map<String, dynamic>> status() async {
    final value = before;
    if (value is Exception) throw value;
    return before as Map<String, dynamic>;
  }

  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    expect(command, 'upgrade-status');
    return {
      'launch_mode': 'service',
      'state': 'paused',
      'version': const String.fromEnvironment(
        'ZNET_VERSION',
      ).replaceFirst(RegExp('^v'), ''),
    };
  }
}
