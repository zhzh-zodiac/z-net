import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_launcher.dart';
import 'package:znet_flutter/daemon_client.dart';

void main() {
  test('Windows service script installs the bundled daemon as SYSTEM', () {
    final script = DaemonLauncher.windowsServiceInstallScript(
      r"C:\Portable App\znetd.exe",
      r"C:\Users\O'Brien\AppData\Roaming\z-net\znet.toml",
    );
    expect(script, contains(r'New-Service -Name ZNetDaemon -BinaryPathName $binPath'));
    expect(script, contains('--service'));
    expect(script, contains(r'C:\ProgramData\z-net\znet.toml'));
    expect(script, contains('LastWriteTimeUtc'));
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
    expect(script, contains("'easytier-core.exe', 'easytier-cli.exe', 'Packet.dll'"));
    expect(script, contains("'wintun.dll'"));
    expect(script, contains('control.token'));
    expect(script, contains('RandomNumberGenerator'));
    expect(script, contains('ProgramW6432'));
    expect(script, contains('New-NetFirewallRule'));
    expect(script, contains(r'[IO.File]::Move($tokenStage, $tokenPath)'));
    expect(script, isNot(contains('File]::Replace')));
    expect(script, contains(r'Set-Acl -LiteralPath $path -AclObject $security'));
    expect(script, contains('ErrorLogPath'));
    expect(script, contains('Get-Process -Name znetd'));
    expect(script, isNot(contains('Stop-Process')));
    expect(script, contains(r'$oldProcess.WaitForExit(30000)'));
    expect(script.indexOf('WaitForExit('), lessThan(script.indexOf("Invoke-Sc @('delete'")));
    expect(script, contains(r'$_.Path.StartsWith'));
    expect(script, contains("WaitForStatus('Running'"));
    expect(script, contains(r'$listener.OwningProcess -ne $servicePid'));
    expect(script, contains('--socket tcp://127.0.0.1:17777 status'));
    expect(script, isNot(contains(r'"C:\Portable App\znetd.exe" --service')));
  });

  test('macOS helper script installs the bundled daemon via launchd', () {
    final script = DaemonLauncher.macosHelperInstallScript(
      "/Applications/z-net.app/Contents/MacOS/znetd",
      "/Users/O'Brien/Library/Application Support/z-net/znet.toml",
      controlUid: 501,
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
    expect(script, contains('<key>ZNET_CONTROL_UID</key><string>501</string>'));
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

      Future<void> migrate({bool owned = false}) async {
        final script = DaemonLauncher.macosHelperInstallScript(
          'bin',
          source.path,
          migrateNewerConfig: owned,
        );
        final copy = script.substring(
          script.indexOf(r'if [[ ! -f "$target_cfg"'),
          script.indexOf(r'cat > "$plist"'),
        );
        final result = await Process.run('/bin/bash', [
          '-c',
          'set -eu\nsource_cfg="\$1"\ntarget_cfg="\$2"\nsource_dir="\$3"\n$copy',
          'migrate',
          source.path,
          target.path,
          temp.path,
        ]);
        expect(result.exitCode, 0, reason: result.stderr.toString());
      }

      await migrate();
      expect(await target.readAsString(), 'auto_takeover = true');
      await migrate(owned: true);
      expect(await target.readAsString(), 'auto_takeover = false');
      await target.delete();
      await migrate();
      expect(await target.readAsString(), 'auto_takeover = false');
    },
  );

  test(
    'Windows service upgrade only migrates newer config from an owned daemon',
    () {
      for (final owned in [true, false]) {
        final script = DaemonLauncher.windowsServiceInstallScript(
          'bin',
          'cfg',
          migrateNewerConfig: owned,
        );
        expect(
          script,
          contains(
            r'if (-not (Test-Path -LiteralPath $target) -or ('
            '\$$owned -and ',
          ),
        );
      }
    },
  );

  test('Windows stop waits for the service and rejects residual processes', () {
    final script = DaemonLauncher.windowsServiceStopScript();
    expect(script, contains("Invoke-Sc @('stop', 'ZNetDaemon')"));
    expect(
      script,
      contains("WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))"),
    );
    expect(script, contains(r"$ErrorActionPreference = 'Continue'"));
    expect(script, contains('Get-Process -Name znetd, easytier-core'));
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
    expect(script, contains('Get-Process -Name znetd, easytier-core'));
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

  test('standalone installers keep the same shutdown checks as the app', () {
    String read(String name) => File('../../scripts/$name')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    final mac = DaemonLauncher.macosHelperStopScript();
    final macStop = mac.substring(mac.indexOf('# Only the root')).trim();
    final win = DaemonLauncher.windowsServiceStopScript();
    final winStop = win.substring(
      win.indexOf(r'$registered ='),
      win.indexOf('} catch {', win.indexOf(r'$remaining =')),
    ).trim();
    for (final action in ['install', 'uninstall']) {
      expect(read('$action-macos-helper.sh'), contains(macStop));
      final standalone = read('$action-windows-service.ps1');
      expect(standalone, contains(winStop.split('Invoke-Sc').first.trim()));
      expect(standalone, contains(winStop.substring(winStop.indexOf(r'$service.WaitForStatus'))));
    }
  });

  test('macOS waits for the previous helper without unlinking IPC', () async {
    final stop = DaemonLauncher.macosHelperStopScript();
    final install = DaemonLauncher.macosHelperInstallScript(
      '/tmp/znetd', '/tmp/test.toml', controlUid: 501,
    );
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
    expect(install.indexOf('shutdown incomplete'), lessThan(install.indexOf(r'rm -f "$helper"')));
    expect(install, contains('--socket /var/run/znetd.sock status'));
    expect(stop, isNot(contains('LaunchDaemons')));
  });

  test('macOS bootout failure and orphan timeout prevent replacement', () async {
    if (Platform.isWindows) return;
    final stop = DaemonLauncher.macosHelperStopScript();
    for (final mode in ['query-failure', 'bootout-failure', 'orphan', 'clean']) {
      final mock = stop.replaceAll('/bin/ps ', 'test_ps ').replaceAll('/usr/bin/awk ', 'awk ');
      final result = await Process.run('/bin/bash', [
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
''' + mock,
      ], environment: {'mode': mode});
      expect(result.exitCode == 0, mode == 'clean', reason: mode);
      expect(result.exitCode, isNot(99));
      if (mode == 'orphan') expect(result.stderr, contains('shutdown incomplete'));
    }
  });

  test('macOS uninstall also removes the plist and helper binaries', () {
    final script = DaemonLauncher.macosHelperUninstallScript();
    expect(script, startsWith(DaemonLauncher.macosHelperStopScript()));
    expect(
      script,
      contains('rm -f /Library/LaunchDaemons/com.znet.daemon.plist'),
    );
    expect(script, contains('rm -rf /usr/local/libexec/znet'));
    expect(script, isNot(contains('Application Support')));
  });

  test('isMacosHelperOutdatedAt detects missing or stale EasyTier companions', () async {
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
  });

  for (final signResponse in [true, false]) {
    test('TCP daemon checks the response proof (signed: $signResponse)', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final token = 'ab' * 32;
      final challenge = 'cd' * 32;
      final mac = Hmac(sha256, utf8.encode(token));
      final serving = server.first.then((socket) async {
        try {
          final greeting = mac.convert(utf8.encode('challenge:$challenge\n$challenge'));
          socket.writeln('$greeting $challenge');
          await socket.flush();
          final request = await socket
              .cast<List<int>>()
              .transform(utf8.decoder)
              .transform(const LineSplitter())
              .first;
          const status = '{"cmd":"status"}';
          final requestProof = mac.convert(utf8.encode('request:$challenge\n$status'));
          expect(request, '$requestProof $status');
          const response = '{"ok":true,"data":{"phase":"ready"}}';
          final proof = mac.convert(utf8.encode('response:$challenge\n$response'));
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
    });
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
            'data': {
              'phase': current,
              'takeover': current == 'running',
            },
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
    final serving = server.first.then((socket) async {
      received.add(
        await socket
            .cast<List<int>>()
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first,
      );
      socket.write('{"ok":true,"data":{}}\n');
      await socket.flush();
      await socket.close();
    });
    final launcher = DaemonLauncher(endpoint: 'tcp://127.0.0.1:${server.port}');
    await launcher.shutdownGracefully();
    await serving;
    await server.close();
    expect(received.single, '{"cmd":"set-takeover","enabled":false}');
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
  });

  test('emergency network reset scripts clean NRPT/DNS, routes, and processes', () {
    final win = DaemonLauncher.windowsNetworkResetScript();
    expect(win, contains('Stop-Service -Name ZNetDaemon'));
    expect(win, contains('easytier-core'));
    expect(win, contains('z-net-managed'));
    expect(win, contains('Remove-DnsClientNrptRule'));
    expect(win, contains('route delete 0.0.0.0 mask 128.0.0.0'));
    expect(win, contains('route delete 128.0.0.0 mask 128.0.0.0'));
    expect(win, contains('route delete 198.18.0.0 mask 255.254.0.0'));
    expect(win, contains('ipconfig /flushdns'));

    final mac = DaemonLauncher.macosNetworkResetScript();
    expect(mac, contains('com.znet.daemon'));
    expect(mac, contains('easytier-core'));
    expect(mac, contains('--restore-macos-dns || exit 1'));
    expect(mac, isNot(contains('networksetup -setdnsservers')));
    expect(mac, contains('route -n delete -net 0.0.0.0/1'));
    expect(mac, contains('dscacheutil -flushcache'));
  });

  test('manual installs restore disabled even on failing exits', () async {
    final script = DaemonLauncher.macosHelperInstallScript(
      'bin',
      'cfg',
      autoStart: false,
    );
    final start = script.indexOf('restore_disabled=0');
    final enable = script.indexOf(
      '/bin/launchctl enable system/com.znet.daemon\n',
    );
    expect(start, greaterThan(0));
    expect(
      script.indexOf('trap cleanup_autostart EXIT'),
      inInclusiveRange(start, enable - 1),
    );
    expect(enable, lessThan(script.indexOf('launchctl bootstrap')));
    expect(
      script,
      contains('if ! /bin/launchctl disable system/com.znet.daemon; then'),
    );
    expect(
      DaemonLauncher.macosHelperInstallScript('bin', 'cfg'),
      isNot(contains('cleanup_autostart')),
    );
    expect(
      DaemonLauncher.windowsServiceInstallScript(
        'bin',
        'cfg',
        autoStart: false,
      ),
      contains('-StartupType Manual'),
    );
    expect(
      DaemonLauncher.windowsServiceInstallScript('bin', 'cfg'),
      contains('-StartupType Automatic'),
    );
    if (Platform.isWindows) return;
    final trap = script
        .substring(start, enable)
        .replaceAll('/bin/launchctl disable system/com.znet.daemon', 'restore');
    for (final end in ['exit 0', 'false', 'exit 9']) {
      final result = await Process.run('/bin/bash', [
        '-c',
        'set -eu\nrestore() { echo restored; }\n$trap\n$end',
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
      'restore() { return 1; }\n$trap\nexit 0',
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
      for (final state in [1, 2, 4, 1060]) {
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
          [2, 4].contains(state),
        );
        expect(client.calls, 0);
      }
    },
  );

  test('stopped macOS helper leaves its socket reserved for the next service', () async {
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
  });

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
          return ProcessResult(1, loaded ? 0 : 1, '', '');
        },
      );
      final client = _ProbeClient();
      final app = launcher();
      expect(await app.waitForServiceReadyIfExpected(client), false);
      loaded = true;
      expect(
        await launcher(custom: true).waitForServiceReadyIfExpected(client),
        false,
      );
      expect(queries, 1);
      expect(client.path, 'initial');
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
