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
    expect(script, contains("WaitForStatus('Running'"));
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

  test('Windows stop waits for the service and stops stray processes', () {
    final script = DaemonLauncher.windowsServiceStopScript();
    expect(script, contains("Invoke-Sc @('stop', 'ZNetDaemon')"));
    expect(
      script,
      contains("WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))"),
    );
    expect(script, contains(r"$ErrorActionPreference = 'Continue'"));
    expect(script, contains('Get-Process -Name znetd, easytier-core'));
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
    expect(script, contains('Remove-NetFirewallRule'));
    expect(script, contains('z-net daemon (znetd)'));
    expect(script, contains('z-net EasyTier (easytier-core)'));
    expect(script, contains(r'$env:ProgramW6432'));
    expect(script, contains(r"Join-Path $installRoot 'control.token'"));
    expect(script, contains("-Filter 'bin-*'"));
    expect(script, isNot(contains("'config'")));
    expect(script, isNot(contains(r'Remove-Item -LiteralPath $installRoot')));
  });

  test('macOS stop unloads the helper and clears its stale socket', () {
    final script = DaemonLauncher.macosHelperStopScript();
    expect(
      script,
      contains('launchctl bootout system/com.znet.daemon 2>/dev/null || true'),
    );
    expect(script, contains('for name in znetd easytier-core'));
    expect(script, contains('pkill -TERM -x'));
    expect(script, contains('rm -f /var/run/znetd.sock'));
    expect(script, isNot(contains('LaunchDaemons')));
    expect(script, isNot(contains('/usr/local/libexec/znet')));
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
}
