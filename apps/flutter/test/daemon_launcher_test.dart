import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_launcher.dart';

void main() {
  test('Windows service script installs the bundled daemon as SYSTEM', () {
    final script = DaemonLauncher.windowsServiceInstallScript(
      r"C:\Portable App\znetd.exe",
      r"C:\Users\O'Brien\AppData\Roaming\z-net\znet.toml",
    );
    expect(script, contains('sc.exe create ZNetDaemon'));
    expect(script, contains('--service'));
    expect(script, contains(r'C:\ProgramData\z-net\znet.toml'));
    expect(script, contains('LastWriteTimeUtc'));
    expect(script, contains('subscriptions'));
    expect(script, contains('127.0.0.1:17777'));
    expect(script, contains("O''Brien"));
    expect(script, contains('obj= LocalSystem'));
  });

  test('macOS helper script installs the bundled daemon via launchd', () {
    final script = DaemonLauncher.macosHelperInstallScript(
      "/Applications/z-net.app/Contents/MacOS/znetd",
      "/Users/O'Brien/Library/Application Support/z-net/znet.toml",
    );
    expect(script, contains('com.znet.daemon'));
    expect(script, contains('/usr/local/libexec/znet/znetd'));
    expect(script, contains('/var/run/znetd.sock'));
    expect(script, contains('--service'));
    expect(script, contains('subscriptions'));
    expect(script, contains("O'\\''Brien"));
    expect(script, contains('launchctl bootstrap system'));
  });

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
    expect(mac, contains('198.18.0.1'));
    expect(mac, contains('route -n delete -net 0.0.0.0/1'));
    expect(mac, contains('dscacheutil -flushcache'));
  });
}
