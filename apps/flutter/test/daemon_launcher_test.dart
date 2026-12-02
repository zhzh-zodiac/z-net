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
}
