import 'dart:io';

import 'package:flutter/material.dart';

import 'app.dart';
import 'daemon_client.dart';
import 'mock_daemon_client.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final String? configured = Platform.environment['ZNET_SOCKET'];
  final DaemonClient client;
  if (configured != null && configured.trim().isNotEmpty) {
    client = createDaemonClient(configured.trim());
  } else if (Platform.isWindows) {
    client = TcpDaemonClient('127.0.0.1', 17890);
  } else if (Platform.isMacOS || Platform.isLinux) {
    client = UdsDaemonClient('${Directory.systemTemp.path}/znet-daemon.sock');
  } else {
    client = MockDaemonClient();
  }
  runApp(ZnetApp(client: client, demoClient: MockDaemonClient()));
}
