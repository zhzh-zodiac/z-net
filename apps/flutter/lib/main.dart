import 'dart:io';

import 'package:flutter/material.dart';

import 'app.dart';
import 'daemon_client.dart';
import 'mock_daemon_client.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final DaemonClient client = Platform.isMacOS
      ? UdsDaemonClient(
          Platform.environment['ZNET_SOCKET'] ??
              '${Directory.systemTemp.path}/znet-daemon.sock',
        )
      : MockDaemonClient();
  runApp(ZnetApp(client: client, demoClient: MockDaemonClient()));
}
