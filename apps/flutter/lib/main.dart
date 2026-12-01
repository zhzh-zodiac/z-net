import 'dart:io';

import 'package:flutter/material.dart';

import 'app.dart';
import 'daemon_client.dart';
import 'daemon_launcher.dart';
import 'mock_daemon_client.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final String? configured = Platform.environment['ZNET_SOCKET'];
  final String? endpoint;
  final DaemonClient client;
  if (configured != null && configured.trim().isNotEmpty) {
    endpoint = configured.trim();
    client = createDaemonClient(endpoint);
  } else if (Platform.isWindows) {
    endpoint = 'tcp://127.0.0.1:17890';
    client = TcpDaemonClient('127.0.0.1', 17890);
  } else if (Platform.isMacOS || Platform.isLinux) {
    endpoint = '${Directory.systemTemp.path}/znet-daemon.sock';
    client = UdsDaemonClient(endpoint);
  } else {
    endpoint = null;
    client = MockDaemonClient();
  }

  final DaemonLauncher? launcher = endpoint == null
      ? null
      : DaemonLauncher(endpoint: endpoint);
  if (launcher != null) {
    try {
      await launcher.ensureRunning(client);
    } catch (_) {
      // Fallback to offline prompt / retry button inside the app.
    }
  }

  runApp(
    ZnetApp(
      client: client,
      demoClient: MockDaemonClient(),
      launcher: launcher,
      onEnsureDaemon: launcher == null
          ? null
          : () => launcher.ensureRunning(client),
      onDisposeDaemon: launcher?.dispose,
    ),
  );
}
