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
  } else {
    endpoint = defaultDaemonEndpoint();
    client = endpoint == null
        ? MockDaemonClient()
        : createDaemonClient(endpoint);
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
      onInstallService: Platform.isWindows && launcher != null
          ? () => launcher.installWindowsService(client)
          : null,
      onDisposeDaemon: launcher?.dispose,
    ),
  );
}
