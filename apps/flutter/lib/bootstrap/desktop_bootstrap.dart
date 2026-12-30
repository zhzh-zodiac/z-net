import 'dart:io';

import 'package:flutter/material.dart';

import '../app.dart';
import '../auto_start.dart';
import '../daemon_client.dart';
import '../daemon_launcher.dart';
import '../desktop_upgrade.dart';
import '../mock_daemon_client.dart';

Future<void> desktopBootstrap() async {
  WidgetsFlutterBinding.ensureInitialized();
  final String? configured = Platform.environment['ZNET_SOCKET'];
  final String? endpoint;
  final DaemonClient client;
  final isCustomEndpoint = configured != null && configured.trim().isNotEmpty;
  if (isCustomEndpoint) {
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
      : DaemonLauncher(endpoint: endpoint, isCustomEndpoint: isCustomEndpoint);
  Future<void> startDaemon() async {
    try {
      await launcher?.ensureRunning(client);
    } catch (_) {
      // Fallback to offline prompt / retry button inside the app.
    }
  }

  final supportsServices = Platform.isWindows || Platform.isMacOS;
  // Show the window while the service starts. Dashboard joins the same
  // ensureRunning future, and installation still needs a separate receipt.
  final startup = startDaemon();
  if (!supportsServices || isCustomEndpoint) await startup;
  final autoStart = launcher != null && supportsServices
      ? AutoStartManager(launcher: launcher)
      : null;
  runApp(
    ZnetApp(
      client: client,
      demoClient: MockDaemonClient(),
      launcher: launcher,
      onLoadAutoStart: autoStart?.loadStatus,
      onSetAutoStart: autoStart == null
          ? null
          : ({bool? daemon, bool? gui}) =>
                autoStart.setAutoStart(daemon: daemon, gui: gui),
      onOpenAutoStartSettings: autoStart?.openSystemSettings,
      onEnsureDaemon: launcher == null
          ? null
          : () => launcher.ensureRunning(client),
      onInstallService: launcher == null
          ? null
          : Platform.isWindows
          ? () => launcher.installWindowsService(client)
          : Platform.isMacOS
          ? () => launcher.installMacosHelper(client)
          : null,
      onStopService: launcher != null && supportsServices
          ? () => launcher.stopBackgroundService(client)
          : null,
      onUninstallService: launcher != null && supportsServices
          ? () => launcher.uninstallBackgroundService(client)
          : null,
      onEmergencyResetNetwork: launcher == null
          ? null
          : () => launcher.emergencyResetNetworkElevated(),
      // macOS handles quit explicitly. Disposing the engine on session end
      // must not issue a second, persistent set-takeover(false).
      onDisposeDaemon: Platform.isMacOS ? null : launcher?.dispose,
    ),
  );
  if (launcher != null && supportsServices && !isCustomEndpoint) {
    await WidgetsBinding.instance.endOfFrame;
    await DesktopUpgrade.afterFirstFrame(
      client,
      launcher,
      const String.fromEnvironment('ZNET_VERSION'),
      startup: startup,
    );
  }
}
