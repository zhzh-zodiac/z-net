import 'package:flutter/material.dart';

import '../app.dart';
import '../application/mobile_daemon_adapter.dart';
import '../mock_daemon_client.dart';
import '../services/credential_store.dart';
import '../services/tunnel_service.dart';

Future<void> mobileBootstrap() async {
  WidgetsFlutterBinding.ensureInitialized();
  final store = MobileCredentialStore();
  runApp(
    ZnetApp(
      client: MobileDaemonAdapter(const ChannelTunnelService(), store),
      capabilities: PlatformCapabilities.mobile,
      demoClient: MockDaemonClient(),
      onDisposeDaemon: store.close,
    ),
  );
}
