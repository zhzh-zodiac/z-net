import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  TestWidgetsFlutterBinding.ensureInitialized();
  // Engine asset reads require real time. Warm the bundle before testWidgets
  // runs with a fake clock. Each mock still decodes its own mutable scenes.
  await MockDaemonClient().sceneList();
  await testMain();
}
