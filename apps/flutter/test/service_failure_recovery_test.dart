import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/daemon_launcher.dart';
import 'package:znet_flutter/desktop_maintenance.dart';
import 'package:znet_flutter/desktop_upgrade.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

class _Client extends MockDaemonClient implements DaemonCommands {
  String instance = 'original';
  String installed = '0.0.45';
  bool pending = false;
  bool rollback = false;
  bool unavailable = false;
  bool ready = true;
  Completer<void>? statusDelay;
  Completer<void>? subscriptionDelay;
  int subscriptionReads = 0;
  String fingerprint = '100:1';
  Completer<void>? delay;
  String? handoff;
  String? replyInstance;
  int reads = 0;

  @override
  Future<Map<String, dynamic>> status() async {
    if (statusDelay != null) await statusDelay!.future;
    if (unavailable) throw const DaemonException('offline');
    return {
      ...await super.status(),
      'instance_id': instance,
      'version': installed,
      'daemon_fingerprint': fingerprint,
      'launch_mode': 'service',
      'service_rollback_pending': rollback,
      'service_handoff_pending': pending,
      'phase': 'paused',
      'takeover': false,
      'takeover_requested': false,
      'network_verified': false,
    };
  }

  @override
  Future<List<Map<String, dynamic>>> subscriptionList() async {
    subscriptionReads++;
    if (subscriptionDelay != null) await subscriptionDelay!.future;
    return super.subscriptionList();
  }

  @override
  Future<Object?> request(
    String cmd, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    if (cmd != 'upgrade-status') throw const DaemonException('unsupported');
    reads++;
    final reply = {
      'instance_id': replyInstance ?? instance,
      'launch_mode': 'service',
      'version': installed,
      'service_protocol': 2,
      'service_ready': ready,
      'handoff': handoff,
      'state': 'paused',
    };
    await delay?.future;
    return reply;
  }
}

class _Maintenance extends DesktopMaintenance {
  _Maintenance()
    : super('fake', (_, _) => throw StateError('unexpected process'));
  bool registered = true;
  @override
  Future<MaintenanceMap?> request(
    String action, [
    List<String> args = const [],
  ]) async {
    if (action != 'status') throw StateError('unexpected: $action');
    return registered
        ? {
            'version': '0.0.47',
            'running': true,
            'auto_start': true,
            'pending_start': false,
          }
        : null;
  }
}

class _Launcher extends DaemonLauncher {
  _Launcher(_Maintenance service)
    : super(
        endpoint: 'fake',
        maintenance: service,
        commandRunner: (_, _) => throw StateError('unexpected process'),
      );
  @override
  bool isMacosHelperOutdated() => false;
  @override
  String bundledDaemonFingerprint() => '100:2';
  @override
  bool isServiceOutdated(Map<String, dynamic> status) =>
      status['version'] == '0.0.45' || super.isServiceOutdated(status);
}

void main() {
  const current = String.fromEnvironment(
    'ZNET_VERSION',
    defaultValue: '0.0.48',
  );
  final banner = find.byKey(const Key('helper-upgrade-banner'));

  Future<_Client> showOldService(
    WidgetTester tester, {
    _Maintenance? service,
    Future<bool> Function()? install,
  }) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1320, 880);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final client = _Client();
    await tester.pumpWidget(
      ZnetApp(
        client: client,
        launcher: _Launcher(service ?? _Maintenance()),
        onInstallService:
            install ?? () async => throw StateError('unexpected install'),
      ),
    );
    await tester.pumpAndSettle();
    expect(banner, findsOneWidget);
    expect(find.text('更新后台服务'), findsOneWidget);
    return client;
  }

  testWidgets(
    'new daemon status clears the old banner before subscriptions load',
    (tester) async {
      final client = await showOldService(tester);
      final reads = client.subscriptionReads;
      final delay = Completer<void>();
      client
        ..instance = 'replacement'
        ..installed = current
        ..subscriptionDelay = delay;
      await tester.pump(const Duration(seconds: 5));
      await tester.pump();
      expect(client.subscriptionReads, greaterThan(reads));
      expect(banner, findsNothing);
      delay.complete();
      await tester.pumpAndSettle();
      expect(banner, findsNothing);

      // A matching version with a different binary size still needs an update.
      client
        ..instance = 'different-build'
        ..fingerprint = '101:1';
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.textContaining('后台 $current'), findsOneWidget);
      expect(find.text('更新后台服务'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('maintenance waits for fresh status and preserves real updates', (
    tester,
  ) async {
    final client = await showOldService(tester);
    addTearDown(() => DesktopUpgrade.serviceBusy.value = false);
    DesktopUpgrade.serviceBusy.value = true;
    await tester.pump();
    expect(banner, findsNothing);

    final delay = Completer<void>();
    client.statusDelay = delay;
    DesktopUpgrade.serviceBusy.value = false;
    await tester.pump();
    expect(banner, findsNothing);
    // If the old service is still running, the prompt must return.
    delay.complete();
    await tester.pumpAndSettle();
    expect(find.textContaining('后台 0.0.45'), findsOneWidget);
    expect(find.text('更新后台服务'), findsOneWidget);

    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('only a confirmed external replacement clears a failed install', (
    tester,
  ) async {
    final service = _Maintenance();
    int installs = 0;
    final client = await showOldService(
      tester,
      service: service,
      install: () async {
        installs++;
        throw const DaemonException('fixture failure');
      },
    );
    await tester.tap(find.byKey(const Key('upgrade-helper-button')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('已核对，继续授权'));
    await tester.pumpAndSettle();
    final failure = find.textContaining('后台服务维护失败：fixture failure');
    expect(failure, findsOneWidget);
    expect(find.text('重试后台更新'), findsOneWidget);
    Future<void> poll({bool cleared = false}) async {
      await tester.pump(const Duration(seconds: 5));
      await tester.pump();
      await tester.pump();
      expect(banner, cleared ? findsNothing : findsOneWidget);
    }

    await poll();
    expect(failure, findsOneWidget);
    // Matching version alone does not prove replacement of the failed instance.
    client.installed = '0.0.47';
    await poll();
    expect(failure, findsOneWidget);
    client.instance = 'new';
    client.pending = true;
    await poll();
    expect(failure, findsOneWidget);
    client.pending = false;
    client.rollback = true;
    await poll();
    client.rollback = false;
    service.registered = false;
    await poll();
    expect(client.reads, 0);
    service.registered = true;
    client.ready = false;
    await poll();
    client.ready = true;
    // A new handoff can start between status and upgrade-status.
    client.handoff = 'op-pending';
    await poll();
    expect(failure, findsOneWidget);
    client.handoff = null;
    client.replyInstance = 'other';
    await poll();
    client.replyInstance = null;
    // The previous reply must not clear an error after a newer poll failed.
    final delayed = Completer<void>();
    client.delay = delayed;
    await poll();
    expect(client.reads, 4);
    client.unavailable = true;
    await poll();
    delayed.complete();
    await tester.pump();
    await tester.pump();
    expect(find.textContaining('fixture failure'), findsOneWidget);
    client.unavailable = false;
    await poll(cleared: true);
    expect(client.reads, 5);
    await poll(cleared: true);
    expect(client.reads, 5);
    expect(failure, findsNothing);
    expect(find.text('重试后台更新'), findsNothing);
    expect(installs, 1);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
