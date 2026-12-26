import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/application/mobile_daemon_adapter.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/services/credential_store.dart';
import 'package:znet_flutter/services/remote_control_transport.dart';
import 'package:znet_flutter/services/tunnel_service.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const tunnel = ChannelTunnelService();
  final calls = <MethodCall>[];
  var generation = 1;
  setUp(() {
    calls.clear();
    messenger.setMockMethodCallHandler(
      const MethodChannel('com.znet/tunnel_events'),
      (call) async => null,
    );
    messenger.setMockMethodCallHandler(ChannelTunnelService.channel, (
      call,
    ) async {
      calls.add(call);
      return switch (call.method) {
        'getStatus' => {
          'phase': 'running',
          'mode': 'hybrid',
          'generation': generation,
          'gateway_vip': '10.1.0.1',
          'control_port': 10797,
          'scenes': [],
          'scene_groups': [
            {
              'id': 'group',
              'name': '示例',
              'rules': ['PROCESS-PATH-REGEX,abc,DIRECT'],
            },
          ],
        },
        'getTraffic' => <String, dynamic>{},
        'getConnections' => [],
        _ => null,
      };
    });
  });
  tearDown(() {
    for (final channel in [
      const MethodChannel('com.znet/tunnel_events'),
      ChannelTunnelService.channel,
      MobileCredentialStore.channel,
    ]) {
      messenger.setMockMethodCallHandler(channel, null);
    }
  });
  Future<void> mount(WidgetTester t, double width) async {
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = Size(width, 900);
    addTearDown(t.view.reset);
    await t.pumpWidget(
      ZnetApp(
        capabilities: PlatformCapabilities.mobile,
        client: MobileDaemonAdapter(tunnel, MobileCredentialStore()),
        demoClient: MockDaemonClient(),
      ),
    );
    await t.pumpAndSettle();
  }

  testWidgets('four widths retain selected page, hide desktop controls', (
    t,
  ) async {
    await mount(t, 390);
    expect(find.byType(NavigationBar), findsOneWidget);
    expect(find.byKey(const Key('tunnel-mode')), findsOneWidget);
    expect(find.text('移动端不兼容进程规则'), findsOneWidget);
    await t.tap(find.text('设置'));
    await t.pumpAndSettle();
    for (final label in ['开机启动', '系统服务', '软件更新', '紧急网络复位']) {
      expect(find.textContaining(label), findsNothing);
    }
    await t.tap(find.text('组网'));
    await t.pumpAndSettle();
    expect(find.textContaining('本机共享出口'), findsNothing);
    expect(find.text('10.1.0.1'), findsWidgets);
    for (final width in [768, 1024, 1366]) {
      t.view.physicalSize = Size(width.toDouble(), 900);
      await t.pumpAndSettle();
      expect(
        t
            .getSize(
              width == 768
                  ? find.byType(NavigationRail)
                  : find.byKey(const Key('sidebar')),
            )
            .width,
        width == 768 ? 72 : 212,
      );
      expect(
        find.byKey(const Key('inspector')),
        width == 1366 ? findsOneWidget : findsNothing,
      );
    }
    await t.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await t.sendKeyEvent(LogicalKeyboardKey.digit3);
    await t.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await t.pumpAndSettle();
    expect(calls.last.method, 'getConnections');
  });
  testWidgets('stream invalidates status and import flags process rules', (
    t,
  ) async {
    await mount(t, 390);
    final count = calls.length;
    await messenger.handlePlatformMessage(
      'com.znet/tunnel_events',
      const StandardMethodCodec().encodeSuccessEnvelope({'generation': 99}),
      null,
    );
    await t.pumpAndSettle();
    expect(calls.length, greaterThan(count));
    await t.tap(find.text('示例'));
    await t.pumpAndSettle();
    expect(find.text('移动端不兼容'), findsOneWidget);
    final button = find.byKey(const Key('mobile-import'));
    await t.ensureVisible(button);
    await t.tap(button);
    await t.pumpAndSettle();
    await t.tap(find.text('离线文本 / 单节点'));
    await t.pumpAndSettle();
    await t.enterText(
      find.byKey(const ValueKey('subscription-content-true')),
      'PROCESS-NAME,demo,DIRECT',
    );
    await t.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byType(Dialog),
        matching: find.text('移动端不兼容进程规则'),
      ),
      findsOneWidget,
    );
  });
  testWidgets('offline bridge can enter demo', (t) async {
    messenger.setMockMethodCallHandler(
      const MethodChannel('com.znet/tunnel_events'),
      null,
    );
    messenger.setMockMethodCallHandler(ChannelTunnelService.channel, null);
    await mount(t, 390);
    await t.tap(find.text('体验演示'));
    await t.pumpAndSettle();
    expect(find.text('演示模式'), findsWidgets);
  });
  testWidgets('foreground reconciles generation and paused polling stops', (
    t,
  ) async {
    await mount(t, 390);
    await t.pump(const Duration(seconds: 6));
    final n = calls.length;
    expect(n, greaterThan(2));
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await t.pump(const Duration(seconds: 15));
    expect(calls.length, n);
    generation = 42;
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await t.pumpAndSettle();
    expect(calls.length, greaterThan(n));
    await t.tap(find.text('设置'));
    await t.pumpAndSettle();
    expect(find.text('应用配置 · 42'), findsOneWidget);
  });
  test('tunnel commands', () async {
    await tunnel.startTunnel();
    await tunnel.setMode('proxy-only');
    await tunnel.applyConfig(3);
    await tunnel.selectOutbound('direct');
    await tunnel.flushDns();
    await tunnel.stopTunnel();
    expect(calls.map((c) => c.method), [
      'startTunnel',
      'setMode',
      'applyConfig',
      'selectOutbound',
      'flushDns',
      'stopTunnel',
    ]);
    expect(calls[1].arguments, {'mode': 'proxy-only'});
  });
  test('credential persistence uses only host channel', () async {
    final store = MobileCredentialStore();
    final token = 'a' * 64;
    messenger.setMockMethodCallHandler(MobileCredentialStore.channel, (
      c,
    ) async {
      calls.add(c);
      return c.method == 'read' ? token : null;
    });
    await store.save('id', token);
    expect(calls, isEmpty);
    await store.save('id', token, remember: true);
    store.close();
    expect(await store.read('id'), token);
    await store.clear('id');
    expect(calls.map((c) => c.method), ['save', 'read', 'clear']);
  });
  for (final forward in [false, true]) {
    for (final corrupt in [false, true]) {
      test('gateway forward=$forward corrupt response=$corrupt', () async {
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        final gateway = 'a' * 64, peer = 'b' * 64;
        final remote = server.first.then((socket) async {
          final lines = StreamIterator(
            socket
                .cast<List<int>>()
                .transform(utf8.decoder)
                .transform(const LineSplitter()),
          );
          try {
            for (final key in [gateway, if (forward) peer]) {
              final nonce = (key == gateway ? 'c' : 'd') * 64;
              String sign(String scope, String body) => Hmac(
                sha256,
                utf8.encode(key),
              ).convert(utf8.encode('$scope:$nonce\n$body')).toString();
              socket.writeln('${sign("challenge", nonce)} $nonce');
              expect(await lines.moveNext(), true);
              final relay = forward && key == gateway;
              final body = relay
                  ? '{"mobile_forward":"10.1.0.2:10798"}'
                  : '{"cmd":"status"}';
              expect(lines.current, '${sign("request", body)} $body');
              if (!relay) {
                const result = '{"ok":true,"data":42}';
                socket.writeln(
                  '${sign("response", corrupt ? "wrong" : result)} $result',
                );
                await socket.flush();
              }
            }
          } finally {
            socket.destroy();
            await lines.cancel();
          }
        });
        final result =
            MobileGatewayTransport(
              '127.0.0.1',
              server.port,
              () async => gateway,
            ).exchange(
              peer: forward ? '10.1.0.2' : '127.0.0.1',
              port: forward ? 10798 : server.port,
              token: forward ? peer : gateway,
              request: {'cmd': 'status'},
              connectTimeout: const Duration(seconds: 2),
              requestTimeout: const Duration(seconds: 2),
            );
        await expectLater(
          result,
          corrupt ? throwsA(isA<RemoteAuthException>()) : completion(42),
        );
        await remote;
      });
    }
  }
}
