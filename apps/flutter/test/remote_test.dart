import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/remote_credentials.dart';

final token = 'a' * 64;
const vip = '10.144.0.2';

class RecordingClient extends MockDaemonClient {
  RecordingClient(MockDaemonClient superTarget) : super(remote: superTarget);
  final calls = <(String, int)>[];
  Completer<void>? pending;
  bool interrupted = false;
  bool legacyUpdater = false;
  @override
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  }) async {
    expect(connectTimeout.inSeconds, 8);
    calls.add((request['cmd'] as String, requestTimeout.inSeconds));
    if (request['cmd'] == 'metrics-overview') await pending?.future;
    if (interrupted && request['cmd'] == 'status') {
      interrupted = false;
      throw const DaemonException('peer_offline');
    }
    if (request['cmd'] == 'update-apply') interrupted = true;
    final result = await super.remoteControlExchange(
      peer: peer,
      port: port,
      token: token,
      request: request,
    );
    if (legacyUpdater && request['cmd'] == 'update-status') {
      (result as Map).remove('channel');
    }
    return result;
  }
}

Future<void> tap(WidgetTester t, Finder f) async {
  await t.ensureVisible(f);
  await t.tap(f);
  await t.pumpAndSettle();
}

Future<void> open(WidgetTester t, MockDaemonClient local, {String? key}) async {
  t.view.physicalSize = const Size(1150, 900);
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.resetPhysicalSize);
  addTearDown(t.view.resetDevicePixelRatio);
  await t.pumpWidget(ZnetApp(client: local));
  await t.pumpAndSettle();
  await tap(t, find.byKey(const Key('nav-mesh')));
  await tap(t, find.byKey(const Key('mesh-devices')));
  expect(find.text('管理'), findsOneWidget);
  await tap(t, find.byKey(const Key('peer-manage-$vip')));
  await t.enterText(find.byKey(const ValueKey('remote-token-0')), key ?? token);
  await tap(t, find.widgetWithText(FilledButton, '连接'));
}

void main() {
  test(
    'real loopback exchange bounds unterminated bytes before decoding',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final local = TcpDaemonClient('127.0.0.1', server.port);
      final c = RemoteDaemonClient(
        local: local,
        peer: vip,
        port: 10798,
        token: token,
      );
      final reply = server.first.then((socket) async {
        try {
          final line = await socket
              .cast<List<int>>()
              .transform(utf8.decoder)
              .transform(const LineSplitter())
              .first;
          expect(jsonDecode(line), {
            'cmd': 'remote-control-exchange',
            'peer': vip,
            'port': 10798,
            'token': token,
            'request': {'cmd': 'status'},
            'connect_timeout_ms': 8000,
            'request_timeout_ms': 15000,
          });
          socket.write('中' * (3 * 1024 * 1024));
          await socket.flush();
        } on SocketException {
          /* Reader closed at its byte cap. */
        } finally {
          socket.destroy();
        }
      });
      await expectLater(c.status(), throwsA(isA<RemoteDeniedException>()));
      await reply;
    },
  );
  testWidgets('slow active poll cannot overlap or refresh a hidden tab', (
    t,
  ) async {
    final local = RecordingClient(MockDaemonClient(remoteToken: token));
    await open(t, local);
    local.calls.clear();
    local.pending = Completer<void>();
    await t.tap(find.text('流量与连接'));
    await t.pump();
    await t.pump(const Duration(seconds: 20));
    expect(local.calls, [('metrics-overview', 15)]);
    await t.tap(find.text('诊断与更新'));
    await t.pump();
    local.pending!.complete();
    await t.pumpAndSettle();
    expect(local.calls.map((e) => e.$1), [
      'metrics-overview',
      'update-status',
      'diagnostics',
      'logs',
    ]);
    local.calls.clear();
    await t.pump(const Duration(seconds: 6));
    expect(local.calls, isEmpty);
    await t.pump(const Duration(seconds: 2));
    expect(local.calls.map((e) => e.$1), [
      'update-status',
      'diagnostics',
      'logs',
    ]);
  });

  test(
    'credentials are scoped to session unless explicitly persisted',
    () async {
      final dir = await Directory.systemTemp.createTemp();
      addTearDown(() => dir.delete(recursive: true));
      final store = RemoteCredentials(directory: dir);
      await store.save('A', token);
      expect(await store.read('A'), token);
      expect(dir.listSync(), isEmpty);
      store.close();
      expect(await store.read('A'), isNull);
      await store.save('A', token, remember: true);
      store.close();
      expect(await store.read('A'), token);
      if (!Platform.isWindows) {
        expect(dir.listSync().single.statSync().mode & 511, 384);
      }
      await store.clear('A');
      expect(await store.read('A'), isNull);
    },
  );
  test(
    'probe drops conflicts, stale replies and changed network generation',
    () {
      final cache = RemoteProbeCache();
      const k = ('net', '1', vip, 1);
      cache.reconcile([k]);
      final session = cache.session(k)!;
      expect(cache.put(k, session, {'peer': vip}), isTrue);
      cache.reconcile([k, ('net', '2', vip, 1)]);
      expect(cache[k], isNull);
      expect(cache.session(k), isNull);
      cache.reconcile([k]);
      expect(cache.put(k, session, {'peer': vip}), isFalse);
      cache.reconcile([('net', '1', vip, 2)]);
      expect(cache.session(k), isNull);
      cache.reconcile([]);
      expect(cache.session(('net', '1', vip, 2)), isNull);
    },
  );
  test(
    'remote transport budgets, explicit credentials and target isolation',
    () async {
      final target = MockDaemonClient(remoteToken: token);
      final local = RecordingClient(target);
      RemoteDaemonClient connect(String secret) => RemoteDaemonClient(
        local: local,
        peer: vip,
        port: 10798,
        token: secret,
      );
      for (final bad in ['', 'a' * 63, 'z' * 64]) {
        expect(() => connect(bad), throwsA(isA<RemoteAuthException>()));
      }
      expect(local.calls, isEmpty);
      final c = connect(token);
      await c.status();
      await c.subscriptionRefresh();
      await c.urltest();
      await c.subscriptionUpsert({
        'id': 'remote',
        'url': 'https://example.org/sub',
        'import_rules': false,
      });
      await c.subscriptionRefresh(id: 'remote');
      expect(local.calls, [
        ('status', 15),
        ('subscription-refresh', 150),
        ('url-test', 90),
        ('subscription-upsert', 45),
        ('subscription-refresh', 45),
      ]);
      expect(
        (await local.subscriptionList()).any((s) => s['id'] == 'remote'),
        isFalse,
      );
      expect(
        (await target.subscriptionList()).any((s) => s['id'] == 'remote'),
        isTrue,
      );
      await c.updateDownload(platform: 'macos');
      expect(target.downloadedPlatform, isNull);
      expect((await local.updateStatus())['state'], 'idle');
      await expectLater(
        c.logs(clear: true),
        throwsA(isA<RemoteDeniedException>()),
      );
      final before = local.calls.length;
      await expectLater(
        c.subscriptionImportText(id: 'a', content: '中' * (2 * 1024 * 1024)),
        throwsA(isA<RemoteDeniedException>()),
      );
      expect(local.calls.length, before);
    },
  );
  testWidgets('auth failure stops polling', (t) async {
    final local = RecordingClient(MockDaemonClient(remoteToken: token));
    await open(t, local, key: 'b' * 64);
    expect(find.text('重新输入密钥'), findsOneWidget);
    await t.pump(const Duration(seconds: 20));
    expect(local.calls.length, 1);
  });
  testWidgets('remote checks wait for a service that confirms stable updates', (
    t,
  ) async {
    final local = RecordingClient(MockDaemonClient(remoteToken: token))
      ..legacyUpdater = true;
    await open(t, local);
    await tap(t, find.text('诊断与更新'));
    expect(find.textContaining('请先在远端升级后台服务'), findsOneWidget);
    expect(find.text('检查更新'), findsNothing);
    expect(local.calls.any((c) => c.$1 == 'update-check'), isFalse);
  });

  testWidgets('headless upgrade reconnects after temporary outage', (t) async {
    final target = MockDaemonClient(remoteToken: token);
    final local = RecordingClient(target);
    await open(t, local);
    expect(find.textContaining('Headless'), findsOneWidget);
    await tap(t, find.text('诊断与更新'));
    await tap(t, find.text('检查更新'));
    await tap(t, find.text('下载更新'));
    await tap(t, find.text('安装并重启节点'));
    expect(target.version, '0.1.0');
    await tap(t, find.text('确认重启'));
    expect(find.textContaining('升级成功'), findsOneWidget);
    expect(local.version, '0.1.0');
    expect(target.version, '0.2.0');
  });
  testWidgets('remote node probes share the remote session only', (t) async {
    final target = MockDaemonClient(remoteToken: token);
    final local = RecordingClient(target);
    await open(t, local);
    await tap(t, find.text('订阅与线路'));
    await tap(t, find.text('AnyTLS 订阅'));
    final probe = find.byKey(const Key('probe-node-sub:demo/hk-01'));
    await tap(t, probe);
    expect(local.calls, contains(('url-test', 90)));
    expect(local.testRuns, 0);
    expect(target.testRuns, 1);
    await tap(t, find.byTooltip('关闭详情'));
    await tap(t, find.text('AnyTLS 订阅'));
    expect(
      find.descendant(of: probe, matching: find.text('24 ms')),
      findsOneWidget,
    );
    await tap(t, find.byTooltip('关闭详情'));
    await tap(t, find.text('断开并返回本机'));
    await tap(t, find.byKey(const Key('nav-outbounds')));
    await tap(t, find.byKey(const Key('pick-subscription-demo')));
    expect(
      find.descendant(of: probe, matching: find.text('32 ms')),
      findsOneWidget,
    );
  });

  testWidgets('remote controls are scoped and desktop cannot install', (
    t,
  ) async {
    final target = MockDaemonClient(remoteToken: token, headless: false);
    await target.updateDownload();
    await open(t, MockDaemonClient(remote: target));
    await tap(t, find.byKey(const Key('edit-sharing-acl')));
    expect(find.byKey(const Key('sharing-acl-allow-any')), findsNothing);
    await tap(t, find.text('取消'));
    await tap(t, find.text('订阅与线路'));
    expect(find.byTooltip('删除线路'), findsNothing);
    await tap(t, find.text('导入订阅'));
    expect(find.byKey(const Key('subscription-import-rules')), findsNothing);
    await tap(t, find.text('取消'));
    await tap(t, find.text('流量与连接'));
    expect(find.text('重置统计'), findsNothing);
    await tap(t, find.text('诊断与更新'));
    expect(find.text('安装并重启节点'), findsNothing);
  });
  testWidgets('new exit needs explicit local confirmation', (t) async {
    final target = MockDaemonClient(remoteToken: token, remotePort: 10802);
    final local = MockDaemonClient(remote: target);
    await open(t, local);
    await tap(t, find.byKey(const Key('add-shared-exit')));
    expect(
      t
          .widget<TextFormField>(find.byKey(const Key('shared-exit-port')))
          .initialValue,
      '10803',
    );
    await tap(t, find.text('保存并热生效'));
    await tap(t, find.text('断开并返回本机'));
    expect((await local.status())['shared_exits'], isEmpty);
    expect((await target.status())['shared_exits'], hasLength(1));
    expect(
      (await local.outboundList()).where((e) => e['peer'] == vip),
      isEmpty,
    );
    await tap(t, find.text('一键添加为本机线路'));
    expect(
      (await local.outboundList()).where((e) => e['peer'] == vip),
      hasLength(1),
    );
  });
}
