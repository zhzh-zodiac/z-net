import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

const _initialTime = 1760000000000;
const _pattern = 'stun.example.com';

Map<String, dynamic> _alert({
  String id = 'stun_path_split:process:Example',
  String severity = 'warn',
  int? notification = _initialTime,
}) => {
  'id': id,
  'code': 'stun_path_split',
  'severity': severity,
  'confidence': 'confirmed',
  'state': 'active',
  'scope': 'process:Example',
  'occurrences': 3,
  'first_seen_millis': _initialTime - 5000,
  'last_seen_millis': _initialTime,
  'summary': 'STUN 域名走了 Fake-IP',
  'suggested_action': {'kind': 'add_fake_ip_filter', 'pattern': _pattern},
  'related_alert_id': 'route:dns',
  'last_notification_millis': notification,
};

final _recovered = {
  ..._alert(),
  'id': 'route:dns',
  'code': 'route_or_dns_hijacked',
  'state': 'recovered',
  'scope': 'dns',
  'summary': '系统 DNS 已恢复',
  'suggested_action': null,
  'related_alert_id': null,
  'last_notification_millis': null,
};

Map<String, dynamic> _summary(
  Map<String, dynamic>? alert, {
  int observedAt = _initialTime,
}) => {
  'observed_at_millis': observedAt,
  'health': alert == null
      ? 'healthy'
      : alert['severity'] == 'error'
      ? 'unhealthy'
      : 'degraded',
  'active_count': alert == null ? 0 : 1,
  'top_alerts': [?alert],
};

Map<String, dynamic> _details(Map<String, dynamic>? alert) => {
  'summary': _summary(alert),
  'alerts': [?alert, _recovered],
  'counters': [2, if (alert?['code'] == 'udp_port_spray') 23],
  'counter_names': [
    'bind_timeout',
    if (alert?['code'] == 'udp_port_spray') 'udp_port_spray_throttled',
  ],
  'direct_exits': <Object>[],
  'dropped_observations': 1,
  'takeover_epoch': 4,
  'network_generation': 7,
};

class _DiagnosticsClient extends MockDaemonClient {
  Map<String, dynamic>? alert = _alert();
  int observedAt = _initialTime;
  bool rejectFilter = false;
  bool disconnected = false;
  bool rejectOutboundList = false;
  Completer<void>? pendingFilter;
  DiagnosticsDetail? detailOverride;
  int detailsCalls = 0;
  int statusCalls = 0;
  int? requestedLimit;
  final patterns = <String>[];

  @override
  Future<Map<String, dynamic>> status() async {
    statusCalls++;
    if (disconnected) throw const DaemonUnavailableException('断开');
    return {
      ...await super.status(),
      'diagnostics': _summary(alert, observedAt: observedAt),
    };
  }

  @override
  Future<List<Map<String, dynamic>>> outboundList() async {
    if (rejectOutboundList) throw const DaemonException('线路读取失败');
    return super.outboundList();
  }

  @override
  Future<DiagnosticsDetail> fetchDiagnostics({
    int? limit,
    String? alertId,
  }) async {
    detailsCalls++;
    requestedLimit = limit;
    return detailOverride ?? DiagnosticsDetail.fromJson(_details(alert));
  }

  @override
  Future<void> addFakeIpFilter(String pattern) async {
    patterns.add(pattern);
    await pendingFilter?.future;
    if (rejectFilter) throw const DaemonException('配置写入失败');
    alert = null;
  }
}

Future<void> _mount(WidgetTester tester, DaemonClient client) async {
  tester.view.physicalSize = const Size(1100, 900);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(ZnetApp(client: client));
  await tester.pumpAndSettle();
  if (client is _DiagnosticsClient) {
    await tester.tap(find.byKey(const Key('nav-diagnostics')));
    await tester.pumpAndSettle();
  }
}

Future<void> _poll(WidgetTester tester) async {
  await tester.pump(const Duration(seconds: 5));
  await tester.pumpAndSettle();
}

void main() {
  test('parses status and diagnostics using daemon JSON fields', () {
    expect(DaemonStatus.fromJson({'phase': 'running'}).diagnostics, isNull);
    expect(DaemonStatus.fromJson({'diagnostics': null}).diagnostics, isNull);

    final status = DaemonStatus.fromJson({'diagnostics': _summary(_alert())});
    final summary = status.diagnostics!;
    expect(summary.observedAtMillis, _initialTime);
    expect(summary.health, 'degraded');
    expect(summary.activeCount, 1);

    final alert = summary.topAlerts.single;
    expect(alert.id, 'stun_path_split:process:Example');
    expect(alert.code, 'stun_path_split');
    expect(alert.severity, 'warn');
    expect(alert.confidence, 'confirmed');
    expect(alert.state, 'active');
    expect(alert.scope, 'process:Example');
    expect(alert.occurrences, 3);
    expect(alert.firstSeenMillis, _initialTime - 5000);
    expect(alert.lastSeenMillis, _initialTime);
    expect(alert.lastNotificationMillis, _initialTime);
    expect(alert.summary, 'STUN 域名走了 Fake-IP');
    expect(alert.relatedAlertId, 'route:dns');
    expect(alert.suggestedAction?.kind, 'add_fake_ip_filter');
    expect(alert.suggestedAction?.pattern, _pattern);

    final detail = DiagnosticsDetail.fromJson(_details(_alert()));
    expect(detail.counters, [2]);
    expect(detail.udpPortSprayThrottled, isNull);
    expect(detail.counterNames, ['bind_timeout']);
    expect(detail.directExits, isEmpty);
    expect(detail.droppedObservations, 1);
    expect(detail.takeoverEpoch, 4);
    expect(detail.networkGeneration, 7);
    expect(detail.alerts.last.state, 'recovered');
    expect(detail.alerts.last.suggestedAction, isNull);
    expect(detail.alerts.last.relatedAlertId, isNull);
  });

  test('socket commands match the diagnostics API', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final requests = <Map<String, dynamic>>[];
    final subscription = server.listen((socket) async {
      final line = await socket
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first;
      final request = DaemonProtocol.object(jsonDecode(line));
      requests.add(request);
      final data = request['cmd'] == 'diagnostics'
          ? _details(_alert())
          : {'pattern': _pattern};
      socket.writeln(jsonEncode({'ok': true, 'data': data}));
      await socket.flush();
      socket.destroy();
    });
    try {
      final client = TcpDaemonClient('127.0.0.1', server.port);
      expect((await client.fetchDiagnostics()).summary.activeCount, 1);
      await client.fetchDiagnostics(limit: 1, alertId: 'health-1');
      await client.addFakeIpFilter(_pattern);
      expect(requests, [
        {'cmd': 'diagnostics'},
        {'cmd': 'diagnostics', 'limit': 1, 'alert_id': 'health-1'},
        {'cmd': 'add_fake_ip_filter', 'pattern': _pattern},
      ]);
    } finally {
      await subscription.cancel();
      await server.close();
    }
  });

  testWidgets('shows UDP spray counter, alert details and related outage', (
    tester,
  ) async {
    final spray = {
      ..._alert(id: 'udp-spray'),
      'code': 'udp_port_spray',
      'summary': 'Direct UDP to 192.0.2.1 from Example: 23 datagrams rejected',
      'suggested_action': null,
      'related_alert_id': 'direct:outage',
      'occurrences': 23,
    };
    final outage = {
      ..._recovered,
      'id': 'direct:outage',
      'code': 'direct_outage',
      'summary': 'Physical Direct outage',
    };
    final detail = DiagnosticsDetail.fromJson({
      ..._details(spray),
      'alerts': [spray, outage],
    });
    expect(detail.udpPortSprayThrottled, 23);
    expect(detail.alerts.first.isUdpPortSpray, isTrue);
    await _mount(
      tester,
      _DiagnosticsClient()
        ..alert = spray
        ..detailOverride = detail,
    );
    await tester.tap(find.byKey(const Key('diagnostics-summary')));
    await tester.pumpAndSettle();

    expect(find.text('UDP 端口扫描防护已触发'), findsOneWidget);
    expect(find.text(spray['summary'] as String), findsOneWidget);
    expect(find.text('同期检测到物理直连出口异常 · Physical Direct outage'), findsOneWidget);
    final evidence = find.text('诊断计数与出口观测');
    await tester.ensureVisible(evidence);
    await tester.tap(evidence);
    await tester.pumpAndSettle();
    expect(find.text('UDP 端口扫描限流 · 已拦截 23 个数据报'), findsOneWidget);
  });

  testWidgets('legacy daemon still renders the console', (tester) async {
    await _mount(tester, MockDaemonClient());
    expect(find.byKey(const Key('takeover-switch')), findsOneWidget);
    expect(find.byKey(const Key('diagnostics-summary')), findsNothing);
  });

  testWidgets('opens alert details and can retry a failed filter mutation', (
    tester,
  ) async {
    final client = _DiagnosticsClient()..rejectFilter = true;
    await _mount(tester, client);
    expect(find.text('诊断 · 有告警'), findsOneWidget);
    expect(find.text('1 条活动告警 · STUN 域名走了 Fake-IP'), findsOneWidget);

    await tester.tap(find.byKey(const Key('diagnostics-summary')));
    await tester.pumpAndSettle();
    expect(client.requestedLimit, 256);
    expect(find.text('诊断详情'), findsOneWidget);
    expect(find.text('范围 process:Example · 3 次'), findsOneWidget);
    expect(find.textContaining('首次 '), findsNWidgets(2));
    expect(find.textContaining('最近 '), findsNWidgets(2));
    expect(find.text('判定依据 · 已确认 · stun_path_split'), findsOneWidget);
    expect(find.text('关联告警 · 系统 DNS 已恢复'), findsOneWidget);
    expect(find.text('近期恢复记录'), findsOneWidget);
    expect(find.text('系统 DNS 已恢复'), findsOneWidget);

    final statusCalls = client.statusCalls;
    await tester.tap(find.text('一键加入过滤'));
    await tester.pumpAndSettle();
    expect(find.text('加入过滤失败：配置写入失败'), findsOneWidget);
    expect(client.statusCalls, statusCalls);

    client.rejectFilter = false;
    await tester.tap(find.text('一键加入过滤'));
    await tester.pumpAndSettle();
    expect(client.patterns, [_pattern, _pattern]);
    expect(client.statusCalls, statusCalls + 1);
    expect(find.text('已加入 Fake-IP 过滤：$_pattern'), findsOneWidget);
    expect(client.detailsCalls, 2);
    expect(find.text('0 条活动告警'), findsOneWidget);
    expect(find.text('一键加入过滤'), findsNothing);

    await tester.tap(find.text('关闭'));
    await tester.pumpAndSettle();
    expect(find.text('诊断 · 健康'), findsOneWidget);
    expect(find.textContaining('条活动告警'), findsNothing);
  });

  testWidgets('polling cools down repeated alerts but not severity upgrades', (
    tester,
  ) async {
    final client = _DiagnosticsClient()..alert = null;
    await _mount(tester, client);
    final toast = find.text('诊断告警 · STUN 域名走了 Fake-IP');

    client.alert = _alert();
    await _poll(tester);
    expect(toast, findsOneWidget);
    await _poll(tester);
    expect(toast, findsNothing);

    client.alert = _alert(id: 'second');
    client.observedAt += 10000;
    await _poll(tester);
    expect(toast, findsNothing);

    client.alert = _alert(id: 'second', severity: 'error');
    await _poll(tester);
    expect(toast, findsOneWidget);
    expect(find.text('诊断 · 异常'), findsOneWidget);

    client.observedAt += 300000;
    client.alert = _alert(id: 'third', notification: client.observedAt);
    await _poll(tester);
    expect(toast, findsOneWidget);

    client.disconnected = true;
    await _poll(tester);
    expect(find.byKey(const Key('diagnostics-summary')), findsNothing);
    client.disconnected = false;
    await _poll(tester);
    expect(find.text('诊断 · 有告警'), findsOneWidget);
    expect(toast, findsNothing);
  });

  testWidgets('daemon switch invalidates a pending filter callback', (
    tester,
  ) async {
    final first = _DiagnosticsClient()..pendingFilter = Completer<void>();
    await _mount(tester, first);
    await tester.tap(find.byKey(const Key('diagnostics-summary')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('一键加入过滤'));
    await tester.pumpAndSettle();
    final second = _DiagnosticsClient();
    await tester.pumpWidget(ZnetApp(client: second));
    await tester.pumpAndSettle();
    expect(find.text('诊断会话已更换，请重新打开详情'), findsOneWidget);
    expect(find.text('一键加入过滤'), findsNothing);
    first.pendingFilter!.complete();
    await tester.pumpAndSettle();
    expect(find.textContaining('已加入 Fake-IP'), findsNothing);
    expect(first.detailsCalls, 1);
    expect(second.detailsCalls, 0);
    expect(second.patterns, isEmpty);
  });

  testWidgets(
    'secondary request failure preserves diagnostics until disconnect',
    (tester) async {
      final client = _DiagnosticsClient()..alert = null;
      await _mount(tester, client);
      client.rejectOutboundList = true;
      client.alert = _alert();
      await _poll(tester);
      expect(find.text('诊断 · 有告警'), findsOneWidget);
      expect(find.byKey(const Key('diagnostics-summary')), findsOneWidget);
      await tester.tap(find.byKey(const Key('diagnostics-summary')));
      await tester.pumpAndSettle();
      client.disconnected = true;
      await _poll(tester);
      expect(find.text('诊断会话已更换，请重新打开详情'), findsOneWidget);
    },
  );

  testWidgets('notification memory evicts the least recent scope at capacity', (
    tester,
  ) async {
    final client = _DiagnosticsClient();
    await _mount(tester, client);
    for (var i = 0; i < 128; i++) {
      client.observedAt++;
      client.alert = {..._alert(), 'scope': 'other:$i'};
      await _poll(tester);
    }
    client.observedAt++;
    client.alert = _alert(
      id: 'after-eviction',
      notification: client.observedAt,
    );
    await _poll(tester);
    expect(find.text('诊断告警 · STUN 域名走了 Fake-IP'), findsOneWidget);
  });

  testWidgets('notification memory expires inactive scopes', (tester) async {
    final client = _DiagnosticsClient();
    await _mount(tester, client);
    client.observedAt += const Duration(minutes: 10).inMilliseconds;
    client.alert = null;
    await _poll(tester);
    client.observedAt++;
    client.alert = _alert(severity: 'error');
    await _poll(tester);
    expect(find.text('诊断 · 异常'), findsOneWidget);
    expect(find.text('诊断告警 · STUN 域名走了 Fake-IP'), findsNothing);
  });
}
