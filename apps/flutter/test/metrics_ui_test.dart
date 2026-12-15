import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/metrics_widgets.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/theme.dart';

class _DelayedMetricsClient extends MockDaemonClient {
  final pending = <String, Completer<Map<String, dynamic>>>{};

  @override
  Future<Map<String, dynamic>> metricsBreakdown({
    required String dim,
    String range = 'session',
    String? origin,
    int limit = 50,
    String sort = 'total',
  }) {
    if (dim == 'domain' && range != 'session') {
      return (pending[range] = Completer<Map<String, dynamic>>()).future;
    }
    return super.metricsBreakdown(
      dim: dim,
      range: range,
      origin: origin,
      limit: limit,
      sort: sort,
    );
  }

  Future<void> complete(String range, String key) async {
    final result = await super.metricsBreakdown(dim: 'domain', range: range);
    final item = Map<String, dynamic>.of((result['items'] as List).first)
      ..['key'] = key;
    pending.remove(range)!.complete({
      ...result,
      'items': [item],
    });
  }
}

void main() {
  void setDesktopSize(WidgetTester tester) {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
  }

  test('formatting utilities format bytes, speeds and compact counts', () {
    expect(formatBytes(0), '0 B');
    expect(formatBytes(512), '512 B');
    expect(formatBytes(1536), '1.50 KB');
    expect(formatBytes(12 * 1024 * 1024), '12.0 MB');
    expect(formatSpeed(0), '0 B/s');
    expect(formatSpeed(2048), '2.00 KB/s');
    expect(formatCompactCount(0), '0');
    expect(formatCompactCount(842), '842');
    expect(formatCompactCount(1500), '1.5K');
    expect(formatCompactCount(2300000), '2.3M');
  });

  testWidgets(
    'overview renders KPI cards and sparkline on console and monitoring page',
    (tester) async {
      setDesktopSize(tester);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      // 主控台 Hero 显示紧凑实时速率与迷你曲线
      expect(find.byKey(const Key('hero-sparkline')), findsOneWidget);
      expect(find.textContaining('↑ '), findsWidgets);
      expect(find.textContaining('↓ '), findsWidgets);

      // 切换到「监控与连接」实时总览
      await tester.tap(find.text('监控与连接'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('kpi-host-physical')), findsOneWidget);
      expect(find.byKey(const Key('kpi-proxy-total')), findsOneWidget);
      expect(find.byKey(const Key('kpi-easytier')), findsOneWidget);
      expect(find.byKey(const Key('overview-sparkline')), findsOneWidget);
      expect(find.text('整机物理网速'), findsOneWidget);
      expect(find.text('代理接管网速'), findsOneWidget);
      expect(find.text('EasyTier 组网网速'), findsOneWidget);
      expect(find.text('DNS 查询'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('outbound breakdown supports billing counter reset', (
    tester,
  ) async {
    setDesktopSize(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    await tester.tap(find.text('监控与连接'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-outbound')));
    await tester.pumpAndSettle();

    expect(find.text('OpenClash-ET'), findsOneWidget);
    expect(find.textContaining('计费累计 168 MB'), findsOneWidget);

    await tester.tap(find.byKey(const Key('reset-billing-OpenClash-ET')));
    await tester.pumpAndSettle();

    expect(find.textContaining('已重置「OpenClash-ET」计费计数'), findsOneWidget);
    expect(find.textContaining('计费累计 0 B'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('domain tab switches between domain, root_domain and ip', (
    tester,
  ) async {
    setDesktopSize(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    await tester.tap(find.text('监控与连接'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-domain')));
    await tester.pumpAndSettle();

    expect(find.text('api.openai.com'), findsOneWidget);

    await tester.tap(find.byKey(const Key('metrics-domain-mode-root_domain')));
    await tester.pumpAndSettle();
    expect(find.text('openai.com'), findsOneWidget);
    expect(find.text('api.openai.com'), findsNothing);

    await tester.tap(find.byKey(const Key('metrics-domain-mode-ip')));
    await tester.pumpAndSettle();
    expect(find.text('104.18.7.192'), findsOneWidget);
    expect(find.text('openai.com'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('late metrics reply cannot overwrite a newer filter', (
    tester,
  ) async {
    setDesktopSize(tester);
    final client = _DelayedMetricsClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.text('监控与连接'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-domain')));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('metrics-range-today')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-range-7d')));
    await tester.pumpAndSettle();
    expect(client.pending.keys, unorderedEquals(['today', '7d']));

    await client.complete('7d', 'newer.example');
    await tester.pumpAndSettle();
    expect(find.text('newer.example'), findsOneWidget);
    await client.complete('today', 'older.example');
    await tester.pumpAndSettle();
    expect(find.text('older.example'), findsNothing);
    expect(find.text('newer.example'), findsOneWidget);
  });

  testWidgets('connections tab toggles active and closed records with bytes', (
    tester,
  ) async {
    setDesktopSize(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    await tester.tap(find.text('监控与连接'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-connections')));
    await tester.pumpAndSettle();

    expect(find.text('api.openai.com:443'), findsOneWidget);
    expect(find.text('TCP'), findsWidgets);
    expect(find.text('Cursor'), findsOneWidget);
    expect(find.text('38ms'), findsOneWidget);
    expect(find.textContaining('↑512 KB ↓4.00 MB'), findsOneWidget);

    await tester.tap(find.byKey(const Key('conns-mode-closed')));
    await tester.pumpAndSettle();

    expect(find.text('cdn.jsdelivr.net:443'), findsOneWidget);
    expect(find.text('chat.openai.com:443'), findsOneWidget);
    expect(find.text('api.openai.com:443'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'connection search text stays in sync across tab switches and clears cleanly',
    (tester) async {
      setDesktopSize(tester);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      await tester.tap(find.text('监控与连接'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('metrics-tab-connections')));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('connection-search')),
        'nonexistent-host',
      );
      await tester.pumpAndSettle();
      expect(find.text('没有符合条件的连接'), findsOneWidget);

      // 切走再切回实时连接，搜索框内容应与过滤状态保持一致，不会显示为空却继续过滤。
      await tester.tap(find.byKey(const Key('metrics-tab-overview')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('metrics-tab-connections')));
      await tester.pumpAndSettle();

      final field = tester.widget<TextField>(
        find.byKey(const Key('connection-search')),
      );
      expect(field.controller?.text, 'nonexistent-host');
      expect(find.text('没有符合条件的连接'), findsOneWidget);

      // 点击清空按钮后应恢复完整列表。
      await tester.tap(find.byKey(const Key('connection-search-clear')));
      await tester.pumpAndSettle();
      expect(field.controller?.text, '');
      expect(find.text('api.openai.com:443'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('settings privacy toggles and history reset mutate daemon state', (
    tester,
  ) async {
    setDesktopSize(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    await tester.tap(find.text('同步与设置'));
    await tester.pumpAndSettle();

    expect(find.text('监控与数据管理'), findsOneWidget);
    expect(find.textContaining('保留策略：分钟 24h · 小时 30d · 天 365d'), findsOneWidget);

    final domainSwitch = find.byKey(const Key('metrics-record-domains-switch'));
    await tester.ensureVisible(domainSwitch);
    await tester.pumpAndSettle();
    expect(tester.widget<ZnetSwitch>(domainSwitch).value, isTrue);
    await tester.tap(domainSwitch);
    await tester.pumpAndSettle();
    expect(tester.widget<ZnetSwitch>(domainSwitch).value, isFalse);

    // 清空历史统计（需确认对话框）
    final clearHistory = find.byKey(const Key('metrics-clear-history'));
    await tester.ensureVisible(clearHistory);
    await tester.pumpAndSettle();
    await tester.tap(clearHistory);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('confirm-clear-metrics-history')));
    await tester.pumpAndSettle();

    expect(find.text('已清空历史统计数据'), findsOneWidget);
    final overview = await client.metricsOverview();
    expect(overview['db_size_bytes'], 16384);
    expect(tester.takeException(), isNull);
  });
}
