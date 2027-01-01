import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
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
    String? outbound,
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
      outbound: outbound,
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

class _PayloadClient extends TcpDaemonClient {
  _PayloadClient() : super('localhost', 1234);

  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    expect(command, 'metrics-breakdown');
    return fields;
  }
}

class _MetricsFixture extends MockDaemonClient {
  final calls = <(String, String, String?, String?, String)>[];
  bool failSort = false;
  bool legacy = false;
  Completer<Map<String, dynamic>>? delayNext;

  @override
  Future<List<Map<String, dynamic>>> conns() async {
    final rows = await super.conns();
    final api = rows[1]..['target'] = '104.18.7.192:443';
    return [
      ...rows,
      {
        ...api,
        'id': 4,
        'target': 'other:443',
        'outbound': 'all',
        'bytes_up': 10,
        'bytes_down': 20,
      },
      {
        ...api,
        'id': 5,
        'target': 'another:443',
        'outbound': 'any',
        'scene': 'company-vpn',
      },
      {...api, 'id': 6, 'target': 'node:443', 'outbound': 'sub:demo'},
      {...api, 'id': 7, 'target': 'default:443', 'outbound': null},
    ];
  }

  @override
  Future<Map<String, dynamic>> metricsBreakdown({
    required String dim,
    String range = 'session',
    String? origin,
    String? outbound,
    int limit = 50,
    String sort = 'total',
  }) async {
    calls.add((dim, range, origin, outbound, sort));
    if (failSort && sort == 'speed') throw StateError('sort failed');
    if (outbound != null && delayNext != null) {
      final delayed = delayNext!;
      delayNext = null;
      return delayed.future;
    }
    final result = await super.metricsBreakdown(
      dim: dim,
      range: range,
      origin: origin,
      outbound: legacy ? null : outbound,
      limit: limit,
      sort: sort,
    );
    final items = result['items'] as List<Map<String, dynamic>>;
    if (dim == 'outbound') {
      items.addAll([
        {'key': 'sub:demo', 'fail_count': 3},
        {'key': ''},
      ]);
    } else if (dim == 'domain' && items.isNotEmpty) {
      items.add({'key': '_other'});
    }
    return result;
  }
}

void main() {
  void setDesktopSize(WidgetTester tester) {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
  }

  Finder keyed(String key) => find.byKey(Key(key));

  Future<void> press(WidgetTester tester, Finder target) async {
    await tester.ensureVisible(target);
    await tester.pumpAndSettle();
    await tester.tap(target);
    await tester.pumpAndSettle();
  }

  Future<void> tapKey(WidgetTester tester, String key) =>
      press(tester, keyed(key));

  Future<void> openTab(
    WidgetTester tester,
    MockDaemonClient client,
    String tab, {
    bool narrow = false,
  }) async {
    setDesktopSize(tester);
    if (narrow) tester.view.physicalSize = const Size(420, 840);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-monitor')));
    await tester.pumpAndSettle();
    await tapKey(tester, 'metrics-tab-$tab');
  }

  String query(WidgetTester tester) =>
      tester.widget<TextField>(keyed('connection-search')).controller!.text;

  test(
    'socket breakdown omits blank outbound and trims a concrete key',
    () async {
      final client = _PayloadClient();
      for (final value in [null, '  ', '']) {
        expect(
          await client.metricsBreakdown(dim: 'domain', outbound: value),
          isNot(contains('outbound')),
        );
      }
      expect(
        await client.metricsBreakdown(
          dim: 'peer',
          outbound: '  all ',
          sort: 'speed',
        ),
        containsPair('outbound', 'all'),
      );
    },
  );

  test(
    'mock groups shared objects by line before calculating totals and shares',
    () async {
      final client = _MetricsFixture();
      final result = await client.metricsBreakdown(
        dim: 'process',
        outbound: ' all ',
      );
      expect(result['outbound'], 'all');
      expect(result['total_bytes_up'], 10);
      expect(result['total_bytes_down'], 20);
      final row = (result['items'] as List).single;
      expect(row['key'], 'Cursor');
      expect(row['share_pct'], 100);
      expect(row['total_conns'], 1);
      final full = await client.metricsBreakdown(
        dim: 'process',
        outbound: ' ',
        sort: 'conns',
      );
      expect(full, isNot(contains('outbound')));
      expect((full['items'] as List).first['total_conns'], 5);
      final empty = await client.metricsBreakdown(
        dim: 'process',
        outbound: 'all',
        origin: 'shared',
      );
      expect(empty['outbound'], 'all');
      expect(empty['items'], isEmpty);
      expect(empty['total_bytes_down'], 0);
    },
  );

  testWidgets(
    'real all and any coexist with all lines, combine with scene and reset both ways',
    (tester) async {
      await openTab(tester, _MetricsFixture(), 'connections');
      for (final key in [
        'any',
        'value-all',
        'value-any',
        'value-',
        'value-sub%3Ademo',
      ]) {
        expect(keyed('conn-outbound-$key'), findsOneWidget);
      }
      await tapKey(tester, 'conn-outbound-value-any');
      expect(find.text('another:443'), findsOneWidget);
      expect(find.text('other:443'), findsNothing);
      await tapKey(tester, 'conn-outbound-value-all');
      expect(find.text('other:443'), findsOneWidget);
      expect(find.text('another:443'), findsNothing);
      await tester.enterText(keyed('connection-search'), 'openai.com');
      await tapKey(tester, 'filter-company-vpn');
      expect(find.text('没有符合条件的连接'), findsOneWidget);
      await press(tester, find.text('查看已关闭记录'));
      expect(find.text('all (0)'), findsOneWidget);
      expect(find.textContaining('仅保留最近 200 条'), findsOneWidget);
      await press(tester, find.text('返回活跃连接'));
      expect(find.text('all (1)'), findsOneWidget);
      await press(tester, find.text('重置筛选'));
      expect(query(tester), isEmpty);
      expect(find.text('7 条活跃连接'), findsOneWidget);
      await tapKey(tester, 'conn-outbound-value-');
      expect(find.text('default:443'), findsOneWidget);
      expect(find.text('1 条活跃连接'), findsOneWidget);
      await tapKey(tester, 'conn-outbound-any');
      await tester.enterText(keyed('connection-search'), '自动选优');
      await tester.pumpAndSettle();
      expect(find.text('node:443'), findsOneWidget);
      expect(find.text('1 条活跃连接'), findsOneWidget);
      expect(find.byTooltip('sub:demo'), findsNWidgets(2));
    },
  );

  testWidgets(
    'connection sort by speed, bytes and time; closed speed falls back to time',
    (tester) async {
      await openTab(tester, MockDaemonClient(), 'connections');
      void before(String a, String b) => expect(
        tester.getTopLeft(find.text('$a:443')).dy,
        lessThan(tester.getTopLeft(find.text('$b:443')).dy),
      );
      await tapKey(tester, 'conns-sort-speed');
      before('api.openai.com', 'example.org');
      before('example.org', 'git.corp.example');
      await tapKey(tester, 'conns-mode-closed');
      expect(keyed('conns-sort-speed'), findsNothing);
      before('chat.openai.com', 'cdn.jsdelivr.net');
      await tapKey(tester, 'conns-sort-bytes');
      before('cdn.jsdelivr.net', 'chat.openai.com');
      await tapKey(tester, 'conns-mode-active');
      before('git.corp.example', 'api.openai.com');
      before('api.openai.com', 'example.org');
      await tapKey(tester, 'conns-sort-time');
      before('example.org', 'api.openai.com');
      before('api.openai.com', 'git.corp.example');
    },
  );

  testWidgets(
    'ranking sort keeps session summary isolated, retries errors and opens active connections',
    (tester) async {
      final client = _MetricsFixture();
      await openTab(tester, client, 'connections');
      await tapKey(tester, 'conns-mode-closed');
      await tapKey(tester, 'metrics-tab-outbound');
      client.calls.clear();
      client.failSort = true;
      await tapKey(tester, 'metrics-sort-speed');
      expect(client.calls, [
        ('outbound', 'session', null, null, 'total'),
        ('outbound', 'session', null, null, 'speed'),
      ]);
      expect(find.text('OpenClash-ET'), findsNothing);
      expect(find.textContaining('sort failed'), findsOneWidget);
      client.failSort = false;
      await press(tester, find.text('重试'));
      expect(find.text('OpenClash-ET'), findsOneWidget);
      await tapKey(tester, 'metrics-sort-conns');
      double y(String key) =>
          tester.getTopLeft(keyed('outbound-view-conns-$key')).dy;
      expect(y('Direct'), lessThan(y('OpenClash-ET')));
      client.calls.clear();
      await tapKey(tester, 'metrics-sort-total');
      expect(client.calls, [('outbound', 'session', null, null, 'total')]);
      expect(y('OpenClash-ET'), lessThan(y('Direct')));
      await tapKey(tester, 'outbound-view-conns-OpenClash-ET');
      expect(query(tester), isEmpty);
      expect(find.text('1 条活跃连接'), findsOneWidget);
      expect(find.text('104.18.7.192:443'), findsOneWidget);
      expect(find.text('chat.openai.com:443'), findsNothing);
    },
  );

  const toggle = 'outbound-toggle-detail-OpenClash-ET';
  testWidgets(
    'detail dimensions jump with both query and outbound even for IP targets',
    (tester) async {
      await openTab(tester, _MetricsFixture(), 'outbound');
      for (final (dim, key) in const [
        ('domain', 'api.openai.com'),
        ('root_domain', 'openai.com'),
        ('process', 'Cursor'),
        ('peer', '10.144.0.2'),
        ('ip', '104.18.7.192'),
      ]) {
        await tapKey(tester, toggle);
        await tapKey(tester, 'outbound-detail-dim-$dim');
        expect(find.text('占比为当前筛选明细合计'), findsOneWidget);
        if (dim == 'domain') {
          await press(tester, find.text('_other'));
          expect(keyed('connection-search'), findsNothing);
          expect(find.text('git.corp.example'), findsNothing);
        }
        await press(tester, find.text(key));
        expect(query(tester), key);
        expect(find.text('1 条活跃连接'), findsOneWidget);
        expect(find.text('104.18.7.192:443'), findsOneWidget);
        expect(find.text('other:443'), findsNothing);
        await tapKey(tester, 'metrics-tab-outbound');
      }
    },
  );

  testWidgets(
    'old daemon cannot expose unfiltered items and detail retry recovers',
    (tester) async {
      final client = _MetricsFixture()..legacy = true;
      await openTab(tester, client, 'outbound');
      await tapKey(tester, toggle);
      expect(find.text('当前 daemon 版本不支持按线路下钻，请升级后重试'), findsOneWidget);
      expect(find.text('git.corp.example'), findsNothing);
      expect(find.text('api.openai.com'), findsNothing);
      client.legacy = false;
      await press(tester, find.text('重试'));
      expect(find.text('api.openai.com'), findsOneWidget);
      expect(find.text('git.corp.example'), findsNothing);
    },
  );

  testWidgets(
    'stale detail after collapse and reopen is ignored and range and origin are forwarded',
    (tester) async {
      final delayed = Completer<Map<String, dynamic>>();
      final client = _MetricsFixture()..delayNext = delayed;
      await openTab(tester, client, 'outbound');
      await tapKey(tester, toggle);
      expect(find.text('正在加载线路明细…'), findsOneWidget);
      await tapKey(tester, toggle);
      expect(keyed('outbound-detail-dim-domain'), findsNothing);
      await tapKey(tester, toggle);
      delayed.complete({
        'outbound': 'OpenClash-ET',
        'items': [
          {'key': 'late.example'},
        ],
      });
      await tester.pumpAndSettle();
      expect(find.text('late.example'), findsNothing);
      expect(find.text('api.openai.com'), findsOneWidget);
      await tapKey(tester, 'metrics-range-today');
      await tapKey(tester, 'metrics-origin-local');
      expect(
        client.calls,
        contains(('domain', 'today', 'local', 'OpenClash-ET', 'total')),
      );
      expect(find.text('chat.openai.com'), findsNothing);
      await tapKey(tester, 'outbound-toggle-detail-Direct');
      expect(find.text('当前筛选条件下暂无线路明细'), findsOneWidget);
      expect(find.text('api.openai.com'), findsNothing);
    },
  );

  testWidgets(
    'changing clients invalidates pending detail and rejects a wrong outbound echo',
    (tester) async {
      final old = Completer<Map<String, dynamic>>();
      await openTab(tester, _MetricsFixture()..delayNext = old, 'outbound');
      await tapKey(tester, toggle);
      final next = Completer<Map<String, dynamic>>();
      await tester.pumpWidget(
        ZnetApp(client: _MetricsFixture()..delayNext = next),
      );
      await tester.pumpAndSettle();
      expect(keyed('outbound-detail-dim-domain'), findsNothing);
      await tapKey(tester, toggle);
      old.complete({
        'outbound': 'OpenClash-ET',
        'items': [
          {'key': 'old.example'},
        ],
      });
      await tester.pumpAndSettle();
      expect(find.text('old.example'), findsNothing);
      expect(find.text('正在加载线路明细…'), findsOneWidget);
      next.complete({
        'outbound': 'Direct',
        'items': [
          {'key': 'wrong.example'},
        ],
      });
      await tester.pumpAndSettle();
      expect(find.text('wrong.example'), findsNothing);
      expect(find.textContaining('请升级后重试'), findsOneWidget);
    },
  );

  testWidgets(
    'other dimensions link to a scene or query and skip aggregate buckets',
    (tester) async {
      await openTab(tester, _MetricsFixture(), 'domain');
      await press(tester, find.text('_other'));
      expect(keyed('connection-search'), findsNothing);
      await press(tester, find.text('api.openai.com'));
      expect(query(tester), 'api.openai.com');
      expect(find.text('5 条活跃连接'), findsOneWidget);
      await tapKey(tester, 'metrics-tab-scene');
      await press(tester, find.text('公司内网'));
      expect(query(tester), isEmpty);
      expect(find.text('2 条活跃连接'), findsOneWidget);
      expect(find.text('git.corp.example:443'), findsOneWidget);
      await tapKey(tester, 'metrics-tab-scene');
      await tapKey(tester, 'metrics-scene-mode-peer');
      await press(tester, find.text('10.144.0.2'));
      expect(query(tester), '10.144.0.2');
      expect(find.text('5 条活跃连接'), findsOneWidget);
    },
  );

  testWidgets(
    '420x840 renders friendly lines, failures, disabled default, actions and expanded detail',
    (tester) async {
      await openTab(tester, _MetricsFixture(), 'outbound', narrow: true);
      expect(find.text('AnyTLS 订阅 · 自动选优'), findsOneWidget);
      expect(find.text('sub:demo'), findsOneWidget);
      expect(find.byTooltip('sub:demo'), findsOneWidget);
      expect(find.text('3 失败'), findsOneWidget);
      expect(find.text('默认'), findsOneWidget);
      expect(
        tester
            .widget<OutlinedButton>(keyed('outbound-toggle-detail-'))
            .onPressed,
        isNull,
      );
      await tapKey(tester, 'outbound-toggle-detail-sub:demo');
      expect(find.text('api.openai.com'), findsOneWidget);
      await tapKey(tester, 'outbound-detail-dim-process');
      await press(tester, find.text('Cursor'));
      expect(find.text('线路 AnyTLS 订阅 · 自动选优'), findsOneWidget);
      expect(find.text('node:443'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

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
      await tester.tap(find.byKey(const Key('nav-monitor')));
      await tester.pumpAndSettle();
      expect(keyed('connection-search'), findsOneWidget);
      await tapKey(tester, 'metrics-tab-overview');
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

    await tester.tap(find.byKey(const Key('nav-monitor')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-outbound')));
    await tester.pumpAndSettle();

    expect(find.text('OpenClash-ET'), findsOneWidget);
    expect(find.textContaining('计费累计 168 MB'), findsOneWidget);

    await tester.tap(find.byKey(const Key('reset-billing-OpenClash-ET')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('确认重置'));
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

    await tester.tap(find.byKey(const Key('nav-monitor')));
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
    await tester.tap(find.byKey(const Key('nav-monitor')));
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

    await tester.tap(find.byKey(const Key('nav-monitor')));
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

      await tester.tap(find.byKey(const Key('nav-monitor')));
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

  testWidgets(
    'settings privacy toggles and history reset mutate daemon state',
    (tester) async {
      setDesktopSize(tester);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings-tab-3')));
      await tester.pumpAndSettle();

      expect(find.text('监控与数据管理'), findsOneWidget);
      expect(
        find.textContaining('保留策略：分钟 24h · 小时 30d · 天 365d'),
        findsOneWidget,
      );

      final domainSwitch = find.byKey(
        const Key('metrics-record-domains-switch'),
      );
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
    },
  );
}
