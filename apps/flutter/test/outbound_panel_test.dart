import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/latency.dart';
import 'package:znet_flutter/pages/console/outbound_panel.dart';

void main() {
  final rows = <Map<String, dynamic>>[
    {'name': 'proxy', 'type': 'http', 'server': '127.0.0.1:3128'},
    {'name': 'direct', 'type': 'direct'},
    for (int i = 0; i < 3; i++)
      {
        'name': 'peer-$i',
        'type': 'peer-exit',
        'peer': i == 2 ? '10.0.0.2' : '10.0.0.1',
        'port': 1080 + i,
      },
    for (int i = 0; i < 3; i++)
      {'name': 'local-$i', 'type': 'socks5', 'server': 'localhost:808$i'},
    {'name': 'auto', 'type': 'urltest'},
  ];
  Finder key(String k) => find.byKey(Key(k));
  List<String>? tested;
  String? switched, testedGroup;
  late LatencyController latency;
  Widget panel({
    double width = 760,
    bool readOnly = false,
    bool live = true,
    bool paused = false,
    int count = 9,
    bool subscription = false,
  }) => MaterialApp(
    home: Scaffold(
      body: SingleChildScrollView(
        child: SizedBox(
          width: width,
          child: OutboundPanel(
            readOnly: readOnly,
            paused: paused,
            currentExit: 'peer-1',
            rows: rows.take(count).toList(),
            latency: latency,
            subscriptions: [
              if (subscription)
                {
                  'enabled': true,
                  'id': 'demo',
                  'name': 'Example',
                  'node_count': 3,
                  'nodes': [
                    for (var i = 0; i < 3; i++)
                      {'outbound_name': 'sub:demo/$i'},
                  ],
                },
            ],
            scenes: const [],
            peerNames: const {'10.0.0.1': 'Home-NAS'},
            outboundMetrics: {
              if (live) 'proxy': {'up_bps': 12},
            },
            busy: false,
            targetTitle: (n) => n,
            onSetDefault: (n) => switched = n,
            onDelete: (_) {},
            onImport: () {},
            onRefresh: (_) {},
            onPickNode: (_, _) {},
            onManage: (_, _) {},
          ),
        ),
      ),
    ),
  );
  setUp(() {
    tested = null;
    switched = null;
    testedGroup = null;
    latency = LatencyController(({group, nodes}) async {
      tested = nodes;
      testedGroup = group;
      return {'groups': []};
    });
    addTearDown(latency.dispose);
  });
  testWidgets('source filter and subscription test do not change default', (
    t,
  ) async {
    await t.pumpWidget(panel(subscription: true));
    await t.tap(key('route-source'));
    await t.pumpAndSettle();
    await t.tap(find.text('订阅'));
    await t.pumpAndSettle();
    expect(key('exit-row-direct'), findsNothing);
    expect(find.text('SUB · 3 节点'), findsOneWidget);
    await t.ensureVisible(key('probe-sub:demo'));
    await t.tap(key('probe-sub:demo'));
    expect(testedGroup, 'sub:demo');
    expect(switched, isNull);
    await t.tap(key('locate-current'));
    await t.pumpAndSettle();
    expect(key('exit-row-direct'), findsOneWidget);
    await t.pump(const Duration(seconds: 2));
  });
  testWidgets('direct first, peer fold, scoped probes and locate', (t) async {
    await t.pumpWidget(panel());
    expect(
      t.getTopLeft(key('exit-row-direct')).dy,
      lessThan(t.getTopLeft(key('exit-row-proxy')).dy),
    );
    expect(key('fold-10.0.0.2'), findsNothing);
    await t.ensureVisible(key('latency-proxy'));
    await t.tap(key('latency-proxy'));
    expect(tested, ['proxy']);
    expect(switched, isNull);
    await t.ensureVisible(key('probe-peer-10.0.0.1'));
    await t.tap(key('probe-peer-10.0.0.1'));
    expect(tested, ['peer-0', 'peer-1']);
    await t.tap(key('fold-10.0.0.1'));
    await t.pump();
    expect(key('exit-row-peer-1'), findsNothing);
    await t.enterText(key('route-search'), 'proxy');
    await t.pump();
    await t.tap(key('locate-current'));
    await t.pumpAndSettle();
    expect(key('exit-row-peer-1'), findsOneWidget);
    expect(t.widget<TextField>(key('route-search')).controller!.text, isEmpty);
    await t.ensureVisible(key('probe-current'));
    await t.tap(key('probe-current'));
    expect(tested, ['peer-1']);
    await t.ensureVisible(key('fold-auto'));
    await t.tap(key('fold-auto'));
    await t.pumpAndSettle();
    await t.ensureVisible(key('probe-auto'));
    await t.tap(key('probe-auto'));
    expect(testedGroup, 'auto');
    await t.pump(const Duration(seconds: 2));
  });
  testWidgets(
    'multi-keyword search and traffic retention expire without polling',
    (t) async {
      await t.pumpWidget(panel());
      await t.enterText(key('route-search'), 'nas PEER 10.0 1081');
      await t.pump();
      expect(key('exit-row-peer-1'), findsOneWidget);
      expect(key('exit-row-peer-0'), findsNothing);
      await t.enterText(key('route-search'), '');
      await t.pump();
      await t.tap(key('route-active'));
      await t.pump();
      expect(key('exit-row-direct'), findsNothing);
      await t.pumpWidget(panel(live: false));
      expect(key('exit-row-proxy'), findsOneWidget);
      await t.pump(const Duration(seconds: 3));
      expect(key('exit-row-proxy'), findsNothing);
      await t.pumpWidget(panel(count: 8));
      expect(key('route-search'), findsOneWidget);
      expect(key('exit-row-direct'), findsNothing);
      await t.ensureVisible(key('route-active'));
      await t.tap(key('route-active'));
      await t.pumpAndSettle();
      expect(key('exit-row-direct'), findsOneWidget);
    },
  );
  testWidgets('paused, narrow and remote read-only layouts', (t) async {
    for (final w in [200.0, 280.0, 380.0, 480.0, 565.0, 760.0]) {
      await t.pumpWidget(panel(width: w, paused: true));
      expect(t.takeException(), isNull);
    }
    expect(find.textContaining('系统接管已暂停'), findsOneWidget);
    await t.pumpWidget(panel(readOnly: true));
    await t.tap(key('exit-row-direct'));
    expect(switched, isNull);
    expect(key('probe-direct'), findsNothing);
    expect(key('more-proxy'), findsNothing);
    expect(key('import-subscription'), findsNothing);
  });
  test(
    'partial results preserve other lines and the last group decision',
    () async {
      final controller = LatencyController(
        ({nodes, group}) async => {
          'groups': [
            {
              'name': group ?? 'outbounds',
              'fastest': 'a',
              'nodes': [
                {'name': 'a', 'latency_ms': group == null ? 12 : 3},
                if (group != null) {'name': 'b', 'latency_ms': 4},
              ],
            },
          ],
        },
      );
      addTearDown(controller.dispose);
      await controller.measure(const LatencyTarget.group('auto'));
      await controller.measure(LatencyTarget.node('a'));
      expect(controller['a']?.ms, 12);
      expect(controller['b']?.ms, 4);
      expect(controller['auto']?.fastest, 'a');
      expect(controller['auto']?.ms, 3);
    },
  );
}
