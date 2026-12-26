import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

const hk = 'sub:demo/hk-01';
const sg = 'sub:demo/sg-01';

class _Client extends MockDaemonClient {
  final requests = <Map<String, dynamic>>[];
  Completer<void>? gate;
  bool unavailable = false;
  bool failRequest = false;

  @override
  Future<Map<String, dynamic>> urltest({
    String? group,
    List<String>? nodes,
  }) async {
    requests.add({'group': ?group, 'nodes': ?nodes});
    await gate?.future;
    if (failRequest) throw const DaemonException('连接失败');
    final result = await super.urltest(group: group, nodes: nodes);
    if (unavailable) {
      final g = result['groups'].first;
      g['nodes'].first['latency_ms'] = null;
      g['nodes'].first['available'] = false;
      g['fastest'] = null;
    }
    return result;
  }

  Future<void> setScene(String target, {bool enabled = false}) async {
    await upsertScene({
      ...(await sceneList()).first,
      'enabled': enabled,
      'outbound': target,
    });
  }
}

Finder key(String k) => find.byKey(Key(k));
Finder inside(Finder parent, String text) =>
    find.descendant(of: parent, matching: find.text(text));
Future<void> tap(WidgetTester t, Finder f) async {
  await t.ensureVisible(f);
  await t.tap(f);
  await t.pumpAndSettle();
}

Future<void> open(
  WidgetTester t,
  MockDaemonClient c, {
  Size size = const Size(1280, 1000),
}) async {
  t.view.physicalSize = size;
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.resetPhysicalSize);
  addTearDown(t.view.resetDevicePixelRatio);
  await t.pumpWidget(ZnetApp(client: c));
  await t.pumpAndSettle();
}

Future<void> manage(WidgetTester t) async {
  await tap(t, key('more-sub:demo'));
  await tap(t, key('manage-subscription-demo'));
}

void main() {
  testWidgets(
    'picker node, region, filter and whole probes never select a node',
    (t) async {
      final c = _Client();
      await c.exitSet('Direct');
      await open(t, c);
      await tap(t, key('pick-subscription-demo'));
      expect(c.requests, isEmpty);
      await tap(t, key('probe-node-$hk'));
      expect(inside(key('probe-node-$hk'), '24 ms'), findsOneWidget);
      await tap(t, find.widgetWithText(ChoiceChip, '新加坡'));
      await tap(t, find.text('测新加坡 (1)'));
      await t.enterText(key('target-search'), '香港');
      await t.pumpAndSettle();
      await tap(t, find.text('测筛选结果 (0)'));
      expect(c.requests, hasLength(2));
      await tap(t, find.widgetWithText(ChoiceChip, '全部'));
      await tap(t, find.text('测筛选结果 (1)'));
      await t.enterText(key('target-search'), '');
      await t.pumpAndSettle();
      await tap(t, find.text('测全部 (3)'));
      expect(c.requests, [
        {
          'nodes': [hk],
        },
        {'group': 'sub:demo:sg'},
        {
          'nodes': [hk],
        },
        {'group': 'sub:demo'},
      ]);
      expect(find.byType(AlertDialog), findsOneWidget);
      expect((await c.status())['exit'], 'Direct');
      expect((await c.subscriptionList()).first['select_mode'], 'auto-urltest');
    },
  );

  testWidgets(
    'scene target picker limits search to each subscription and preserves the draft',
    (t) async {
      final c = _Client();
      await c.subscriptionUpsert({
        'id': 'other',
        'name': '第二订阅',
        'url': 'https://example.com/test',
        'region_groups': true,
      });
      await open(t, c);
      await tap(t, key('edit-scene-company-vpn'));
      await tap(t, key('edit-outbound'));
      await t.enterText(key('target-search'), '香港 anytls');
      await t.pumpAndSettle();
      await tap(t, key('probe-batch-sub:demo'));
      expect(c.requests.single, {
        'nodes': [hk],
      });
      expect(inside(key('probe-node-$hk'), '24 ms'), findsOneWidget);
      expect(
        inside(key('probe-node-sub:other/hk-01'), '32 ms'),
        findsOneWidget,
      );
      await tap(t, key('probe-node-$hk'));
      expect(find.text('香港 anytls'), findsOneWidget);
      await tap(t, key('target-option-$hk'));
      expect(inside(key('probe-target-$hk'), '24 ms'), findsOneWidget);
      await tap(t, key('probe-target-$hk'));
      expect(find.byType(AlertDialog), findsNothing);
      expect((await c.sceneList()).first['outbound'], 'docker-atrust');
      expect((await c.subscriptionList()).first['select_mode'], 'auto-urltest');
      await tap(t, key('save-scene'));
      expect((await c.sceneList()).first['outbound'], hk);
      expect(inside(key('scene-company-vpn'), '24 ms'), findsOneWidget);
    },
  );

  testWidgets(
    'a slow scene probe can finish in an open picker and cannot toggle or select',
    (t) async {
      final c = _Client()..gate = Completer<void>();
      await c.setScene(hk);
      await c.exitSet(hk);
      await open(t, c);
      final sceneProbe = key('probe-target-$hk');
      await t.tap(sceneProbe);
      await t.pump();
      expect(inside(sceneProbe, '测速中'), findsOneWidget);
      await t.tap(sceneProbe);
      await t.pump();
      expect((await c.sceneList()).first['enabled'], isFalse);
      final pick = key('pick-subscription-demo');
      await t.ensureVisible(pick);
      await t.tap(pick);
      await t.pump();
      await t.pump(const Duration(milliseconds: 400));
      final probe = key('probe-node-$hk');
      expect(inside(probe, '测速中'), findsOneWidget);
      await t.tap(probe);
      await t.pump();
      expect(c.requests, hasLength(1));
      expect(find.byType(AlertDialog), findsOneWidget);
      await t.enterText(key('target-search'), '香港');
      await t.pump();
      c.gate!.complete();
      await t.pumpAndSettle();
      expect(inside(probe, '24 ms'), findsOneWidget);
      expect(key('target-option-$sg'), findsNothing);
      await tap(t, find.text('取消'));
      expect(inside(key('probe-current'), '24 ms'), findsOneWidget);
      expect(inside(key('probe-sub:demo'), '24 ms'), findsOneWidget);
      await manage(t);
      expect(inside(probe, '24 ms'), findsOneWidget);
      expect((await c.status())['exit'], hk);
      expect((await c.subscriptionList()).first['select_mode'], 'auto-urltest');
    },
  );

  testWidgets(
    'closing picker during a probe and selecting another node is safe',
    (t) async {
      final c = _Client()..gate = Completer<void>();
      await open(t, c);
      await tap(t, key('pick-subscription-demo'));
      await t.tap(key('probe-node-$hk'));
      await t.pump();
      await t.tap(key('target-option-$sg'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 400));
      expect(find.byType(AlertDialog), findsNothing);
      expect((await c.subscriptionList()).first['selected_node'], sg);
      c.gate!.complete();
      await t.pumpAndSettle();
      await tap(t, key('pick-subscription-demo'));
      expect(inside(key('probe-node-$hk'), '24 ms'), findsOneWidget);
      expect((await c.subscriptionList()).first['selected_node'], sg);
    },
  );

  testWidgets(
    'detail filtered and failed probes are retryable, independent from refresh',
    (t) async {
      final c = _Client();
      await open(t, c);
      await manage(t);
      await t.enterText(key('subscription-search'), 'anytls 香港');
      await t.pumpAndSettle();
      await tap(t, find.text('测筛选结果 (1)'));
      expect(c.requests.single, {
        'nodes': [hk],
      });
      c.unavailable = true;
      final probe = key('probe-node-$hk');
      await tap(t, probe);
      expect(inside(probe, '失败 · 重试'), findsOneWidget);
      c.unavailable = false;
      c.failRequest = true;
      await tap(t, probe);
      expect(inside(probe, '失败 · 重试'), findsOneWidget);
      c.failRequest = false;
      await tap(t, probe);
      expect(inside(probe, '24 ms'), findsOneWidget);
      expect((await c.subscriptionList()).first['select_mode'], 'auto-urltest');
      await tap(t, find.text('刷新订阅'));
      expect(c.requests, hasLength(4));
      expect(inside(probe, '32 ms'), findsOneWidget);
    },
  );

  testWidgets(
    'regional manual lock probes just the node, automatic group probes its scope',
    (t) async {
      final c = _Client();
      await c.setScene('sub:demo:hk', enabled: true);
      await c.subscriptionSelect(
        id: 'demo',
        region: 'hk',
        mode: 'manual-select',
        node: hk,
      );
      await c.exitSet('sub:demo:hk');
      await open(t, c);
      expect(key('probe-target-Direct'), findsNothing);
      await tap(t, key('probe-target-sub:demo:hk'));
      await tap(t, key('probe-current'));
      await tap(t, key('probe-sub:demo'));
      expect((await c.sceneList()).first['enabled'], isTrue);
      await tap(t, key('scene-group-details-sub:demo'));
      expect(key('probe-target-direct'), findsNothing);
      await tap(t, key('probe-target-sub:demo'));
      await tap(t, key('scene-group-sub-edit-sub:demo-proxy'));
      await tap(t, key('probe-target-sub:demo'));
      expect(c.requests, [
        for (int i = 0; i < 3; i++)
          {
            'nodes': [hk],
          },
        {'group': 'sub:demo'},
        {'group': 'sub:demo'},
      ]);
      expect((await c.subscriptionList()).first['region_selections'], {
        'hk': hk,
      });
    },
  );

  testWidgets(
    'capture sheet can retest without opening the picker or applying rules',
    (t) async {
      final c = _Client();
      await c.setScene(sg);
      await open(t, c);
      final before = await c.sceneList();
      await tap(t, key('capture-active-targets'));
      await tap(t, key('capture-mode-append'));
      final probe = key('probe-target-$sg').last;
      await tap(t, probe);
      expect(c.requests.single, {
        'nodes': [sg],
      });
      expect(inside(probe, '24 ms'), findsOneWidget);
      expect(key('target-search'), findsNothing);
      expect(await c.sceneList(), before);
    },
  );

  testWidgets('late results cannot leak across daemon sessions', (t) async {
    final first = _Client()..gate = Completer<void>();
    final second = _Client();
    await first.setScene(hk);
    await second.setScene(hk);
    await open(t, first);
    await t.tap(key('probe-target-$hk'));
    await t.pump();
    await t.pumpWidget(ZnetApp(client: second));
    first.gate!.complete();
    await t.pumpAndSettle();
    expect(inside(key('probe-target-$hk'), '32 ms'), findsOneWidget);
    expect(second.requests, isEmpty);
  });
}
