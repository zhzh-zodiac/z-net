import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/latency.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/target_picker.dart';

const hk = 'sub:demo/hk-01';
const sg = 'sub:demo/sg-01';

void main() {
  late MockDaemonClient client;
  late List<Map<String, dynamic>> subs;
  late Map<String, dynamic> sub;
  late LatencyController latency;
  late Completer<void> gate;
  late List<String> calls;

  setUp(() async {
    client = MockDaemonClient();
    subs = await client.subscriptionList();
    sub = subs.first;
    gate = Completer<void>();
    calls = [];
    latency = LatencyController(({group, nodes}) async {
      calls.add(group ?? nodes?.join(',') ?? 'all');
      await gate.future;
      return client.urltest(group: group, nodes: nodes);
    })..syncSubscriptions(subs);
  });
  tearDown(() => latency.dispose());

  test('fixed target wins over whole and regional locks', () {
    LatencyTarget? resolve(String target) =>
        subscriptionLatencyTarget(sub, target);
    expect(resolve('sub:demo')?.group, 'sub:demo');
    expect(resolve('sub:demo:hk')?.group, 'sub:demo:hk');
    sub['select_mode'] = 'manual-select';
    sub['selected_node'] = sg;
    expect(resolve('sub:demo')?.nodes, [sg]);
    expect(resolve('sub:demo:hk')?.group, 'sub:demo:hk');
    expect(resolve(hk)?.nodes, [hk]);
    sub['region_selections']['hk'] = hk;
    expect(resolve('sub:demo:hk')?.nodes, [hk]);
    expect(resolve('sub:demo:jp'), isNull);
    expect(resolve('sub:demo/missing'), isNull);
    sub['enabled'] = false;
    expect(resolve(hk), isNull);
  });

  test(
    'removed manual selections fall back within the selected group only',
    () {
      sub['select_mode'] = 'manual-select';
      sub['selected_node'] = 'sub:demo/removed';
      sub['region_selections']['sg'] = 'sub:demo/removed';
      expect(subscriptionLockedNode(sub, null), hk);
      expect(subscriptionLockedNode(sub, 'sg'), sg);
      expect(subscriptionLatencyTarget(sub, 'sub:demo')?.nodes, [hk]);
      expect(subscriptionLatencyTarget(sub, 'sub:demo:sg')?.nodes, [sg]);
      expect(subscriptionLatencyTarget(sub, 'sub:demo/removed'), isNull);
      expect(
        formatTarget('sub:demo:sg', subscriptions: subs).subtitle,
        '新加坡 01',
      );
      sub['region_groups'] = false;
      expect(subscriptionLatencyTarget(sub, 'sub:demo:sg'), isNull);
    },
  );

  test(
    'cached node timestamps stay separate from the group decision',
    () async {
      final controller = LatencyController(
        ({group, nodes}) async => {
          'groups': [
            {
              'name': 'sub:demo',
              'tested_at_millis': 500,
              'fastest': hk,
              'nodes': [
                {'name': hk, 'tested_at_millis': 100, 'latency_ms': 18},
                {'name': sg, 'tested_at_millis': 103, 'available': false},
              ],
            },
          ],
        },
      )..syncSubscriptions(subs);
      addTearDown(controller.dispose);
      await controller.measure(const LatencyTarget.all());
      expect(controller[hk]?.at, 100);
      expect(controller[sg]?.at, 103);
      expect(controller['sub:demo']?.at, 500);
      subscriptionNodes(sub).first
        ..['tested_at_millis'] = 120
        ..['latency_ms'] = 49;
      controller.syncSubscriptions(subs);
      await controller.measure(const LatencyTarget.all());
      expect(controller[hk], (ms: 49, at: 120, fastest: null));
    },
  );

  test(
    'old services do not advance the last test time on a global check',
    () async {
      final controller = LatencyController(
        ({group, nodes}) async => {
          'groups': [
            {
              'name': 'outbounds',
              'tested_at_millis': nodes == null ? 500 : 100,
              'nodes': [
                {'name': hk, 'latency_ms': 21},
              ],
            },
          ],
        },
      )..syncSubscriptions(subs);
      addTearDown(controller.dispose);
      await controller.measure(LatencyTarget.node(hk));
      await controller.measure(const LatencyTarget.all());
      expect(controller[hk]?.at, 100);
    },
  );

  test(
    'overlapping batches share busy state without blocking unrelated nodes',
    () async {
      const whole = LatencyTarget.group('sub:demo');
      const region = LatencyTarget.group('sub:demo:hk');
      final one = LatencyTarget.node(hk);
      final other = LatencyTarget.node(sg);
      const all = LatencyTarget.all();
      final pending = latency.measure(region);
      expect(latency.running(region), isTrue);
      expect(latency.running(one), isTrue);
      expect(latency.running(other), isFalse);
      expect(latency.canTest(whole), isFalse);
      expect(latency.canTest(other), isTrue);
      await latency.measure(one);
      await latency.measure(whole);
      await latency.measure(all);
      await latency.measure(const LatencyTarget.nodes([sg, hk]));
      final concurrent = latency.measure(other);
      expect(calls, ['sub:demo:hk', sg]);
      gate.complete();
      await Future.wait([pending, concurrent]);
      expect(latency.canTest(whole), isTrue);
      expect(latency[sg]?.ms, 24);
      expect(latency[hk]?.ms, 32);
      expect(latency['sub:demo'], isNull);
      expect(latency['sub:demo:hk']?.ms, 32);
    },
  );

  test('empty filters never turn into an all-lines request', () async {
    await latency.measure(const LatencyTarget.nodes([]));
    expect(calls, isEmpty);
    final all = latency.measure(const LatencyTarget.all());
    expect(latency.canTest(LatencyTarget.node(hk)), isFalse);
    expect(latency.running(LatencyTarget.node(sg)), isTrue);
    gate.complete();
    await all;
    expect(calls, ['all']);
    expect(latency['sub:demo']?.fastest, hk);
  });

  test(
    'stale subscription polls do not undo retests, newer failures are visible',
    () async {
      gate.complete();
      await latency.measure(LatencyTarget.node(hk));
      final at = latency[hk]!.at!;
      final node = subscriptionNodes(sub).first;
      node['tested_at_millis'] = at - 1;
      latency.syncSubscriptions(subs);
      expect(latency[hk]?.ms, 24);
      node['tested_at_millis'] = at + 1;
      node['available'] = false;
      latency.syncSubscriptions(subs);
      expect(latency[hk], isNotNull);
      expect(latency[hk]?.ms, isNull);
      latency.syncSubscriptions([]);
      expect(latency[hk], isNull);
    },
  );

  test('late response cannot replace a refreshed subscription', () async {
    final pending = latency.measure(LatencyTarget.node(hk));
    sub['fetched_at_millis']++;
    subscriptionNodes(sub).first['latency_ms'] = 101;
    latency.syncSubscriptions(subs);
    gate.complete();
    await pending;
    expect(latency[hk]?.ms, 101);
    expect(latency.canTest(LatencyTarget.node(hk)), isTrue);
  });

  test(
    'a newer poll updates a node without rewriting the group snapshot',
    () async {
      const group = LatencyTarget.group('sub:demo');
      final controller = LatencyController(({group, nodes}) async {
        await gate.future;
        return {
          'groups': [
            {
              'name': group,
              'tested_at_millis': 100,
              'fastest': hk,
              'nodes': [
                {'name': hk, 'latency_ms': 17, 'available': true},
                {'name': sg, 'latency_ms': 33, 'available': true},
              ],
            },
          ],
        };
      })..syncSubscriptions(subs);
      addTearDown(controller.dispose);
      final pending = controller.measure(group);
      subscriptionNodes(sub).first
        ..['tested_at_millis'] = 101
        ..['latency_ms'] = 48;
      controller.syncSubscriptions(subs);
      gate.complete();
      await pending;
      expect(controller[hk]?.ms, 48);
      expect(controller[group.name!], (ms: 17, at: 100, fastest: hk));
    },
  );

  test('empty and untriggered replies clear pending and allow retry', () async {
    final target = LatencyTarget.node(hk);
    final responses = [
      {'triggered': false},
      {'groups': []},
      await client.urltest(nodes: [hk]),
    ];
    final controller = LatencyController(
      ({group, nodes}) async => responses.removeAt(0),
    )..syncSubscriptions(subs);
    addTearDown(controller.dispose);
    for (var i = 0; i < 2; i++) {
      await controller.measure(target);
      expect(controller.errorFor(target), isNotNull);
      expect(controller.canTest(target), isTrue);
      expect(controller[hk]?.ms, 32);
    }
    await controller.measure(target);
    expect(controller[hk]?.ms, 24);
    expect(controller.errorFor(target), isNull);
  });

  test('unavailable and untested nodes are distinct, including zero ms', () {
    final nodes = subscriptionNodes(sub);
    nodes.first
      ..remove('latency_ms')
      ..['available'] = false;
    nodes[1]['latency_ms'] = 0;
    sub['fetched_at_millis']++;
    latency.syncSubscriptions(subs);
    expect(latency[hk], isNull);
    expect(latency[sg]?.ms, 0);
  });
}
