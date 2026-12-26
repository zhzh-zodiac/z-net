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
