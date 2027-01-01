import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/mesh/mesh_layout.dart';
import 'package:znet_flutter/mesh_topology.dart';
import 'mesh_fixture.dart';

MeshSnapshot loadFixture(MeshFixture sample) => MeshSnapshot(
  local: '7001',
  name: 'local',
  ip: '10.20.0.1',
  peers: sample.peers,
  rows: (sample.center['rows'] as List).cast<MeshRow>(),
);

void main() {
  test('legacy P2P is not a route under latency-first or unknown policy', () {
    final c = MeshController();
    addTearDown(c.dispose);
    final row = <String, dynamic>{'peer_id': 2, 'cost': 'p2p'};
    for (final policy in [true, null, false]) {
      c.syncLocal({'latency_first': policy}, peers: [row]);
      expect(c.snapshot.path('2'), policy == false ? 'P2P 直连' : '路径待确认');
    }
    c.syncLocal(
      {'latency_first': true},
      peers: [
        {...row, 'route_kind': 'direct'},
      ],
    );
    expect(c.snapshot.path('2'), 'P2P 直连');
  });

  test(
    'stale routes keep their original time and do not block fresh reports',
    () async {
      final c = MeshController();
      addTearDown(c.dispose);
      final f = meshFixture(8);
      final status = {...f.status, 'local_read_at': 1234};
      c.syncLocal(status);
      c.syncLocal(status);
      final stale = {...status, 'overlay_snapshot_fresh': false, 'peers': []};
      c.syncLocal(stale);
      var calls = 0;
      c.attach(() async {
        if (++calls == 1) throw StateError('mesh_query_failed');
        return f.center;
      }, true);
      c.changeView(MeshView.matrix);
      await Future<void>.delayed(Duration.zero);
      expect(c.failed, isTrue);
      await c.refresh();
      expect(calls, 2);
      expect(c.failed, isFalse);
      expect(c.snapshot.bilateral, 22);
      expect(c.snapshot.path('7006'), '路径待确认');
      expect(c.snapshot.nodes['7006']!.actionable, isFalse);
      expect(c.localAt?.millisecondsSinceEpoch, 1234);
      c.attach(() async {
        calls++;
        return f.center;
      }, false);
      await c.refresh();
      expect(calls, 2);
      c.syncLocal({...stale, 'overlay_running': false});
      expect(c.hasCenter, isFalse);
      expect(c.view, MeshView.local);
    },
  );

  test('peer-center directed readings and absent row stay independent', () {
    final g = loadFixture(meshFixture(8));
    expect(
      (g.bilateral, g.single, g.count('7008', 2), g.count('7001', 2)),
      (22, 0, 7, 6),
    );
    expect(g.read('7001', '7006').ms, 708);
    expect(g.read('7006', '7001').ms, 478);
    expect(g.relation('7001', '7007'), '未见直连');
    expect(g.read('7001', '7007').mark, '—');
    final partial = loadFixture(meshFixture(8, scenario: 'partial'));
    expect((partial.bilateral, partial.single), (19, 3));
    expect(partial.read('7007', '7006').mark, '···');
    expect(partial.read('7007', '7007').mark, '·');
    expect(partial.relation('7006', '7007'), '单侧上报');
    expect(partial.relation('7001', '7007'), '缺报，无法确认');
  });
  test('zero, null, conflicting records, unreported neighbor, self', () {
    final g = MeshSnapshot(
      local: '1',
      name: 'local',
      ip: '',
      peers: [],
      rows: [
        {
          'node_id': '1',
          'direct_peers': <MeshRow>[
            {'node_id': '2', 'latency_ms': 0},
            {'node_id': '1', 'latency_ms': 1},
            {'node_id': '3', 'latency_ms': 7},
            {'node_id': '3', 'latency_ms': 8},
            {'node_id': '4', 'latency_ms': null},
          ],
        },
        {
          'node_id': '2',
          'direct_peers': <MeshRow>[
            {'node_id': '1'},
          ],
        },
        {'node_id': '4', 'direct_peers': []},
      ],
    );
    expect(g.read('1', '2').ms, 0);
    expect(g.read('2', '1').mark, '缺值');
    expect(g.read('1', '3').mark, '冲突');
    expect(g.read('3', '1').mark, '···');
    expect(g.read('4', '1').mark, '—');
    expect(g.nodes.length, 4);
    expect((g.bilateral, g.single), (1, 2));
    expect(g.edges.length, 3);
  });
  test(
    'legacy hostname hop, missing address, duplicate IP and latency-first',
    () {
      final raw = <MeshRow>[
        {'peer_id': 1, 'hostname': 'public-relay', 'cost': 'p2p'},
        {
          'peer_id': 2,
          'hostname': 'A',
          'vip': '10.1.1.2',
          'next_hop_peer_id': 1,
          'next_hop_hostname': 'public-relay',
          'cost': 'relay',
        },
        {
          'peer_id_text': '16640299489933177212',
          'hostname': 'A',
          'vip': '10.1.1.2/24',
          'cost': 'p2p',
          'route_kind': 'unknown',
        },
      ];
      final c = MeshController();
      addTearDown(c.dispose);
      c.syncLocal({}, peers: raw);
      expect(c.snapshot.relays, isEmpty);
      expect(c.snapshot.path('2'), '下一跳未知');
      expect(c.snapshot.nodes['16640299489933177212']!.actionable, isFalse);
      expect(c.snapshot.path('16640299489933177212'), '路径待确认');
      expect(c.snapshot.nodes['2']!.label, 'A #2');
      raw[1].addAll({
        'cost': 'p2p',
        'route_kind': 'relay',
        'route_next_hop_id': '1',
      });
      c.syncLocal({}, peers: raw.reversed.toList());
      expect(c.snapshot.via('1').single.id, '2');
      raw.first['offline'] = true;
      c.syncLocal({}, peers: raw);
      expect(c.snapshot.path('2'), '路径待确认');
      expect(c.snapshot.via('1'), isEmpty);
    },
  );
  test('dual relay coverage is based on two independent reports', () {
    final crowd = loadFixture(meshFixture(50, scenario: 'crowd'));
    expect((crowd.count('7008', 2), crowd.bilateral), (40, 238));
    expect(loadFixture(meshFixture(52, scenario: 'dual')).bilateral, 308);
    final split = loadFixture(meshFixture(52, scenario: 'split'));
    expect(split.hasDual, isTrue);
    expect(
      (split.bilateral, split.count('7008', 2), split.count('7052', 2)),
      (286, 42, 36),
    );
    final terminals = split.nodes.keys.where((id) => !split.nodes[id]!.relay);
    expect(
      [
        for (final key in ['共同直连', '仅第一台', '仅第二台', '均未列出'])
          terminals.where((i) => split.group(i) == key).length,
      ],
      [30, 12, 6, 2],
    );
  });
  test('local hub scenarios and stable slots after metrics-only refresh', () {
    final c = MeshController();
    addTearDown(c.dispose);
    final s = meshFixture(54);
    c.syncLocal(s.status);
    final base = MeshGeometry.local(
      c.snapshot,
      c.localSeats,
      const Size(800, 480),
    );
    expect(c.snapshot.via('7052').length, 11);
    expect(c.snapshot.via('7053').length, 11);
    expect(c.snapshot.via('7054').length, 7);
    expect(c.snapshot.path('7051'), '下一跳未知');
    expect(
      base.seats['7001']!.box.center.dy,
      greaterThan(base.size.height / 2),
    );
    for (final row in s.peers) {
      row['latency_ms'] = 1;
    }
    c.syncLocal(s.status, peers: s.peers.reversed.toList());
    final updated = MeshGeometry.local(
      c.snapshot,
      c.localSeats,
      const Size(800, 480),
    );
    for (final id in base.seats.keys) {
      expect(updated.seats[id]!.box, base.seats[id]!.box);
    }
    for (final hubs in [0, 1, 2, 3]) {
      final peers = <MeshRow>[
        for (var i = 0; i < 16; i++)
          {
            'peer_id_text': 't$i',
            'route_kind': hubs == 0 ? 'direct' : 'relay',
            if (hubs > 0) 'route_next_hop_id': 'r${i % hubs}',
          },
        for (var i = 0; i < hubs; i++)
          {'peer_id_text': 'r$i', 'route_kind': 'direct'},
      ];
      c.syncLocal({}, peers: peers);
      final layout = MeshGeometry.local(
        c.snapshot,
        c.localSeats,
        const Size(800, 480),
      );
      expect(layout.seats.length, 17 + hubs);
      expect(
        layout.seats[c.snapshot.local]!.box.center.dy,
        hubs == 0 ? equals(240.0) : greaterThan(400.0),
      );
    }
  });
  test('dense local paths bend around unrelated relay labels', () {
    for (final n in [8, 50, 52, 54]) {
      final g = loadFixture(
        meshFixture(n, scenario: n == 50 ? 'crowd' : 'normal'),
      );
      final layout = MeshGeometry.local(
        g,
        g.sorted.skip(1).toList(),
        const Size(1060, 650),
      );
      for (final entry in layout.seats.entries) {
        if (entry.key == g.local) continue;
        final from = layout.seats[g.nodes[entry.key]!.hop ?? g.local]!;
        final to = entry.value;
        final avoid = layout.seats.values
            .where((s) => s.hub && s != from && s != to)
            .map((s) => s.box)
            .toList();
        final path = localWire(from.port, to.port, avoid);
        expect(path.first, from.port);
        expect(path.last, to.port);
        for (var i = 1; i < path.length; i++) {
          for (var k = 0; k <= 100; k++) {
            final p = Offset.lerp(path[i - 1], path[i], k / 100)!;
            expect(
              avoid.any((b) => b.contains(p)),
              isFalse,
              reason: '$n / ${entry.key}',
            );
          }
        }
      }
    }
  });

  test('direct paths do not line up with the central relay', () {
    final graph = loadFixture(meshFixture(8));
    final layout = MeshGeometry.local(
      graph,
      graph.sorted.skip(1).toList(),
      const Size(1100, 640),
    );
    final host = layout.seats[graph.local]!.port;
    final hub = layout.seats[graph.relays.single]!.box;
    for (final seat in layout.seats.values.where((s) => !s.hub)) {
      final direction = seat.port - host;
      if (seat.port.dy >= hub.center.dy) continue;
      final t = (hub.center.dy - host.dy) / direction.dy;
      expect(hub.contains(host + direction * t), isFalse);
    }
  });

  test('dual relay protection follows the hubs at compact sizes', () {
    final graph = loadFixture(meshFixture(52, scenario: 'split'));
    final layout = MeshGeometry.global(
      graph,
      graph.sorted,
      const Size(564, 390),
      dual: true,
      compactDetails: true,
    );
    final shield = layout.shield!;
    for (final seat in layout.seats.values) {
      expect(shield.overlaps(seat.box), seat.hub);
    }
  });

  test('no overlapping targets at 3, 8, 16, 50, 52 and 54 nodes', () {
    for (final n in [3, 8, 16, 50, 52, 54]) {
      final s = meshFixture(n);
      final g = loadFixture(s);
      for (final size in [
        const Size(340, 270),
        const Size(564, 390),
        const Size(788, 448),
        const Size(960, 650),
      ]) {
        for (final layout in [
          MeshGeometry.global(g, g.sorted, size, dual: n == 52),
          MeshGeometry.global(
            g,
            g.sorted,
            size,
            dual: n == 52,
            compactDetails: true,
          ),
          MeshGeometry.local(g, g.sorted.skip(1).toList(), size),
          MeshGeometry.local(g, g.sorted.skip(1).toList(), size, branch: true),
        ]) {
          final boxes = layout.seats.values.map((s) => s.box).toList();
          expect(boxes.length, n);
          for (final (i, b) in boxes.indexed) {
            expect(b.intersect(Offset.zero & layout.size), b);
            expect(
              boxes.skip(i + 1).any(b.overlaps),
              isFalse,
              reason: '$n $size box $i',
            );
          }
        }
      }
    }
  });
  test(
    'one pending read, independent expiry, recovery and stale sessions',
    () async {
      final c = MeshController();
      addTearDown(c.dispose);
      final s = meshFixture(8);
      var calls = 0;
      final first = Completer<MeshRow>();
      c.syncLocal(s.status);
      c.attach(() {
        calls++;
        return first.future;
      }, true);
      c.changeView(MeshView.global);
      c.changeView(MeshView.matrix);
      await Future<void>.delayed(Duration.zero);
      await c.refresh();
      expect(calls, 1);
      first.complete(s.center);
      await Future<void>.delayed(Duration.zero);
      expect(c.snapshot.bilateral, 22);
      c.select('7001', '7006');
      c.changeView(MeshView.local);
      expect(c.selected, '7006');
      c.changeView(MeshView.matrix);
      expect(c.target, '7006');
      c.attach(() async => throw TimeoutException('mesh_timeout'), true);
      await c.refresh();
      expect(c.expired, isTrue);
      expect(c.snapshot.bilateral, 22);
      expect(c.stale, isFalse);
      c.attach(() async => s.center, true);
      await c.refresh();
      expect(c.failed, isFalse);
      c.syncLocal({...s.status, 'overlay_snapshot_fresh': false, 'peers': []});
      expect(c.snapshot.nodes['7006']!.pending, isTrue);
      expect(c.snapshot.bilateral, 22);
      c.syncLocal(s.status);
      final last = Completer<MeshRow>();
      c.attach(() => last.future, true);
      final pending = c.refresh();
      c.syncLocal({...s.status, 'mesh_session': 'new'});
      last.complete(s.center);
      await pending;
      expect(c.view, MeshView.local);
      expect(c.hasCenter, isFalse);
      expect(c.target, isNull);
    },
  );
  test('unsupported capability stops further polling', () async {
    final c = MeshController();
    addTearDown(c.dispose);
    c.syncLocal(meshFixture(3).status);
    var calls = 0;
    c.attach(() async {
      calls++;
      throw StateError('mesh_unsupported');
    }, true);
    c.changeView(MeshView.global);
    await c.refresh();
    await c.refresh();
    expect(calls, 1);
    expect(c.supported, isFalse);
  });
}
