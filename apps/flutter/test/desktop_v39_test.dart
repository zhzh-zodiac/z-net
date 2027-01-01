import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/device_snapshot.dart';
import 'package:znet_flutter/mesh_topology.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/theme.dart';

class _HealthClient extends MockDaemonClient {
  bool offline = false, conflict = false, failLines = false, stale = false;
  String instance = 'test-a';
  int probes = 0, writes = 0;
  Completer<void>? saving;
  @override
  Future<DeviceRow> status() async {
    if (offline) throw const DaemonException('offline');
    final next = await super.status();
    return {
      ...next,
      'instance_id': instance,
      'overlay_snapshot_fresh': !stale,
      if (conflict)
        'peers': [
          for (final id in [2, 3])
            {
              'peer_id': id,
              'hostname': 'studio',
              'vip': '10.144.0.2',
              'cost': 'p2p',
            },
        ],
    };
  }

  @override
  Future<List<DeviceRow>> outboundList() async {
    if (failLines) throw const DaemonException('lines');
    return super.outboundList();
  }

  @override
  Future<DeviceRow> discoverPeerExits(String peerVip) async {
    probes++;
    return super.discoverPeerExits(peerVip);
  }

  @override
  Future<DeviceRow> sharedExitUpsert(DeviceRow exit) async {
    writes++;
    await saving?.future;
    if (writes == 1) throw const DaemonException('write failed');
    return super.sharedExitUpsert(exit);
  }
}

void main() {
  final start = DateTime.utc(2026, 1, 1);
  DeviceRow data(List<DeviceRow> peers) => {
    'instance_id': 'A',
    'overlay_running': true,
    'overlay_enabled': true,
    'mesh_session': 'x',
    'local_peer_id': '1',
    'virtual_ipv4': '10.0.0.1/24',
    'peers': peers,
  };
  const peer = {
    'peer_id': 2,
    'vip': '10.0.0.2',
    'hostname': 'same',
    'cost': 'p2p',
  };
  test(
    'precision-safe credentials, CIDR collision, local IDs and missing identity',
    () {
      final snap = DeviceSnapshot();
      expect(credentialPeerId(peer), 2);
      expect(credentialPeerId({'peer_id': 2.0}), isNull);
      expect(
        credentialPeerId({
          'peer_id': 1.667e19,
          'peer_id_text': '16640299489933177212',
        }),
        '16640299489933177212',
      );
      for (final other in [
        {...peer, 'peer_id': 3, 'vip': '10.0.0.2/24'},
        {...peer, 'vip': '10.0.0.8'},
      ]) {
        snap.update(data([peer, other]), start);
        expect(snap.allows(peer), isFalse);
        expect(snap.allows(other), isFalse);
      }
      for (final other in [
        {...peer, 'peer_id': 1},
        {...peer, 'peer_id': 0},
        {...peer, 'peer_id': 1.2e19},
        {...peer, 'vip': '10.0.0.1'},
        {...peer, 'vip': '-'},
        {...peer, 'offline': true},
      ]) {
        snap.update(data([other]), start);
        expect(snap.allows(other), isFalse);
      }
      snap.update({
        ...data([peer]),
        'latency_first': true,
      }, start);
      expect(snap.allows(peer), isTrue);
      expect(snap.peers.single['route_kind'], 'unknown');
    },
  );
  test(
    'independent loss samples, hysteresis, stale history and session change',
    () {
      final snap = DeviceSnapshot();
      bool warn(int seconds, double? loss) {
        snap.update(
          data([
            {...peer, 'route_kind': 'direct', 'loss_rate': loss},
          ]),
          start.add(Duration(seconds: seconds)),
        );
        return snap.peers.single['high_loss'] == true;
      }

      for (final t in [0, 1, 2, 5, 6]) {
        expect(warn(t, .05), isFalse);
      }
      expect(warn(10, .05), isTrue);
      expect(warn(15, .03), isTrue);
      expect(warn(20, .02), isTrue);
      expect(warn(25, .02), isFalse);
      expect(warn(30, .08), isFalse);
      expect(warn(35, null), isFalse);
      expect(warn(40, .1), isFalse);
      expect(warn(45, .1), isFalse);
      final old = snap.readAt;
      snap.update({
        ...data([]),
        'overlay_snapshot_fresh': false,
      }, start.add(const Duration(minutes: 1)));
      expect(snap.readAt, old);
      expect(snap.peers, hasLength(1));
      expect(snap.allows(peer), isFalse);
      snap.update({
        ...data([]),
        'mesh_session': 'y',
        'overlay_snapshot_fresh': false,
      }, start.add(const Duration(minutes: 2)));
      expect(snap.peers, isEmpty);
      expect(snap.readAt, isNull);
    },
  );
  test(
    'relay outage invalidates affected paths and retains only prior samples',
    () {
      final snap = DeviceSnapshot();
      List<DeviceRow> rows(bool down) => [
        {
          'peer_id': 8,
          'vip': '10.0.0.8',
          'offline': down,
          'route_kind': 'direct',
        },
        for (final i in [2, 3, 4])
          {
            'peer_id': i,
            'vip': '10.0.0.$i',
            'latency_ms': down ? 1 : 60 + i,
            'route_kind': 'relay',
            'route_next_hop_id': '8',
          },
        {'peer_id': 5, 'vip': '10.0.0.5', 'route_kind': 'direct'},
      ];
      snap.update(data(rows(false)), start);
      snap.update(data(rows(true)), start.add(const Duration(seconds: 5)));
      expect(snap.issues, 4);
      for (final i in [1, 2, 3]) {
        expect(snap.peers[i]['latency_ms'], 61 + i);
        expect(snap.peers[i]['last_read_at'], start.millisecondsSinceEpoch);
        expect(snap.allows(snap.peers[i]), isFalse);
      }
      expect(snap.allows(snap.peers.last), isTrue);
      snap.update(data(rows(false)), start.add(const Duration(seconds: 10)));
      expect(snap.issues, 0);
    },
  );
  Future<void> mount(WidgetTester t, _HealthClient c) async {
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = const Size(1200, 900);
    addTearDown(t.view.reset);
    await t.pumpWidget(ZnetApp(client: c));
    await t.pumpAndSettle();
  }

  Future<void> tap(WidgetTester t, String key) async {
    final f = find.byKey(Key(key));
    await t.ensureVisible(f);
    await t.pumpAndSettle();
    await t.tap(f);
    await t.pumpAndSettle();
  }

  Future<void> poll(WidgetTester t) async {
    await t.pump(const Duration(seconds: 5));
    await t.pumpAndSettle();
  }

  testWidgets('partial read failure, daemon restart and offline are distinct', (
    t,
  ) async {
    final c = _HealthClient();
    await mount(t, c);
    await tap(t, 'nav-outbounds');
    final target = find.byKey(const Key('set-default-docker-atrust'));
    expect(target, findsOneWidget);
    c.failLines = true;
    await poll(t);
    expect(find.textContaining('读取失败，保留上次结果'), findsOneWidget);
    expect(find.textContaining('后台不可用'), findsNothing);
    expect(target, findsOneWidget);
    c.instance = 'test-b';
    await poll(t);
    expect(target, findsNothing);
    c.offline = true;
    await poll(t);
    expect(find.textContaining('后台不可用 · 上次读取'), findsOneWidget);
    c
      ..offline = false
      ..failLines = false;
    await poll(t);
    expect(target, findsOneWidget);
    expect(find.textContaining('后台不可用'), findsNothing);
  });
  testWidgets('conflicting peers never probed, recovery opens details by ID', (
    t,
  ) async {
    final c = _HealthClient()..conflict = true;
    await mount(t, c);
    await tap(t, 'nav-mesh');
    await tap(t, 'mesh-devices');
    expect(c.probes, 0);
    for (final i in [2, 3]) {
      final row = find.byKey(Key('device-row-$i'));
      expect(row, findsOneWidget);
      final action = find.descendant(
        of: row,
        matching: find.byKey(const Key('peer-speedtest-10.144.0.2')),
      );
      expect(t.widget<TextButton>(action).onPressed, isNull);
    }
    c.conflict = false;
    await poll(t);
    expect(c.probes, greaterThan(0));
    await tap(t, 'device-row-2');
    final locate = find.text('查看本机路径');
    await t.ensureVisible(locate);
    await t.tap(locate);
    await t.pumpAndSettle();
    final map = find.byType(MeshTopologyCard);
    expect(t.widget<MeshTopologyCard>(map).controller!.selected, '2');
    c.stale = true;
    await poll(t);
    expect(t.widget<MeshTopologyCard>(map).tunAvailable, isFalse);
    expect(t.widget<MeshTopologyCard>(map).controller!.selected, '2');
  });
  testWidgets('shared exit errors preserve input and reject reentry', (
    t,
  ) async {
    final c = _HealthClient()..saving = Completer<void>();
    await mount(t, c);
    for (final key in ['nav-mesh', 'mesh-sharing', 'add-shared-exit']) {
      await tap(t, key);
    }
    final port = find.byKey(const Key('shared-exit-port'));
    await t.enterText(port, '10851');
    final save = find.byKey(const Key('save-shared-exit'));
    await t.tap(save);
    await t.pump();
    expect(t.widget<FilledButton>(save).onPressed, isNull);
    expect(c.writes, 1);
    c.saving!.complete();
    await t.pumpAndSettle();
    expect(find.text('10851'), findsOneWidget);
    expect(find.textContaining('未能确认保存'), findsOneWidget);
    await tap(t, 'save-shared-exit');
    expect(c.writes, 2);
    expect(find.byKey(const Key('shared-exit-dialog')), findsNothing);
  });
  testWidgets(
    'desktop shortcuts preserve destinations; switch activates once',
    (t) async {
      var changes = 0;
      await t.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: ZnetSwitch(value: false, onChanged: (_) => changes++),
          ),
        ),
      );
      await t.sendKeyEvent(LogicalKeyboardKey.tab);
      await t.pumpAndSettle();
      await t.sendKeyEvent(LogicalKeyboardKey.space);
      expect(changes, 1);
      await mount(t, _HealthClient());
      final platform = Theme.of(
        t.element(find.byType(Scaffold).first),
      ).platform;
      final mod = platform == TargetPlatform.macOS
          ? LogicalKeyboardKey.metaLeft
          : LogicalKeyboardKey.controlLeft;
      for (final (digit, label) in [
        (LogicalKeyboardKey.digit2, '组网设备'),
        (LogicalKeyboardKey.digit3, '监控与连接'),
        (LogicalKeyboardKey.digit4, '系统设置'),
        (LogicalKeyboardKey.digit1, '网络概览'),
      ]) {
        await t.sendKeyDownEvent(mod);
        await t.sendKeyEvent(digit);
        await t.sendKeyUpEvent(mod);
        await t.pumpAndSettle();
        expect(find.text(label), findsAtLeastNWidgets(2));
      }
    },
  );
}
