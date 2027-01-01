import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/mesh_topology.dart';
import 'package:znet_flutter/theme.dart';

void main() {
  final peers = <Map<String, dynamic>>[
    {
      'peer_id': 1,
      'hostname': 'direct',
      'vip': '10.0.0.2',
      'cost': 'p2p',
      'latency_ms': 3,
    },
    {
      'peer_id': 2,
      'hostname': 'remote',
      'vip': '10.0.0.3',
      'cost': 'relay',
      'next_hop_hostname': 'tx-relay',
      'next_hop_peer_id': 3,
      'route_kind': 'relay',
      'route_next_hop_id': '3',
      'latency_ms': 20,
      'subnet_routes': ['192.168.1.0/24'],
      'is_exit_node': true,
    },
    {'peer_id': 3, 'hostname': 'tx-relay', 'cost': 'p2p'},
    {
      'peer_id': 4,
      'hostname': 'public-relay',
      'cost': 'p2p',
      'is_relay': true,
      'public_relay': true,
    },
  ];
  Widget card({
    bool enabled = true,
    List<Map<String, dynamic>>? data,
    ValueChanged<String>? copy,
  }) => MaterialApp(
    theme: znetTheme(Brightness.light),
    home: Scaffold(
      body: SingleChildScrollView(
        child: MeshTopologyCard(
          peers: data ?? peers,
          overlayEnabled: enabled,
          instanceName: 'local',
          virtualIpv4: '10.0.0.1',
          tunAvailable: true,
          onCopyVip: copy ?? (_) {},
          onSetExit: (_) {},
        ),
      ),
    ),
  );

  for (final size in [const Size(390, 844), const Size(1280, 820)]) {
    testWidgets('topology interaction at $size', (tester) async {
      tester.view.physicalSize = size;
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      String? copied;
      await tester.pumpWidget(card(copy: (v) => copied = v));
      expect(find.text('3 台设备 · 2 个中继'), findsNothing);
      expect(find.text('2 台设备 · 2 个中继'), findsOneWidget);
      expect(find.textContaining('192.168.1.0/24'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('mesh-node-d:2')));
      await tester.tap(find.byKey(const Key('mesh-node-d:2')));
      await tester.pumpAndSettle();
      expect(find.text('本机 ──▶ tx-relay ──▶ remote'), findsOneWidget);
      await tester.ensureVisible(find.text('复制 VIP'));
      await tester.tap(find.text('复制 VIP'));
      expect(copied, '10.0.0.3');
      expect(find.text('设为代理出口'), findsOneWidget);
      await tester.ensureVisible(
        find.byKey(const Key('mesh-public-relay-toggle')),
      );
      await tester.tap(find.byKey(const Key('mesh-public-relay-toggle')));
      await tester.pumpAndSettle();
      expect(find.text('中继 · public-relay'), findsNothing);
      expect(find.text('显示公共中继'), findsOneWidget);
      expect(find.byKey(const Key('mesh-node-d:4')), findsNothing);
      expect(find.byKey(const Key('mesh-node-d:3')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  }
  testWidgets('locate unknown skips self and keeps the proven target', (
    t,
  ) async {
    await t.pumpWidget(
      card(
        data: [
          {...peers.first, 'route_kind': 'direct'},
        ],
      ),
    );
    await t.pumpAndSettle();
    expect(find.text('定位未知路径'), findsNothing);
    await t.pumpWidget(
      card(
        data: [
          {...peers.first, 'route_kind': 'direct'},
          {...peers[1], 'route_next_hop_id': null},
        ],
      ),
    );
    await t.pumpAndSettle();
    final locate = find.text('定位未知路径');
    await t.ensureVisible(locate);
    await t.tap(locate);
    await t.pumpAndSettle();
    expect(find.text('本机 ──▶ 下一跳未知 ──▶ remote'), findsOneWidget);
  });
  testWidgets('empty and disabled', (tester) async {
    await tester.pumpWidget(card(data: []));
    expect(find.text('拓扑中暂无对端'), findsOneWidget);
    await tester.pumpWidget(card(enabled: false));
    expect(find.text('组网已关闭，拓扑不可用'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
