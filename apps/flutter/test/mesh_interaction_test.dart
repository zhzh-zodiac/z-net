import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/mesh_topology.dart';
import 'package:znet_flutter/theme.dart';
import 'mesh_fixture.dart';

void main() {
  Widget host(
    MeshController c,
    MeshFixture f, {
    Brightness mode = Brightness.light,
    bool support = true,
  }) => MaterialApp(
    theme: znetTheme(mode),
    home: Scaffold(
      body: MeshTopologyCard(
        peers: f.peers,
        overlayEnabled: true,
        instanceName: 'MacBook Pro',
        virtualIpv4: '10.20.0.1',
        tunAvailable: true,
        onCopyVip: (_) {},
        controller: c,
        status: f.status,
        loadCenter: support ? () async => f.center : null,
      ),
    ),
  );
  testWidgets('matrix and graph keep the selected pair and keyboard focus', (
    t,
  ) async {
    final f = meshFixture(8);
    final c = MeshController()..view = MeshView.matrix;
    addTearDown(c.dispose);
    t.view.physicalSize = const Size(1200, 760);
    t.view.devicePixelRatio = 1;
    addTearDown(t.view.resetPhysicalSize);
    addTearDown(t.view.resetDevicePixelRatio);
    await t.pumpWidget(host(c, f));
    await t.pumpAndSettle();
    expect(c.snapshot.bilateral, 22);
    await t.tap(find.byKey(const Key('mesh-cell-7001-7006')));
    await t.pumpAndSettle();
    expect(find.text('708 ms'), findsOneWidget);
    expect(find.text('478 ms'), findsOneWidget);
    await t.sendKeyEvent(LogicalKeyboardKey.arrowRight);
    await t.pump();
    expect(c.target, '7006');
    await t.sendKeyEvent(LogicalKeyboardKey.enter);
    await t.pumpAndSettle();
    expect(c.target, '7007');
    expect(find.textContaining('未见直连'), findsWidgets);
    await t.tap(find.text('在拓扑中定位'));
    await t.pumpAndSettle();
    expect(c.view, MeshView.global);
    expect(c.target, '7007');
    await t.tap(find.text('在矩阵中对照'));
    await t.pumpAndSettle();
    await t.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    await t.pump();
    await t.sendKeyEvent(LogicalKeyboardKey.enter);
    await t.pumpAndSettle();
    expect(c.target, '7006');
    expect(t.takeException(), isNull);
    await t.pumpWidget(const SizedBox());
  });
  testWidgets(
    'disconnected mesh does not imply an old daemon or expired data',
    (t) async {
      final c = MeshController();
      addTearDown(c.dispose);
      final offline = meshFixture(3);
      offline.status
        ..remove('mesh_session')
        ..remove('local_peer_id')
        ..['capabilities'] = <String>[]
        ..['overlay_running'] = false
        ..['overlay_snapshot_fresh'] = false;
      offline.peers.clear();
      await t.pumpWidget(host(c, offline, support: false));
      await t.pumpAndSettle();
      expect(find.textContaining('快照过期'), findsNothing);
      for (final view in ['全网直连', '延迟矩阵']) {
        await t.tap(find.text(view));
        await t.pumpAndSettle();
        expect(find.textContaining('组网未联通'), findsOneWidget);
        expect(find.textContaining('更新后台'), findsNothing);
        expect(find.textContaining('本机路径已过期'), findsNothing);
      }
      await t.pumpWidget(host(c, meshFixture(8)));
      await t.pumpAndSettle();
      expect(find.textContaining('组网未联通'), findsNothing);
      await t.tap(find.text('全网直连'));
      await t.pumpAndSettle();
      expect(c.snapshot.bilateral, 22);
      await t.pumpWidget(const SizedBox());
    },
  );
  testWidgets(
    'legacy daemon retains local view and never loads unsupported reports',
    (t) async {
      final f = meshFixture(3);
      final c = MeshController();
      addTearDown(c.dispose);
      await t.pumpWidget(host(c, f, support: false));
      await t.pumpAndSettle();
      await t.tap(find.text('全网直连'));
      await t.pumpAndSettle();
      expect(find.textContaining('不支持全网报告'), findsOneWidget);
      await t.tap(find.text('查看本机路径'));
      await t.pumpAndSettle();
      expect(find.byKey(const Key('mesh-node-d:7002')), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    },
  );
  testWidgets('scaled text, long names and full-screen keyboard return', (
    t,
  ) async {
    final c = MeshController();
    addTearDown(c.dispose);
    final f = meshFixture(8);
    f.peers.first['hostname'] = List.filled(10, '中文开发设备-WORKSTATION-').join();
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = const Size(720, 540);
    addTearDown(t.view.reset);
    final platform = t.binding.platformDispatcher;
    platform.textScaleFactorTestValue = 1.3;
    addTearDown(platform.clearTextScaleFactorTestValue);
    await t.pumpWidget(host(c, f));
    await t.pumpAndSettle();
    c.chooseLocal('7002');
    await t.pumpAndSettle();
    final expand = find.byTooltip('全屏');
    await t.ensureVisible(expand);
    await t.tap(expand);
    await t.pumpAndSettle();
    expect(find.byTooltip('退出全屏'), findsOneWidget);
    await t.sendKeyEvent(LogicalKeyboardKey.escape);
    await t.pumpAndSettle();
    expect(find.byTooltip('全屏'), findsOneWidget);
    expect(c.selected, '7002');
    expect(t.takeException(), isNull);
    await t.pumpWidget(const SizedBox());
  });

  for (final size in [
    const Size(600, 450),
    const Size(720, 540),
    const Size(729, 540),
    const Size(730, 540),
    const Size(731, 540),
    const Size(800, 600),
    const Size(1024, 720),
    const Size(1200, 760),
    const Size(1440, 900),
  ]) {
    testWidgets('dual relay search and details at $size', (t) async {
      final c = MeshController()
        ..view = MeshView.global
        ..dual = true;
      addTearDown(c.dispose);
      final f = meshFixture(52, scenario: 'split');
      t.view.physicalSize = size;
      t.view.devicePixelRatio = 1;
      addTearDown(t.view.resetPhysicalSize);
      addTearDown(t.view.resetDevicePixelRatio);
      await t.pumpWidget(host(c, f, mode: Brightness.dark));
      await t.pumpAndSettle();
      expect(c.snapshot.bilateral, 286);
      await t.enterText(find.byType(TextField), 'ThinkPad');
      await t.testTextInput.receiveAction(TextInputAction.done);
      await t.pumpAndSettle();
      expect(c.terminal, '7015');
      expect(find.textContaining('ThinkPad · 共同直连'), findsOneWidget);
      c.changeView(MeshView.matrix);
      await t.pumpAndSettle();
      expect(c.focusId, '7015');
      expect(c.dual, isFalse);
      c.changeView(MeshView.local);
      await t.pumpAndSettle();
      expect(c.selected, '7015');
      expect(t.takeException(), isNull);
      await t.pumpWidget(const SizedBox());
    });
  }
}
