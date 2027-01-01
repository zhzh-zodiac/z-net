import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/target_picker.dart';

class _PartialRefreshClient extends MockDaemonClient {
  @override
  Future<Map<String, dynamic>> subscriptionRefresh({String? id}) async =>
      DaemonProtocol.object(
        DaemonProtocol.decode(
          '{"ok":true,"data":{"refreshed":["healthy"],'
          '"failures":[{"id":"broken","error":"broken refresh timed out"}]}}',
        ),
      );
}

class _LegacySelectionClient extends MockDaemonClient {
  @override
  Future<List<Map<String, dynamic>>> subscriptionList() async {
    final subscriptions = await super.subscriptionList();
    for (final sub in subscriptions) {
      if (sub['select_mode'] == 'auto-urltest') {
        sub['selected_node'] = 'sub:demo/hk-01';
      }
    }
    return subscriptions;
  }
}

void main() {
  void desktop(WidgetTester tester) {
    tester.view.physicalSize = const Size(1280, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
  }

  Future<void> tap(WidgetTester tester, Finder finder) async {
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
    if (find.byKey(const Key('confirm-exit')).evaluate().isNotEmpty) {
      await tester.tap(find.text('确认切换'));
      await tester.pumpAndSettle();
    }
  }

  testWidgets('decoded partial refresh reports the failed subscription', (
    tester,
  ) async {
    desktop(tester);
    await tester.pumpWidget(ZnetApp(client: _PartialRefreshClient()));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));
    await tap(tester, find.byKey(const Key('more-sub:demo')));
    await tap(tester, find.byKey(const Key('manage-subscription-demo')));
    await tap(tester, find.text('刷新订阅'));

    expect(find.text('部分订阅刷新失败：broken refresh timed out'), findsOneWidget);
  });

  testWidgets('dashboard aggregates subscription and binds main group', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(320, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));
    final row = find.byKey(const Key('exit-row-sub:demo'));
    final action = find.byKey(const Key('exit-sub:demo'));
    expect(
      find.descendant(of: row, matching: find.text('AnyTLS 订阅')),
      findsOneWidget,
    );
    expect(
      find.byKey(const Key('subscription-node-sub:demo/hk-01')),
      findsNothing,
    );
    final before = (await client.status())['exit'];
    await tap(
      tester,
      find.descendant(of: action, matching: find.text('AnyTLS 订阅')),
    );
    expect((await client.status())['exit'], before);
    await tap(tester, find.byTooltip('关闭详情'));
    await tap(tester, find.byKey(const Key('set-default-sub:demo')));
    expect((await client.status())['exit'], 'sub:demo');
    expect(action, findsNothing);
    expect(
      find.descendant(of: row, matching: find.text('当前默认 · 全部地区')),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets(
    'detail filters regions searches selects nodes and binds region',
    (tester) async {
      desktop(tester);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      await tap(tester, find.byKey(const Key('nav-outbounds')));
      await tap(tester, find.byKey(const Key('more-sub:demo')));
      await tap(tester, find.byKey(const Key('manage-subscription-demo')));
      expect(find.textContaining('GiB · 到期'), findsOneWidget);
      expect(
        find.byKey(const Key('subscription-node-sub:demo/hk-01')),
        findsOneWidget,
      );
      await tap(tester, find.byKey(const Key('subscription-region-sg')));
      expect(
        find.byKey(const Key('subscription-node-sub:demo/hk-01')),
        findsNothing,
      );
      await tap(
        tester,
        find.byKey(const Key('subscription-node-sub:demo/sg-01')),
      );
      expect(
        (await client.subscriptionList()).first['region_selections']['sg'],
        'sub:demo/sg-01',
      );
      expect(
        find.textContaining('已锁定为「新加坡 01」 · 区域 sg · 默认出口未选择此范围'),
        findsOneWidget,
      );
      await tap(tester, find.text('设为默认出口'));
      expect((await client.status())['exit'], 'sub:demo/sg-01');
      expect(find.text('✓ 当前默认出口'), findsOneWidget);
      await tap(tester, find.text('测新加坡 (1)'));
      expect(client.testRuns, 1);
      await tester.enterText(
        find.byKey(const Key('subscription-search')),
        '不存在',
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('subscription-node-sub:demo/sg-01')),
        findsNothing,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );
  testWidgets('import supports offline content and displays skipped reasons', (
    tester,
  ) async {
    desktop(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));
    await tap(tester, find.byKey(const Key('import-subscription')));
    expect(find.text('订阅链接'), findsOneWidget);
    expect(find.text('按地区自动分组'), findsOneWidget);
    await tap(tester, find.text('离线文本 / 单节点'));
    await tester.enterText(find.byKey(const Key('subscription-id')), 'offline');
    await tester.enterText(
      find.byKey(const Key('subscription-content-true')),
      'anytls://pass@sg.example:443#SG',
    );
    await tap(tester, find.byKey(const Key('subscription-import-submit')));
    expect(find.byKey(const Key('subscription-import-dialog')), findsNothing);
    expect(find.textContaining('已导入 3 节点 · 3 地区 · 跳过 1'), findsOneWidget);
    expect(find.textContaining('unsupported protocol'), findsOneWidget);
    expect((await client.subscriptionList()).last['id'], 'offline');
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets('scene editor offers subscription main and region groups', (
    tester,
  ) async {
    desktop(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-scenes')));
    await tap(tester, find.byKey(const Key('edit-scene-company-vpn')));
    await tap(tester, find.byKey(const Key('edit-outbound')));
    await tap(tester, find.widgetWithText(ChoiceChip, '香港'));
    await tap(tester, find.byKey(const Key('target-option-sub:demo:hk')));
    await tap(tester, find.byKey(const Key('save-scene')));
    expect((await client.sceneList()).first['outbound'], 'sub:demo:hk');
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets('scene editor saves a concrete node found by raw target', (
    tester,
  ) async {
    desktop(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-scenes')));
    await tap(tester, find.byKey(const Key('edit-scene-company-vpn')));
    await tap(tester, find.byKey(const Key('edit-outbound')));
    await tester.enterText(
      find.byKey(const Key('target-search')),
      'sub:demo/sg-01',
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('target-option-sub:demo/hk-01')), findsNothing);
    await tap(tester, find.byKey(const Key('target-option-sub:demo/sg-01')));
    expect(find.text('固定节点'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('probe-target-sub:demo/sg-01')),
        matching: find.text('46 ms'),
      ),
      findsOneWidget,
    );
    await tap(tester, find.byKey(const Key('save-scene')));
    expect((await client.sceneList()).first['outbound'], 'sub:demo/sg-01');
    expect(
      find.descendant(
        of: find.byKey(const Key('scene-row-company-vpn')),
        matching: find.text('AnyTLS 订阅 · 新加坡 01'),
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('subscription shortcut locks node without changing default', (
    tester,
  ) async {
    desktop(tester);
    final client = MockDaemonClient();
    await client.exitSet('Direct');
    await client.subscriptionUpsert({
      'id': 'second',
      'name': '第二订阅',
      'url': 'https://example.com/second',
      'region_groups': true,
    });
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));
    await tap(tester, find.byKey(const Key('pick-subscription-demo')));
    expect(find.text('AnyTLS 订阅 · 选择节点'), findsOneWidget);
    expect(find.text('策略范围'), findsOneWidget);
    expect(find.textContaining('当前默认出口为「直连」'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('第二订阅'),
      ),
      findsNothing,
    );
    expect(find.byKey(const Key('target-option-direct')), findsNothing);
    expect(
      find.byKey(const Key('target-option-sub:second/hk-01')),
      findsNothing,
    );
    await tap(tester, find.byKey(const Key('target-option-sub:demo/hk-01')));
    expect((await client.status())['exit'], 'Direct');
    expect(find.text('当前默认：直连'), findsOneWidget);
    expect(find.textContaining('当前默认出口仍为「直连」'), findsOneWidget);
    final demo = (await client.subscriptionList()).firstWhere(
      (s) => s['id'] == 'demo',
    );
    expect(demo['select_mode'], 'manual-select');
    expect(demo['selected_node'], 'sub:demo/hk-01');
    final row = find.byKey(const Key('exit-row-sub:demo'));
    expect(
      find.descendant(of: row, matching: find.text('已锁定 · 香港 01')),
      findsOneWidget,
    );
    await tap(tester, find.widgetWithText(SnackBarAction, '设为默认'));
    expect((await client.status())['exit'], 'sub:demo');
    await tap(tester, find.byKey(const Key('pick-subscription-demo')));
    expect(find.text('当前默认出口正在使用此范围，切换节点将立即生效'), findsOneWidget);
    final node = find.byKey(const Key('target-option-sub:demo/hk-01'));
    expect(
      find.descendant(of: node, matching: find.byIcon(Icons.check)),
      findsOneWidget,
    );
    await tap(tester, find.text('取消'));

    // Multi-source scenario picker offers source chips and shows locked wording
    // instead of contradicting "自动选优".
    await tap(tester, find.byKey(const Key('nav-scenes')));
    await tap(tester, find.byKey(const Key('edit-scene-company-vpn')));
    await tap(tester, find.byKey(const Key('edit-outbound')));
    expect(find.byKey(const Key('target-source-all')), findsOneWidget);
    expect(find.byKey(const Key('target-source-base')), findsOneWidget);
    expect(find.byKey(const Key('target-source-sub:demo')), findsOneWidget);
    expect(find.byKey(const Key('target-source-sub:second')), findsOneWidget);
    await tap(tester, find.byKey(const Key('target-source-sub:demo')));
    expect(find.text('📌 跟随订阅锁定（全部）'), findsOneWidget);
    expect(
      find.byKey(const Key('target-option-sub:second/hk-01')),
      findsNothing,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('subscription rows show enabled scene references', (
    tester,
  ) async {
    desktop(tester);
    final client = MockDaemonClient();
    await client.upsertScene({
      'id': 'magic',
      'name': '魔法世界',
      'enabled': true,
      'outbound': 'sub:demo:sg',
      'rules': ['DOMAIN-SUFFIX,magic.example'],
    });
    await client.upsertScene({
      'id': 'disabled',
      'name': '停用场景',
      'enabled': false,
      'outbound': 'sub:demo',
      'rules': ['DOMAIN-SUFFIX,disabled.example'],
    });
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));

    final row = find.byKey(const Key('exit-row-sub:demo'));
    expect(
      find.descendant(of: row, matching: find.text('被 魔法世界使用')),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('the region menu sets and shows the default scope', (
    tester,
  ) async {
    desktop(tester);
    final client = MockDaemonClient();
    await client.exitSet('Direct');
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));
    final menu = find.byKey(const Key('exit-region-menu-demo'));
    await tap(tester, menu);
    await tap(tester, find.text('新加坡'));
    expect((await client.status())['exit'], 'sub:demo:sg');
    expect(find.text('当前默认 · 新加坡'), findsOneWidget);
    expect(find.textContaining('当前默认：AnyTLS 订阅 · 新加坡'), findsOneWidget);
    expect(find.text('新加坡 · 自动选优 · 当前 新加坡 01'), findsOneWidget);
    await tap(tester, find.byKey(const Key('pick-subscription-demo')));
    expect(find.text('当前默认出口正在使用此范围，切换节点将立即生效'), findsOneWidget);
    await tap(tester, find.widgetWithText(ChoiceChip, '全部'));
    expect(find.textContaining('此处仅调整本订阅节点'), findsOneWidget);
    await tap(tester, find.text('取消'));
    await tap(tester, find.byKey(const Key('more-sub:demo')));
    await tap(tester, find.byKey(const Key('manage-subscription-demo')));
    expect(find.text('✓ 当前默认出口'), findsOneWidget);
    expect(find.text('新加坡 · ⚡ 自动选优（已测最低 · 新加坡 01 · 46 ms）'), findsOneWidget);
    await tap(tester, find.byTooltip('关闭详情'));
    await tap(tester, menu);
    await tap(tester, find.text('全部地区'));
    expect((await client.status())['exit'], 'sub:demo');
    expect(find.text('当前默认 · 全部地区'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('management selection and auto reset move the check mark', (
    tester,
  ) async {
    desktop(tester);
    final client = _LegacySelectionClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-outbounds')));
    await tap(tester, find.byKey(const Key('more-sub:demo')));
    await tap(tester, find.byKey(const Key('manage-subscription-demo')));
    final node = find.byKey(const Key('subscription-node-sub:demo/hk-01'));
    final auto = find.byKey(const Key('subscription-node-auto'));
    Finder check(Finder row) =>
        find.descendant(of: row, matching: find.byIcon(Icons.check));
    expect(check(auto), findsOneWidget);
    expect(check(node), findsNothing);
    await tap(tester, node);
    expect(find.text('全部 · 📌 已锁定节点：香港 01 · 32 ms'), findsOneWidget);
    expect(
      find.textContaining('已锁定为「香港 01」 · 订阅全局 · 默认出口未选择此范围'),
      findsOneWidget,
    );
    expect(find.text('恢复自动'), findsOneWidget);
    expect(check(node), findsOneWidget);
    expect(check(auto), findsNothing);
    await tap(tester, auto);
    expect(find.text('全部 · ⚡ 自动选优（已测最低 · 香港 01 · 32 ms）'), findsOneWidget);
    expect(find.textContaining('已切回自动选优 · 订阅全局 · 默认出口未选择此范围'), findsOneWidget);
    expect(check(auto), findsOneWidget);
    expect(check(node), findsNothing);
    expect(tester.widget<TargetChoice>(node).selected, isFalse);
    expect(
      (await client.subscriptionList()).first['selected_node'],
      'sub:demo/hk-01',
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('sharing offers subscription group targets', (tester) async {
    desktop(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tap(tester, find.byKey(const Key('nav-mesh')));
    await tap(tester, find.byKey(const Key('mesh-sharing')));
    await tap(tester, find.byKey(const Key('add-shared-exit')));
    await tap(tester, find.byKey(const Key('shared-exit-outbound')));
    await tap(tester, find.text('sub:demo:tw').last);
    // The dialog stores the group name verbatim in the shared exit request.
    expect(find.text('sub:demo:tw'), findsWidgets);
    await tester.pumpWidget(const SizedBox());
  });
}
