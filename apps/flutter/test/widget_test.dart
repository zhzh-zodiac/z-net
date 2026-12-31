import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/theme.dart';

class DelayedTakeoverClient extends MockDaemonClient {
  Completer<void>? pending;

  @override
  Future<Map<String, dynamic>> setTakeover(bool enabled) async {
    final gate = Completer<void>();
    pending = gate;
    await gate.future;
    return super.setTakeover(enabled);
  }
}

class TransitionalTakeoverClient extends MockDaemonClient {
  TransitionalTakeoverClient(this.phase);

  final String phase;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'phase': phase,
  };
}

class _DirectClient extends MockDaemonClient {
  bool verified = true;
  String current = 'Direct';
  Map<String, dynamic>? interface = {
    'name': 'en8',
    'service': 'USB LAN',
    'address': '192.0.2.8',
  };

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'exit': current,
    'network_verified': verified,
    if (interface != null) 'direct_interface': interface,
  };
}

class _ProtectionClient extends MockDaemonClient {
  bool legacy = false;
  bool reject = false;
  final requests = <bool>[];

  @override
  Future<Map<String, dynamic>> status() async {
    final status = await super.status();
    if (legacy) {
      status.remove('disable_sym_hole_punching');
      status['nat_type'] = 'Unknown';
    }
    return status;
  }

  @override
  Future<Map<String, dynamic>> setSymHolePunching(bool enabled) async {
    requests.add(enabled);
    if (reject) throw const DaemonException('配置写入失败');
    return super.setSymHolePunching(enabled);
  }
}

void main() {
  void size(WidgetTester tester, double width, double height) {
    tester.view.physicalSize = Size(width, height);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
  }

  Future<void> page(WidgetTester tester, String title) async {
    await tester.tap(find.text(title).first);
    await tester.pumpAndSettle();
  }

  testWidgets('mesh protection updates NAT and direct or relay guidance', (
    tester,
  ) async {
    size(tester, 1040, 850);
    final client = _ProtectionClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await page(tester, '组网与设备');

    final toggle = find.byKey(const Key('sym-hole-punching-protection'));
    final relayHint = find.textContaining('已启用防扫描保护');
    expect(tester.widget<ZnetSwitch>(toggle).value, isTrue);
    expect(find.text('本机 NAT 类型 · 完全锥形 NAT'), findsOneWidget);
    expect(find.text('对端 NAT 类型 · 对称 NAT'), findsOneWidget);
    expect(find.text('P2P 直连成功'), findsOneWidget);
    expect(find.text('中继转发'), findsOneWidget);
    expect(find.text('UDP'), findsOneWidget);
    expect(find.text('TCP'), findsOneWidget);
    expect(find.text('38 ms'), findsOneWidget);
    expect(relayHint, findsOneWidget);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.requests, [true]);
    expect(tester.widget<ZnetSwitch>(toggle).value, isFalse);
    expect(relayHint, findsNothing);

    client.reject = true;
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(tester.widget<ZnetSwitch>(toggle).value, isFalse);
    expect(find.textContaining('配置写入失败'), findsOneWidget);

    client.reject = false;
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.requests, [true, false, false]);
    expect(tester.widget<ZnetSwitch>(toggle).value, isTrue);
    expect(relayHint, findsOneWidget);
  });

  testWidgets(
    'legacy mesh status omits unknown local NAT and disables setting',
    (tester) async {
      size(tester, 1040, 850);
      await tester.pumpWidget(
        ZnetApp(client: _ProtectionClient()..legacy = true),
      );
      await tester.pumpAndSettle();
      await page(tester, '组网与设备');
      final toggle = find.byKey(const Key('sym-hole-punching-protection'));
      expect(tester.widget<ZnetSwitch>(toggle).onChanged, isNull);
      expect(find.textContaining('本机 NAT 类型'), findsNothing);
      expect(find.textContaining('已启用防扫描保护'), findsNothing);
      expect(find.text('中继转发'), findsOneWidget);
    },
  );

  testWidgets(
    'default direct shows the verified device and follows network changes',
    (tester) async {
      size(tester, 1200, 960);
      final client = _DirectClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      Future<void> refresh() async {
        await tester.pump(const Duration(seconds: 5));
        await tester.pumpAndSettle();
      }

      expect(find.textContaining('默认出口 直连 · en8'), findsOneWidget);
      expect(find.text('当前默认：直连 · en8'), findsOneWidget);
      expect(find.text('en8 · 192.0.2.8 · USB LAN'), findsOneWidget);

      client.verified = false;
      await refresh();
      expect(find.textContaining('en8'), findsNothing);
      client.verified = true;
      client.interface = {'name': 'en0', 'service': 'Wi-Fi'};
      await refresh();
      expect(find.text('当前默认：直连 · en0'), findsOneWidget);
      expect(find.text('en0 · Wi-Fi'), findsOneWidget);
      client.current = 'docker-atrust';
      await refresh();
      expect(find.text('当前默认：docker-atrust'), findsOneWidget);
      expect(find.textContaining('默认出口 docker-atrust · en0'), findsNothing);
      client.current = 'Direct';
      client.interface = null;
      await refresh();
      expect(find.text('当前默认：直连'), findsOneWidget);
      expect(find.textContaining('en0'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('desktop has four sidebar views, topology and compact table', (
    tester,
  ) async {
    size(tester, 920, 620);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    expect(find.text('主控台'), findsWidgets);
    expect(find.text('快捷场景'), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    // 侧栏是 212px 的自绘导航，不再使用沉重的大号 ListTile。
    expect(tester.getSize(find.byKey(const Key('sidebar'))).width, 212);
    expect(find.byType(ListTile), findsNothing);
    // Hero 总控卡：标题 + 接管开关 + 一体化默认出口面板。
    expect(find.text('单 TUN 接管运行中'), findsOneWidget);
    expect(find.text('默认出口与线路'), findsOneWidget);
    expect(find.text('系统接管'), findsOneWidget);
    expect(find.byType(ZnetSwitch), findsOneWidget);
    await page(tester, '组网与设备');
    expect(find.text('10.144.0.8/24'), findsWidgets);
    expect(find.text('OpenWrt · 家庭旁路由'), findsOneWidget);
    expect(find.text('192.168.31.0/24'), findsOneWidget);
    await page(tester, '监控与连接');
    await tester.tap(find.byKey(const Key('metrics-tab-connections')));
    await tester.pumpAndSettle();
    expect(find.text('目标'), findsOneWidget);
    expect(find.text('git.corp.example:443'), findsOneWidget);
    await tester.tap(find.byKey(const Key('filter-ai-direct')));
    await tester.pumpAndSettle();
    expect(find.text('api.openai.com:443'), findsOneWidget);
    expect(find.text('git.corp.example:443'), findsNothing);
    await page(tester, '同步与设置');
    expect(find.byKey(const Key('export-snapshot')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'mobile console toggles scenes, tests nodes and filters connections',
    (tester) async {
      size(tester, 390, 844);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      expect(find.byType(NavigationBar), findsOneWidget);
      expect(find.text('主控台'), findsWidgets);
      // 整卡即开关：点击卡片任意位置都能切换场景。
      await tester.tap(find.byKey(const Key('scene-company-vpn')));
      await tester.pump(const Duration(milliseconds: 100));
      expect((await client.sceneList()).first['enabled'], false);
      expect(find.textContaining('断开 1 条旧连接'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('urltest-button')));
      await tester.tap(find.byKey(const Key('urltest-button')));
      await tester.pumpAndSettle();
      expect(client.testRuns, 1);
      expect(find.textContaining('AnyTLS · 新加坡'), findsWidgets);
      await page(tester, '监控');
      await tester.ensureVisible(
        find.byKey(const Key('metrics-tab-connections')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('metrics-tab-connections')));
      await tester.pumpAndSettle();
      expect(find.text('api.openai.com:443'), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('connection-search')),
        'example.org',
      );
      await tester.pumpAndSettle();
      expect(find.text('example.org:443'), findsOneWidget);
      expect(find.text('api.openai.com:443'), findsNothing);
      await page(tester, '组网');
      expect(find.text('P2P 直连'), findsOneWidget);
      expect(find.text('中继转发'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('master switch confirms pause and resumes immediately', (
    tester,
  ) async {
    size(tester, 920, 620);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    expect(find.text('系统接管'), findsOneWidget);
    expect(find.byKey(const Key('takeover-switch')), findsOneWidget);
    // 全页只剩 Hero 卡上的一个自绘开关，没有 Material Switch。
    expect(find.byType(Switch), findsNothing);
    expect(
      tester.widget<ZnetSwitch>(find.byKey(const Key('takeover-switch'))).value,
      true,
    );
    final control = find.byKey(const Key('takeover-switch'));
    final dialog = find.byKey(const Key('takeover-disable-dialog'));
    await tester.tap(control);
    await tester.pumpAndSettle();
    expect(dialog, findsOneWidget);
    expect(find.text('暂停系统接管？'), findsOneWidget);
    expect(find.text('关闭后将断开当前代理连接，并还原系统路由与 DNS。'), findsOneWidget);
    expect((await client.status())['phase'], 'running');
    expect(tester.widget<ZnetSwitch>(control).value, true);

    await tester.tap(find.byKey(const Key('takeover-disable-cancel')));
    await tester.pumpAndSettle();
    expect(dialog, findsNothing);
    expect((await client.status())['phase'], 'running');

    await tester.tap(control);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-disable-confirm')));
    await tester.pumpAndSettle();
    expect((await client.status())['phase'], 'paused');
    expect(find.textContaining('已暂停接管'), findsWidgets);
    expect(
      tester.widget<ZnetSwitch>(find.byKey(const Key('takeover-switch'))).value,
      false,
    );
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect(dialog, findsNothing);
    expect((await client.status())['phase'], 'running');
    expect(find.text('已恢复单 TUN 接管'), findsOneWidget);
    expect(
      tester.widget<ZnetSwitch>(find.byKey(const Key('takeover-switch'))).value,
      true,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('dismissing the pause dialog keeps system takeover active', (
    tester,
  ) async {
    size(tester, 920, 620);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    final control = find.byKey(const Key('takeover-switch'));
    final dialog = find.byKey(const Key('takeover-disable-dialog'));
    await tester.tap(control);
    await tester.pumpAndSettle();
    expect(dialog, findsOneWidget);

    await tester.tapAt(const Offset(4, 4));
    await tester.pumpAndSettle();
    expect(dialog, findsNothing);
    expect(tester.widget<ZnetSwitch>(control).value, true);
    expect((await client.status())['phase'], 'running');
  });

  testWidgets('master switch shows both pending phases until daemon settles', (
    tester,
  ) async {
    size(tester, 920, 620);
    final client = DelayedTakeoverClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    Future<void> checkTransition(
      bool target,
      String title,
      String hint,
      String badge,
    ) async {
      final control = find.byKey(const Key('takeover-switch'));
      await tester.tap(control);
      if (!target) {
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('takeover-disable-confirm')));
      }
      await tester.pump();
      expect(find.text(title), findsOneWidget);
      expect(find.text(hint), findsOneWidget);
      expect(find.text(badge), findsWidgets);
      expect(find.byType(LinearProgressIndicator), findsOneWidget);
      final pendingSwitch = tester.widget<ZnetSwitch>(control);
      expect(pendingSwitch.value, target);
      expect(pendingSwitch.loading, true);
      expect(pendingSwitch.onChanged, isNull);

      client.pending!.complete();
      await tester.pumpAndSettle();
      expect(find.byType(LinearProgressIndicator), findsNothing);
      expect(tester.widget<ZnetSwitch>(control).loading, false);
      expect(tester.widget<ZnetSwitch>(control).value, target);
    }

    await checkTransition(
      false,
      '正在暂停并还原系统网络...',
      '正在撤销路由与 NRPT DNS...',
      '还原中',
    );
    await checkTransition(
      true,
      '正在开启单 TUN 接管...',
      '正在创建 znet0 与下发路由...',
      '开启中',
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('cold-start phases use the same Hero loading state', (
    tester,
  ) async {
    size(tester, 920, 620);
    for (final (phase, target, title, badge) in [
      ('starting', true, '正在开启单 TUN 接管...', '开启中'),
      ('stopping', false, '正在暂停并还原系统网络...', '还原中'),
    ]) {
      await tester.pumpWidget(
        ZnetApp(client: TransitionalTakeoverClient(phase)),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      expect(find.text(title), findsOneWidget);
      expect(find.text(badge), findsWidgets);
      expect(find.byType(LinearProgressIndicator), findsOneWidget);
      final control = tester.widget<ZnetSwitch>(
        find.byKey(const Key('takeover-switch')),
      );
      expect(control.value, target);
      expect(control.loading, true);
      expect(control.onChanged, isNull);
      if (!target) {
        final palette = ZnetColors.of(
          tester.element(find.byKey(const Key('takeover-switch'))),
        );
        expect(
          tester
              .widget<CircularProgressIndicator>(
                find.descendant(
                  of: find.byKey(const Key('takeover-switch')),
                  matching: find.byType(CircularProgressIndicator),
                ),
              )
              .color,
          palette.amber,
        );
      }

      await tester.pumpWidget(const SizedBox.shrink());
    }
  });

  testWidgets('paused scene card shows pending badge and toggles immediately', (
    tester,
  ) async {
    size(tester, 920, 620);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-disable-confirm')));
    await tester.pumpAndSettle();
    expect((await client.status())['phase'], 'paused');

    final card = find.byKey(const Key('scene-company-vpn'));
    Finder badge(String text) =>
        find.descendant(of: card, matching: find.text(text));
    // 总闸关掉后，配置里仍开启的场景必须显示「已开启 · 待接管」。
    expect(badge('已开启 · 待接管'), findsOneWidget);
    expect(badge('未开启'), findsNothing);

    await tester.tap(card);
    await tester.pumpAndSettle();
    expect((await client.sceneList()).first['enabled'], false);
    expect(badge('未开启'), findsOneWidget);
    expect(badge('已开启 · 待接管'), findsNothing);

    await tester.tap(card);
    await tester.pumpAndSettle();
    expect(badge('已开启 · 待接管'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('theme, snapshot export/import and scene drawer edit', (
    tester,
  ) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('edit-scene-company-vpn')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('edit-outbound')), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('new-rule')),
      'DOMAIN-SUFFIX,new.example',
    );
    await tester.tap(find.byKey(const Key('add-rule')));
    await tester.tap(find.byKey(const Key('save-scene')));
    await tester.pumpAndSettle();
    expect(
      (await client.sceneList()).first['rules'],
      contains('DOMAIN-SUFFIX,new.example'),
    );
    await page(tester, '同步与设置');
    await tester.ensureVisible(find.byKey(const Key('theme-dark')));
    await tester.tap(find.byKey(const Key('theme-dark')));
    await tester.pumpAndSettle();
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      darkCanvas,
    );
    await tester.ensureVisible(find.byKey(const Key('theme-light')));
    await tester.tap(find.byKey(const Key('theme-light')));
    await tester.pumpAndSettle();
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      lightCanvas,
    );
    await tester.ensureVisible(find.byKey(const Key('export-snapshot')));
    await tester.tap(find.byKey(const Key('export-snapshot')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('snapshot-json')), findsOneWidget);
    final snapshot = await client.exportSnapshot();
    await tester.ensureVisible(find.byKey(const Key('import-snapshot')));
    await tester.tap(find.byKey(const Key('import-snapshot')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('snapshot-input')),
      jsonEncode(snapshot),
    );
    await tester.tap(find.byKey(const Key('confirm-import')));
    await tester.pumpAndSettle();
    expect(
      (await client.sceneList()).first['rules'],
      contains('DOMAIN-SUFFIX,new.example'),
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('create, edit and delete a scene through drawer', (tester) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('add-scene')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('scene-id')), 'custom');
    await tester.enterText(find.byKey(const Key('scene-name')), '自定义场景');
    await tester.enterText(
      find.byKey(const Key('new-rule')),
      'DOMAIN-SUFFIX,example.net',
    );
    await tester.tap(find.byKey(const Key('add-rule')));
    await tester.tap(find.byKey(const Key('save-scene')));
    await tester.pumpAndSettle();
    expect((await client.sceneList()).last['rules'], [
      'DOMAIN-SUFFIX,example.net',
    ]);
    await tester.ensureVisible(find.byKey(const Key('edit-scene-custom')));
    await tester.tap(find.byKey(const Key('edit-scene-custom')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('scene-name')), '更新场景');
    await tester.tap(find.byKey(const Key('save-scene')));
    await tester.pumpAndSettle();
    expect((await client.sceneList()).last['name'], '更新场景');
    await tester.ensureVisible(find.byKey(const Key('edit-scene-custom')));
    await tester.tap(find.byKey(const Key('edit-scene-custom')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('delete-scene')));
    await tester.pumpAndSettle();
    expect(
      (await client.sceneList()).any((scene) => scene['id'] == 'custom'),
      false,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('create and delete SOCKS5 and AnyTLS outbounds', (tester) async {
    size(tester, 920, 900);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('add-outbound')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('outbound-name')),
      'custom-socks',
    );
    await tester.enterText(find.byKey(const Key('outbound-host')), '127.0.0.1');
    await tester.enterText(find.byKey(const Key('outbound-port')), '1081');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(
      (await client.outboundList()).firstWhere(
        (line) => line['name'] == 'custom-socks',
      ),
      containsPair('server', '127.0.0.1:1081'),
    );
    await tester.tap(find.byKey(const Key('add-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('outbound-type')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('AnyTLS').last);
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('outbound-name')),
      'custom-tls',
    );
    await tester.enterText(
      find.byKey(const Key('outbound-host')),
      'tls.example',
    );
    await tester.enterText(find.byKey(const Key('outbound-port')), '443');
    await tester.enterText(
      find.byKey(const Key('outbound-password')),
      'secret',
    );
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(
      (await client.outboundList()).firstWhere(
        (line) => line['name'] == 'custom-tls',
      ),
      containsPair('type', 'anytls'),
    );
    await tester.ensureVisible(find.byKey(const Key('more-custom-socks')));
    await tester.tap(find.byKey(const Key('more-custom-socks')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('delete-outbound-custom-socks')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('more-custom-tls')));
    await tester.tap(find.byKey(const Key('more-custom-tls')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('delete-outbound-custom-tls')));
    await tester.pumpAndSettle();
    expect(
      (await client.outboundList()).any(
        (line) => '${line['name']}'.startsWith('custom-'),
      ),
      false,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('scene card toggles on tap while edit stays independent', (
    tester,
  ) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    // 「编辑 ↗」只打开抽屉，不触发整卡开关。
    await tester.tap(find.byKey(const Key('edit-scene-ai-direct')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('edit-outbound')), findsOneWidget);
    expect((await client.sceneList())[1]['enabled'], true);
    await tester.tap(find.byIcon(Icons.close_rounded).first);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('edit-outbound')), findsNothing);
    // 点击卡片本体即切换开关。
    await tester.tap(find.byKey(const Key('scene-ai-direct')));
    await tester.pumpAndSettle();
    expect((await client.sceneList())[1]['enabled'], false);
    await tester.tap(find.byKey(const Key('scene-ai-direct')));
    await tester.pumpAndSettle();
    expect((await client.sceneList())[1]['enabled'], true);
    expect(tester.takeException(), isNull);
  });

  testWidgets('ordinary exit changes by tapping the row', (tester) async {
    size(tester, 920, 900);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    final row = find.byKey(const Key('exit-row-docker-atrust'));
    final name = find.descendant(of: row, matching: find.text('docker-atrust'));
    await tester.ensureVisible(row);
    await tester.pumpAndSettle();
    final position = tester.getTopLeft(row);
    await tester.tap(name);
    await tester.pumpAndSettle();
    expect((await client.status())['exit'], 'docker-atrust');
    expect(tester.getTopLeft(row), position);
    expect(find.descendant(of: row, matching: find.text('设为默认')), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('sidebar quick toggle flips light and dark instantly', (
    tester,
  ) async {
    size(tester, 920, 620);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.system,
    );
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      lightCanvas,
    );
    await tester.tap(find.byKey(const Key('theme-toggle')));
    await tester.pumpAndSettle();
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      darkCanvas,
    );
    await tester.tap(find.byKey(const Key('theme-toggle')));
    await tester.pumpAndSettle();
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      lightCanvas,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('mesh config drawer saves network and virtual IP', (
    tester,
  ) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await page(tester, '组网与设备');
    expect(find.text('网络 rea-home'), findsOneWidget);
    expect(find.text('EasyTier 已联通'), findsOneWidget);

    await tester.tap(find.byKey(const Key('mesh-config-button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('mesh-instance-name')), findsOneWidget);
    expect(find.byKey(const Key('mesh-network-name')), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('mesh-instance-name')),
      'macbook-studio',
    );
    await tester.enterText(
      find.byKey(const Key('mesh-network-name')),
      'rea-lab',
    );
    await tester.enterText(
      find.byKey(const Key('mesh-virtual-ip')),
      '10.144.0.9/24',
    );
    await tester.enterText(
      find.byKey(const Key('mesh-peers')),
      'tcp://public.easytier.top:11010',
    );
    await tester.tap(find.byKey(const Key('mesh-save')));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('mesh-network-name')), findsNothing);
    expect(find.text('macbook-studio · EasyTier Mesh'), findsOneWidget);
    expect(find.text('网络 rea-lab'), findsOneWidget);
    expect(find.text('10.144.0.9/24'), findsWidgets);
    expect(find.text('已配置 1 个节点'), findsOneWidget);
    final status = await client.status();
    expect(status['instance_name'], 'macbook-studio');
    expect(status['network_name'], 'rea-lab');
    expect(status['virtual_ipv4'], '10.144.0.9/24');
    expect(tester.takeException(), isNull);
  });

  testWidgets('all four pages render without overflow on mobile', (
    tester,
  ) async {
    size(tester, 390, 844);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    for (final title in ['组网', '监控', '设置', '主控台']) {
      await page(tester, title);
      expect(tester.takeException(), isNull);
    }
  });

  testWidgets('main content stays top-aligned on tall desktop windows', (
    tester,
  ) async {
    size(tester, 1280, 1400);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    final scrollRect = tester.getRect(find.byType(SingleChildScrollView).first);
    expect(scrollRect.top, 0);
    expect(scrollRect.height, 1400);
    expect(tester.takeException(), isNull);
  });
}
