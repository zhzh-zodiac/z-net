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

  Future<void> page(WidgetTester tester, String key) async {
    final destination = find.byKey(Key(key));
    await tester.ensureVisible(destination);
    await tester.tap(destination);
    await tester.pumpAndSettle();
  }

  testWidgets('mesh protection updates NAT and direct or relay guidance', (
    tester,
  ) async {
    size(tester, 1040, 850);
    final client = _ProtectionClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await page(tester, 'nav-mesh');
    await page(tester, 'mesh-advanced');

    final toggle = find.byKey(const Key('sym-hole-punching-protection'));
    final relayHint = find.textContaining('已启用防扫描保护');
    expect(tester.widget<ZnetSwitch>(toggle).value, isTrue);
    expect(find.text('本机 NAT 类型 · 完全锥形 NAT'), findsOneWidget);
    await page(tester, 'mesh-devices');
    expect(find.text('对端 NAT 类型 · 对称 NAT'), findsOneWidget);
    expect(find.text('P2P 直连成功'), findsOneWidget);
    expect(find.text('经中继'), findsOneWidget);
    expect(find.text('UDP'), findsOneWidget);
    expect(find.text('TCP'), findsOneWidget);
    expect(find.text('38 ms'), findsOneWidget);
    expect(relayHint, findsOneWidget);

    await page(tester, 'mesh-advanced');
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.requests, [true]);
    expect(tester.widget<ZnetSwitch>(toggle).value, isFalse);
    await page(tester, 'mesh-devices');
    expect(relayHint, findsNothing);
    await page(tester, 'mesh-advanced');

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
    await page(tester, 'mesh-devices');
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
      await page(tester, 'nav-mesh');
      await page(tester, 'mesh-advanced');
      final toggle = find.byKey(const Key('sym-hole-punching-protection'));
      expect(tester.widget<ZnetSwitch>(toggle).onChanged, isNull);
      expect(find.textContaining('本机 NAT 类型'), findsNothing);
      await page(tester, 'mesh-devices');
      expect(find.textContaining('已启用防扫描保护'), findsNothing);
      expect(find.text('经中继'), findsOneWidget);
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

      expect(
        find.descendant(
          of: find.byKey(const Key('overview-exit')),
          matching: find.text('直连 · en8'),
        ),
        findsOneWidget,
      );
      await page(tester, 'nav-outbounds');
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

  testWidgets('desktop has seven sidebar views, topology and compact table', (
    tester,
  ) async {
    size(tester, 920, 620);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    expect(find.text('网络概览'), findsWidgets);
    expect(find.text('快捷场景'), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    final rail = find.byType(NavigationRail);
    expect(tester.getSize(rail).width, 72);
    expect(tester.widget<NavigationRail>(rail).destinations, hasLength(7));
    expect(find.text('系统已接管'), findsOneWidget);
    expect(find.byKey(const Key('overview-exit')), findsOneWidget);
    expect(find.byKey(const Key('takeover-switch')), findsOneWidget);
    await page(tester, 'nav-mesh');
    await page(tester, 'mesh-devices');
    expect(find.text('10.144.0.8/24'), findsWidgets);
    expect(find.text('OpenWrt · 家庭旁路由'), findsOneWidget);
    await page(tester, 'mesh-advanced');
    expect(find.text('192.168.31.0/24'), findsOneWidget);
    await page(tester, 'nav-monitor');
    await tester.tap(find.byKey(const Key('metrics-tab-connections')));
    await tester.pumpAndSettle();
    expect(find.text('目标'), findsOneWidget);
    expect(find.text('git.corp.example:443'), findsOneWidget);
    await tester.tap(find.byKey(const Key('filter-ai-direct')));
    await tester.pumpAndSettle();
    expect(find.text('api.openai.com:443'), findsOneWidget);
    expect(find.text('git.corp.example:443'), findsNothing);
    await page(tester, 'nav-settings');
    await page(tester, 'settings-tab-2');
    expect(find.byKey(const Key('export-snapshot')), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'compact desktop toggles scenes, tests nodes and filters connections',
    (tester) async {
      size(tester, 390, 844);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      expect(find.byType(NavigationBar), findsOneWidget);
      expect(find.text('网络概览'), findsWidgets);
      await page(tester, 'nav-scenes');
      final toggle = find.byKey(const Key('toggle-scene-company-vpn'));
      await tester.ensureVisible(toggle);
      await tester.tap(toggle);
      await tester.pump(const Duration(milliseconds: 100));
      expect((await client.sceneList()).first['enabled'], false);
      expect(find.textContaining('断开 1 条旧连接'), findsOneWidget);
      await page(tester, 'nav-outbounds');
      await tester.ensureVisible(find.byKey(const Key('urltest-button')));
      await tester.tap(find.byKey(const Key('urltest-button')));
      await tester.pumpAndSettle();
      expect(client.testRuns, 1);
      expect(find.textContaining('AnyTLS · 新加坡'), findsWidgets);
      await page(tester, 'nav-monitor');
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
      await page(tester, 'nav-mesh');
      await page(tester, 'mesh-devices');
      expect(find.text('P2P 直连'), findsOneWidget);
      expect(find.text('经中继'), findsOneWidget);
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
    expect(find.text('系统已接管'), findsOneWidget);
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

    await checkTransition(false, '正在暂停并还原系统网络...', '正在恢复系统路由与 DNS', '还原中');
    await checkTransition(true, '正在开启系统接管…', '正在准备网络接口', '开启中');
    expect(tester.takeException(), isNull);
  });

  testWidgets('cold-start phases use the same Hero loading state', (
    tester,
  ) async {
    size(tester, 920, 620);
    for (final (phase, target, title, badge) in [
      ('starting', true, '正在开启系统接管…', '开启中'),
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

    await page(tester, 'nav-scenes');
    final card = find.byKey(const Key('scene-company-vpn'));
    final toggle = find.byKey(const Key('toggle-scene-company-vpn'));
    final pending = find.descendant(
      of: card,
      matching: find.textContaining('待接管'),
    );
    expect(pending, findsOneWidget);
    expect(tester.widget<ZnetSwitch>(toggle).value, isTrue);
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect((await client.sceneList()).first['enabled'], false);
    expect(tester.widget<ZnetSwitch>(toggle).value, isFalse);
    expect(pending, findsNothing);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(pending, findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('theme, snapshot export/import and scene drawer edit', (
    tester,
  ) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await page(tester, 'nav-scenes');
    await tester.ensureVisible(find.byKey(const Key('edit-scene-company-vpn')));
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
    await page(tester, 'nav-settings');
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
    await page(tester, 'settings-tab-2');
    await tester.ensureVisible(find.byKey(const Key('export-snapshot')));
    await tester.tap(find.byKey(const Key('export-snapshot')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('snapshot-json')), findsOneWidget);
    final snapshot = await client.exportSnapshot();
    await tester.ensureVisible(find.byKey(const Key('import-snapshot')));
    await tester.tap(find.byKey(const Key('import-snapshot')));
    await tester.pumpAndSettle();
    final input = find.byKey(const Key('snapshot-input'));
    await tester.enterText(input, '{"version":');
    await tester.tap(find.byKey(const Key('confirm-import')));
    await tester.pumpAndSettle();
    expect(find.text('请输入有效的 JSON 对象'), findsOneWidget);
    expect(
      find.descendant(of: input, matching: find.text('{"version":')),
      findsOneWidget,
    );
    await tester.enterText(input, jsonEncode(snapshot));
    await tester.tap(find.byKey(const Key('confirm-import')));
    await tester.pumpAndSettle();
    expect(input, findsNothing);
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
    await page(tester, 'nav-scenes');
    await tester.ensureVisible(find.byKey(const Key('add-scene')));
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
    await tester.tap(find.text('确认删除'));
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
    await page(tester, 'nav-outbounds');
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
    await tester.tap(find.text('确认删除'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('more-custom-tls')));
    await tester.tap(find.byKey(const Key('more-custom-tls')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('delete-outbound-custom-tls')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('确认删除'));
    await tester.pumpAndSettle();
    expect(
      (await client.outboundList()).any(
        (line) => '${line['name']}'.startsWith('custom-'),
      ),
      false,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('scene rows edit and switches toggle independently', (
    tester,
  ) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    // 「编辑 ↗」只打开抽屉，不触发整卡开关。
    await page(tester, 'nav-scenes');
    await tester.ensureVisible(find.byKey(const Key('edit-scene-ai-direct')));
    await tester.tap(find.byKey(const Key('edit-scene-ai-direct')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('edit-outbound')), findsOneWidget);
    expect((await client.sceneList())[1]['enabled'], true);
    await tester.tap(find.byIcon(Icons.close_rounded).first);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('edit-outbound')), findsNothing);
    await tester.tap(find.byKey(const Key('toggle-scene-ai-direct')));
    await tester.pumpAndSettle();
    expect((await client.sceneList())[1]['enabled'], false);
    await tester.tap(find.byKey(const Key('toggle-scene-ai-direct')));
    await tester.pumpAndSettle();
    expect((await client.sceneList())[1]['enabled'], true);
    expect(tester.takeException(), isNull);
  });

  testWidgets('ordinary exit changes only after explicit selection', (
    tester,
  ) async {
    size(tester, 920, 900);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await page(tester, 'nav-outbounds');
    final row = find.byKey(const Key('exit-row-docker-atrust'));
    final name = find.descendant(of: row, matching: find.text('docker-atrust'));
    await tester.ensureVisible(row);
    await tester.pumpAndSettle();
    final position = tester.getTopLeft(row);
    await tester.tap(name);
    await tester.pumpAndSettle();
    expect(find.text('线路详情'), findsOneWidget);
    expect((await client.status())['exit'], 'AnyTLS-URLTest');
    await tester.tap(find.byTooltip('关闭详情'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('set-default-docker-atrust')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('confirm-exit')), findsOneWidget);
    expect((await client.status())['exit'], 'AnyTLS-URLTest');
    final before = await client.conns();
    expect(before, isNotEmpty);
    await tester.tap(find.text('取消'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('confirm-exit')), findsNothing);
    expect((await client.status())['exit'], 'AnyTLS-URLTest');
    expect(await client.conns(), before);
    await tester.tap(find.byKey(const Key('set-default-docker-atrust')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('确认切换'));
    await tester.pumpAndSettle();
    expect((await client.status())['exit'], 'docker-atrust');
    expect(await client.conns(), isEmpty);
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
    await page(tester, 'nav-mesh');
    await page(tester, 'mesh-advanced');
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

  testWidgets('all seven desktop pages render without overflow at 390px', (
    tester,
  ) async {
    size(tester, 390, 844);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    for (final title in [
      'nav-outbounds',
      'nav-scenes',
      'nav-mesh',
      'nav-monitor',
      'nav-diagnostics',
      'nav-settings',
      'nav-overview',
    ]) {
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
    expect(tester.getSize(find.byKey(const Key('sidebar'))).width, 196);
    final scrollRect = tester.getRect(
      find
          .ancestor(
            of: find.byKey(const Key('overview-exit')),
            matching: find.byType(SingleChildScrollView),
          )
          .first,
    );
    expect(scrollRect.top, 0);
    expect(scrollRect.height, 1400);
    expect(tester.takeException(), isNull);
  });
}
