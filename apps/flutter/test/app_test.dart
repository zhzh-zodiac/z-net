import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/theme.dart';

class AdministratorTakeoverClient extends MockDaemonClient {
  bool installed = false;
  int enableAttempts = 0;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'phase': installed && enableAttempts > 0 ? 'running' : 'paused',
    'takeover': installed && enableAttempts > 0,
    if (!installed && enableAttempts > 0)
      'takeover_error': 'open Wintun znet0 (run as administrator)',
  };

  @override
  Future<Map<String, dynamic>> setTakeover(bool enabled) async {
    if (enabled) enableAttempts++;
    return {'enabled': enabled};
  }
}

class DegradedTakeoverClient extends MockDaemonClient {
  bool installed = false;
  int enableAttempts = 0;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'platform': 'macos-utun',
    'tun_available': true,
    'phase': installed && enableAttempts > 0 ? 'running' : 'degraded',
    'takeover': installed && enableAttempts > 0,
  };

  @override
  Future<Map<String, dynamic>> setTakeover(bool enabled) async {
    if (enabled) enableAttempts++;
    return {'enabled': enabled};
  }
}

class PeerExitClient extends MockDaemonClient {
  PeerExitClient(this.onlinePeers);

  final List<Map<String, dynamic>> onlinePeers;
  Map<String, dynamic>? submittedOutbound;
  String? submittedInstanceName;
  bool? submittedEnableExitNode;

  @override
  Future<Map<String, dynamic>> netJoin({
    String? instanceName,
    required String networkName,
    String? networkSecret,
    required String virtualIpv4,
    required List<String> peers,
    List<String>? subnets,
    bool? enableExitNode,
  }) async {
    submittedInstanceName = instanceName;
    submittedEnableExitNode = enableExitNode;
    return super.netJoin(
      instanceName: instanceName,
      networkName: networkName,
      networkSecret: networkSecret,
      virtualIpv4: virtualIpv4,
      peers: peers,
      subnets: subnets,
      enableExitNode: enableExitNode,
    );
  }

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'peers': onlinePeers,
  };

  @override
  Future<Map<String, dynamic>> upsertOutbound(
    Map<String, dynamic> outbound,
  ) async {
    submittedOutbound = Map<String, dynamic>.from(outbound);
    return super.upsertOutbound(outbound);
  }
}

class OverlayToggleClient extends MockDaemonClient {
  final toggles = <bool>[];

  @override
  Future<Map<String, dynamic>> setOverlay(bool enabled) async {
    toggles.add(enabled);
    return super.setOverlay(enabled);
  }
}

void main() {
  void size(WidgetTester tester) {
    tester.view.physicalSize = const Size(920, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
  }

  Future<void> openPeerExit(WidgetTester tester) async {
    await tester.tap(find.byKey(const Key('add-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('outbound-type')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('组网对端出口 PeerExit').last);
    await tester.pumpAndSettle();
  }

  testWidgets('scene group drills into searchable rules and saves edits', (
    tester,
  ) async {
    size(tester);
    final client = MockDaemonClient();
    final originalRules = [
      'DOMAIN,example.test',
      'DOMAIN,remove-me.test',
      for (var i = 0; i < 3500; i++) 'DOMAIN,bulk-$i.test',
    ];
    await client.updateSceneGroupSub(
      'sub:demo',
      'direct',
      rules: originalRules,
    );
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    final card = find.byKey(const Key('scene-group-sub:demo'));
    expect(
      find.descendant(of: card, matching: find.text('场景组 · 订阅')),
      findsOneWidget,
    );
    final details = find.byKey(const Key('scene-group-details-sub:demo'));
    await tester.ensureVisible(details);
    await tester.tap(details);
    await tester.pumpAndSettle();

    final toggle = find.byKey(const Key('scene-group-sub-sub:demo-direct'));
    expect(tester.widget<ZnetSwitch>(toggle).value, isTrue);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(tester.widget<ZnetSwitch>(toggle).value, isFalse);

    final edit = find.byKey(const Key('scene-group-sub-edit-sub:demo-direct'));
    await tester.tap(edit);
    await tester.pumpAndSettle();
    expect(find.text('编辑「直连规则」'), findsOneWidget);
    expect(find.text('共 3502 条'), findsOneWidget);
    expect(find.text('DOMAIN,example.test'), findsOneWidget);
    expect(
      find.text('DOMAIN,bulk-3499.test', skipOffstage: false),
      findsNothing,
    );

    final ruleList = find.byKey(const ValueKey('scene-group-sub-rules:'));
    final laterRule = find.text('DOMAIN,bulk-35.test');
    await tester.scrollUntilVisible(
      laterRule,
      250,
      scrollable: find.descendant(
        of: ruleList,
        matching: find.byType(Scrollable),
      ),
    );
    expect(laterRule.hitTestable(), findsOneWidget);

    final search = find.byKey(const Key('scene-group-sub-search'));
    await tester.enterText(search, 'REMOVE-ME');
    await tester.pumpAndSettle();
    expect(find.text('命中 1 / 共 3502 条'), findsOneWidget);
    expect(find.text('DOMAIN,example.test'), findsNothing);
    expect(find.text('DOMAIN,remove-me.test'), findsOneWidget);
    await tester.tap(find.byTooltip('删除规则'));
    await tester.pumpAndSettle();
    expect(find.text('命中 0 / 共 3501 条'), findsOneWidget);

    final input = find.byKey(const Key('scene-group-sub-new-rule'));
    await tester.enterText(input, 'new.test');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    await tester.enterText(input, 'DOMAIN,full.test');
    await tester.tap(find.byKey(const Key('scene-group-sub-add-rule')));
    await tester.pumpAndSettle();
    await tester.enterText(search, 'NEW.TEST');
    await tester.pumpAndSettle();
    expect(find.text('命中 1 / 共 3503 条'), findsOneWidget);
    expect(find.text('DOMAIN-SUFFIX,new.test'), findsOneWidget);

    await tester.tap(find.byKey(const Key('scene-group-sub-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('sub:demo').last);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('scene-group-sub-save')));
    await tester.pumpAndSettle();

    final saved = (await client.listSceneGroups(
      includeRules: true,
    )).single.scenes.first;
    expect(saved.enabled, isFalse);
    expect(saved.outbound, 'sub:demo');
    expect(saved.ruleCount, 3503);
    expect(saved.rules, [
      ...originalRules.where((rule) => rule != 'DOMAIN,remove-me.test'),
      'DOMAIN-SUFFIX,new.test',
      'DOMAIN,full.test',
    ]);

    await tester.tap(find.byKey(const Key('scene-group-sub-back')));
    await tester.pumpAndSettle();
    expect(toggle, findsOneWidget);
    expect(find.text('→ sub:demo · 3503 条规则'), findsOneWidget);
  });

  testWidgets(
    'subscription scene groups switch exclusively and expose child controls',
    (tester) async {
      size(tester);
      final client = MockDaemonClient();
      await client.subscriptionUpsert({
        'id': 'second',
        'name': '第二订阅',
        'url': 'https://example.test/sub',
      });
      await client.exitSet('sub:demo');
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      Finder cardFor(Finder child) =>
          find.ancestor(of: child, matching: find.byType(Card)).first;

      void expectSceneGroupStyle(Finder group, {required bool enabled}) {
        final finder = cardFor(group);
        final card = tester.widget<Card>(finder);
        final palette = ZnetColors.of(tester.element(finder));
        expect(card.color, enabled ? palette.accentSoft : palette.surface);
        expect(
          (card.shape! as RoundedRectangleBorder).side.color,
          enabled ? palette.accentBorder : palette.border,
        );
      }

      final first = find.byKey(const Key('scene-group-sub:demo'));
      expectSceneGroupStyle(first, enabled: false);
      await tester.ensureVisible(first);
      await tester.tap(first);
      await tester.pumpAndSettle();
      expect(
        (await client.listSceneGroups())
            .where((group) => group.enabled)
            .single
            .id,
        'sub:demo',
      );

      expectSceneGroupStyle(first, enabled: true);

      final second = find.byKey(const Key('scene-group-sub:second'));
      await tester.ensureVisible(second);
      await tester.tap(second);
      await tester.pumpAndSettle();
      expect(
        (await client.listSceneGroups())
            .where((group) => group.enabled)
            .single
            .id,
        'sub:second',
      );
      expect(
        find.descendant(of: first, matching: find.text('未开启')),
        findsOneWidget,
      );

      final details = find.byKey(const Key('scene-group-details-sub:second'));
      await tester.ensureVisible(details);
      await tester.tap(details);
      await tester.pumpAndSettle();
      expect(find.text('跳过规则 1 条'), findsOneWidget);
      expect(find.text('MATCH,节点选择'), findsOneWidget);
      await tester.tap(
        find.byKey(const Key('scene-group-sub-sub:second-direct')),
      );
      await tester.pumpAndSettle();
      expect(
        (await client.listSceneGroups()).last.scenes.first.enabled,
        isFalse,
      );

      await tester.tap(find.byTooltip('关闭'));
      await tester.pumpAndSettle();
      final direct = find.byKey(const Key('scene-group-direct-exit'));
      final suggestion = cardFor(direct);
      final console = tester.widget<Column>(
        find.ancestor(of: suggestion, matching: find.byType(Column)).first,
      );
      final suggestionIndex = console.children.indexOf(
        tester.widget<Card>(suggestion),
      );
      expect(suggestionIndex, greaterThanOrEqualTo(0));
      expect(
        console.children[suggestionIndex + 1],
        isA<SizedBox>().having((box) => box.height, 'height', 12),
      );
      await tester.ensureVisible(direct);
      await tester.tap(direct);
      await tester.pumpAndSettle();
      expect((await client.status())['exit'], 'Direct');
      expect(direct, findsNothing);
    },
  );

  testWidgets('EasyTier mesh switch disconnects and reconnects', (
    tester,
  ) async {
    size(tester);
    final client = OverlayToggleClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.text('组网与设备'));
    await tester.pumpAndSettle();
    final toggle = find.byKey(const Key('overlay-toggle'));
    expect(tester.widget<ZnetSwitch>(toggle).value, true);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.toggles, [false]);
    expect(tester.widget<ZnetSwitch>(toggle).value, false);
    expect(find.text('组网已关闭'), findsOneWidget);
    expect(find.text('组网已关闭，开启上方开关即可重新连接'), findsOneWidget);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.toggles, [false, true]);
    expect(tester.widget<ZnetSwitch>(toggle).value, true);
    expect((await client.status())['peers'], isNotEmpty);
  });

  testWidgets('administrator error installs service and retries takeover', (
    tester,
  ) async {
    size(tester);
    final client = AdministratorTakeoverClient();
    var installations = 0;
    await tester.pumpWidget(
      ZnetApp(
        client: client,
        onInstallService: () async {
          installations++;
          client.installed = true;
          return true;
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect(installations, 1);
    expect(client.enableAttempts, 2);
    expect((await client.status())['phase'], 'running');
    expect(
      tester
          .widget<ZnetSwitch>(find.byKey(const Key('takeover-switch')))
          .loading,
      false,
    );
    expect(find.textContaining('已自动安装系统服务并开启单 TUN 接管'), findsOneWidget);
  });

  testWidgets('cancelled UAC clears takeover loading state', (tester) async {
    size(tester);
    final client = AdministratorTakeoverClient();
    var installations = 0;
    await tester.pumpWidget(
      ZnetApp(
        client: client,
        onInstallService: () async {
          installations++;
          return false;
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect(installations, 1);
    expect(client.enableAttempts, 1);
    expect(
      tester
          .widget<ZnetSwitch>(find.byKey(const Key('takeover-switch')))
          .loading,
      false,
    );
    expect(find.textContaining('已取消授权'), findsOneWidget);
  });

  testWidgets('degraded dry-run installs macOS helper and enables takeover', (
    tester,
  ) async {
    size(tester);
    final client = DegradedTakeoverClient();
    var installations = 0;
    await tester.pumpWidget(
      ZnetApp(
        client: client,
        onInstallService: () async {
          installations++;
          client.installed = true;
          return true;
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect(installations, 1);
    expect(client.enableAttempts, 1);
    expect((await client.status())['phase'], 'running');
    expect(
      tester
          .widget<ZnetSwitch>(find.byKey(const Key('takeover-switch')))
          .loading,
      false,
    );
    expect(find.textContaining('已自动安装系统服务并开启单 TUN 接管'), findsOneWidget);
  });

  testWidgets('degraded dry-run without installer clears loading state', (
    tester,
  ) async {
    size(tester);
    final client = DegradedTakeoverClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect(client.enableAttempts, 0);
    expect(
      tester
          .widget<ZnetSwitch>(find.byKey(const Key('takeover-switch')))
          .loading,
      false,
    );
    expect(find.textContaining('当前为空跑模式'), findsOneWidget);
  });

  testWidgets('adds, toggles and deletes a local shared exit', (tester) async {
    size(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.text('组网与设备'));
    await tester.pumpAndSettle();
    final add = find.byKey(const Key('add-shared-exit'));
    await tester.ensureVisible(add);
    await tester.tap(add);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('shared-exit-dialog')), findsOneWidget);
    expect(find.text('留空遵循全局共享 ACL（默认仅允许本机回环）'), findsOneWidget);
    await tester.tap(find.byKey(const Key('shared-exit-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('docker-atrust').last);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('save-shared-exit')));
    await tester.pumpAndSettle();
    expect((await client.status())['shared_exits'], isNotEmpty);
    expect(find.textContaining(':10802'), findsWidgets);
    expect(find.textContaining('遵循全局 ACL（默认仅本机回环）'), findsOneWidget);
    await tester.tap(
      find.byKey(const Key('shared-exit-toggle-docker-atrust-10802')),
    );
    await tester.pumpAndSettle();
    expect(
      ((await client.status())['shared_exits'] as List).first['enabled'],
      false,
    );
    await tester.tap(
      find.byKey(const Key('shared-exit-delete-docker-atrust-10802')),
    );
    await tester.pumpAndSettle();
    expect((await client.status())['shared_exits'], isEmpty);
  });

  testWidgets('PeerExit discovers and selects a shared port', (tester) async {
    size(tester);
    final client = PeerExitClient([
      {'hostname': 'office-mac', 'vip': '10.144.0.2', 'cost': 'p2p'},
    ]);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await openPeerExit(tester);
    await tester.tap(find.byKey(const Key('peer-exit-pick-10.144.0.2')));
    await tester.pumpAndSettle();
    final chip = find.byKey(const Key('peer-exit-discovered-10802'));
    expect(chip, findsOneWidget);
    await tester.ensureVisible(chip);
    await tester.tap(chip);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('outbound-port')), findsNothing);
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('port', 10802));
  });

  testWidgets('PeerExit lists VIP peers and submits the picked peer', (
    tester,
  ) async {
    size(tester);
    final client = PeerExitClient([
      {
        'hostname': 'zhzhdeMacBook-Pro',
        'vip': '10.144.144.11',
        'cost': 'p2p',
        'latency_ms': 12,
        'is_exit_node': true,
      },
      {'hostname': 'relay-only', 'vip': '-', 'cost': 'relay'},
      {'hostname': 'empty-vip', 'vip': '', 'cost': 'relay'},
    ]);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await openPeerExit(tester);

    expect(find.text('在线对端设备'), findsOneWidget);
    expect(
      find.byKey(const Key('peer-exit-pick-10.144.144.11')),
      findsOneWidget,
    );
    expect(find.text('zhzhdeMacBook-Pro'), findsOneWidget);
    expect(find.text('共享出口'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('peer-exit-pick-10.144.144.11')),
        matching: find.textContaining('10.144.144.11'),
      ),
      findsOneWidget,
    );
    expect(find.text('relay-only'), findsNothing);
    expect(find.text('empty-vip'), findsNothing);

    await tester.tap(find.byKey(const Key('peer-exit-pick-10.144.144.11')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<TextField>(find.byKey(const Key('outbound-host')))
          .controller!
          .text,
      '10.144.144.11',
    );
    expect(
      tester
          .widget<TextField>(find.byKey(const Key('outbound-name')))
          .controller!
          .text,
      'zhzhdemacbook-pro',
    );
    expect(find.byKey(const Key('outbound-port')), findsNothing);
    expect(find.byKey(const Key('outbound-username')), findsNothing);
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('type', 'peer-exit'));
    expect(client.submittedOutbound, containsPair('peer', '10.144.144.11'));
    expect(client.submittedOutbound, containsPair('port', 10801));
    expect(tester.takeException(), isNull);
  });

  testWidgets('PeerExit without VIP peers allows manual entry', (tester) async {
    size(tester);
    final client = PeerExitClient([
      {'hostname': 'relay-only', 'vip': '-', 'cost': 'relay'},
    ]);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await openPeerExit(tester);
    expect(find.text('暂无带虚拟 IP 的在线对端设备，可在下方手动填写对端 VIP'), findsOneWidget);
    expect(find.text('relay-only'), findsNothing);
    await tester.enterText(find.byKey(const Key('outbound-name')), 'manual');
    await tester.enterText(
      find.byKey(const Key('outbound-host')),
      '10.144.144.12',
    );
    await tester.tap(find.byKey(const Key('peer-exit-advanced-toggle')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('outbound-username')), findsOneWidget);
    expect(find.byKey(const Key('outbound-password')), findsOneWidget);
    await tester.enterText(find.byKey(const Key('outbound-port')), '7890');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('peer', '10.144.144.12'));
    expect(client.submittedOutbound, containsPair('port', 7890));
    expect(tester.takeException(), isNull);
  });

  testWidgets('Mesh config saves shared exit toggle', (tester) async {
    size(tester);
    final client = PeerExitClient(const []);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.text('组网与设备'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-config-button')));
    await tester.pumpAndSettle();
    final toggle = find.byKey(const Key('mesh-enable-exit-node'));
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-save')));
    await tester.pumpAndSettle();
    expect(client.submittedEnableExitNode, true);
  });

  testWidgets('Settings reset-network button resets online and falls back when daemon fails', (
    tester,
  ) async {
    size(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.text('同步与设置'));
    await tester.pumpAndSettle();
    final resetBtn = find.byKey(const Key('reset-network-button'));
    await tester.ensureVisible(resetBtn);
    await tester.tap(resetBtn);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('confirm-reset-network')));
    await tester.pumpAndSettle();
    final after = await client.status();
    expect(after['takeover'], false);
    expect(after['overlay_enabled'], false);

    // Offline fallback path when daemon RPC fails
    var fallbackCalled = false;
    final failing = _FailingResetClient();
    await tester.pumpWidget(
      ZnetApp(
        key: const ValueKey('fallback-reset-app'),
        client: failing,
        onEmergencyResetNetwork: () async {
          fallbackCalled = true;
          return true;
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('同步与设置').first);
    await tester.pumpAndSettle();
    await tester.ensureVisible(resetBtn);
    await tester.tap(resetBtn);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('confirm-reset-network')));
    await tester.pumpAndSettle();
    expect(fallbackCalled, true);
  });
}

class _FailingResetClient extends MockDaemonClient {
  @override
  Future<Map<String, dynamic>> resetNetwork() async {
    throw Exception('daemon unreachable');
  }
}
