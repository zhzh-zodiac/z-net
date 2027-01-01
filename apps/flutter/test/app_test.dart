import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/auto_start.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/theme.dart';

class WaitingTakeoverClient extends MockDaemonClient {
  bool online = false;
  bool verified = false;
  bool requested = false;
  final toggles = <bool>[];

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'tun_available': true,
    'phase': requested && online ? 'running' : 'paused',
    'takeover': requested && online,
    'takeover_requested': requested,
    'waiting_network': requested && !online,
    'network_verified': verified,
  };
  @override
  Future<Map<String, dynamic>> setTakeover(bool enabled) async {
    toggles.add(enabled);
    requested = enabled;
    return {'enabled': enabled};
  }
}

class RollingBackClient extends WaitingTakeoverClient {
  bool pending = true;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'launch_mode': 'service',
    'service_rollback_pending': pending,
    'service_handoff_pending': pending,
  };
}

class AdministratorTakeoverClient extends MockDaemonClient {
  bool installed = false;
  int enableAttempts = 0;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'launch_mode': 'service',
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
  Future<Map<String, dynamic>> createOutbound(
    Map<String, dynamic> outbound,
  ) async {
    submittedOutbound = Map<String, dynamic>.from(outbound);
    return super.createOutbound(outbound);
  }
}

class AuthenticatedPeerExitClient extends PeerExitClient {
  AuthenticatedPeerExitClient()
    : super([
        {
          'peer_id': 2,
          'hostname': 'office-mac',
          'vip': '10.144.0.2',
          'cost': 'p2p',
        },
      ]);

  @override
  Future<Map<String, dynamic>> discoverPeerExits(String peerVip) async => {
    'peer': peerVip,
    'exits': [
      {
        'id': 'office',
        'name': 'Office',
        'port': 10802,
        'auth_required': true,
        'udp': true,
      },
    ],
  };
}

class SharedExitStatusClient extends MockDaemonClient {
  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'discovery_error': 'Discovery bind failed',
    'shared_exit_status': [
      {
        'id': 'office',
        'listen_addr': '10.144.0.8:10802',
        'running': false,
        'error': 'Address already in use',
      },
    ],
  };

  @override
  Future<List<Map<String, dynamic>>> conns() async => [
    {'target': 'example.test:443', 'outbound': 'Direct', 'peer': '10.144.0.2'},
  ];
}

class SharingAclClient extends MockDaemonClient {
  final updates = <(Map<String, dynamic>, bool)>[];

  @override
  Future<Map<String, dynamic>> sharingAclSet(
    Map<String, dynamic> acl, {
    bool keepPassword = false,
  }) {
    updates.add((acl, keepPassword));
    return super.sharingAclSet(acl, keepPassword: keepPassword);
  }
}

class UnavailableOutboundClient extends MockDaemonClient {
  @override
  Future<List<Map<String, dynamic>>> outboundList() async =>
      (await super.outboundList())
          .where((line) => line['name'] != 'Direct')
          .toList();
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

  testWidgets('宽屏组网和监控页在左侧导航外使用全部可用宽度', (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1200, 900);
    addTearDown(tester.view.reset);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();

    for (final page in ['组网设备', '监控与连接']) {
      final sidebar = find.byKey(const Key('sidebar'));
      await tester.tap(find.descendant(of: sidebar, matching: find.text(page)));
      await tester.pumpAndSettle();
      final content = find.ancestor(
        of: find.text(page).last,
        matching: find.byType(SingleChildScrollView),
      );
      expect(tester.getRect(content).left, tester.getRect(sidebar).right);
      expect(tester.getRect(content).right, 1200);
      expect(find.text('实时概览'), findsNothing);
    }
    expect(find.byKey(const Key('connection-search')), findsOneWidget);
    await tester.tap(find.byKey(const Key('metrics-tab-overview')));
    await tester.pumpAndSettle();
    expect(find.text('实时总览'), findsOneWidget);
    expect(find.byKey(const Key('overview-sparkline')), findsOneWidget);
  });

  group('开机启动', () {
    const off = AutoStartStatus(
      daemonInstallState: ServiceInstallState.installed,
      daemonState: AutoStartState.disabled,
      guiRegistered: false,
      guiState: AutoStartState.disabled,
    );
    const on = AutoStartStatus(
      daemonInstallState: ServiceInstallState.installed,
      daemonState: AutoStartState.enabled,
      guiRegistered: true,
      guiState: AutoStartState.enabled,
    );

    Finder control(String name) => find.byKey(Key('autostart-$name'));

    ZnetSwitch toggle(WidgetTester tester, String name) =>
        tester.widget<ZnetSwitch>(control('$name-switch'));

    void expectBadge(WidgetTester tester, String label) {
      expect(tester.widget<Text>(control('status-badge')).data, label);
    }

    Future<void> tap(WidgetTester tester, String name) async {
      final target = control(name);
      await tester.ensureVisible(target);
      await tester.pumpAndSettle();
      await tester.tap(target);
      await tester.pumpAndSettle();
    }

    Future<void> open(
      WidgetTester tester, {
      Future<AutoStartStatus> Function()? load,
      Future<AutoStartChangeResult> Function({bool? daemon, bool? gui})? change,
      Future<bool> Function()? install,
      Future<void> Function()? settings,
    }) async {
      size(tester);
      await tester.pumpWidget(
        ZnetApp(
          client: MockDaemonClient(),
          demoClient: MockDaemonClient(),
          onLoadAutoStart: load,
          onSetAutoStart: change,
          onInstallService: install,
          onOpenAutoStartSettings: settings,
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
    }

    testWidgets('无探测回调时隐藏卡片', (tester) async {
      await open(tester);
      expect(find.text('开机启动'), findsNothing);
      expect(control('master-switch'), findsNothing);
      await tester.tap(find.byKey(const Key('settings-tab-1')));
      await tester.pumpAndSettle();
      expect(find.text('软件更新'), findsWidgets);
    });

    testWidgets('后台安装等待期间持续显示进度，失败后恢复按钮', (tester) async {
      final pending = Completer<bool>();
      await open(tester, install: () => pending.future);
      await tester.tap(find.byKey(const Key('settings-tab-1')));
      await tester.pumpAndSettle();
      final button = find.byKey(const Key('install-windows-service'));
      await tester.ensureVisible(button);
      await tester.pumpAndSettle();
      await tester.tap(button);
      await tester.pump();
      await tester.pump(const Duration(seconds: 8));
      expect(find.text('正在安装并核验…'), findsOneWidget);
      expect(tester.widget<OutlinedButton>(button).onPressed, isNull);
      pending.completeError(Exception('路由核验超时'));
      await tester.pumpAndSettle();
      expect(find.text('正在安装并核验…'), findsNothing);
      expect(tester.widget<OutlinedButton>(button).onPressed, isNotNull);
      expect(find.textContaining('路由核验超时'), findsOneWidget);
    });

    testWidgets('未安装时允许单独开启 GUI，安装完成后刷新', (tester) async {
      var installed = false;
      var registered = false;
      await open(
        tester,
        load: () async => installed
            ? on
            : AutoStartStatus(
                daemonInstallState: ServiceInstallState.notInstalled,
                daemonState: AutoStartState.disabled,
                guiRegistered: registered,
                guiState: registered
                    ? AutoStartState.enabled
                    : AutoStartState.disabled,
              ),
        change: ({daemon, gui}) async {
          expect((daemon, gui), (null, true));
          registered = true;
          return const AutoStartChangeResult(
            AutoStartStatus(
              daemonInstallState: ServiceInstallState.notInstalled,
              daemonState: AutoStartState.disabled,
              guiRegistered: true,
              guiState: AutoStartState.enabled,
            ),
          );
        },
        install: () async {
          installed = true;
          return true;
        },
      );
      expect(toggle(tester, 'master').onChanged, isNull);
      expect(toggle(tester, 'daemon').onChanged, isNull);
      expect(control('install-daemon'), findsOneWidget);
      await tap(tester, 'gui-switch');
      expect(registered, isTrue);
      expect(toggle(tester, 'gui').value, isTrue);
      await tester.pump(const Duration(seconds: 4));
      await tester.pumpAndSettle();
      await tap(tester, 'install-daemon');
      expect(installed, isTrue);
      expect(control('install-daemon'), findsNothing);
      expect(toggle(tester, 'daemon').onChanged, isNotNull);
      expectBadge(tester, '全部开启');
    });

    for (final daemonOnly in [true, false]) {
      testWidgets('仅 ${daemonOnly ? 'daemon' : 'GUI'} 开启时总开关先全开再全关', (
        tester,
      ) async {
        final calls = <(bool?, bool?)>[];
        await open(
          tester,
          load: () async => AutoStartStatus(
            daemonInstallState: ServiceInstallState.installed,
            daemonState: daemonOnly
                ? AutoStartState.enabled
                : AutoStartState.disabled,
            guiRegistered: !daemonOnly,
            guiState: daemonOnly
                ? AutoStartState.disabled
                : AutoStartState.enabled,
          ),
          change: ({daemon, gui}) async {
            calls.add((daemon, gui));
            return AutoStartChangeResult(daemon == true ? on : off);
          },
        );
        expectBadge(tester, '部分开启');
        expect(toggle(tester, 'master').value, isFalse);
        await tap(tester, 'master-switch');
        expectBadge(tester, '全部开启');
        expect(toggle(tester, 'master').value, isTrue);
        await tap(tester, 'master-switch');
        expect(calls, [(true, true), (false, false)]);
        expectBadge(tester, '全部关闭');
      });
    }

    testWidgets('修复旧路径只修改 GUI', (tester) async {
      final calls = <(bool?, bool?)>[];
      await open(
        tester,
        load: () async => const AutoStartStatus(
          daemonInstallState: ServiceInstallState.installed,
          daemonState: AutoStartState.enabled,
          guiRegistered: true,
          guiState: AutoStartState.enabled,
          guiPathMismatch: true,
          guiTargetPath: '/old/z-net.app',
        ),
        change: ({daemon, gui}) async {
          calls.add((daemon, gui));
          return const AutoStartChangeResult(on);
        },
      );
      expect(find.textContaining('/old/z-net.app'), findsOneWidget);
      expect(find.text('使用当前应用路径'), findsOneWidget);
      await tap(tester, 'gui-repair-path');
      expect(calls, [(null, true)]);
      expect(control('gui-repair-path'), findsNothing);
    });

    testWidgets('系统禁用时可打开设置并清理 GUI 注册', (tester) async {
      var opened = false;
      final calls = <(bool?, bool?)>[];
      await open(
        tester,
        load: () async => const AutoStartStatus(
          daemonInstallState: ServiceInstallState.installed,
          daemonState: AutoStartState.disabled,
          guiRegistered: true,
          guiState: AutoStartState.disabled,
          guiDisabledBySystem: true,
        ),
        settings: () async {
          opened = true;
        },
        change: ({daemon, gui}) async {
          calls.add((daemon, gui));
          return const AutoStartChangeResult(off);
        },
      );
      final warning = find.textContaining('系统已禁用桌面界面自启');
      expect(
        tester.widget<Text>(warning).style?.color,
        ZnetColors.of(tester.element(warning)).amber,
      );
      await tap(tester, 'open-system-settings');
      expect(opened, isTrue);
      expect(toggle(tester, 'gui').value, isTrue);
      await tap(tester, 'gui-switch');
      expect(calls, [(null, false)]);
      expect(toggle(tester, 'gui').value, isFalse);
    });

    testWidgets('等待授权时互斥，取消后恢复操作', (tester) async {
      final result = Completer<AutoStartChangeResult>();
      await open(
        tester,
        load: () async => off,
        change: ({daemon, gui}) => result.future,
      );
      await tap(tester, 'daemon-switch');
      expect(toggle(tester, 'master').onChanged, isNull);
      expect(toggle(tester, 'gui').onChanged, isNull);
      final demo = find.byKey(const Key('demo-switch'));
      expect(tester.widget<ZnetSwitch>(demo).onChanged, isNull);
      result.complete(const AutoStartChangeResult(off, cancelled: true));
      await tester.pumpAndSettle();
      expect(find.text('已取消授权'), findsOneWidget);
      expect(toggle(tester, 'daemon').onChanged, isNotNull);
      expect(tester.widget<ZnetSwitch>(demo).onChanged, isNotNull);
    });

    testWidgets('加载失败和未知状态均可重试', (tester) async {
      var attempt = 0;
      await open(
        tester,
        load: () async {
          if (attempt == 0) throw StateError('探测失败');
          if (attempt == 1) {
            return const AutoStartStatus(
              daemonInstallState: ServiceInstallState.unknown,
              daemonState: AutoStartState.unknown,
              daemonError: '服务查询失败',
              guiRegistered: false,
              guiState: AutoStartState.unknown,
              guiError: '登录项查询失败',
            );
          }
          return off;
        },
        change: ({daemon, gui}) async => const AutoStartChangeResult(on),
      );
      expectBadge(tester, '状态异常');
      expect(find.textContaining('探测失败'), findsOneWidget);
      expect(toggle(tester, 'master').onChanged, isNull);
      attempt++;
      await tap(tester, 'retry');
      expectBadge(tester, '状态异常');
      expect(find.text('服务查询失败'), findsOneWidget);
      expect(find.text('登录项查询失败'), findsOneWidget);
      for (final name in ['master', 'daemon', 'gui']) {
        expect(toggle(tester, name).onChanged, isNull);
      }
      attempt++;
      await tap(tester, 'retry');
      expect(control('retry'), findsNothing);
      expectBadge(tester, '全部关闭');
      expect(toggle(tester, 'master').onChanged, isNotNull);
    });

    testWidgets('过期的启动探测不会覆盖进入设置后的结果', (tester) async {
      final first = Completer<AutoStartStatus>();
      var loads = 0;
      await open(
        tester,
        load: () => ++loads == 1 ? first.future : Future.value(on),
      );
      expectBadge(tester, '全部开启');
      first.complete(off);
      await tester.pumpAndSettle();
      expectBadge(tester, '全部开启');
    });

    testWidgets('静默探测晚于设置完成时保留变更结果', (tester) async {
      final pending = Completer<AutoStartStatus>();
      var loads = 0;
      await open(
        tester,
        load: () => ++loads == 1 ? Future.value(off) : pending.future,
        change: ({daemon, gui}) async => const AutoStartChangeResult(on),
      );
      await tap(tester, 'master-switch');
      expectBadge(tester, '全部开启');
      pending.complete(off);
      await tester.pumpAndSettle();
      expectBadge(tester, '全部开启');
    });
  });

  Future<void> openPeerExit(WidgetTester tester) async {
    await tester.tap(find.byKey(const Key('nav-outbounds')));
    await tester.pumpAndSettle();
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

    await tester.tap(find.byKey(const Key('nav-scenes')));
    await tester.pumpAndSettle();
    final card = find.byKey(const Key('scene-group-sub:demo'));
    expect(
      find.descendant(of: card, matching: find.textContaining('订阅场景组')),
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
    await tester.enterText(find.byKey(const Key('target-search')), 'anytls 台湾');
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('target-option-sub:demo/tw-01')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('scene-group-sub-save')));
    await tester.pumpAndSettle();

    final saved = (await client.listSceneGroups(
      includeRules: true,
    )).single.scenes.first;
    expect(saved.enabled, isFalse);
    expect(saved.outbound, 'sub:demo/tw-01');
    expect(saved.ruleCount, 3503);
    expect(saved.rules, [
      ...originalRules.where((rule) => rule != 'DOMAIN,remove-me.test'),
      'DOMAIN-SUFFIX,new.test',
      'DOMAIN,full.test',
    ]);

    await tester.tap(find.byKey(const Key('scene-group-sub-back')));
    await tester.pumpAndSettle();
    expect(toggle, findsOneWidget);
    expect(find.text('→ AnyTLS 订阅 · 台湾 01 · 3503 条规则'), findsOneWidget);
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

      await tester.tap(find.byKey(const Key('nav-scenes')));
      await tester.pumpAndSettle();
      void expectSceneGroupStyle(Finder toggle, {required bool enabled}) {
        final control = tester.widget<ZnetSwitch>(toggle);
        expect(control.value, enabled);
        expect(control.onChanged, isNotNull);
        final semantics = find.descendant(
          of: toggle,
          matching: find.byType(Semantics),
        );
        expect(
          tester.widget<Semantics>(semantics.first).properties.toggled,
          enabled,
        );
      }

      final first = find.byKey(const Key('toggle-scene-group-sub:demo'));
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

      final second = find.byKey(const Key('toggle-scene-group-sub:second'));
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
      expectSceneGroupStyle(first, enabled: false);
      expectSceneGroupStyle(second, enabled: true);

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
      await tester.tap(find.byKey(const Key('nav-outbounds')));
      await tester.pumpAndSettle();
      final direct = find.byKey(const Key('scene-group-direct-exit'));
      final suggestion = find.byKey(const Key('scene-group-suggestion'));
      expect(find.descendant(of: suggestion, matching: direct), findsOneWidget);
      final toolbar = find.byKey(const Key('urltest-button'));
      expect(
        tester.getTopLeft(toolbar).dy - tester.getBottomLeft(suggestion).dy,
        greaterThanOrEqualTo(12),
      );
      await tester.ensureVisible(direct);
      await tester.tap(direct);
      await tester.pumpAndSettle();
      if (find.byKey(const Key('confirm-exit')).evaluate().isNotEmpty) {
        await tester.tap(find.text('确认切换'));
        await tester.pumpAndSettle();
      }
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
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-devices')));
    await tester.pumpAndSettle();
    final toggle = find.byKey(const Key('overlay-toggle'));
    expect(tester.widget<ZnetSwitch>(toggle).value, true);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.toggles, isEmpty);
    await tester.tap(find.text('关闭组网'));
    await tester.pumpAndSettle();
    expect(client.toggles, [false]);
    expect(tester.widget<ZnetSwitch>(toggle).value, false);
    expect(find.text('组网已关闭'), findsWidgets);
    expect(find.text('组网已关闭，开启上方开关即可重新连接'), findsOneWidget);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.toggles, [false, true]);
    expect(tester.widget<ZnetSwitch>(toggle).value, true);
    expect((await client.status())['peers'], isNotEmpty);
  });

  testWidgets(
    'offline takeover keeps the switch actionable and can cancel automatic recovery',
    (tester) async {
      size(tester);
      final client = WaitingTakeoverClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      final toggle = find.byKey(const Key('takeover-switch'));
      await tester.tap(toggle);
      await tester.pumpAndSettle();
      expect(client.toggles, [true]);
      expect(tester.widget<ZnetSwitch>(toggle).value, true);
      expect(tester.widget<ZnetSwitch>(toggle).loading, false);
      expect(find.text('等待网络恢复后接管'), findsOneWidget);
      expect(find.textContaining('开启接管超时'), findsNothing);
      expect(find.textContaining('已恢复单 TUN 接管'), findsNothing);
      await tester.tap(toggle);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('takeover-disable-confirm')));
      await tester.pumpAndSettle();
      expect(client.toggles, [true, false]);
      client.online = true;
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(tester.widget<ZnetSwitch>(toggle).value, false);
      expect(find.text('等待网络恢复后接管'), findsNothing);
    },
  );

  testWidgets('rollback blocks takeover until the installer finishes', (
    tester,
  ) async {
    size(tester);
    final client = RollingBackClient();
    await tester.pumpWidget(
      ZnetApp(client: client, onInstallService: () async => true),
    );
    await tester.pumpAndSettle();
    expect(find.text('继续修复后台'), findsOneWidget);
    final toggle = find.byKey(const Key('takeover-switch'));
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.toggles, isEmpty);
    expect(find.text('请先完成后台回滚'), findsOneWidget);
    client.pending = false;
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(find.text('继续修复后台'), findsNothing);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(client.toggles, [true]);
  });

  testWidgets(
    'takeover waits for network readback before displaying verified status',
    (tester) async {
      size(tester);
      final client = WaitingTakeoverClient()..requested = true;
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      expect(find.text('等待网络恢复后接管'), findsOneWidget);
      client.online = true;
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.text('接管已启动，正在核对网络'), findsOneWidget);
      expect(find.text('系统已接管'), findsNothing);
      client.verified = true;
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.text('系统已接管'), findsOneWidget);
      expect(client.toggles, isEmpty);
    },
  );

  testWidgets('pause reports restore failure without a success toast', (
    tester,
  ) async {
    size(tester);
    await tester.pumpWidget(ZnetApp(client: _RestoreFailureClient()));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('takeover-disable-confirm')));
    await tester.pumpAndSettle();
    expect(find.textContaining('还原系统网络失败：DNS restore failed'), findsOneWidget);
    expect(find.text('已暂停接管，路由与 DNS 已还原'), findsNothing);
  });

  testWidgets(
    'administrator error offers retry without reinstalling the service',
    (tester) async {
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
      expect(installations, 0);
      expect(client.enableAttempts, 1);
      expect((await client.status())['phase'], 'paused');
      expect(
        tester
            .widget<ZnetSwitch>(find.byKey(const Key('takeover-switch')))
            .loading,
        false,
      );
      expect(find.text('重试接管'), findsOneWidget);
    },
  );

  testWidgets('cancelled UAC clears takeover loading state', (tester) async {
    size(tester);
    final client = DegradedTakeoverClient();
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
    expect(client.enableAttempts, 0);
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
    expect(find.textContaining('已安装后台服务并开启单 TUN 接管'), findsOneWidget);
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

  test('mock rejects the speedtest port for new and changed exits', () async {
    final client = MockDaemonClient();
    final exit = {
      'id': 'office',
      'name': 'Office',
      'outbound': 'Direct',
      'port': DaemonProtocol.speedtestPort,
      'enabled': true,
    };
    await expectLater(
      client.sharedExitUpsert(exit),
      throwsA(isA<DaemonException>()),
    );
    await client.sharedExitUpsert({...exit, 'port': 10802});
    await expectLater(
      client.sharedExitUpsert(exit),
      throwsA(isA<DaemonException>()),
    );
    expect(
      ((await client.status())['shared_exits'] as List).single['port'],
      10802,
    );
  });

  testWidgets('adds, toggles and deletes a local shared exit', (tester) async {
    size(tester);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-sharing')));
    await tester.pumpAndSettle();
    final add = find.byKey(const Key('add-shared-exit'));
    await tester.ensureVisible(add);
    await tester.tap(add);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('shared-exit-dialog')), findsOneWidget);
    expect(find.text('留空遵循全局共享 ACL'), findsOneWidget);
    await tester.tap(find.byKey(const Key('shared-exit-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('docker-atrust').last);
    await tester.pumpAndSettle();
    final port = find.byKey(const Key('shared-exit-port'));
    await tester.enterText(port, DaemonProtocol.speedtestPort.toString());
    await tester.tap(find.byKey(const Key('save-shared-exit')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('shared-exit-dialog')), findsOneWidget);
    expect(find.byKey(const Key('confirm-delete-share')), findsNothing);
    expect(find.text('请填写有效的名称、端口和对端 VIP'), findsOneWidget);
    expect(find.text(DaemonProtocol.speedtestPort.toString()), findsOneWidget);
    expect((await client.status())['shared_exits'], isEmpty);
    await tester.enterText(port, '10802');
    await tester.tap(find.byKey(const Key('save-shared-exit')));
    await tester.pumpAndSettle();
    expect((await client.status())['shared_exits'], isNotEmpty);
    expect(find.textContaining(':10802'), findsWidgets);
    expect(find.textContaining('遵循全局 ACL'), findsOneWidget);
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
    expect((await client.status())['shared_exits'], isNotEmpty);
    await tester.tap(find.byKey(const Key('confirm-delete-share')));
    await tester.pumpAndSettle();
    expect((await client.status())['shared_exits'], isEmpty);
  });

  testWidgets('edits and saves the global sharing ACL', (tester) async {
    size(tester);
    final client = SharingAclClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-sharing')));
    await tester.pumpAndSettle();
    expect(find.textContaining('仅本机回环（远端无法连接）'), findsOneWidget);

    final edit = find.byKey(const Key('edit-sharing-acl'));
    await tester.ensureVisible(edit);
    await tester.tap(edit);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('sharing-acl-dialog')), findsOneWidget);
    await tester.tap(find.byKey(const Key('sharing-acl-allow-any')));
    await tester.tap(find.byKey(const Key('sharing-acl-allow-loopback')));
    await tester.enterText(
      find.byKey(const Key('sharing-acl-peers')),
      '10.144.0.2\n10.145.0.0/24',
    );
    await tester.enterText(
      find.byKey(const Key('sharing-acl-username')),
      'mesh',
    );
    final save = find.byKey(const Key('save-sharing-acl'));
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(find.text('请同时填写用户名和密码'), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('sharing-acl-password')),
      'secret',
    );
    await tester.tap(save);
    await tester.pumpAndSettle();

    expect((await client.status())['sharing_acl'], {
      'allow_any': true,
      'allow_loopback': false,
      'peers': ['10.144.0.2', '10.145.0.0/24'],
      'username': 'mesh',
      'auth_required': true,
    });
    expect(find.text('允许全部组网设备 · 要求账密认证'), findsOneWidget);

    Future<void> reopen() async {
      await tester.tap(edit);
      await tester.pumpAndSettle();
    }

    final password = find.byKey(const Key('sharing-acl-password'));
    await reopen();
    expect(tester.widget<TextFormField>(password).initialValue, isEmpty);
    expect(find.text('留空保持当前密码；清空用户名可关闭认证'), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('sharing-acl-peers')),
      '10.144.0.3',
    );
    await tester.tap(save);
    await tester.pumpAndSettle();
    final (peerEdit, keepPassword) = client.updates.last;
    expect(keepPassword, isTrue);
    expect(peerEdit, isNot(contains('password')));
    expect(peerEdit['peers'], ['10.144.0.3']);
    expect((await client.status())['sharing_acl']['auth_required'], isTrue);

    await reopen();
    await tester.enterText(password, 'replacement');
    await tester.tap(save);
    await tester.pumpAndSettle();
    final (replacement, keepOnReplace) = client.updates.last;
    expect(keepOnReplace, isFalse);
    expect(replacement['password'], 'replacement');
    expect((await client.status())['sharing_acl'], isNot(contains('password')));

    await reopen();
    final username = find.byKey(const Key('sharing-acl-username'));
    await tester.enterText(username, '');
    await tester.enterText(password, 'orphaned');
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(find.text('请同时填写用户名和密码'), findsOneWidget);
    expect(client.updates.length, 3);
    await tester.enterText(password, '');
    await tester.tap(save);
    await tester.pumpAndSettle();
    final (clear, keepOnClear) = client.updates.last;
    expect(keepOnClear, isFalse);
    expect(clear, isNot(contains('username')));
    expect(clear, isNot(contains('password')));
    expect((await client.status())['sharing_acl']['auth_required'], isFalse);
  });

  testWidgets('edits an existing shared exit and shows its bind error', (
    tester,
  ) async {
    size(tester);
    final client = SharedExitStatusClient();
    await client.sharedExitUpsert({
      'id': 'office',
      'name': 'Office',
      'outbound': 'Direct',
      'port': 10802,
      'enabled': true,
      'allowed_peers': ['10.144.0.2'],
    });
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-sharing')));
    await tester.pumpAndSettle();
    final edit = find.byKey(const Key('shared-exit-edit-office'));
    await tester.ensureVisible(edit);
    expect(find.text('监听异常：Address already in use'), findsOneWidget);
    expect(find.text('出口发现异常：Discovery bind failed'), findsOneWidget);
    await tester.tap(edit);
    await tester.pumpAndSettle();
    expect(find.text('编辑共享出口'), findsOneWidget);

    final peers = find.byKey(const Key('shared-exit-peers'));
    expect(tester.widget<TextFormField>(peers).initialValue, '10.144.0.2');
    await tester.tap(find.byKey(const Key('shared-exit-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('docker-atrust').last);
    await tester.pumpAndSettle();
    final name = find.byKey(const Key('shared-exit-name-docker-atrust'));
    expect(tester.widget<TextFormField>(name).initialValue, 'Office');
    await tester.enterText(name, 'Office VPN');
    await tester.enterText(find.byKey(const Key('shared-exit-port')), '10804');
    await tester.enterText(peers, '10.144.0.3, 10.144.0.4');
    await tester.tap(find.byKey(const Key('save-shared-exit')));
    await tester.pumpAndSettle();

    expect((await client.status())['shared_exits'], [
      {
        'id': 'office',
        'name': 'Office VPN',
        'outbound': 'docker-atrust',
        'port': 10804,
        'enabled': true,
        'allowed_peers': ['10.144.0.3', '10.144.0.4'],
      },
    ]);
    expect(find.text('Office VPN'), findsOneWidget);
  });

  testWidgets('preserves an unavailable outbound when editing peers', (
    tester,
  ) async {
    size(tester);
    final client = UnavailableOutboundClient();
    final exit = {
      'id': 'office',
      'name': 'Office',
      'outbound': 'Direct',
      'port': 10802,
      'enabled': true,
    };
    await client.sharedExitUpsert(exit);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-sharing')));
    await tester.pumpAndSettle();
    final edit = find.byKey(const Key('shared-exit-edit-office'));
    await tester.ensureVisible(edit);
    await tester.tap(edit);
    await tester.pumpAndSettle();
    expect(find.text('Direct（当前不可用）'), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('shared-exit-peers')),
      '10.144.0.3',
    );
    await tester.tap(find.byKey(const Key('save-shared-exit')));
    await tester.pumpAndSettle();
    expect((await client.status())['shared_exits'], [
      {
        ...exit,
        'allowed_peers': ['10.144.0.3'],
      },
    ]);
  });

  testWidgets('shows discovery and built-in shared exit runtime', (
    tester,
  ) async {
    size(tester);
    final client = MockDaemonClient();
    await client.netJoin(
      networkName: 'mesh',
      virtualIpv4: '10.144.0.8/24',
      peers: [],
      enableExitNode: true,
    );
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-sharing')));
    await tester.pumpAndSettle();
    expect(find.text('出口发现：运行中'), findsOneWidget);
    expect(find.text('默认直连出口 · 运行中 10.144.0.8:10801'), findsOneWidget);
  });

  testWidgets('connections show the source peer', (tester) async {
    size(tester);
    await tester.pumpWidget(ZnetApp(client: SharedExitStatusClient()));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-monitor')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-connections')));
    await tester.pumpAndSettle();
    expect(find.text('对端 10.144.0.2'), findsOneWidget);
  });

  testWidgets('connections sort newest first and display request time', (
    tester,
  ) async {
    size(tester);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-monitor')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('metrics-tab-connections')));
    await tester.pumpAndSettle();

    expect(find.text('请求时间'), findsOneWidget);
    final newestY = tester.getTopLeft(find.text('example.org:443')).dy;
    final middleY = tester.getTopLeft(find.text('api.openai.com:443')).dy;
    final oldestY = tester.getTopLeft(find.text('git.corp.example:443')).dy;
    expect(newestY, lessThan(middleY));
    expect(middleY, lessThan(oldestY));

    final dt = DateTime.fromMillisecondsSinceEpoch(1764400002000).toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    final expected =
        '${two(dt.month)}-${two(dt.day)} ${two(dt.hour)}:${two(dt.minute)}:${two(dt.second)}';
    expect(find.text(expected), findsOneWidget);
  });

  testWidgets('authenticated peer exit opens credentials and syncs its port', (
    tester,
  ) async {
    size(tester);
    final client = AuthenticatedPeerExitClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await openPeerExit(tester);
    await tester.tap(find.byKey(const Key('peer-exit-pick-10.144.0.2')));
    await tester.pumpAndSettle();

    final chip = find.byKey(const Key('peer-exit-discovered-10802'));
    expect(
      find.descendant(
        of: chip,
        matching: find.text('Office (10802) · UDP · 需认证'),
      ),
      findsOneWidget,
    );
    await tester.ensureVisible(chip);
    await tester.tap(chip);
    await tester.pumpAndSettle();
    final port = find.byKey(const Key('outbound-port'));
    expect(tester.widget<TextField>(port).controller!.text, '10802');
    final username = find.byKey(const Key('outbound-username'));
    final password = find.byKey(const Key('outbound-password'));
    expect(username, findsOneWidget);
    expect(password, findsOneWidget);
    await tester.ensureVisible(username);
    await tester.enterText(username, 'mesh');
    await tester.ensureVisible(password);
    await tester.enterText(password, 'secret');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('port', 10802));
    expect(client.submittedOutbound, containsPair('username', 'mesh'));
    expect(client.submittedOutbound, containsPair('password', 'secret'));
  });

  testWidgets('PeerExit discovers and selects a shared port', (tester) async {
    size(tester);
    final client = PeerExitClient([
      {
        'peer_id': 2,
        'hostname': 'office-mac',
        'vip': '10.144.0.2',
        'cost': 'p2p',
      },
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
    final port = find.byKey(const Key('outbound-port'));
    expect(port, findsNothing);
    await tester.tap(find.byKey(const Key('peer-exit-advanced-toggle')));
    await tester.pumpAndSettle();
    expect(tester.widget<TextField>(port).controller!.text, '10802');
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
        'peer_id': 11,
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

  testWidgets('duplicate SOCKS name keeps the form open until renamed', (
    tester,
  ) async {
    size(tester);
    final client = PeerExitClient([]);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-outbounds')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('add-outbound')));
    await tester.pumpAndSettle();
    final name = find.byKey(const Key('outbound-name'));
    await tester.enterText(name, ' docker-atrust ');
    await tester.enterText(find.byKey(const Key('outbound-host')), '127.0.0.1');
    await tester.enterText(find.byKey(const Key('outbound-port')), '1081');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(find.text('线路名称已存在，请更换名称'), findsOneWidget);
    expect(client.submittedOutbound, isNull);
    await tester.enterText(name, ' office ');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('name', 'office'));
    expect(client.submittedOutbound, containsPair('server', '127.0.0.1:1081'));
    final original = (await client.outboundList()).singleWhere(
      (row) => row['name'] == 'docker-atrust',
    );
    expect(original['server'], '127.0.0.1:1080');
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
    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-devices')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-config-button')));
    await tester.pumpAndSettle();
    final toggle = find.byKey(const Key('mesh-enable-exit-node'));
    await tester.ensureVisible(toggle);
    expect(find.textContaining('请在「本机共享出口 → 访问控制」放行'), findsOneWidget);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-save')));
    await tester.pumpAndSettle();
    expect(client.submittedEnableExitNode, true);
  });

  testWidgets('Settings stops the background service without restarting it', (
    tester,
  ) async {
    size(tester);
    var stops = 0;
    var starts = 0;
    await tester.pumpWidget(
      ZnetApp(
        client: MockDaemonClient(),
        onEnsureDaemon: () async {
          starts++;
        },
        onStopService: () async {
          stops++;
          return true;
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('settings-tab-1')));
    await tester.pumpAndSettle();
    final stop = find.byKey(const Key('stop-background-service'));
    await tester.ensureVisible(stop);
    await tester.tap(stop);
    await tester.pumpAndSettle();
    expect(stops, 1);
    expect(starts, 1);
    expect(find.text('后台服务已停止'), findsOneWidget);
  });

  testWidgets(
    'Settings uninstalls the background service only after confirmation',
    (tester) async {
      size(tester);
      var uninstalls = 0;
      await tester.pumpWidget(
        ZnetApp(
          client: MockDaemonClient(),
          onUninstallService: () async {
            uninstalls++;
            return true;
          },
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings-tab-1')));
      await tester.pumpAndSettle();
      final uninstall = find.byKey(const Key('uninstall-background-service'));
      await tester.ensureVisible(uninstall);
      await tester.tap(uninstall);
      await tester.pumpAndSettle();
      expect(find.textContaining('移除开机自启'), findsOneWidget);
      expect(uninstalls, 0);
      await tester.tap(find.text('取消'));
      await tester.pumpAndSettle();
      expect(uninstalls, 0);
      await tester.tap(uninstall);
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('confirm-uninstall-background-service')),
      );
      await tester.pumpAndSettle();
      expect(uninstalls, 1);
      expect(find.text('后台服务已卸载'), findsOneWidget);
    },
  );

  testWidgets(
    'Settings reset-network button resets online and falls back when daemon fails',
    (tester) async {
      size(tester);
      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings-tab-1')));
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
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings-tab-1')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(resetBtn);
      await tester.tap(resetBtn);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('confirm-reset-network')));
      await tester.pumpAndSettle();
      expect(fallbackCalled, true);
    },
  );
  for (final outcome in ['success', 'partial', 'failed']) {
    testWidgets('Settings displays a $outcome reset report', (tester) async {
      size(tester);
      var fallbackCalled = false;
      await tester.pumpWidget(
        ZnetApp(
          client: _ResetReportClient(outcome),
          onEmergencyResetNetwork: () async {
            fallbackCalled = true;
            return true;
          },
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings-tab-1')));
      await tester.pumpAndSettle();
      final reset = find.byKey(const Key('reset-network-button'));
      await tester.ensureVisible(reset);
      await tester.tap(reset);
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('confirm-reset-network')));
      await tester.pumpAndSettle();
      final message = switch (outcome) {
        'success' => '系统网络配置已还原，互联网连通性尚未验证',
        'partial' => '网络配置部分还原：DNS restore failed',
        _ => '网络还原未完成：DNS restore failed',
      };
      expect(find.text(message), findsOneWidget);
      expect(find.text('网络配置已还原，已恢复直连上网'), findsNothing);
      expect(fallbackCalled, false);
    });
  }

  testWidgets(
    'network page runs peer speedtest and shows loading then throughput',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);
      final client = MockDaemonClient();
      final completer = Completer<Map<String, dynamic>>();
      client.onNetSpeedtest =
          (
            target, {
            int durationSecs = 3,
            int streams = 4,
            String mode = 'both',
          }) {
            expect(target, '10.144.0.2');
            return completer.future;
          };
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav-mesh')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('mesh-devices')));
      await tester.pumpAndSettle();

      final button = find.byKey(const Key('peer-speedtest-10.144.0.2'));
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pump();

      expect(find.text('测速中'), findsOneWidget);
      final otherButton = tester.widget<TextButton>(
        find.byKey(const Key('peer-speedtest-10.144.0.3')),
      );
      expect(otherButton.onPressed, isNull);

      completer.complete({
        'target_vip': '10.144.0.2',
        'hostname': 'OpenWrt · 家庭旁路由',
        'topology_snapshot': {'route_cost': 'p2p', 'tunnel_proto': 'udp'},
        'mode': 'both',
        'duration_secs': 3,
        'streams': 4,
        'rtt': {
          'samples': 10,
          'min_ms': 8.2,
          'avg_ms': 9.6,
          'max_ms': 10.7,
          'jitter_ms': 0.4,
        },
        'upload': {'bytes': 45000000, 'elapsed_ms': 3000, 'mbps': 121.3},
        'download': {'bytes': 52000000, 'elapsed_ms': 3000, 'mbps': 139.2},
      });
      await tester.pumpAndSettle();

      final summary = find.byKey(const Key('peer-speedtest-result-10.144.0.2'));
      expect(summary, findsOneWidget);
      expect(
        find.descendant(
          of: summary,
          matching: find.text(
            '↑ 121.3 Mbps · ↓ 139.2 Mbps · RTT 9.6 ms (±0.4)',
          ),
        ),
        findsOneWidget,
      );
    },
  );

  testWidgets('network page shows peer speedtest error inline', (tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    final client = MockDaemonClient();
    client.onNetSpeedtest =
        (
          target, {
          int durationSecs = 3,
          int streams = 4,
          String mode = 'both',
        }) async {
          throw const DaemonException('连接对端测速端口失败');
        };
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('nav-mesh')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('mesh-devices')));
    await tester.pumpAndSettle();

    final button = find.byKey(const Key('peer-speedtest-10.144.0.2'));
    await tester.ensureVisible(button);
    await tester.tap(button);
    await tester.pumpAndSettle();

    final summary = find.byKey(const Key('peer-speedtest-result-10.144.0.2'));
    expect(summary, findsOneWidget);
    expect(
      find.descendant(of: summary, matching: find.text('测速失败：连接对端测速端口失败')),
      findsOneWidget,
    );
  });
}

class _FailingResetClient extends MockDaemonClient {
  @override
  Future<Map<String, dynamic>> resetNetwork() async {
    throw const DaemonUnavailableException('daemon unreachable');
  }
}

class _ResetReportClient extends MockDaemonClient {
  _ResetReportClient(this.outcome);
  final String outcome;

  @override
  Future<Map<String, dynamic>> resetNetwork() async => {
    ...await super.resetNetwork(),
    'outcome': outcome,
    'warnings': outcome == 'success' ? <String>[] : ['DNS restore failed'],
  };
}

class _RestoreFailureClient extends MockDaemonClient {
  bool failed = false;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    if (failed) ...{
      'phase': 'restore-failed',
      'restore_error': 'DNS restore failed',
    },
  };

  @override
  Future<Map<String, dynamic>> setTakeover(bool enabled) async {
    failed = !enabled;
    return super.setTakeover(enabled);
  }
}
