import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/theme.dart';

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

  testWidgets('desktop has four sidebar views, topology and compact table', (
    tester,
  ) async {
    size(tester, 920, 620);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    expect(find.text('主控台'), findsWidgets);
    expect(find.text('快捷场景'), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    final sidebar = tester.getSize(find.byType(ListTile).first);
    expect(sidebar.width, lessThan(184));
    await page(tester, '组网与设备');
    expect(find.text('10.144.0.8/24'), findsWidgets);
    expect(find.text('OpenWrt · 家庭旁路由'), findsOneWidget);
    expect(find.text('192.168.31.0/24'), findsOneWidget);
    await page(tester, '实时连接');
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
      await tester.tap(find.byKey(const Key('scene-company-vpn')));
      await tester.pump(const Duration(milliseconds: 100));
      expect((await client.sceneList()).first['enabled'], false);
      expect(find.textContaining('断开 1 条旧连接'), findsOneWidget);
      await tester.ensureVisible(find.byKey(const Key('urltest-button')));
      await tester.tap(find.byKey(const Key('urltest-button')));
      await tester.pumpAndSettle();
      expect(client.testRuns, 1);
      expect(find.textContaining('AnyTLS · 新加坡'), findsWidgets);
      await page(tester, '连接');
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
      expect(find.text('经中继'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('master switch pauses and resumes single-TUN takeover', (
    tester,
  ) async {
    size(tester, 920, 620);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    expect(find.text('系统接管'), findsOneWidget);
    expect(find.byKey(const Key('takeover-switch')), findsOneWidget);
    expect(
      tester.widget<Switch>(find.byKey(const Key('takeover-switch'))).value,
      true,
    );
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect((await client.status())['phase'], 'paused');
    expect(find.textContaining('已暂停接管'), findsWidgets);
    expect(
      tester.widget<Switch>(find.byKey(const Key('takeover-switch'))).value,
      false,
    );
    await tester.tap(find.byKey(const Key('takeover-switch')));
    await tester.pumpAndSettle();
    expect((await client.status())['phase'], 'running');
    expect(find.text('已恢复单 TUN 接管'), findsOneWidget);
    expect(
      tester.widget<Switch>(find.byKey(const Key('takeover-switch'))).value,
      true,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('theme, snapshot export/import and scene drawer edit', (
    tester,
  ) async {
    size(tester, 920, 720);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('edit-company-vpn')));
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
    await tester.tap(find.byKey(const Key('theme-dark')));
    await tester.pumpAndSettle();
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      darkCanvas,
    );
    await tester.tap(find.byKey(const Key('theme-light')));
    await tester.pumpAndSettle();
    expect(
      Theme.of(tester.element(find.byType(Dashboard))).scaffoldBackgroundColor,
      lightCanvas,
    );
    await tester.tap(find.byKey(const Key('export-snapshot')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('snapshot-json')), findsOneWidget);
    final snapshot = await client.exportSnapshot();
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
    await tester.ensureVisible(find.byKey(const Key('edit-custom')));
    await tester.tap(find.byKey(const Key('edit-custom')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('scene-name')), '更新场景');
    await tester.tap(find.byKey(const Key('save-scene')));
    await tester.pumpAndSettle();
    expect((await client.sceneList()).last['name'], '更新场景');
    await tester.ensureVisible(find.byKey(const Key('edit-custom')));
    await tester.tap(find.byKey(const Key('edit-custom')));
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
      (await client.outboundList()).last,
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
    expect((await client.outboundList()).last, containsPair('type', 'anytls'));
    await tester.ensureVisible(
      find.byKey(const Key('delete-outbound-custom-socks')),
    );
    await tester.tap(find.byKey(const Key('delete-outbound-custom-socks')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const Key('delete-outbound-custom-tls')),
    );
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
}
