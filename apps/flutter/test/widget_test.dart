import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

void main() {
  Future<void> openPage(WidgetTester tester, String title) async {
    await tester.tap(find.text(title).first);
    await tester.pumpAndSettle();
  }

  testWidgets('desktop sidebar renders overview and home subnet', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1200, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    expect(find.text('本机组网'), findsOneWidget);
    expect(find.text('10.144.0.8/24'), findsOneWidget);
    expect(find.text('192.168.31.0/24'), findsOneWidget);
    expect(find.text('OpenWrt · 家庭旁路由'), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
  });

  testWidgets('mobile navigation renders all four views and toggles a scene', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    expect(find.byType(NavigationBar), findsOneWidget);
    await openPage(tester, '场景');
    expect(find.text('公司内网'), findsOneWidget);
    expect(find.text('AI 专线'), findsOneWidget);
    await tester.tap(find.byKey(const Key('scene-company-vpn')));
    await tester.pumpAndSettle();
    expect((await client.sceneList()).first['enabled'], false);
    expect(find.textContaining('收敛断开 1 条连接'), findsOneWidget);
    await openPage(tester, '出口与测速');
    expect(find.text('默认出口'), findsOneWidget);
    await tester.tap(find.byKey(const Key('urltest-button')));
    await tester.pumpAndSettle();
    expect(client.testRuns, 1);
    expect(find.text('AnyTLS · 新加坡'), findsOneWidget);
    await openPage(tester, '实时连接');
    expect(find.text('api.openai.com:443'), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('connection-search')),
      'example.org',
    );
    await tester.pumpAndSettle();
    expect(find.text('example.org:443'), findsOneWidget);
    expect(find.text('api.openai.com:443'), findsNothing);
  });

  testWidgets('connection scene filter narrows results', (tester) async {
    tester.view.physicalSize = const Size(1000, 800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(ZnetApp(client: MockDaemonClient()));
    await tester.pumpAndSettle();
    await openPage(tester, '实时连接');
    await tester.tap(find.byKey(const Key('scene-filter')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('AI 专线').last);
    await tester.pumpAndSettle();
    expect(find.text('api.openai.com:443'), findsOneWidget);
    expect(find.text('git.corp.example:443'), findsNothing);
  });
}
