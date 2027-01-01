import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/browser_tabs.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

void main() {
  test('parseBrowserTabUrls normalizes, deduplicates and filters URLs', () {
    final result = parseBrowserTabUrls({
      'Google Chrome': [
        'https://api.github.com/repos',
        'https://gist.github.com/foo',
        'https://news.bbc.co.uk/world',
        'http://127.0.0.1:8080/test',
        'chrome://settings',
        'http://localhost:3000',
      ],
      'Safari': ['https://github.com/explore', 'https://cdn.example.com.cn/a'],
    });

    expect(result.map((e) => e.rootDomain).toList(), [
      'bbc.co.uk',
      'example.com.cn',
      'github.com',
    ]);
    final github = result.firstWhere((e) => e.rootDomain == 'github.com');
    expect(github.subdomains, ['api.github.com', 'gist.github.com']);
    expect(github.browsers, ['Google Chrome', 'Safari']);
  });

  test(
    'shared hosting domains use tenant suffixes and exact platform rules',
    () {
      final result = parseBrowserTabUrls({
        'Safari': [
          'https://alice.github.io',
          'https://sub.alice.github.io',
          'https://github.io',
          'https://foo.vercel.app',
        ],
      });

      expect(result.map((e) => e.rule), [
        'DOMAIN-SUFFIX,alice.github.io',
        'DOMAIN-SUFFIX,foo.vercel.app',
        'DOMAIN,github.io',
      ]);
      expect(result.first.subdomains, ['sub.alice.github.io']);
      expect(result.last.subdomains, isEmpty);
    },
  );

  for (final changeOutbound in [false, true]) {
    testWidgets('append scene with explicit outbound change: $changeOutbound', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1280, 820);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav-scenes')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('capture-active-targets')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('capture-mode-append')));
      await tester.pumpAndSettle();

      final picker = find.byKey(const Key('capture-outbound-picker'));
      expect(
        find.descendant(of: picker, matching: find.text('docker-atrust')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('capture-append-scene')));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('AI 专线（').last);
      await tester.pumpAndSettle();
      expect(
        find.descendant(of: picker, matching: find.text('OpenClash-ET')),
        findsOneWidget,
      );

      if (changeOutbound) {
        await tester.tap(picker);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('target-option-Direct')));
        await tester.pumpAndSettle();
      }

      await tester.tap(find.byKey(const Key('capture-app-Cursor')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('capture-apply-button')));
      await tester.pumpAndSettle();

      final scene = (await client.sceneList()).firstWhere(
        (s) => s['id'] == 'ai-direct',
      );
      expect(scene['outbound'], changeOutbound ? 'Direct' : 'OpenClash-ET');
      expect(
        scene['rules'],
        containsAll(['DOMAIN-SUFFIX,openai.com', 'PROCESS-NAME,Cursor']),
      );
    });
  }

  testWidgets(
    'capture sheet merges browser tabs, hides system apps by default, and creates enabled scene',
    (tester) async {
      tester.view.physicalSize = const Size(1280, 820);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      BrowserTabScanner.overrideScanner = () async => const [
        BrowserTabDomain(
          rootDomain: 'github.io',
          subdomains: [],
          browsers: ['Google Chrome'],
        ),
        BrowserTabDomain(
          rootDomain: 'github.com',
          subdomains: ['docs.github.com'],
          browsers: ['Safari'],
        ),
      ];
      addTearDown(() => BrowserTabScanner.overrideScanner = null);

      final client = MockDaemonClient();
      await tester.pumpWidget(ZnetApp(client: client));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav-scenes')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('capture-active-targets')));
      await tester.pumpAndSettle();

      // 默认展示非系统应用，隐藏系统进程 mDNSResponder
      expect(find.byKey(const Key('capture-app-Cursor')), findsOneWidget);
      expect(
        find.byKey(const Key('capture-app-Google Chrome')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('capture-app-mDNSResponder')), findsNothing);

      // 勾选显示系统进程后可见 mDNSResponder
      await tester.tap(find.byKey(const Key('capture-toggle-system')));
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('capture-app-mDNSResponder')),
        findsOneWidget,
      );
      await tester.tap(find.byKey(const Key('capture-toggle-system')));
      await tester.pumpAndSettle();

      // 勾选 1 个应用
      await tester.tap(find.byKey(const Key('capture-app-Cursor')));
      await tester.pumpAndSettle();

      // 切换到「网站」标签页，验证合并了浏览器标签页 github.io 与 github.com
      await tester.tap(find.byKey(const Key('capture-tab-domains')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('capture-domain-github.io')), findsOneWidget);
      expect(
        find.byKey(const Key('capture-domain-github.com')),
        findsOneWidget,
      );

      // 勾选 1 个网站，修改名称后一键应用
      await tester.tap(find.byKey(const Key('capture-domain-github.io')));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('capture-scene-name')),
        '开发专用分流',
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('capture-apply-button')));
      await tester.pumpAndSettle();

      final scenes = await client.sceneList();
      final created = scenes.firstWhere((s) => s['name'] == '开发专用分流');
      expect(created['enabled'], isTrue);
      expect(created['id'], matches(r'^capture-\d{16,}(?:-\d+)?$'));
      expect(
        created['rules'],
        containsAll(['PROCESS-NAME,Cursor', 'DOMAIN,github.io']),
      );
    },
  );
}
