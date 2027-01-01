import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/scene_rule_lookup.dart';

void main() {
  group('normalizeDomainQuery', () {
    test('strips scheme, port, path and surrounding dots', () {
      expect(
        normalizeDomainQuery('https://API.OpenAI.com:443/v1/chat'),
        'api.openai.com',
      );
      expect(normalizeDomainQuery('.openai.com.'), 'openai.com');
      expect(normalizeDomainQuery('[2001:db8::1]:8443'), '2001:db8::1');
    });
  });

  group('lookupDomainInScenes', () {
    final scenes = <Map<String, dynamic>>[
      {
        'id': 'ai-1',
        'name': 'AI 专线',
        'enabled': true,
        'outbound': 'line-a',
        'rules': ['DOMAIN-SUFFIX,openai.com', 'DOMAIN,claude.ai'],
        'fake_ip_filter': <String>[],
      },
      {
        'id': 'ai-2',
        'name': '备用 AI',
        'enabled': false,
        'outbound': 'line-b',
        'rules': ['DOMAIN,api.openai.com', 'DOMAIN-KEYWORD,anthropic'],
        'fake_ip_filter': <String>['*.openai.com'],
      },
    ];

    final groups = <SceneGroupSummary>[
      SceneGroupSummary.fromJson({
        'id': 'sub-1',
        'name': '订阅分流',
        'enabled': true,
        'source': {'kind': 'subscription'},
        'scenes': [
          {
            'id': 'sub-ai',
            'name': 'ChatGPT',
            'enabled': true,
            'outbound': 'node-1',
            'rules': ['DOMAIN-SUFFIX,openai.com'],
          },
        ],
      }),
    ];

    test('finds matches across enabled, disabled, and group scenes', () {
      final hits = lookupDomainInScenes(
        query: 'https://api.openai.com/v1',
        scenes: scenes,
        sceneGroups: groups,
      );

      expect(hits.length, 3);
      expect(hits[0].sceneId, 'ai-1');
      expect(hits[0].isWinner, isTrue);
      expect(hits[0].primaryKind, RuleMatchKind.suffix);

      expect(hits[1].sceneId, 'ai-2');
      expect(hits[1].enabled, isFalse);
      expect(hits[1].isWinner, isFalse);
      expect(hits[1].primaryKind, RuleMatchKind.exact);

      expect(hits[2].isSubScene, isTrue);
      expect(hits[2].groupName, '订阅分流');
      expect(hits[2].enabled, isTrue);
      expect(hits[2].isWinner, isFalse);
    });

    test('finds related subdomain rules when querying parent domain', () {
      final hits = lookupDomainInScenes(
        query: 'openai.com',
        scenes: [
          {
            'id': 'only-sub',
            'name': '仅子域',
            'enabled': true,
            'outbound': 'direct',
            'rules': ['DOMAIN,api.openai.com'],
          },
        ],
      );

      expect(hits.length, 1);
      expect(hits.first.primaryKind, RuleMatchKind.related);
      expect(hits.first.isWinner, isFalse);
    });
  });

  testWidgets('scene domain lookup dialog finds scenes and opens editor', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 860);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final client = MockDaemonClient();
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('nav-scenes')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('query-domain-scenes')));
    await tester.pumpAndSettle();

    expect(find.text('查询域名所属场景'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('domain-lookup-input')),
      'api.openai.com',
    );
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('domain-hit-scene-ai-direct')), findsOneWidget);
    expect(find.text('当前生效'), findsOneWidget);
    expect(find.text('DOMAIN-SUFFIX,openai.com'), findsOneWidget);

    await tester.tap(find.byKey(const Key('domain-hit-edit-ai-direct')));
    await tester.pumpAndSettle();

    expect(find.text('查询域名所属场景'), findsNothing);
    expect(find.text('编辑「AI 专线」'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
