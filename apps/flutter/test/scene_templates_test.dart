import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/pages/console/scene_drafts.dart';
import 'package:znet_flutter/pages/console/scene_templates.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async {
    await SceneTemplate.load(rootBundle);
  });

  test(
    'templates copy only editable matches and avoid existing scenes',
    () async {
      final library = await SceneTemplate.load(rootBundle);
      final ai = library.singleWhere((item) => item.name == 'AI 专线');
      final general = library.singleWhere((item) => item.name == '常规出海');
      expect(ai.rules, contains('DOMAIN-SUFFIX,gemini.google.com'));
      expect(general.rules, isNot(contains('DOMAIN-SUFFIX,google.com')));
      final draft = SceneDraft()
        ..enabled = true
        ..outbound = 'old-exit'
        ..exceptions = ['*.local'];
      ai.applyTo(draft, {ai.id, '${ai.id}-2'});
      expect(draft.id, '${ai.id}-3');
      expect(draft.enabled, isFalse);
      expect(draft.outbound, isEmpty);
      expect(draft.exceptions, isEmpty);
      draft.rules.clear();
      expect(ai.rules, isNotEmpty);
      general.applyTo(draft, {});
      expect(draft.name, general.name);
      expect(draft.rules, contains('DOMAIN-SUFFIX,github.com'));
    },
  );

  Finder key(String id) => find.byKey(Key(id));

  Future<void> tap(WidgetTester t, Finder target) async {
    await t.ensureVisible(target);
    await t.tap(target);
    await t.pumpAndSettle();
  }

  Future<MockDaemonClient> open(WidgetTester t) async {
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = const Size(1200, 900);
    addTearDown(t.view.resetDevicePixelRatio);
    addTearDown(t.view.resetPhysicalSize);
    final client = MockDaemonClient();
    await client.importSnapshot({'version': 1, 'scenes': []}, replace: true);
    await t.pumpWidget(ZnetApp(client: client));
    await t.pumpAndSettle();
    await tap(t, key('nav-scenes'));
    await tap(t, key('add-scene'));
    return client;
  }

  testWidgets('a template stays local until an exit is chosen and saved', (
    t,
  ) async {
    final client = await open(t);
    await tap(t, key('scene-template-library'));
    await tap(t, key('scene-template-ai'));
    expect(find.text('AI 专线'), findsOneWidget);
    await tap(t, key('save-scene'));
    expect(find.text('请选择目标线路'), findsOneWidget);
    expect(await client.sceneList(), isEmpty);
    await tap(t, key('edit-outbound'));
    await tap(t, key('target-option-OpenClash-ET'));
    await tap(t, key('save-scene'));
    final saved = (await client.sceneList()).single;
    expect(saved['enabled'], isFalse);
    expect(saved['outbound'], 'OpenClash-ET');
    expect(saved['rules'], contains('DOMAIN-SUFFIX,openai.com'));
    await tap(t, key('edit-scene-ai'));
    expect(key('scene-template-library'), findsNothing);
    await t.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('replacing a draft requires confirmation and can be cancelled', (
    t,
  ) async {
    final client = await open(t);
    await t.enterText(key('scene-name'), '手工草稿');
    await t.enterText(key('new-rule'), 'pending.example');
    await tap(t, key('scene-template-library'));
    await tap(t, key('scene-template-global-proxy'));
    await tap(t, find.text('继续编辑'));
    expect(find.text('手工草稿'), findsOneWidget);
    expect(find.text('pending.example'), findsOneWidget);
    await tap(t, key('scene-template-library'));
    await tap(t, key('scene-template-global-proxy'));
    await tap(t, find.text('替换草稿'));
    expect(find.text('常规出海'), findsOneWidget);
    expect(find.text('pending.example'), findsNothing);
    await tap(t, find.text('取消'));
    await tap(t, find.text('放弃修改'));
    expect(await client.sceneList(), isEmpty);
    await t.pumpWidget(const SizedBox.shrink());
  });
}
