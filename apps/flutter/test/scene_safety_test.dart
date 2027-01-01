import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

class _SessionClient extends MockDaemonClient {
  String instance = 'one';
  final saving = Completer<void>();
  int subSceneWrites = 0;
  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'instance_id': instance,
  };

  @override
  Future<Map<String, dynamic>> updateSceneGroupSub(
    String groupId,
    String sceneId, {
    String? name,
    bool? enabled,
    String? outbound,
    List<String>? rules,
  }) async {
    subSceneWrites++;
    await saving.future;
    return super.updateSceneGroupSub(
      groupId,
      sceneId,
      name: name,
      enabled: enabled,
      outbound: outbound,
      rules: rules,
    );
  }
}

void main() {
  Finder key(String id) => find.byKey(Key(id));

  Future<void> open(WidgetTester t, _SessionClient client) async {
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = const Size(1280, 900);
    addTearDown(t.view.resetDevicePixelRatio);
    addTearDown(t.view.resetPhysicalSize);
    await t.pumpWidget(ZnetApp(client: client));
    await t.pumpAndSettle();
  }

  Future<void> tap(WidgetTester t, Finder target) async {
    await t.ensureVisible(target);
    await t.tap(target);
    await t.pumpAndSettle();
  }

  testWidgets(
    'an inactive shared exit blocks line deletion and links back to sharing',
    (t) async {
      final client = _SessionClient();
      await client.createOutbound({
        'name': 'example',
        'type': 'socks5',
        'server': '127.0.0.1:1234',
      });
      await client.sharedExitUpsert({
        'id': 'stopped',
        'name': '办公共享',
        'enabled': false,
        'outbound': 'example',
        'port': 12501,
      });
      await open(t, client);
      await tap(t, key('nav-outbounds'));
      await tap(t, key('more-example'));
      final remove = key('delete-outbound-example');
      expect(t.widget<PopupMenuItem<String>>(remove).enabled, isFalse);
      expect(find.textContaining('办公共享'), findsOneWidget);
      await t.tapAt(const Offset(12, 12));
      await t.pumpAndSettle();
      await tap(t, key('exit-example'));
      await tap(t, find.text('共享出口「办公共享」'));
      expect(key('shared-exit-edit-stopped'), findsOneWidget);
      await t.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'esc, scrim and a horizontal drag preserve unsaved sub-scene edits',
    (t) async {
      final client = _SessionClient();
      await open(t, client);
      await tap(t, key('nav-scenes'));
      await tap(t, key('scene-group-details-sub:demo'));
      await tap(t, key('scene-group-sub-edit-sub:demo-direct'));
      final input = key('scene-group-sub-new-rule');
      await t.enterText(input, 'draft.example');
      await t.drag(find.text('编辑「直连规则」'), const Offset(420, 0));
      await t.pumpAndSettle();
      expect(find.text('draft.example'), findsOneWidget);
      await t.sendKeyEvent(LogicalKeyboardKey.escape);
      await t.pumpAndSettle();
      await tap(t, find.text('继续编辑'));
      expect(find.text('draft.example'), findsOneWidget);
      await t.tapAt(const Offset(12, 12));
      await t.pumpAndSettle();
      await tap(t, find.text('继续编辑'));
      expect(find.text('draft.example'), findsOneWidget);
      final save = key('scene-group-sub-save');
      await t.tap(save);
      await t.pump();
      await t.sendKeyEvent(LogicalKeyboardKey.escape);
      await t.tapAt(const Offset(12, 12));
      await t.pump();
      expect(save, findsOneWidget);
      expect(t.widget<FilledButton>(save).onPressed, isNull);
      expect(client.subSceneWrites, 1);
      client.saving.complete();
      await t.pumpAndSettle();
      await tap(t, key('scene-group-sub-back'));
      expect(find.text('放弃未保存的修改？'), findsNothing);
      expect(key('scene-group-sub-edit-sub:demo-direct'), findsOneWidget);
      final group = (await client.listSceneGroups(includeRules: true)).single;
      expect(group.scenes.first.rules, contains('DOMAIN-SUFFIX,draft.example'));
      await t.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'an open subscription import cannot write to a new daemon instance',
    (t) async {
      final client = _SessionClient();
      await open(t, client);
      await tap(t, key('nav-outbounds'));
      await tap(t, key('import-subscription'));
      await tap(t, find.text('离线文本 / 单节点'));
      await t.enterText(key('subscription-id'), 'late-import');
      await t.enterText(
        key('subscription-content-true'),
        'anytls://test@node.example:443#example',
      );
      client.instance = 'two';
      await t.pump(const Duration(seconds: 6));
      await t.pumpAndSettle();
      await tap(t, key('subscription-import-submit'));
      expect(key('subscription-import-dialog'), findsOneWidget);
      expect(
        find.textContaining('请重新打开订阅核对', findRichText: true),
        findsWidgets,
      );
      expect(
        (await client.subscriptionList()).any(
          (item) => item['id'] == 'late-import',
        ),
        isFalse,
      );
      await t.pumpWidget(const SizedBox.shrink());
    },
  );
}
