import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/browser_tabs.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

class _RetryClient extends MockDaemonClient {
  final pending = Completer<void>();
  final writes = <Map<String, dynamic>>[];
  Future<void> beforeWrite(Map<String, dynamic> value) async {
    writes.add(Map.of(value));
    if (writes.length == 1) {
      await pending.future;
      throw const DaemonException('保存暂时失败');
    }
  }

  @override
  Future<Map<String, dynamic>> upsertScene(Map<String, dynamic> scene) async {
    await beforeWrite(scene);
    return super.upsertScene(scene);
  }

  @override
  Future<Map<String, dynamic>> createOutbound(Map<String, dynamic> line) async {
    await beforeWrite(line);
    return super.createOutbound(line);
  }
}

void main() {
  Finder key(String name) => find.byKey(Key(name));
  Future<void> tap(WidgetTester t, String name) async {
    await t.ensureVisible(key(name));
    await t.tap(key(name));
    await t.pumpAndSettle();
  }

  for (final kind in ['scene', 'capture', 'outbound']) {
    testWidgets('$kind prevents repeat submission and retains a failed draft', (
      t,
    ) async {
      t.view.devicePixelRatio = 1;
      t.view.physicalSize = const Size(1200, 900);
      addTearDown(t.view.resetDevicePixelRatio);
      addTearDown(t.view.resetPhysicalSize);
      BrowserTabScanner.overrideScanner = () async => const [];
      addTearDown(() => BrowserTabScanner.overrideScanner = null);
      final client = _RetryClient();
      await t.pumpWidget(ZnetApp(client: client));
      await t.pumpAndSettle();
      await tap(t, kind == 'outbound' ? 'nav-outbounds' : 'nav-scenes');
      final String save;
      switch (kind) {
        case 'scene':
          await tap(t, 'edit-scene-company-vpn');
          await t.enterText(key('scene-name'), '保留草稿');
          save = 'save-scene';
        case 'capture':
          await tap(t, 'capture-active-targets');
          await tap(t, 'capture-app-Cursor');
          await t.enterText(key('capture-scene-name'), '保留草稿');
          save = 'capture-apply-button';
        default:
          await tap(t, 'add-outbound');
          await t.enterText(key('outbound-name'), '保留草稿');
          await t.enterText(key('outbound-host'), '127.0.0.1');
          await t.enterText(key('outbound-port'), '1081');
          save = 'save-outbound';
      }
      await t.ensureVisible(key(save));
      await t.tap(key(save));
      await t.pump();
      await t.tap(key(save), warnIfMissed: false);
      await t.pump();
      expect(client.writes, hasLength(1));
      client.pending.complete();
      await t.pumpAndSettle();
      expect(find.textContaining('保存暂时失败'), findsWidgets);
      expect(find.text('保留草稿'), findsOneWidget);
      expect(key(save), findsOneWidget);
      await tap(t, save);
      expect(client.writes, hasLength(2));
      expect(client.writes.last, client.writes.first);
      expect(key(save), findsNothing);
      await t.pumpWidget(const SizedBox.shrink());
      expect(t.takeException(), isNull);
    });
  }
}
