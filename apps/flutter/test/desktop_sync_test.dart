import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/pages/desktop_sync.dart';
import 'package:znet_flutter/pages/console/outbound_dialog.dart';
import 'package:znet_flutter/theme.dart';

const packet = <String, dynamic>{
  'version': 2,
  'scenes': [
    <String, dynamic>{
      'id': 'corp',
      'name': '公司',
      'line': 'r1',
      'rules': ['DOMAIN,corp.test'],
    },
  ],
  'groups': <SyncMap>[],
  'lines': [
    <String, dynamic>{
      'id': 'r1',
      'label': '办公',
      'strict': true,
      'udp': true,
      'kind': <String, dynamic>{
        'type': 'mapping',
        'reason': 'network-interface',
      },
    },
  ],
};
const peer = <String, dynamic>{
  'vip': '10.144.0.2',
  'name': 'office',
  'peer_id': 2,
  'can_grant': true,
};

class _Daemon {
  SyncMap candidate = peer;
  List<String> requests = [];
  SyncMap? grant;
  bool done = false;
  int comparisons = 0;
  Future<Object?> request(String cmd, Map<String, Object?> data) async {
    requests.add(cmd);
    switch (cmd) {
      case 'sync-catalog':
        return <String, dynamic>{
          'network': 'mesh',
          'grant': grant,
          'peers': [candidate],
          'exit_peers': [peer],
          'undo_id': done ? 'op' : null,
          'items': [
            <String, dynamic>{'key': 'scene:corp', 'name': '公司'},
          ],
          'targets': [
            <String, dynamic>{
              'name': '自动',
              'strict': false,
              'ready': true,
              'udp': true,
            },
            <String, dynamic>{
              'name': '有线',
              'strict': true,
              'ready': true,
              'udp': true,
            },
          ],
        };
      case 'peer-exits-discover':
        expect(data['peer'], peer['vip']);
        return <String, dynamic>{
          'peer': peer['vip'],
          'exits': [
            <String, dynamic>{'port': 10802, 'udp': true},
          ],
        };
      case 'sync-export':
        expect(data['selection'], ['scene:corp']);
        return packet;
      case 'sync-grant':
        expect(data['confirmed'], packet);
        expect(data['peer'], peer['vip']);
        return grant = <String, dynamic>{
          'id': 'g',
          'peer': '10.144.0.2',
          'items': 1,
          'expires_in': 300,
        };
      case 'sync-revoke':
        expect(data['id'], 'g');
        grant = null;
        return <String, dynamic>{};
      case 'sync-preview':
        comparisons++;
        expect(data['bundle'], packet);
        final mapped =
            ((data['choices'] as Map)['mapping'] as Map)['r1'] == '有线';
        return <String, dynamic>{
          'id': 'op$comparisons',
          'applied': mapped ? ['scene:corp'] : [],
          'bundle': packet,
          'changes': [
            <String, dynamic>{
              'key': 'scene:corp',
              'status': mapped ? 'added' : 'blocked',
            },
          ],
        };
      case 'sync-apply':
        expect(data['id'], 'op2');
        done = true;
        throw TimeoutException('response lost');
      case 'sync-result':
        return <String, dynamic>{
          'id': data['id'],
          'state': 'committed',
          'applied': ['scene:corp'],
          'connections_cancelled': 0,
        };
      case 'sync-undo':
        return <String, dynamic>{
          'id': 'undo',
          'applied': ['scene:corp'],
          'changes': [
            <String, dynamic>{'key': 'scene:corp', 'status': 'undo'},
          ],
        };
    }
    fail(cmd);
  }
}

Future<void> _tap(WidgetTester tester, Finder target) async {
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Future<_Daemon> _open(WidgetTester tester, {SyncMap candidate = peer}) async {
  await tester.binding.setSurfaceSize(const Size(1060, 930));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final daemon = _Daemon()..candidate = candidate;
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: DesktopSyncDialog(
          local: daemon.request,
          pull: (catalog, device) async {
            expect(device, peer);
            return packet;
          },
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return daemon;
}

void main() {
  test('writes a new file only, limits input and rejects links', () async {
    final root = await Directory.systemTemp.createTemp('znet-sync-');
    addTearDown(() => root.delete(recursive: true));
    final path = '${root.path}/packet.json';
    await saveSyncFile(path, packet);
    expect(await readSyncFile(path), packet);
    await expectLater(
      saveSyncFile(path, {}),
      throwsA(isA<FileSystemException>()),
    );
    expect(await readSyncFile(path), packet);
    if (!Platform.isWindows) {
      final link = await Link('$path.link').create(path);
      await expectLater(readSyncFile(link.path), throwsFormatException);
    }
    await File(path).writeAsString(' ' * 4194305);
    await expectLater(readSyncFile(path), throwsFormatException);
  });

  testWidgets('exit discovery is explicit and clears the previous comparison', (
    t,
  ) async {
    final daemon = await _open(t);
    await t.enterText(find.byKey(const Key('sync-json')), jsonEncode(packet));
    await _tap(t, find.byKey(const Key('compare-json')));
    expect(daemon.requests, isNot(contains('peer-exits-discover')));
    await _tap(t, find.text('核对本机可用的共享出口'));
    await _tap(t, find.text('核对端口'));
    expect(daemon.requests.last, 'peer-exits-discover');
    expect(find.textContaining('10802'), findsOneWidget);
    expect(find.textContaining('选项已调整'), findsOneWidget);
  });

  testWidgets(
    'a strict mapping needs a fresh preview, lost ack queries once and undo is a preview',
    (t) async {
      final daemon = await _open(t);
      await t.enterText(find.byKey(const Key('sync-json')), jsonEncode(packet));
      await _tap(t, find.byKey(const Key('compare-json')));
      final apply = find.byKey(const Key('sync-apply'));
      expect(t.widget<FilledButton>(apply).onPressed, isNull);
      await _tap(t, find.byKey(const Key('mapping-r1')));
      expect(find.textContaining('映射到 自动'), findsNothing);
      await _tap(t, find.textContaining('映射到 有线').last);
      expect(t.widget<FilledButton>(apply).onPressed, isNull);
      await _tap(t, find.byKey(const Key('sync-preview')));
      await _tap(t, apply);
      expect(daemon.requests.where((c) => c == 'sync-apply').length, 1);
      expect(daemon.requests, contains('sync-result'));
      expect(find.textContaining('已应用 scene:corp'), findsOneWidget);
      await _tap(t, find.byKey(const Key('sync-undo')));
      expect(find.text('确认撤销'), findsOneWidget);
      expect(daemon.requests.last, 'sync-undo');
    },
  );

  testWidgets('cannot grant access using a rounded large node ID', (t) async {
    final daemon = await _open(
      t,
      candidate: {
        ...peer,
        'peer_id': 1.6640299489933177e19,
        'peer_id_text': '16640299489933177212',
      },
    );
    await _tap(t, find.text('分享配置'));
    await _tap(t, find.byKey(const Key('share-scene:corp')));
    await _tap(t, find.byKey(const Key('check-share')));
    await _tap(t, find.byKey(const Key('sync-peer')));
    await _tap(t, find.textContaining('office ·').last);
    await _tap(t, find.text('允许此设备拉取一次'));
    expect(daemon.requests, isNot(contains('sync-grant')));
    expect(find.textContaining('无法无损传递此节点 ID'), findsOneWidget);
  });

  testWidgets('share only the reviewed content and revoke the permission', (
    t,
  ) async {
    final daemon = await _open(t);
    await _tap(t, find.text('分享配置'));
    expect(find.text('允许此设备拉取一次'), findsNothing);
    await _tap(t, find.byKey(const Key('share-scene:corp')));
    await _tap(t, find.byKey(const Key('check-share')));
    await _tap(t, find.byKey(const Key('sync-peer')));
    await _tap(t, find.textContaining('office ·').last);
    await _tap(t, find.text('允许此设备拉取一次'));
    expect(daemon.grant, isNotNull);
    await _tap(t, find.text('撤销许可'));
    expect(daemon.grant, isNull);
  });

  testWidgets('a device response can only start a local preview', (t) async {
    final daemon = await _open(t);
    await _tap(t, find.byKey(const Key('sync-peer')));
    await _tap(t, find.textContaining('office ·').last);
    await _tap(t, find.text('从设备拉取并预览'));
    expect(daemon.requests, ['sync-catalog', 'sync-preview']);
  });

  testWidgets(
    'a lost NIC cannot be saved or silently converted to automatic direct',
    (t) async {
      String? error;
      SyncMap? saved;
      var connected = true;
      await t.pumpWidget(
        MaterialApp(
          theme: znetTheme(Brightness.light),
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () => showOutboundDialog(
                  context,
                  editing: {
                    'name': '公司',
                    'type': 'direct-interface',
                    'interface_id': 'nic1',
                  },
                  listInterfaces: () async => connected
                      ? [
                          {
                            'id': 'nic1',
                            'label': '有线',
                            'address': '10.0.0.3',
                            'dns': ['10.0.0.1'],
                          },
                        ]
                      : [],
                  peers: [],
                  discoverPeerExits: (_) async => {},
                  onError: (s) => error = s,
                  onSave: (v) async => saved = v,
                ),
                child: const Text('编辑'),
              ),
            ),
          ),
        ),
      );
      await _tap(t, find.text('编辑'));
      expect(find.textContaining('网卡 DNS · 10.0.0.1'), findsOneWidget);
      connected = false;
      await _tap(t, find.text('刷新网卡'));
      await _tap(t, find.byKey(const Key('save-outbound')));
      expect(error, '请选择当前可用的网卡');
      expect(saved, isNull);
    },
  );
}
