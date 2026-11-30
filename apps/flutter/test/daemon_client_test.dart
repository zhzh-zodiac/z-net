import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

void main() {
  test('request encoding matches tagged kebab-case JSON Lines', () {
    expect(DaemonProtocol.encode('status'), '{"cmd":"status"}\n');
    expect(
      DaemonProtocol.encode('scene-toggle', {'id': 'company-vpn'}),
      '{"cmd":"scene-toggle","id":"company-vpn"}\n',
    );
    expect(
      DaemonProtocol.encode('scene-toggle', {
        'id': 'company-vpn',
        'enabled': false,
      }),
      '{"cmd":"scene-toggle","id":"company-vpn","enabled":false}\n',
    );
    expect(
      DaemonProtocol.encode('exit-set', {'outbound': 'Direct'}),
      '{"cmd":"exit-set","outbound":"Direct"}\n',
    );
    expect(DaemonProtocol.encode('url-test'), '{"cmd":"url-test"}\n');
    expect(
      DaemonProtocol.encode('export-snapshot'),
      '{"cmd":"export-snapshot"}\n',
    );
    expect(
      jsonDecode(
        DaemonProtocol.encode('import-snapshot', {
          'snapshot': {'version': 1},
          'replace': true,
        }),
      ),
      {
        'cmd': 'import-snapshot',
        'snapshot': {'version': 1},
        'replace': true,
      },
    );
    expect(jsonDecode(DaemonProtocol.encode('reload', {'config': 'a = "b"'})), {
      'cmd': 'reload',
      'config': 'a = "b"',
    });
  });

  test('response decoding handles success, error, malformed shape', () {
    expect(DaemonProtocol.decode('{"ok":true,"data":{"phase":"running"}}\n'), {
      'phase': 'running',
    });
    expect(
      () => DaemonProtocol.decode('{"ok":false,"error":"unknown outbound"}'),
      throwsA(isA<DaemonException>()),
    );
    expect(() => DaemonProtocol.decode('{"data":1}'), throwsFormatException);
    expect(() => DaemonProtocol.decode('bad'), throwsFormatException);
  });

  test('UDS client sends one line and receives daemon response', () async {
    final dir = await Directory.systemTemp.createTemp('znet-uds-test-');
    final path = '${dir.path}/control.sock';
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    final lines = <Map<String, dynamic>>[];
    final serving = server.first.then((socket) async {
      final line = await socket
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first;
      lines.add(jsonDecode(line) as Map<String, dynamic>);
      socket.write(
        '{"ok":true,"data":{"enabled":false,"changed":true,"connections_cancelled":2}}\n',
      );
      await socket.flush();
      socket.destroy();
    });
    try {
      final result = await UdsDaemonClient(
        path,
      ).sceneToggle('company-vpn', enabled: false);
      await serving;
      expect(lines.single, {
        'cmd': 'scene-toggle',
        'id': 'company-vpn',
        'enabled': false,
      });
      expect(result['connections_cancelled'], 2);
    } finally {
      await server.close();
      await dir.delete(recursive: true);
    }
  });

  test(
    'TCP loopback client sends one line and rejects non-loopback hosts',
    () async {
      expect(() => TcpDaemonClient('192.168.1.10', 17890), throwsArgumentError);
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final lines = <Map<String, dynamic>>[];
      final serving = server.first.then((socket) async {
        final line = await socket
            .cast<List<int>>()
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first;
        lines.add(jsonDecode(line) as Map<String, dynamic>);
        socket.write(
          '{"ok":true,"data":{"phase":"running","virtual_ipv4":"10.144.0.3/24"}}\n',
        );
        await socket.flush();
        socket.destroy();
      });
      try {
        final client = createDaemonClient('tcp://127.0.0.1:${server.port}');
        final status = await client.status();
        await serving;
        expect(lines.single, {'cmd': 'status'});
        expect(status['phase'], 'running');
      } finally {
        await server.close();
      }
    },
  );

  test(
    'mock has realistic topology and scene switch converges connections',
    () async {
      final client = MockDaemonClient();
      final status = await client.status();
      expect(status['virtual_ipv4'], '10.144.0.8/24');
      expect((status['peers'] as List).length, 2);
      expect((await client.netRoutes()).single['kind'], 'home-subnet');
      expect(
        (await client.sceneList()).map((s) => s['outbound']),
        containsAll(['docker-atrust', 'OpenClash-ET', 'AnyTLS-URLTest']),
      );
      final result = await client.sceneToggle('company-vpn', enabled: false);
      expect(result['connections_cancelled'], 1);
      expect(result['changed'], true);
      expect(
        (await client.conns()).map((c) => c['target']),
        isNot(contains('git.corp.example:443')),
      );
      expect(
        (await client.sceneToggle('company-vpn', enabled: false))['changed'],
        false,
      );
      expect((await client.sceneToggle('company-vpn'))['enabled'], true);
    },
  );

  test('mock exit, URLTest, reload and errors', () async {
    final client = MockDaemonClient();
    expect((await client.urltest())['triggered'], true);
    expect(client.testRuns, 1);
    expect(
      (await client.urltest(group: 'AnyTLS-URLTest'))['groups'],
      isNotEmpty,
    );
    expect((await client.exitSet('Direct'))['exit'], 'Direct');
    expect(await client.conns(), isEmpty);
    expect((await client.reload('test = true'))['dns_cleared'], true);
    await expectLater(
      client.exitSet('missing'),
      throwsA(isA<DaemonException>()),
    );
    await expectLater(
      client.urltest(group: 'missing'),
      throwsA(isA<DaemonException>()),
    );
    await expectLater(client.reload(''), throwsA(isA<DaemonException>()));
  });

  test(
    'snapshot commands use exact daemon names and payloads over TCP',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final requests = <Map<String, dynamic>>[];
      final subscription = server.listen((socket) async {
        final line = await socket
            .cast<List<int>>()
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first;
        final request = jsonDecode(line) as Map<String, dynamic>;
        requests.add(request);
        socket.write(
          jsonEncode({
            'ok': true,
            'data': request['cmd'] == 'export-snapshot'
                ? {'version': 1, 'scenes': []}
                : {'runtime_rebuilt': true},
          }),
        );
        socket.write('\n');
        await socket.flush();
        socket.destroy();
      });
      try {
        final client = TcpDaemonClient('127.0.0.1', server.port);
        final snapshot = await client.exportSnapshot();
        expect(snapshot['version'], 1);
        expect(
          (await client.importSnapshot(
            snapshot,
            replace: true,
          ))['runtime_rebuilt'],
          true,
        );
        expect(requests, [
          {'cmd': 'export-snapshot'},
          {'cmd': 'import-snapshot', 'snapshot': snapshot, 'replace': true},
        ]);
      } finally {
        await subscription.cancel();
        await server.close();
      }
    },
  );

  test(
    'mock snapshot import updates scene rules and rejects bad version',
    () async {
      final client = MockDaemonClient();
      final snapshot = await client.exportSnapshot();
      expect(
        snapshot.keys,
        containsAll(['version', 'scenes', 'outbounds', 'bypass']),
      );
      final scenes = DaemonProtocol.objects(snapshot['scenes']);
      scenes.first['rules'] = ['DOMAIN-SUFFIX,new.example'];
      snapshot['scenes'] = scenes;
      await client.importSnapshot(snapshot);
      expect((await client.sceneList()).first['rules'], [
        'DOMAIN-SUFFIX,new.example',
      ]);
      await expectLater(
        client.importSnapshot({'version': 99, 'scenes': []}),
        throwsA(isA<DaemonException>()),
      );
    },
  );
}
