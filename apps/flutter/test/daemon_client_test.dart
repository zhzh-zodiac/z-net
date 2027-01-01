import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test(
    'symmetric hole punching uses the daemon command and defaults to protected',
    () async {
      expect(DaemonStatus.fromJson({}).disableSymHolePunching, isTrue);
      expect(
        DaemonStatus.fromJson({
          'disable_sym_hole_punching': false,
        }).disableSymHolePunching,
        isFalse,
      );

      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final requests = <Map<String, dynamic>>[];
      final subscription = server.listen((socket) async {
        final line = await utf8.decoder
            .bind(socket)
            .transform(const LineSplitter())
            .first;
        final request = DaemonProtocol.object(jsonDecode(line));
        requests.add(request);
        socket.writeln(
          jsonEncode({
            'ok': true,
            'data': {'disable_sym_hole_punching': request['enabled'] == false},
          }),
        );
        await socket.flush();
        socket.destroy();
      });
      addTearDown(subscription.cancel);
      final client = TcpDaemonClient('127.0.0.1', server.port);
      expect(await client.setSymHolePunching(true), {
        'disable_sym_hole_punching': false,
      });
      expect(await client.setSymHolePunching(false), {
        'disable_sym_hole_punching': true,
      });
      expect(requests, [
        {'cmd': 'set-sym-hole-punching', 'enabled': true},
        {'cmd': 'set-sym-hole-punching', 'enabled': false},
      ]);
    },
  );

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
    expect(jsonDecode(DaemonProtocol.encode('outbound-list')), {
      'cmd': 'outbound-list',
    });
    expect(
      jsonDecode(
        DaemonProtocol.encode('upsert-outbound', {
          'outbound': {
            'type': 'peer-exit',
            'name': 'peer',
            'peer': '10.144.0.2',
            'port': 1080,
          },
        }),
      ),
      {
        'cmd': 'upsert-outbound',
        'outbound': {
          'type': 'peer-exit',
          'name': 'peer',
          'peer': '10.144.0.2',
          'port': 1080,
        },
      },
    );
    expect(
      jsonDecode(DaemonProtocol.encode('delete-outbound', {'name': 'peer'})),
      {'cmd': 'delete-outbound', 'name': 'peer'},
    );
    expect(
      jsonDecode(
        DaemonProtocol.encode('upsert-scene', {
          'scene': {
            'id': 'new',
            'name': 'New',
            'outbound': 'peer',
            'enabled': false,
            'rules': <String>[],
          },
        }),
      )['cmd'],
      'upsert-scene',
    );
    expect(jsonDecode(DaemonProtocol.encode('delete-scene', {'id': 'new'})), {
      'cmd': 'delete-scene',
      'id': 'new',
    });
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

  for (final keepPassword in [false, true]) {
    test(
      'UDS client sends sharing ACL with keepPassword=$keepPassword',
      () async {
        final dir = await Directory.systemTemp.createTemp('znet-uds-acl-test-');
        addTearDown(() => dir.delete(recursive: true));
        final path = '${dir.path}/control.sock';
        final server = await ServerSocket.bind(
          InternetAddress(path, type: InternetAddressType.unix),
          0,
        );
        addTearDown(server.close);
        final serving = server.first.then((socket) async {
          final line = await socket
              .cast<List<int>>()
              .transform(utf8.decoder)
              .transform(const LineSplitter())
              .first;
          socket.writeln('{"ok":true,"data":{"epoch":2}}');
          await socket.flush();
          socket.destroy();
          return jsonDecode(line);
        });
        final acl = {
          'allow_any': false,
          'allow_loopback': true,
          'peers': ['10.144.0.0/24'],
        };
        expect(
          await UdsDaemonClient(
            path,
          ).sharingAclSet(acl, keepPassword: keepPassword),
          {'epoch': 2},
        );
        expect(await serving, {
          'cmd': 'sharing-acl-set',
          'acl': acl,
          if (keepPassword) 'keep_password': true,
        });
      },
    );
  }

  test('mock sharing ACL validates credentials and redacts status', () async {
    final client = MockDaemonClient();
    final initial = (await client.status())['sharing_acl'];
    expect(initial, {
      'allow_any': false,
      'allow_loopback': true,
      'peers': <String>[],
      'auth_required': false,
    });
    await expectLater(
      client.sharingAclSet({'username': 'mesh'}),
      throwsA(isA<DaemonException>()),
    );
    expect((await client.status())['sharing_acl'], initial);
    final acl = {
      'allow_any': true,
      'allow_loopback': false,
      'peers': ['10.144.0.2'],
      'username': 'mesh',
      'password': 'secret',
    };
    await client.sharingAclSet(acl);
    final redacted = {...acl}..remove('password');
    expect((await client.status())['sharing_acl'], {
      ...redacted,
      'auth_required': true,
    });
    final peerEdit = {
      ...redacted,
      'peers': ['10.144.0.3'],
    };
    await client.sharingAclSet(peerEdit, keepPassword: true);
    expect((await client.status())['sharing_acl'], {
      ...peerEdit,
      'auth_required': true,
    });
    await client.sharingAclSet({...peerEdit, 'password': 'replacement'});
    expect((await client.status())['sharing_acl'], {
      ...peerEdit,
      'auth_required': true,
    });
    await client.sharingAclSet({...peerEdit}..remove('username'));
    expect((await client.status())['sharing_acl'], {
      ...peerEdit..remove('username'),
      'auth_required': false,
    });
    await expectLater(
      client.sharingAclSet({'username': 'mesh'}, keepPassword: true),
      throwsA(isA<DaemonException>()),
    );
  });

  test('mock status reports enabled shared listeners and discovery', () async {
    final client = MockDaemonClient();
    await client.sharedExitUpsert({
      'id': 'office',
      'name': 'Office',
      'outbound': 'Direct',
      'port': 10802,
    });
    expect((await client.status())['shared_exit_status'], hasLength(1));
    await client.netJoin(
      networkName: 'mesh',
      virtualIpv4: '10.144.0.8/24',
      peers: [],
      enableExitNode: true,
    );
    final status = await client.status();
    expect(status['discovery_running'], isTrue);
    expect(status['shared_exit_status'], [
      {
        'id': 'default',
        'port': 10801,
        'listen_addr': '10.144.0.8:10801',
        'running': true,
      },
      {
        'id': 'office',
        'port': 10802,
        'listen_addr': '10.144.0.8:10802',
        'running': true,
      },
    ]);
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

  test('set-takeover encodes and the mock pauses / resumes takeover', () async {
    expect(
      DaemonProtocol.encode('set-takeover', {'enabled': false}),
      '{"cmd":"set-takeover","enabled":false}\n',
    );
    expect(
      DaemonProtocol.encode('set-takeover', {'enabled': true}),
      '{"cmd":"set-takeover","enabled":true}\n',
    );
    final client = MockDaemonClient();
    expect((await client.status())['takeover'], true);
    final paused = await client.setTakeover(false);
    expect(paused['enabled'], false);
    expect(paused['phase'], 'paused');
    final status = await client.status();
    expect(status['phase'], 'paused');
    expect(status['takeover'], false);
    expect(status['connections'], 0);
    expect(await client.conns(), isEmpty);
    final resumed = await client.setTakeover(true);
    expect(resumed['enabled'], true);
    expect(resumed['phase'], 'running');
    expect((await client.status())['takeover'], true);
  });

  test('socket client sends set-takeover exactly', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final requests = <Map<String, dynamic>>[];
    final subscription = server.listen((socket) async {
      final line = await socket
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first;
      requests.add(jsonDecode(line) as Map<String, dynamic>);
      socket.write('{"ok":true,"data":{"enabled":false,"phase":"paused"}}\n');
      await socket.flush();
      socket.destroy();
    });
    try {
      final client = TcpDaemonClient('127.0.0.1', server.port);
      final result = await client.setTakeover(false);
      expect(result['phase'], 'paused');
      expect(requests, [
        {'cmd': 'set-takeover', 'enabled': false},
      ]);
    } finally {
      await subscription.cancel();
      await server.close();
    }
  });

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

  test('urltest sends optional nodes and preserves group requests', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    final requests = <dynamic>[];
    server.listen((socket) async {
      requests.add(
        jsonDecode(
          await utf8.decoder.bind(socket).transform(const LineSplitter()).first,
        ),
      );
      socket.writeln('{"ok":true,"data":{"groups":[]}}');
      await socket.flush();
      socket.destroy();
    });
    final client = TcpDaemonClient('127.0.0.1', server.port);
    await client.urltest(nodes: ['a', 'b']);
    await client.urltest(group: 'auto');
    await client.urltest();
    expect(requests, [
      {
        'cmd': 'url-test',
        'nodes': ['a', 'b'],
      },
      {'cmd': 'url-test', 'group': 'auto'},
      {'cmd': 'url-test'},
    ]);
    final mock = MockDaemonClient();
    final result = await mock.urltest(nodes: ['Direct', 'docker-atrust']);
    expect(result['groups'].single['nodes'].map((n) => n['name']), [
      'Direct',
      'docker-atrust',
    ]);
    await expectLater(
      mock.urltest(nodes: ['missing']),
      throwsA(isA<DaemonException>()),
    );
  });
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
    'mock creates and deletes outbounds and scenes with reference checks',
    () async {
      final client = MockDaemonClient();
      final socks = {
        'type': 'socks5',
        'name': 'test-socks',
        'server': '127.0.0.1:1080',
      };
      final anytls = {
        'type': 'anytls',
        'name': 'test-tls',
        'server': 'example.org:443',
        'password': 'secret',
        'skip_cert_verify': false,
      };
      await client.createOutbound(socks);
      await expectLater(
        client.createOutbound({...socks, 'server': '127.0.0.1:1081'}),
        throwsA(isA<DaemonException>()),
      );
      expect(
        (await client.outboundList()).singleWhere(
          (row) => row['name'] == 'test-socks',
        )['server'],
        '127.0.0.1:1080',
      );
      await client.upsertOutbound(anytls);
      expect(
        (await client.outboundList()).map((line) => line['name']),
        containsAll(['test-socks', 'test-tls']),
      );
      expect((await client.outboundList()).last.containsKey('password'), false);
      final scene = {
        'id': 'test-scene',
        'name': '测试',
        'outbound': 'test-socks',
        'enabled': false,
        'rules': ['DOMAIN-SUFFIX,example.org'],
      };
      await client.upsertScene(scene);
      await client.upsertScene({
        ...scene,
        'rules': ['DOMAIN,example.org'],
      });
      expect((await client.sceneList()).last['rules'], ['DOMAIN,example.org']);
      await expectLater(
        client.deleteOutbound('test-socks'),
        throwsA(isA<DaemonException>()),
      );
      await client.deleteScene('test-scene');
      await client.deleteOutbound('test-socks');
      await client.deleteOutbound('test-tls');
      expect(
        (await client.outboundList()).map((line) => line['name']),
        isNot(contains('test-socks')),
      );
    },
  );

  test('old daemon cannot fall back to overwriting an outbound', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    final commands = <String>[];
    final subscription = server.listen((socket) async {
      final line = await utf8.decoder
          .bind(socket)
          .transform(const LineSplitter())
          .first;
      commands.add(DaemonProtocol.object(jsonDecode(line))['cmd'] as String);
      socket.writeln(
        jsonEncode({'ok': false, 'error': 'unknown variant create-outbound'}),
      );
      await socket.flush();
      socket.destroy();
    });
    addTearDown(subscription.cancel);
    final client = TcpDaemonClient('127.0.0.1', server.port);
    await expectLater(
      client.createOutbound({'name': 'office', 'type': 'direct'}),
      throwsA(
        isA<DaemonException>().having(
          (e) => e.message,
          'message',
          contains('升级后台'),
        ),
      ),
    );
    expect(commands, ['create-outbound']);
  });

  test('socket client sends new command payloads exactly', () async {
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
          'data': request['cmd'] == 'outbound-list'
              ? <Map<String, dynamic>>[]
              : <String, dynamic>{},
        }),
      );
      socket.write('\n');
      await socket.flush();
      socket.destroy();
    });
    try {
      final client = TcpDaemonClient('127.0.0.1', server.port);
      final outbound = {
        'type': 'anytls',
        'name': 'tls',
        'server': 'example.org:443',
        'password': 'secret',
      };
      final scene = {
        'id': 's',
        'name': 'S',
        'outbound': 'tls',
        'enabled': true,
        'rules': ['IP-CIDR,10.0.0.0/8'],
      };
      await client.outboundList();
      await client.createOutbound(outbound);
      await client.upsertOutbound(outbound);
      await client.deleteOutbound('tls');
      await client.upsertScene(scene);
      await client.deleteScene('s');
      expect(requests, [
        {'cmd': 'outbound-list'},
        {'cmd': 'create-outbound', 'outbound': outbound},
        {'cmd': 'upsert-outbound', 'outbound': outbound},
        {'cmd': 'delete-outbound', 'name': 'tls'},
        {'cmd': 'upsert-scene', 'scene': scene},
        {'cmd': 'delete-scene', 'id': 's'},
      ]);
    } finally {
      await subscription.cancel();
      await server.close();
    }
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

  test('net-join wire payload omits an empty network secret', () async {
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
          'data': {'applied': true},
        }),
      );
      socket.write('\n');
      await socket.flush();
      socket.destroy();
    });
    try {
      final client = TcpDaemonClient('127.0.0.1', server.port);
      await client.netJoin(
        networkName: 'rea-home',
        virtualIpv4: '10.144.0.3/24',
        peers: ['tcp://public.easytier.top:11010'],
        subnets: ['192.168.1.0/24'],
      );
      await client.netJoin(
        networkName: 'rea-home',
        networkSecret: 's3cret',
        virtualIpv4: '10.144.0.9/24',
        peers: <String>[],
      );
      expect(requests, [
        {
          'cmd': 'net-join',
          'network_name': 'rea-home',
          'virtual_ipv4': '10.144.0.3/24',
          'peers': ['tcp://public.easytier.top:11010'],
          'subnets': ['192.168.1.0/24'],
        },
        {
          'cmd': 'net-join',
          'network_name': 'rea-home',
          'network_secret': 's3cret',
          'virtual_ipv4': '10.144.0.9/24',
          'peers': <String>[],
        },
      ]);
    } finally {
      await subscription.cancel();
      await server.close();
    }
  });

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
