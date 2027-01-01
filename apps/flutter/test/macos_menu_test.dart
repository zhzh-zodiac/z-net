import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/daemon_launcher.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

class _MenuClient extends MockDaemonClient {
  bool offline = false;
  bool conflict = false;
  bool missingCount = false;
  final writes = <String>[];

  @override
  Future<Map<String, dynamic>> exitSet(String outbound) {
    writes.add(outbound);
    return super.exitSet(outbound);
  }

  @override
  Future<List<Map<String, dynamic>>> outboundList() async => [
    ...await super.outboundList(),
    {
      'name': 'bound-broken',
      'type': 'direct-interface',
      'binding_error': 'missing NIC',
    },
    {
      'name': 'peer-safe',
      'type': 'peer-exit',
      'peer': '10.144.0.2',
      'port': 10801,
    },
  ];

  @override
  Future<Map<String, dynamic>> status() async {
    if (offline) throw const DaemonException('offline');
    final result = await super.status();
    if (missingCount) result.remove('connections');
    if (conflict) {
      result['peers'] = [
        ...result['peers'] as List,
        {'peer_id': 44, 'vip': '10.144.0.2/24'},
      ];
    }
    return result;
  }
}

class _Launcher extends DaemonLauncher {
  _Launcher() : super(endpoint: '/unused');
  final requests = <bool>[];
  bool allow = false;

  @override
  Future<bool> quitMac({required bool stopService}) async {
    requests.add(stopService);
    return allow;
  }
}

void main() {
  test(
    'ordinary quit waits for restore without persisting the switch',
    () async {
      final service = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(service.close);
      final requests = <String>[];
      service.listen((socket) async {
        final line = await utf8.decoder
            .bind(socket)
            .transform(const LineSplitter())
            .first;
        requests.add(jsonDecode(line)['cmd']);
        socket.writeln(
          jsonEncode({
            'ok': true,
            'data': {
              'phase': requests.length < 3 ? 'restoring' : 'paused',
              'takeover': false,
            },
          }),
        );
        await socket.close();
      });
      await DaemonLauncher.pauseMacService(
        TcpDaemonClient('127.0.0.1', service.port),
      );
      expect(requests, ['pause-takeover', 'status', 'status']);
    },
  );

  test(
    'full quit authorizes first, handles cancel and never uninstalls',
    () async {
      final calls = <String>[];
      var cancelled = true;
      final launcher = DaemonLauncher(
        endpoint: '/unused',
        isMacOS: true,
        commandRunner: (cmd, args) async {
          calls.add(cmd);
          if (cmd == '/bin/launchctl') {
            expect(args, ['print', 'system/com.znet.daemon']);
            return ProcessResult(0, 0, '', '');
          }
          expect(args.last, DaemonLauncher.macosHelperStopScript());
          expect(args.last, isNot(contains('launchctl disable')));
          return ProcessResult(
            0,
            cancelled ? 1 : 0,
            '',
            cancelled ? 'cancel (-128)' : '',
          );
        },
      );
      launcher.updatingClient = true;
      expect(await launcher.quitMac(stopService: true), isFalse);
      expect(calls, isEmpty);
      launcher.updatingClient = false;
      expect(await launcher.quitMac(stopService: true), isFalse);
      cancelled = false;
      expect(await launcher.quitMac(stopService: true), isTrue);
      expect(calls, [
        '/bin/launchctl',
        '/usr/bin/osascript',
        '/bin/launchctl',
        '/usr/bin/osascript',
      ]);
    },
  );

  test(
    'unknown service state blocks quit, absent and custom services stay untouched',
    () async {
      var code = 1;
      var checks = 0;
      DaemonLauncher launcher(bool custom) => DaemonLauncher(
        endpoint: '/unused',
        isMacOS: true,
        isCustomEndpoint: custom,
        commandRunner: (cmd, args) async {
          checks++;
          return ProcessResult(0, code, '', '');
        },
      );
      await expectLater(
        launcher(false).quitMac(stopService: true),
        throwsA(isA<DaemonException>()),
      );
      code = 113;
      expect(await launcher(false).quitMac(stopService: true), isTrue);
      expect(await launcher(true).quitMac(stopService: false), isTrue);
      expect(checks, 2);
    },
  );

  testWidgets(
    'Mac menu controls the same proxy and routes with window hidden',
    (tester) async {
      const channel = MethodChannel('znet/macos_menu');
      final messenger = tester.binding.defaultBinaryMessenger;
      final client = _MenuClient();
      var approve = false;
      var confirmations = 0;
      var injectConflict = false;
      Map state = {};
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'confirmExit') {
          confirmations++;
          if (injectConflict) client.conflict = true;
          return approve;
        }
        if (call.method == 'state') state = call.arguments as Map;
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      Future<bool> send(String method, [Object? value]) async {
        final reply = Completer<bool>();
        await messenger.handlePlatformMessage(
          channel.name,
          channel.codec.encodeMethodCall(MethodCall(method, value)),
          (result) =>
              reply.complete(channel.codec.decodeEnvelope(result!) as bool),
        );
        await tester.pump();
        return reply.future;
      }

      tester.view.physicalSize = const Size(1200, 800);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final launcher = _Launcher();
      await tester.pumpWidget(ZnetApp(client: client, launcher: launcher));
      await tester.pumpAndSettle();
      expect(state['enabled'], true);
      expect(state['canSelect'], true);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      expect(await send('select', 'missing'), false);
      expect(await send('select', 'bound-broken'), false);
      expect(confirmations, 0);
      final initial = (await client.status())['exit'];
      expect(await send('select', 'sub:demo:sg'), false);
      expect((await client.status())['exit'], initial);
      expect(confirmations, 1);
      expect(client.writes, isEmpty);
      approve = true;
      injectConflict = true;
      expect(await send('select', 'peer-safe'), false);
      expect(confirmations, 2);
      expect(client.writes, isEmpty);
      expect((await client.status())['exit'], initial);
      injectConflict = false;
      client.conflict = false;
      for (final name in ['sub:demo:sg', 'sub:demo/hk-01', 'Direct']) {
        expect(await send('select', name), true);
        expect((await client.status())['exit'], name);
        expect(state['exit'], name);
      }
      // The first switch disconnects existing traffic. A known zero skips
      // the prompt, while an absent count must still require approval.
      expect(confirmations, 3);
      expect(client.writes, ['sub:demo:sg', 'sub:demo/hk-01', 'Direct']);
      client.missingCount = true;
      approve = false;
      expect(await send('select', 'sub:demo:sg'), false);
      expect(confirmations, 4);
      expect(client.writes, hasLength(3));
      client.missingCount = false;
      expect(await send('takeover', false), true);
      expect(state['enabled'], false);
      expect(state['canToggle'], true);
      expect(await send('takeover', true), true);
      expect(state['enabled'], true);
      client.offline = true;
      await tester.pump(const Duration(seconds: 5));
      expect(state['status'], '后台不可用');
      expect(state['routes'], isNull);
      expect(await send('takeover', false), false);
      client.offline = false;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(state['enabled'], true);
      launcher.updatingClient = true;
      expect(await send('quit'), false);
      expect(await send('quitAll'), false);
      launcher.updatingClient = false;
      expect(await send('quitAll'), false);
      launcher.allow = true;
      expect(await send('quit'), true);
      expect(launcher.requests, [true, false]);
      await tester.pumpWidget(const SizedBox());
    },
    skip: !Platform.isMacOS,
  );
}
