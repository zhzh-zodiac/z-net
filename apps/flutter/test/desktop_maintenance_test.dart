import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/daemon_launcher.dart';
import 'package:znet_flutter/desktop_maintenance.dart';
import 'package:znet_flutter/desktop_upgrade.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

class _Local extends MockDaemonClient with DaemonCommands {
  _Local(this.running);
  final bool running;
  int calls = 0;
  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    calls++;
    if (!running || command != 'upgrade-status') {
      throw StateError('unexpected daemon call');
    }
    return <String, dynamic>{
      'version': '1.0.0',
      'instance_id': 'service-a',
      'launch_mode': 'service',
      'service_protocol': 2,
      'service_ready': true,
      'state': 'paused',
      'requested': false,
      'auto_takeover': false,
      'config': 'profile',
    };
  }
}

class _Fixture {
  _Fixture(this.running);
  bool running;
  bool auto = false,
      pending = false,
      denied = false,
      unregistered = false,
      recover = false;
  int failures = 0;
  String? operation;
  String version = '1.0.0';
  final actions = <String>[];
  final shell = <String>[];
  Completer<void>? wait;
  Future<ProcessResult> call(String path, List<String> args) async {
    final verb = args.first;
    actions.add(verb);
    if (unregistered || denied || (recover && verb == 'status')) {
      return ProcessResult(
        1,
        1,
        jsonEncode({
          'result': 'error',
          'error': denied
              ? 'denied'
              : recover
              ? 'service recovery required'
              : 'not_registered',
        }),
        '',
      );
    }
    if (verb == 'recover') recover = false;
    if (verb == 'apply') {
      expect(args.length, 4);
      expect(await File('${args.last}.json').readAsBytes(), [123, 125, 10]);
      expect(await File('${args.last}.json.sig').readAsString(), 'signature\n');
      await wait?.future;
      if (failures-- > 0) {
        return ProcessResult(
          1,
          1,
          '{"result":"error","error":"interrupted"}',
          '',
        );
      }
      operation = args[1];
      version = '2.0.0';
      pending = !running;
    }
    if (verb == 'enable' || verb == 'disable') auto = verb == 'enable';
    if (verb == 'stop') running = false;
    if (verb == 'start' || verb == 'restart') {
      running = true;
      pending = false;
    }
    return ProcessResult(
      1,
      0,
      jsonEncode({
        'result': 'done',
        'operation': operation,
        'version': version,
        'running': running,
        'pending_start': pending,
        'auto_start': auto,
      }),
      '',
    );
  }

  DaemonLauncher launcher({bool mac = true, bool custom = false}) =>
      DaemonLauncher(
        endpoint: 'unused',
        isCustomEndpoint: custom,
        isMacOS: mac,
        isWindows: !mac,
        maintenance: DesktopMaintenance('test', call),
        commandRunner: (tool, args) async {
          shell.add(tool);
          if (tool != '/bin/launchctl') fail('unexpected elevation: $tool');
          return ProcessResult(1, 0, '', '');
        },
      );
}

Future<DesktopUpgrade> _prepare(
  _Local client,
  DaemonLauncher launcher,
  Directory dir,
) async {
  final path = '${dir.path}/download';
  await File('$path.json').writeAsBytes([123, 125, 10]);
  await File('$path.json.sig').writeAsString('signature\n');
  final op = await DesktopUpgrade.create(
    client,
    launcher,
    '1.0.0',
    '2.0.0',
    'macos-arm64',
    root: dir,
    serviceArchive: path,
  );
  await op.run(() async {
    await File('${op.prefix}.ready').writeAsString(op.id);
  });
  await File('${op.prefix}.stage').writeAsString('launched');
  await File('${op.prefix}.service.new').writeAsString('incomplete');
  return op;
}

Future<void> launch(DesktopUpgrade op) async {
  final first = DesktopUpgrade.afterFirstFrame(
    op.client,
    op.launcher,
    '2.0.0',
    root: op.dir,
  );
  for (var i = 0; i < 250; i++) {
    if (await op.readMarker('ack') == '${op.id} 2.0.0 verified') break;
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
  expect(await op.readMarker('ack'), '${op.id} 2.0.0 verified');
  await File('${op.prefix}.stage').writeAsString('verified');
  await first;
}

void main() {
  test('a concurrent installer cannot cancel a live preflight', () async {
    final dir = await Directory.systemTemp.createTemp('znet-live-');
    addTearDown(() => dir.delete(recursive: true));
    final fixture = _Fixture(false)..version = '2.0.0';
    final client = _Local(false);
    Future<DesktopUpgrade> create() => DesktopUpgrade.create(
      client,
      fixture.launcher(),
      '1.0.0',
      '2.0.0',
      'macos-arm64',
      root: dir,
      serviceCurrent: true,
    );
    final first = await create();
    final second = await create();
    await first.run(() async {
      await expectLater(
        second.run(() async => fail('launched twice')),
        throwsStateError,
      );
      expect(await first.readMarker('stop'), isNull);
      await File('${first.prefix}.ready').writeAsString(first.id);
    });
    expect(await first.readMarker('go'), first.id);
    expect(await second.readMarker('go'), isNull);
  });
  for (final released in [false, true]) {
    test(
      'interrupted preflight retries only before go (released=$released)',
      () async {
        final fixture = _Fixture(false);
        final dir = await Directory.systemTemp.createTemp('znet-retry-');
        addTearDown(() => dir.delete(recursive: true));
        final client = _Local(false);
        final first = await _prepare(client, fixture.launcher(), dir);
        await File('${first.prefix}.stage').writeAsString('staging');
        if (!released) await File('${first.prefix}.go').delete();
        await DesktopUpgrade.afterFirstFrame(
          client,
          fixture.launcher(),
          '1.0.0',
          root: dir,
        );
        if (released) {
          await expectLater(
            _prepare(client, fixture.launcher(), dir),
            throwsStateError,
          );
          expect(await first.readMarker('stop'), isNull);
        } else {
          expect(DesktopUpgrade.notice.value, contains('可重新发起'));
          final next = await _prepare(client, fixture.launcher(), dir);
          expect(await first.readMarker('stop'), first.id);
          expect(await first.readMarker('stage'), 'cancelled');
          expect(await next.readMarker('go'), next.id);
        }
        expect(fixture.actions, everyElement('status'));
      },
    );
  }
  test(
    'stopped service already at target permits UI-only update without a daemon or replacement',
    () async {
      final fixture = _Fixture(false)..version = '2.0.0';
      final dir = await Directory.systemTemp.createTemp('znet-same-');
      addTearDown(() => dir.delete(recursive: true));
      final client = _Local(false);
      final op = await DesktopUpgrade.create(
        client,
        fixture.launcher(),
        '1.0.0',
        '2.0.0',
        'macos-arm64',
        root: dir,
        serviceCurrent: true,
      );
      await op.run(() => File('${op.prefix}.ready').writeAsString(op.id));
      await File('${op.prefix}.stage').writeAsString('launched');
      await launch(op);
      expect(client.calls, 0);
      expect(fixture.actions, everyElement('status'));
      expect(op.launcher.serviceStopped, isTrue);
      expect(await op.readMarker('service'), isNull);
    },
  );
  tearDown(() {
    DesktopUpgrade.retryService.value = null;
    DesktopUpgrade.notice.value = null;
  });
  for (final mac in [true, false]) {
    test(
      'managed start, restart, stop and startup preference do not elevate (mac=$mac)',
      () async {
        final fixture = _Fixture(false);
        final launcher = fixture.launcher(mac: mac);
        final client = _Local(true);
        expect(await launcher.startBackgroundService(client), isTrue);
        expect(await launcher.setDaemonAutoStart(enabled: true), isTrue);
        expect(await launcher.restartBackgroundService(client), isTrue);
        expect(await launcher.stopBackgroundService(client), isTrue);
        expect(launcher.serviceStopped, isTrue);
        expect(fixture.auto, isTrue);
        expect(await launcher.setDaemonAutoStart(enabled: false), isTrue);
        expect(fixture.actions, [
          'start',
          'enable',
          'restart',
          'stop',
          'disable',
        ]);
        expect(fixture.shell, isEmpty);
      },
    );
  }
  test(
    'menu stop requires authenticated maintenance and cannot fall back on denial',
    () async {
      final fixture = _Fixture(true);
      final launcher = fixture.launcher();
      expect(await launcher.quitMac(stopService: true), isTrue);
      fixture.denied = true;
      await expectLater(
        launcher.quitMac(stopService: true),
        throwsA(isA<DaemonException>()),
      );
      expect(fixture.actions, ['stop', 'stop']);
      expect(fixture.shell, ['/bin/launchctl', '/bin/launchctl']);
      expect(fixture.launcher(custom: true).maintenance, isNull);
    },
  );
  for (final running in [true, false]) {
    test(
      'client ack before service switch, no second switch on reopen (running=$running)',
      () async {
        final dir = await Directory.systemTemp.createTemp('znet-service-');
        addTearDown(() => dir.delete(recursive: true));
        final fixture = _Fixture(running);
        final client = _Local(running);
        final op = await _prepare(client, fixture.launcher(), dir);
        expect(fixture.actions, isNot(contains('apply')));
        await launch(op);
        expect(
          await op.readMarker('service'),
          running ? 'complete' : 'pending-start',
        );
        expect(fixture.operation, op.id);
        expect(fixture.running, running);
        expect(op.launcher.serviceStopped, !running);
        if (!running) expect(client.calls, 0);
        await DesktopUpgrade.afterFirstFrame(
          client,
          op.launcher,
          '2.0.0',
          root: dir,
        );
        expect(fixture.actions.where((e) => e == 'apply').length, 1);
      },
    );
  }
  test(
    'confirmed admin repair retires only the failed retry for this target',
    () async {
      final dir = await Directory.systemTemp.createTemp('znet-repaired-');
      addTearDown(() => dir.delete(recursive: true));
      final fixture = _Fixture(false)..failures = 1;
      final client = _Local(false);
      final op = await _prepare(client, fixture.launcher(), dir);
      await launch(op);
      final retry = DesktopUpgrade.retryService.value!;
      await retry.supersedeAfterRepair(
        (await op.launcher.maintenanceStatus())!,
        '2.0.0',
      );
      expect(DesktopUpgrade.retryService.value, same(retry));
      fixture.version = '2.0.0';
      final status = (await op.launcher.maintenanceStatus())!;
      expect(status['operation'], isNull);
      await retry.supersedeAfterRepair(status, '2.0.0');
      expect(DesktopUpgrade.retryService.value, isNull);
      expect(await op.readMarker('service'), 'superseded');
      fixture.actions.clear();
      await DesktopUpgrade.afterFirstFrame(
        client,
        op.launcher,
        '2.0.0',
        root: dir,
      );
      expect(fixture.actions, isEmpty);
    },
  );
  for (final interrupted in [false, true]) {
    test(
      'stop during a switch survives a lost response (interrupted=$interrupted)',
      () async {
        final dir = await Directory.systemTemp.createTemp('znet-stop-');
        addTearDown(() => dir.delete(recursive: true));
        final fixture = _Fixture(true)..wait = Completer();
        final client = _Local(true);
        final op = await _prepare(client, fixture.launcher(), dir);
        final pending = launch(op);
        for (var i = 0; i < 250 && !fixture.actions.contains('apply'); i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(fixture.actions.last, 'apply');
        await DesktopUpgrade.queueStop(client);
        expect(await op.readMarker('stop-service'), op.id);
        expect(fixture.running, isTrue);
        fixture.denied = interrupted;
        fixture.wait!.complete();
        await pending;
        if (interrupted) {
          expect(fixture.running, isTrue);
          expect(DesktopUpgrade.retryService.value?.id, op.id);
          fixture.denied = false;
          await DesktopUpgrade.afterFirstFrame(
            client,
            op.launcher,
            '2.0.0',
            root: dir,
          );
        }
        expect(fixture.running, isFalse);
        expect(await op.readMarker('stop-service'), 'stopped');
        expect(fixture.actions.where((x) => x == 'apply').length, 1);
        expect(DesktopUpgrade.retryService.value, isNull);
      },
    );
  }
  test(
    'interruption keeps UI, retries only the same service operation and coalesces clicks',
    () async {
      final dir = await Directory.systemTemp.createTemp('znet-retry-');
      addTearDown(() => dir.delete(recursive: true));
      final fixture = _Fixture(true)..failures = 1;
      final client = _Local(true);
      final op = await _prepare(client, fixture.launcher(), dir);
      await launch(op);
      expect(await op.readMarker('stage'), 'verified');
      expect(await op.readMarker('service'), 'switching');
      expect(DesktopUpgrade.retryService.value?.id, op.id);
      fixture.recover = true;
      await DesktopUpgrade.afterFirstFrame(
        client,
        op.launcher,
        '2.0.0',
        root: dir,
      );
      expect(fixture.actions.last, 'recover');
      fixture.wait = Completer();
      final retry = DesktopUpgrade.retryService.value!;
      final first = retry.continueService(retry: true);
      await retry.continueService(retry: true);
      fixture.wait!.complete();
      await first;
      expect(fixture.actions.where((e) => e == 'apply').length, 2);
      expect(fixture.operation, op.id);
      expect(await op.readMarker('service'), 'complete');
      expect(DesktopUpgrade.retryService.value, isNull);
    },
  );
}
