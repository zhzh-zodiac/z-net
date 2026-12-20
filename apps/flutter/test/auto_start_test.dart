import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/auto_start.dart';
import 'package:znet_flutter/daemon_launcher.dart';

ProcessResult result([String out = '', int code = 0]) =>
    ProcessResult(1, code, out, code == 0 ? '' : 'failed');

class Windows {
  int qc = 0, elevation = 0, parent = 0, write = 0;
  String mode = '3', approval = '02', fallback = '3', parentOutput = '';
  String? value;
  final writes = <String>[];
  int probes = 0;
  static const exe = r'C:\Program Files\z-net.exe';
  AutoStartManager manager([String path = exe]) => AutoStartManager(
    isWindows: true,
    commandRunner: run,
    resolvedExecutable: path,
    environment: {'SystemRoot': r'D:\Win'},
  );

  Future<ProcessResult> run(String cmd, List<String> args) async {
    expect(cmd, startsWith(r'D:\Win\'));
    if (cmd.endsWith('sc.exe')) {
      probes++;
      expect(args, ['qc', 'ZNetDaemon']);
      return result(
        ' SERVICE_NAME: ZNetDaemon\r\n START_TYPE : $mode  AUTO_START',
        qc,
      );
    }
    if (cmd.endsWith('powershell.exe')) {
      writes.add('service');
      if (elevation == 0) mode = args.last.contains("'auto'") ? '2' : '3';
      return result('', elevation);
    }
    if (cmd.endsWith('explorer.exe')) {
      expect(args, ['ms-settings:startupapps']);
      writes.add('settings');
      return result();
    }
    expect(cmd, r'D:\Win\System32\reg.exe');
    if (args.first == 'query') {
      if (args.last == 'Start') return result(' Start REG_DWORD 0x$fallback');
      if (args[1].contains('StartupApproved')) {
        return result(' z-net REG_BINARY ${approval}0000');
      }
      if (args.length == 2) return result(parentOutput, parent);
      return value == null ? result('', 1) : result(' z-net REG_SZ $value\r\n');
    }
    expect(args[1], r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run');
    expect(args.sublist(2, 4), ['/v', 'z-net']);
    writes.add(args.first);
    if (write == 0) {
      value = args.first == 'add' ? args[args.indexOf('/d') + 1] : null;
    }
    return result('', write);
  }
}

void main() {
  test('launchctl accepts old and new states only inside valid blocks', () {
    bool parse(String output) =>
        DaemonLauncher.launchDisabled(output, 'com.znet.daemon');
    for (final mode in ['enabled', 'disabled', 'true', 'false']) {
      expect(
        parse('\n disabled services = {\n "com.znet.daemon" => $mode\n }\n'),
        ['true', 'disabled'].contains(mode),
      );
    }
    expect(parse('disabled services = { "other" => true }'), false);
    for (final output in [
      '',
      '"com.znet.daemon" => true',
      'disabled services = {',
      'disabled services = { "com.znet.daemon" => maybe }',
      'disabled services = { garbage }',
    ]) {
      expect(() => parse(output), throwsFormatException);
    }
  });

  test('Windows service modes, fallback and reinstall preference', () async {
    final win = Windows();
    final launcher = DaemonLauncher(
      endpoint: '',
      isWindows: true,
      commandRunner: win.run,
      environment: {'SystemRoot': r'D:\Win'},
    );
    for (final mode in ['2', '3', '4', 'localized']) {
      win.mode = mode;
      final status = await win.manager().loadStatus();
      expect(status.daemonInstalled, true);
      expect(status.daemonEnabled, mode == '2');
      expect(status.daemonSystemDisabled, mode == '4');
      expect(await launcher.probeDaemonDisabledForReinstall(), mode != '2');
    }
    win.fallback = 'bad';
    expect(
      (await win.manager().loadStatus()).daemonState,
      AutoStartState.unknown,
    );
    for (final code in [0, 1060, 5]) {
      win.qc = code;
      final change = await win.manager().setAutoStart(daemon: true, gui: true);
      expect(change.success, false);
      expect(
        change.status.daemonInstallState,
        {
          0: ServiceInstallState.installed,
          1060: ServiceInstallState.notInstalled,
          5: ServiceInstallState.unknown,
        }[code],
      );
      expect(await launcher.probeDaemonDisabledForReinstall(), false);
      expect(win.writes, isEmpty);
    }
    expect((await win.manager().setAutoStart(gui: true)).success, true);
    expect(win.writes, ['add']);
  });

  test(
    'unknown Run aborts both changes, including conflicting parent',
    () async {
      final win = Windows()..parent = 1;
      for (final conflict in [false, true]) {
        if (conflict) {
          win.parent = 0;
          win.parentOutput = ' z-net REG_SZ other';
        }
        final change = await win.manager().setAutoStart(
          daemon: true,
          gui: true,
        );
        expect(change.status.guiState, AutoStartState.unknown);
        expect(change.error, isNotNull);
        expect(win.writes, isEmpty);
      }
      expect(win.probes, 4);
    },
  );

  test(
    'cancel and failure stop before GUI, partial success is re-read',
    () async {
      for (final code in [1223, 5, 0]) {
        final win = Windows()
          ..elevation = code
          ..write = 1;
        final change = await win.manager().setAutoStart(
          daemon: true,
          gui: true,
        );
        expect(change.cancelled, code == 1223);
        expect(change.success, false);
        expect(change.status.daemonEnabled, code == 0);
        expect(change.status.guiRegistered, false);
        expect(win.writes, ['service', if (code == 0) 'add']);
        expect(win.probes, 2);
      }
    },
  );

  test(
    'path repair, case-insensitive match, combined changes and settings',
    () async {
      final win = Windows()..value = r'"C:\old.exe"';
      final manager = win.manager();
      expect((await manager.loadStatus()).guiPathMismatch, true);
      expect((await manager.setAutoStart(gui: true)).status.guiEffective, true);
      expect(win.value, '"${Windows.exe}"');
      win.value = win.value!.toUpperCase();
      expect((await manager.loadStatus()).guiPathMismatch, false);
      win.value = '${win.value} --extra';
      expect(
        (await manager.setAutoStart(daemon: true, gui: true)).status.allEnabled,
        true,
      );
      expect(
        (await manager.setAutoStart(
          daemon: false,
          gui: false,
        )).status.anyEnabled,
        false,
      );
      await manager.openSystemSettings();
      expect(win.writes, [
        'add',
        'service',
        'add',
        'service',
        'delete',
        'settings',
      ]);
    },
  );

  test('StartupApproved is advisory and never deleted', () async {
    for (final code in ['02', '03', '07', 'ff', 'garbage']) {
      final win = Windows()..approval = code;
      final change = await win.manager().setAutoStart(gui: true);
      final blocked = ['03', '07'].contains(code);
      expect(change.status.guiDisabledBySystem, blocked);
      expect(change.status.guiEffective, !blocked);
      expect(change.message != null, blocked);
      await win.manager().setAutoStart(gui: false);
      expect(win.writes, ['add', 'delete']);
    }
  });

  test(
    'quoted Windows command limit and path checks precede elevation',
    () async {
      final win = Windows();
      final maxPath = 'C:\\${'x' * 251}.EXE';
      expect(maxPath.length, 258);
      for (final invalid in [
        '${maxPath}x.exe',
        'relative.exe',
        r'C:\file',
        'C:\\bad".exe',
        'C:\\bad\n.exe',
        'C:\\bad\x00.exe',
      ]) {
        expect(
          (await win.manager(invalid).setAutoStart(daemon: true, gui: true))
              .success,
          false,
        );
      }
      expect(win.writes, isEmpty);
      expect(
        (await win.manager(maxPath).setAutoStart(gui: true))
            .status
            .guiEffective,
        true,
      );
    },
  );

  group('macOS', () {
    late Directory home;
    late File file, daemon;
    late List<List<String>> calls;
    late int lint, printCode;
    late bool blocked;
    late String converted;
    const bundle = '/Apps/A & <B> "C" \'D\'.app';
    setUp(() {
      home = Directory.systemTemp.createTempSync('znet-auto-');
      file = File('${home.path}/Library/LaunchAgents/com.znet.app.plist');
      daemon = File('${home.path}/daemon.plist');
      calls = [];
      lint = 0;
      printCode = 0;
      blocked = false;
      converted = '';
    });
    tearDown(() => home.deleteSync(recursive: true));
    AutoStartManager manager([String path = '$bundle/Contents/MacOS/z-net']) =>
        AutoStartManager(
          isMacOS: true,
          homeDir: home.path,
          macosDaemonPlistPath: daemon.path,
          resolvedExecutable: path,
          commandRunner: (cmd, args) async {
            calls.add([cmd, ...args]);
            if (cmd == '/usr/bin/id') return result('501\n');
            if (args.first == 'print-disabled') {
              if (args.last == 'gui/501' && blocked) {
                return result('disabled services = { "com.znet.app" => true }');
              }
              return result(
                'disabled services = { "com.znet.daemon" => disabled }',
                printCode,
              );
            }
            if (args.first == '-convert') {
              expect(args, ['-convert', 'xml1', '-o', '-', file.path]);
              return result(converted);
            }
            if (args.first == '-lint') {
              expect(File(args.last).parent.path, file.parent.path);
              expect(args.last, contains('.com.znet.app.plist.tmp.'));
              if (Platform.isMacOS && lint == 0) {
                return Process.run('/usr/bin/plutil', args);
              }
              return result('', lint);
            }
            return result();
          },
        );
    test('system disabled login item stays registered until removed', () async {
      blocked = true;
      final change = await manager().setAutoStart(gui: true);
      expect(change.status.guiRegistered, true);
      expect(change.status.guiDisabledBySystem, true);
      expect(change.status.guiEffective, false);
      expect(change.message, isNotNull);
      printCode = 1;
      blocked = false;
      expect((await manager().loadStatus()).guiEffective, true);
      expect(
        (await manager().setAutoStart(gui: false)).status.guiRegistered,
        false,
      );
    });

    test('daemon absent, disabled and query failed', () async {
      expect(
        (await manager().loadStatus()).daemonInstallState,
        ServiceInstallState.notInstalled,
      );
      daemon.createSync();
      expect(
        (await manager().loadStatus()).daemonState,
        AutoStartState.disabled,
      );
      printCode = 1;
      final change = await manager().setAutoStart(daemon: true, gui: true);
      expect(change.status.daemonState, AutoStartState.unknown);
      expect(change.error, isNotNull);
      expect(file.existsSync(), false);
    });
    test('atomic replacement, binary fallback, XML and no bootout', () async {
      file.createSync(recursive: true);
      file.writeAsStringSync('old');
      lint = 1;
      expect((await manager().setAutoStart(gui: true)).success, false);
      expect(file.readAsStringSync(), 'old');
      expect(file.parent.listSync(), hasLength(1));
      lint = 0;
      final change = await manager().setAutoStart(gui: true);
      expect(change.status.guiEffective, true);
      expect(change.status.guiTargetPath, bundle);
      converted = file.readAsStringSync();
      expect(
        converted,
        contains('A &amp; &lt;B&gt; &quot;C&quot; &apos;D&apos;'),
      );
      expect(
        calls,
        contains(equals(['/bin/launchctl', 'enable', 'gui/501/com.znet.app'])),
      );
      file.writeAsBytesSync([255, 254]);
      expect((await manager().loadStatus()).guiEffective, true);
      file.writeAsStringSync('bplist00');
      converted = converted.replaceFirst(
        '</array>',
        '<string>extra</string></array>',
      );
      expect((await manager().loadStatus()).guiPathMismatch, true);
      await manager().setAutoStart(gui: false);
      expect(file.existsSync(), false);
      await manager().openSystemSettings();
      expect(calls.last, [
        '/usr/bin/open',
        'x-apple.systempreferences:com.apple.LoginItems-Settings.extension',
      ]);
      expect(calls.expand((c) => c), isNot(contains('bootout')));
    });
    test('reject directory and target symlinks', () async {
      daemon.createSync();
      for (final path in [file.parent.path, file.path]) {
        final link = Link(path)
          ..createSync(
            path == file.path ? daemon.path : home.path,
            recursive: true,
          );
        for (final value in [true, false]) {
          final change = await manager().setAutoStart(daemon: true, gui: value);
          expect(change.status.guiState, AutoStartState.unknown);
          expect(link.existsSync(), true);
        }
        link.deleteSync();
      }
      expect(calls.expand((c) => c), isNot(contains('/usr/bin/osascript')));
    }, skip: Platform.isWindows);
    test('reject transient, unbundled and control character paths', () async {
      for (final path in [
        '/tmp/z-net',
        '/Volumes/Test/a.app',
        '/tmp/AppTranslocation/a.app',
        '/tmp/a\x7f.app',
        '/tmp/a\x0b.app',
      ]) {
        expect(
          (await manager(
            '$path/Contents/MacOS/z-net',
          ).setAutoStart(gui: true)).error,
          isNotNull,
        );
      }
      expect(file.existsSync(), false);
    });
  });
}
