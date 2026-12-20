import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/daemon_launcher.dart';

void main() {
  test('macOS and Windows pass elevated scripts inline', () async {
    for (final mac in [true, false]) {
      var called = false;
      final launcher = DaemonLauncher(
        endpoint: '',
        isMacOS: mac,
        isWindows: !mac,
        environment: {},
        commandRunner: (command, args) async {
          called = true;
          if (mac) {
            expect(command, '/usr/bin/osascript');
            expect(args[1], contains('/bin/bash -c '));
            expect(args[1], contains('quoted form of (item 1 of argv)'));
            expect(args.last, DaemonLauncher.macosNetworkResetScript());
          } else {
            expect(
              command,
              endsWith(r'\WindowsPowerShell\v1.0\powershell.exe'),
            );
            expect(args.last, contains("'-EncodedCommand'"));
            expect(args.last, isNot(contains('.ps1')));
            expect(args.last, isNot(contains("'-File'")));
          }
          return ProcessResult(1, 0, '', '');
        },
      );
      expect(await launcher.emergencyResetNetworkElevated(), isTrue);
      expect(called, isTrue);
    }
  });

  test('encoded Windows install preserves paths and original user SID', () {
    final install = DaemonLauncher.windowsServiceInstallScript(
      r"C:\应用\it's z-net\znetd.exe",
      r"C:\配置\znet.toml",
      autoStart: false,
    );
    final command = DaemonLauncher.windowsElevationCommand(
      install,
      passControlUserSid: true,
      errorLogPath: r"C:\it's temp\log",
    );
    final payload = RegExp(
      r"FromBase64String\('([^']+)'\)",
    ).firstMatch(command)![1]!;
    final script = utf8.decode(base64Decode(payload));
    expect(script, contains(install));
    expect(script, endsWith(r"-ErrorLogPath 'C:\it''s temp\log'"));
    expect(command, contains(' -ControlUserSid '));
    expect(command, contains('WindowsIdentity]::GetCurrent().User.Value'));
    expect(command, contains(r'Unicode.GetBytes($body)'));
    expect(command, contains('exit 1223'));
    expect(command, isNot(contains('.ps1')));
    expect((script.length + 128) * 8 / 3, lessThan(32000));
  });
}
