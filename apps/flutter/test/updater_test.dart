import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/updater_applier.dart';
import 'package:znet_flutter/update_widgets.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

void main() {
  test('beforeExit failure prevents starting the updater', () async {
    final calls = <String>[];
    await expectLater(
      UpdaterApplier.startAfterRestore(() async {
        calls.add('restore');
        throw StateError('network');
      }, () async => calls.add('launch')),
      throwsStateError,
    );
    expect(calls, ['restore']);
  });

  test('portable update rolls back early exit before deleting backup', () {
    final script = UpdaterApplier.windowsScript(
      archive: r'C:\update.zip',
      directory: r'C:\app',
      processId: 12,
    );
    final launch = script.indexOf('-PassThru');
    final health = script.indexOf(r'$client.WaitForExit(5000)');
    final failure = script.indexOf("throw 'Updated client exited");
    final rollback = script.indexOf(r'Get-ChildItem -LiteralPath $backup');
    final relaunch = script.lastIndexOf('Start-Process');
    final cleanup = script.indexOf(r'Remove-Item -LiteralPath $backup');
    expect(launch, greaterThan(0));
    expect(health, greaterThan(launch));
    expect(failure, greaterThan(health));
    expect(rollback, greaterThan(failure));
    expect(relaunch, greaterThan(rollback));
    expect(cleanup, greaterThan(relaunch));
    expect(script.substring(relaunch, cleanup), contains('throw'));
  });

  test('macOS pins the installed signing team at both verification steps', () {
    const id = 'ABC1234567';
    expect(UpdaterApplier.installedTeamId('Info\nTeamIdentifier=$id\n'), id);
    expect(UpdaterApplier.installedTeamId('TeamIdentifier=not set\n'), isNull);
    expect(UpdaterApplier.installedTeamId('Signature=adhoc\n'), isNull);
    expect(() => UpdaterApplier.installedTeamId(''), throwsFormatException);
    expect(
      () => UpdaterApplier.macVerifyArguments(expectedTeamId: 'bad" || true'),
      throwsFormatException,
    );
    final args = UpdaterApplier.macVerifyArguments(expectedTeamId: id);
    expect(args, contains('-R'));
    expect(
      args.last,
      '=anchor apple generic and certificate leaf[subject.OU] = "$id"',
    );
    final mac = UpdaterApplier.macScript(
      stagedApp: '/tmp/update.app',
      targetApp: '/Applications/z-net.app',
      processId: 123,
      launchCommand: 'open app',
      expectedTeamId: id,
    );
    expect(mac, contains("-R '${args.last}'"));
    expect(UpdaterApplier.macVerifyArguments(), isNot(contains('-R')));
  });

  test('archive paths reject traversal and Windows drive paths', () {
    for (final path in [
      '../bad',
      '/bad',
      'a/../../bad',
      r'C:\bad',
      r'a\..\bad',
      'a\nb',
    ]) {
      expect(UpdaterApplier.safeArchivePath(path), isFalse, reason: path);
    }
    expect(
      UpdaterApplier.safeArchivePath('z-net.app/Contents/MacOS/znetd'),
      isTrue,
    );
    expect(
      () => UpdaterApplier.validateMacEntries(['z-net.app/', '../evil']),
      throwsFormatException,
    );
    expect(
      () => UpdaterApplier.validateMacEntries(['z-net.app/']),
      throwsFormatException,
    );
    UpdaterApplier.validateMacEntries([
      'z-net.app',
      'z-net.app/Contents/MacOS/znetd',
    ]);
    expect(
      UpdaterApplier.isSafeMacSymlink(
        'z-net.app/Contents/Frameworks/FlutterMacOS.framework/FlutterMacOS',
        'Versions/Current/FlutterMacOS',
      ),
      isTrue,
    );
    expect(
      UpdaterApplier.isSafeMacSymlink(
        'z-net.app/Contents/Frameworks/Foo.framework/Versions/A/Bar',
        '../B/Bar',
      ),
      isTrue,
    );
    expect(
      UpdaterApplier.isSafeMacSymlink(
        'z-net.app/Contents/MacOS/evil',
        '../../../etc/passwd',
      ),
      isFalse,
    );
    expect(
      UpdaterApplier.isSafeMacSymlink(
        'z-net.app/Contents/MacOS/evil',
        '/etc/passwd',
      ),
      isFalse,
    );
  });

  test(
    'generated helpers quote paths and preserve rollback and wait operations',
    () {
      final mac = UpdaterApplier.macScript(
        stagedApp: "/tmp/it's new.app",
        targetApp: '/Applications/z-net.app',
        processId: 123,
        launchCommand: 'open app',
      );
      expect(mac, contains("'\\''"));
      expect(mac, contains('kill -0 123'));
      expect(mac, contains('trap rollback ERR'));
      expect(mac, contains('codesign --verify'));
      expect(mac, contains('/Contents/MacOS/z-net'));
      final win = UpdaterApplier.windowsScript(
        archive: "C:\\it's new.zip",
        directory: 'C:\\z-net',
        processId: 456,
      );
      expect(win, contains("it''s new.zip"));
      expect(win, contains('Wait-Process -Id 456'));
      expect(win, contains('Unsafe zip entry'));
      expect(win, contains('update-backup'));
      expect(win, contains('(^|/)[.][.](/|\$)'));
    },
  );

  test(
    'package verification rejects tampering and generated shell parses',
    () async {
      final temp = await Directory.systemTemp.createTemp('znet-updater-test-');
      try {
        final file = File('${temp.path}/asset');
        await file.writeAsString('abc');
        const digest =
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
        await UpdaterApplier.verifyPackage(file, digest, 3);
        await file.writeAsString('bad');
        await expectLater(
          UpdaterApplier.verifyPackage(file, digest, 3),
          throwsFormatException,
        );
        if (!Platform.isWindows) {
          final script = File('${temp.path}/apply.sh');
          await script.writeAsString(
            UpdaterApplier.macScript(
              stagedApp: "/tmp/it's a new.app",
              targetApp: '/Applications/z-net.app',
              processId: 123,
              launchCommand: 'open app',
            ),
          );
          final result = await Process.run('/bin/bash', ['-n', script.path]);
          expect(result.exitCode, 0, reason: '${result.stderr}');
        }
        expect(
          UpdaterApplier.installerArguments,
          contains('/RESTARTAPPLICATIONS'),
        );
        expect(UpdaterApplier.installerArguments, contains('/NORESTART'));
      } finally {
        await temp.delete(recursive: true);
      }
    },
  );

  testWidgets('banner actions are explicit and nonintrusive', (tester) async {
    var details = 0, downloads = 0, ignored = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: UpdateBanner(
            version: '1.2.3',
            onDetails: () => details++,
            onDownload: () => downloads++,
            onIgnore: () => ignored++,
          ),
        ),
      ),
    );
    expect(find.text('新版本 1.2.3 可用'), findsOneWidget);
    await tester.tap(find.text('查看详情'));
    await tester.tap(find.text('立即更新'));
    await tester.tap(find.text('忽略此版本'));
    expect([details, downloads, ignored], [1, 1, 1]);
  });

  testWidgets('settings check, update actions, progress and advanced dialog', (
    tester,
  ) async {
    var checked = 0, downloaded = 0, installed = 0, cancelled = 0;
    Map<String, dynamic> saved = {};
    final config = {
      'channel': 'stable',
      'auto_check': true,
      'feed_url': 'https://mirror.test/latest.json',
    };
    Widget card(String state) => MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: SoftwareUpdateCard(
            appVersion: '1.0.0',
            daemonVersion: '1.0.1',
            status: {
              'state': state,
              'config': config,
              'downloaded': 50,
              'total': 100,
              'manifest': {'version': '1.2.0', 'notes': '修复已知问题'},
            },
            onCheck: () => checked++,
            onConfig: (c) => saved = c,
            onDownload: () => downloaded++,
            onInstall: () => installed++,
            onCancel: () => cancelled++,
          ),
        ),
      ),
    );

    // 默认空闲态只展示版本与「检查更新」主按钮，不把通道/URL 输入框堆在主卡片上。
    await tester.pumpWidget(card('idle'));
    expect(find.text('App 1.0.0 · Daemon 1.0.1'), findsOneWidget);
    expect(find.byKey(const Key('update-channel')), findsNothing);
    expect(find.byKey(const Key('update-feed-input')), findsNothing);
    await tester.tap(find.byKey(const Key('update-check')));
    expect(checked, 1);

    // 发现新版本态主按钮切换为「立即更新」，并展示更新说明。
    await tester.pumpWidget(card('available'));
    expect(find.text('最新版本 1.2.0'), findsOneWidget);
    expect(find.text('修复已知问题'), findsOneWidget);
    await tester.tap(find.byKey(const Key('update-download')));
    expect(downloaded, 1);

    // 高级设置收敛在弹窗中。
    await tester.tap(find.byKey(const Key('update-settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('update-channel')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('beta').last);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('update-auto-check')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('update-feed-input')),
      'https://new.test/feed.json',
    );
    await tester.tap(find.byKey(const Key('update-settings-save')));
    await tester.pumpAndSettle();
    expect(saved['channel'], 'beta');
    expect(saved['auto_check'], false);
    expect(saved['feed_url'], 'https://new.test/feed.json');

    // 下载中展示进度条与取消按钮。
    await tester.pumpWidget(card('downloading'));
    final progress = tester.widget<LinearProgressIndicator>(
      find.byKey(const Key('update-progress')),
    );
    expect(progress.value, 0.5);
    await tester.tap(find.byKey(const Key('update-cancel')));
    expect(cancelled, 1);

    // 下载就绪态主按钮切换为「重启并安装」。
    await tester.pumpWidget(card('ready'));
    await tester.tap(find.byKey(const Key('update-install')));
    expect(installed, 1);
  });

  test('mock updater follows available ready and ignored states', () async {
    final client = MockDaemonClient();
    expect((await client.updateCheck())['state'], 'available');
    expect((await client.updateDownload())['state'], 'ready');
    await client.updateIgnore('0.2.0');
    expect((await client.updateStatus())['config']['ignored_version'], '0.2.0');
    await client.updateConfigSet({'channel': 'beta'});
    expect((await client.updateStatus())['config']['channel'], 'beta');
  });

  testWidgets(
    'SoftwareUpdateCard treats stale daemon ready/available as up-to-date when app is already on latest',
    (tester) async {
      for (final staleState in ['ready', 'available']) {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SoftwareUpdateCard(
                appVersion: '0.0.25',
                daemonVersion: '0.0.24',
                status: {
                  'state': staleState,
                  'config': const {},
                  'manifest': const {'version': '0.0.25', 'notes': 'release'},
                },
                onCheck: () {},
                onConfig: (_) {},
                onDownload: () {},
                onInstall: () {},
                onCancel: () {},
              ),
            ),
          ),
        );
        expect(find.text('已是最新版本'), findsOneWidget);
        expect(find.text('更新已就绪'), findsNothing);
        expect(find.byKey(const Key('update-install')), findsNothing);
        expect(find.byKey(const Key('update-check')), findsOneWidget);
        expect(find.text('最新版本 0.0.25'), findsNothing);
      }
      expect(isVersionNewer('0.0.25', '0.0.24'), isTrue);
      expect(isVersionNewer('0.0.25', '0.0.25'), isFalse);
      expect(isVersionNewer('0.0.24', '0.0.25'), isFalse);
    },
  );
}
