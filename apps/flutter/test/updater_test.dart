import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/updater_applier.dart';
import 'package:znet_flutter/update_widgets.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

const betaFeed =
    'https://github.com/zhzh-zodiac/z-net/releases/download/beta/beta.json';

class _InstalledService extends MockDaemonClient {
  bool upgraded = false;
  int checks = 0;
  int downloads = 0;
  Completer<void>? nextStatus;

  @override
  Future<Map<String, dynamic>> updateDownload({String? platform}) {
    downloads++;
    return super.updateDownload(platform: platform);
  }

  @override
  Future<Map<String, dynamic>> updateStatus() async {
    final result = await super.updateStatus();
    if (!upgraded) {
      result['config']['channel'] = 'beta';
      result['config']['feed_url'] =
          'https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json';
      result['state'] = 'available';
      result['manifest'] = {'channel': 'beta', 'version': '99.0.0-beta.1'};
    }
    nextStatus?.complete();
    nextStatus = null;
    return result;
  }

  @override
  Future<Map<String, dynamic>> updateCheck() {
    checks++;
    return super.updateCheck();
  }
}

void main() {
  test('both primary and fallback update feeds must be stable', () async {
    final data = await MockDaemonClient().updateStatus();
    expect(usesStableUpdateFeed(data), isTrue);
    for (final change in [
      {'channel': 'beta'},
      {'feed_url': betaFeed},
      {
        'feed_url':
            'https://github.com/Alioth-AI/z-net/releases/latest/download/latest.json',
      },
      {
        'fallback_urls': [betaFeed],
      },
    ]) {
      expect(
        usesStableUpdateFeed({
          'config': {...data['config'] as Map, ...change},
        }),
        isFalse,
      );
    }
    expect(
      usesStableUpdateFeed({
        ...data,
        'manifest': {'channel': 'beta'},
      }),
      isFalse,
    );
  });

  testWidgets(
    'an old service cannot check or offer Beta and upgrading restores checks',
    (t) async {
      t.view.physicalSize = const Size(1080, 880);
      t.view.devicePixelRatio = 1;
      addTearDown(t.view.resetPhysicalSize);
      addTearDown(t.view.resetDevicePixelRatio);
      final client = _InstalledService();
      await t.pumpWidget(ZnetApp(client: client));
      await t.pump(const Duration(seconds: 5));
      await t.pumpAndSettle();
      expect(client.checks, 0);
      expect(find.byKey(const Key('update-banner')), findsNothing);
      await t.tap(find.byKey(const Key('nav-settings')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('settings-tab-1')));
      await t.pumpAndSettle();
      final check = find.byKey(const Key('update-check'));
      await t.ensureVisible(check);
      await t.tap(check);
      await t.pumpAndSettle();
      expect(client.checks, 0);
      expect(find.textContaining('请先升级后台服务'), findsOneWidget);
      expect(find.text('需升级后台'), findsOneWidget);
      expect(find.text('检查失败'), findsNothing);
      expect(find.byKey(const Key('update-download')), findsNothing);
      client.upgraded = true;
      await t.tap(check);
      await t.pumpAndSettle();
      expect(client.checks, 1);
      expect(find.textContaining('请先升级后台服务'), findsNothing);
      final download = find.byKey(const Key('update-download'));
      expect(download, findsOneWidget);

      Future<void> tapDownload() async {
        await t.ensureVisible(download);
        // Windows checks for unins000.exe before requesting the service status.
        // Wait for that request since pumpAndSettle cannot drive real file I/O.
        await t.runAsync(() async {
          final status = Completer<void>();
          client.nextStatus = status;
          await t.tap(download);
          await status.future.timeout(const Duration(seconds: 5));
        });
        await t.pumpAndSettle();
      }

      // Swap the service after the stable offer but before the next poll.
      client.upgraded = false;
      await tapDownload();
      expect(client.downloads, 0);
      expect(find.text('需升级后台'), findsOneWidget);
      expect(download, findsNothing);
      client.upgraded = true;
      await t.ensureVisible(check);
      await t.tap(check);
      await t.pumpAndSettle();
      await tapDownload();
      expect(client.downloads, 1);
      expect(find.byKey(const Key('update-install')), findsOneWidget);
    },
  );

  test(
    'Windows update respects installer and daemon ownership independently',
    () {
      for (final installed in [false, true]) {
        for (final owned in [false, true]) {
          final script = UpdaterApplier.windowsScript(
            prefix: 'up',
            operation: 'a' * 32,
            previousVersion: '1.0.0',
            targetVersion: '2.0.0',
            sha256: 'a' * 64,
            installed: installed,
            owned: owned,
            archive: installed ? 'install.exe' : 'update.zip',
            directory: r'C:\Users\测试用户\z-net',
            processId: 12,
          );
          expect(script, contains('\$installed = \$$installed\n'));
          expect(script, contains('\$owned = \$$owned\n'));
          expect(script, contains('Packet.dll'));
        }
      }
    },
  );

  test('portable update rolls back early exit before deleting backup', () {
    final script = UpdaterApplier.windowsScript(
      prefix: "up",
      operation: "a" * 32,
      previousVersion: '1.0.0',
      targetVersion: "2.0.0",
      sha256: "a" * 64,
      installed: false,
      owned: true,
      archive: r'C:\update.zip',
      directory: r'C:\app',
      processId: 12,
    );
    final backup = script.indexOf(r'[IO.File]::Copy($original,$saved)');
    final ready = script.indexOf("Note 'ready'");
    final replace = script.indexOf("Stage 'replacing'");
    final health = script.indexOf(r'$op $version verified');
    final cleanup = script.indexOf(r'Remove-Item -LiteralPath $backup');
    expect(backup, greaterThan(0));
    expect(ready, greaterThan(backup));
    expect(replace, greaterThan(ready));
    expect(health, greaterThan(replace));
    expect(cleanup, greaterThan(health));
    expect(script, contains(r'[IO.File]::Delete($dest)'));
    expect(script, contains(r'[IO.File]::Copy($saved,$dest,$true)'));
    expect(script, contains(r'$setup.ExitCode -ne 0'));
    expect(script, contains('repair-required'));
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
      prefix: "/tmp/up",
      operation: "a" * 32,
      previousVersion: '1.0.0',
      targetVersion: "2.0.0",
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
        prefix: "/tmp/up",
        operation: "a" * 32,
        previousVersion: '1.0.0',
        targetVersion: "2.0.0",
        stagedApp: "/tmp/it's new.app",
        targetApp: '/Applications/z-net.app',
        processId: 123,
        launchCommand: 'open app',
      );
      expect(mac, contains("'\\''"));
      expect(mac, contains('kill -0 123'));
      expect(mac, contains('trap recover ERR'));
      expect(mac, contains('codesign --verify'));
      expect(mac, contains('z-net znetd znet-cli'));
      final win = UpdaterApplier.windowsScript(
        prefix: "up",
        operation: "a" * 32,
        previousVersion: '1.0.0',
        targetVersion: "2.0.0",
        sha256: "a" * 64,
        installed: false,
        owned: true,
        archive: "C:\\it's new.zip",
        directory: 'C:\\z-net',
        processId: 456,
      );
      expect(win, contains("it''s new.zip"));
      expect(win, contains(r'$oldPid = 456'));
      expect(win, contains('Unsafe zip entry'));
      expect(win, contains(r'$prefix.backup'));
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
              prefix: "/tmp/up",
              operation: "a" * 32,
              previousVersion: '1.0.0',
              targetVersion: "2.0.0",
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
          contains('/NORESTARTAPPLICATIONS'),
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
      'channel': 'beta',
      'auto_check': true,
      'feed_url': betaFeed,
      'fallback_urls': [betaFeed],
      'check_interval_hours': 48,
      'ignored_version': '1.2.0',
    };
    Widget card(String state, {bool installing = false}) => MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: SoftwareUpdateCard(
            appVersion: '1.0.0',
            daemonVersion: '1.0.1',
            installing: installing,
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

    // 默认空闲态只展示版本与「检查更新」主按钮。
    await tester.pumpWidget(card('idle'));
    expect(find.text('App 1.0.0 · Daemon 1.0.1'), findsOneWidget);
    expect(find.byKey(const Key('update-channel')), findsNothing);
    expect(find.byKey(const Key('update-feed-input')), findsNothing);
    await tester.tap(find.byKey(const Key('update-check')));
    expect(checked, 1);

    // 发现新版本态主按钮切换为「立即更新」，并展示更新说明。
    await tester.pumpWidget(card('available'));
    final recheck = find.byKey(const Key('update-recheck'));
    await tester.tap(recheck);
    expect(checked, 2);
    expect(downloaded, 0);
    expect(find.text('最新版本 1.2.0'), findsOneWidget);
    expect(find.text('修复已知问题'), findsOneWidget);
    await tester.tap(find.byKey(const Key('update-download')));
    expect(downloaded, 1);

    // 高级设置收敛在弹窗中。
    await tester.tap(find.byKey(const Key('update-settings')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('update-channel')), findsNothing);
    expect(find.text('更新通道'), findsNothing);
    expect(find.text('beta'), findsNothing);
    expect(find.textContaining('仅检查稳定版'), findsOneWidget);
    await tester.tap(find.text('取消'));
    await tester.pumpAndSettle();
    expect(saved, isEmpty);
    await tester.tap(find.byKey(const Key('update-settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('update-auto-check')));
    await tester.pumpAndSettle();
    expect(find.byType(TextField), findsNothing);
    await tester.tap(find.byKey(const Key('update-settings-save')));
    await tester.pumpAndSettle();
    expect(saved['channel'], 'stable');
    expect(saved.containsKey('fallback_urls'), isFalse);
    expect(config['channel'], 'beta');
    expect(saved['auto_check'], false);
    expect(saved.containsKey('feed_url'), isFalse);
    expect(saved['check_interval_hours'], 48);
    expect(saved['ignored_version'], '1.2.0');

    // 下载中展示进度条与取消按钮。
    await tester.pumpWidget(card('downloading'));
    expect(recheck, findsNothing);
    final progress = tester.widget<LinearProgressIndicator>(
      find.byKey(const Key('update-progress')),
    );
    expect(progress.value, 0.5);
    await tester.tap(find.byKey(const Key('update-cancel')));
    expect(cancelled, 1);

    // 下载就绪态主按钮切换为「重启并安装」。
    await tester.pumpWidget(card('ready'));
    await tester.tap(recheck);
    expect(checked, 3);
    expect(installed, 0);
    await tester.tap(find.byKey(const Key('update-install')));
    expect(installed, 1);
    await tester.pumpWidget(card('ready', installing: true));
    expect(tester.widget<IconButton>(recheck).onPressed, isNull);
  });

  test('mock updater follows available ready and ignored states', () async {
    final client = MockDaemonClient();
    expect((await client.updateCheck())['state'], 'available');
    expect((await client.updateDownload())['state'], 'ready');
    await client.updateIgnore('0.2.0');
    expect((await client.updateStatus())['config']['ignored_version'], '0.2.0');
  });

  for (final auto in [true, false]) {
    testWidgets(
      '${auto ? 'startup' : 'manual'} check uses the source repository stable feed',
      (tester) async {
        tester.view.physicalSize = const Size(1080, 880);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        final client = MockDaemonClient();
        await client.updateConfigSet({'auto_check': auto});
        await tester.pumpWidget(ZnetApp(client: client));
        await tester.pump(const Duration(seconds: 5));
        await tester.pumpAndSettle();
        if (!auto) {
          expect((await client.updateStatus())['state'], 'idle');
          await tester.tap(find.byKey(const Key('nav-settings')));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('settings-tab-1')));
          await tester.pumpAndSettle();
          final check = find.byKey(const Key('update-check'));
          await tester.ensureVisible(check);
          await tester.tap(check);
          await tester.pumpAndSettle();
        }
        final status = await client.updateStatus();
        expect(status['state'], 'available');
        expect(status['config']['auto_check'], auto);
        expect(status['config']['channel'], 'stable');
        expect(status['config']['feed_url'], stableUpdateFeed);
        expect(status['config']['fallback_urls'], isEmpty);
        expect(status['manifest']['channel'], 'stable');
      },
    );
  }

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
