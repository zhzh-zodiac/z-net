// Render real Flutter widgets with deterministic, non-production inputs.
// Opt in only on hosted CI. Timings are widget-test smoke measurements,
// not GPU frame times or release-mode application memory measurements.
import 'dart:io';
import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/daemon_client.dart';
import 'package:znet_flutter/mesh_topology.dart';
import 'package:znet_flutter/mock_daemon_client.dart';
import 'package:znet_flutter/shell/responsive_shell.dart';
import 'mesh_fixture.dart';

class _ReviewClient extends MockDaemonClient implements DaemonCommands {
  _ReviewClient(this.fixture);
  final MeshFixture fixture;
  int reads = 0;
  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    ...fixture.status,
  };
  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    if (command != 'mesh-peer-center') throw StateError(command);
    reads++;
    return {
      ...fixture.center,
      'fetched_at': DateTime.now().millisecondsSinceEpoch,
    };
  }
}

Future<void> _loadFonts() async {
  final font =
      [
            if (Platform.isWindows) r'C:\Windows\Fonts\msyh.ttc',
            '/System/Library/Fonts/PingFang.ttc',
            '/System/Library/Fonts/STHeiti Light.ttc',
            '/System/Library/Fonts/Supplemental/Arial Unicode.ttf',
            '/System/Library/Fonts/Supplemental/Songti.ttc',
            ?Platform.environment['ZNET_CJK_FONT'],
          ]
          .map(File.new)
          .firstWhere(
            (f) => f.existsSync(),
            orElse: () => throw StateError('No CJK review font'),
          );
  final bytes = ByteData.sublistView(await font.readAsBytes());
  for (final name in [
    '.AppleSystemUIFont',
    'CupertinoSystemText',
    'CupertinoSystemDisplay',
    'monospace',
    '.SF Pro Text',
    '.SF Pro Display',
    'Roboto',
    'Consolas',
    'Segoe UI',
  ]) {
    await (FontLoader(name)..addFont(Future.value(bytes))).load();
  }
  final symbols = Platform.isWindows
      ? File(r'C:\Windows\Fonts\seguisym.ttf')
      : File('/System/Library/Fonts/Apple Symbols.ttf');
  if (await symbols.exists()) {
    final family = Platform.isWindows ? 'Segoe UI Symbol' : 'Apple Symbols';
    final data = ByteData.sublistView(await symbols.readAsBytes());
    await (FontLoader(family)..addFont(Future.value(data))).load();
  }
  await (FontLoader(
    'MaterialIcons',
  )..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'))).load();
  await File('build/ui-review/font.txt').writeAsString(font.path);
}

void main() {
  if (!const bool.fromEnvironment('UI_REVIEW')) return;
  setUpAll(() async {
    await Directory('build/ui-review').create(recursive: true);
    await _loadFonts();
  });
  for (final brightness in Brightness.values) {
    testWidgets(
      'seven destinations and dense topology · $brightness',
      (t) async {
        final boundary = GlobalKey();
        t.view.devicePixelRatio = 1;
        addTearDown(t.view.reset);
        final platform = t.binding.platformDispatcher;
        platform.platformBrightnessTestValue = brightness;
        addTearDown(platform.clearPlatformBrightnessTestValue);
        final metrics = StringBuffer(
          'case,elapsed_us,process_rss_bytes,reads\n',
        );
        final watch = Stopwatch();
        late _ReviewClient client;
        void measure(String name) {
          metrics.writeln(
            '$name,${watch.elapsedMicroseconds},${ProcessInfo.currentRss},${client.reads}',
          );
        }

        Future<void> capture(String label) async {
          await t.pumpAndSettle();
          expect(t.takeException(), isNull);
          final missing = t
              .widgetList<RichText>(find.byType(RichText))
              .where((w) {
                return w.text.style?.fontFamily == null &&
                    RegExp(r'[A-Za-z0-9一-龥]').hasMatch(w.text.toPlainText());
              })
              .map((w) => w.text.toPlainText())
              .toSet();
          if (missing.isNotEmpty) {
            debugPrint('Unregistered text in $label: $missing');
          }
          final b =
              boundary.currentContext!.findRenderObject()
                  as RenderRepaintBoundary;
          final file = File('build/ui-review/${brightness.name}-$label.png');
          await t.runAsync(() async {
            final image = await b.toImage(pixelRatio: 1);
            try {
              final png = await image.toByteData(
                format: ui.ImageByteFormat.png,
              );
              await file.writeAsBytes(png!.buffer.asUint8List());
            } finally {
              image.dispose();
            }
          });
          expect(file.existsSync(), isTrue);
        }

        Future<void> tap(String key) async {
          final f = find.byKey(Key(key));
          await t.ensureVisible(f);
          await t.pumpAndSettle();
          await t.tap(f);
          await t.pumpAndSettle();
        }

        Future<void> mount(int n, String scenario, Size size) async {
          t.view.physicalSize = size;
          final f = meshFixture(n, scenario: scenario);
          if (scenario == 'local-direct') {
            for (final p in f.peers) {
              p.remove('is_relay');
              p['device_type'] = 'desktop';
            }
          }
          client = _ReviewClient(f);
          await t.pumpWidget(
            RepaintBoundary(
              key: boundary,
              child: ZnetApp(key: ObjectKey(client), client: client),
            ),
          );
          await t.pumpAndSettle();
        }

        await mount(8, 'normal', const Size(1360, 860));
        // Decoding runs on a real worker, outside the test's fake clock.
        final context = t.element(find.byType(Scaffold).first);
        await t.runAsync(() async {
          final manifest = await AssetManifest.loadFromAssetBundle(rootBundle);
          final assets = manifest.listAssets().where(
            (path) => path.startsWith('assets/mesh/') && path.endsWith('.png'),
          );
          expect(assets, isNotEmpty);
          if (!context.mounted) return;
          await Future.wait(
            assets.map((path) => precacheImage(AssetImage(path), context)),
          );
        });
        await t.pumpAndSettle();
        // Ahem and missing system aliases can leave every label as squares
        // while the layout still passes. Check the actual material body style.
        final style = Theme.of(
          t.element(find.byType(Scaffold).first),
        ).textTheme.bodyMedium!;
        double width(String sample) {
          final painter = TextPainter(
            text: TextSpan(text: sample, style: style),
            textDirection: TextDirection.ltr,
          )..layout();
          final value = painter.width;
          painter.dispose();
          return value;
        }

        expect(
          width('WWW'),
          greaterThan(width('iii')),
          reason: 'Review font missing for ${style.fontFamily}',
        );
        for (final p in DesktopPage.values) {
          await tap('nav-${p.name}');
          if (p == DesktopPage.mesh) {
            final buttons = t
                .widgetList<RichText>(
                  find.descendant(
                    of: find.byType(TextButton),
                    matching: find.byType(RichText),
                  ),
                )
                .where((w) => w.text.toPlainText().contains('本机路径'));
            expect(buttons, isNotEmpty);
            expect(
              buttons.every(
                (w) => w.text.style?.fontFamily == style.fontFamily,
              ),
              isTrue,
            );
            final devices = t.widgetList<RawImage>(find.byType(RawImage));
            expect(devices, isNotEmpty);
            expect(devices.every((image) => image.image != null), isTrue);
          }
          await capture(p.name);
        }
        await mount(8, 'normal', const Size(720, 540));
        client.fixture.peers.first['hostname'] = List.filled(
          4,
          '剪辑台-工作站-',
        ).join();
        platform.textScaleFactorTestValue = 1.3;
        addTearDown(platform.clearTextScaleFactorTestValue);
        await t.pump(const Duration(seconds: 5));
        await t.pumpAndSettle();
        await tap('nav-mesh');
        await capture('scaled-720');
        await tap('mesh-devices');
        await tap('device-row-7002');
        await capture('device-details-720');
        platform.clearTextScaleFactorTestValue();
        for (final (n, scenario) in [
          (3, 'normal'),
          (4, 'local-direct'),
          (8, 'normal'),
          (16, 'normal'),
          (18, 'mixed4'),
          (18, 'mixed12'),
          (50, 'crowd'),
          (52, 'normal'),
          (52, 'split'),
          (54, 'normal'),
        ]) {
          await mount(n, scenario, const Size(1440, 900));
          watch
            ..reset()
            ..start();
          await tap('nav-mesh');
          final controller = t
              .widget<MeshTopologyCard>(find.byType(MeshTopologyCard))
              .controller!;
          final name = '$n-$scenario';
          measure('$name-local');
          await capture('$name-local');
          if (scenario == 'local-direct') {
            expect(find.text('定位未知路径'), findsNothing);
            continue;
          }
          if (n == 18) {
            expect(
              controller.snapshot.via('7018').length,
              scenario == 'mixed4' ? 12 : 4,
            );
            continue;
          }
          watch.reset();
          controller.changeView(MeshView.global);
          await t.pumpAndSettle();
          expect(controller.hasCenter, isTrue);
          expect(controller.snapshot.nodes.length, n);
          if (n == 52) {
            expect(controller.snapshot.hasDual, isTrue);
            final dual = find.text('双中继');
            await t.ensureVisible(dual);
            await t.pumpAndSettle();
            await t.tap(dual);
            await t.pumpAndSettle();
            expect(controller.dual, isTrue);
          }
          if (n == 50) controller.select('7008');
          await t.pump(const Duration(seconds: 1));
          measure('$name-global');
          await capture('$name-global');
          if (n == 52 && scenario == 'split') {
            t.view.physicalSize = const Size(600, 450);
            await t.pumpAndSettle();
            final search = find.descendant(
              of: find.byType(MeshTopologyCard),
              matching: find.byType(TextField),
            );
            await t.ensureVisible(search);
            await t.enterText(search, 'ThinkPad');
            await t.testTextInput.receiveAction(TextInputAction.done);
            await t.pumpAndSettle();
            expect(controller.terminal, '7015');
            await capture('$name-600-pair');
            for (final h in ['7008', '7052']) {
              for (final (a, b) in [(h, '7015'), ('7015', h)]) {
                final reading = find.text(controller.snapshot.read(a, b).text);
                expect(reading.hitTestable(), findsWidgets);
              }
            }
            expect(find.text('以此终端为观察点').hitTestable(), findsOneWidget);
            t.view.physicalSize = const Size(1440, 900);
            controller.reset();
            await t.pumpAndSettle();
          }

          watch.reset();
          controller.changeView(MeshView.matrix);
          await t.pumpAndSettle();
          measure('$name-matrix');
          await capture('$name-matrix');
          if (n != 52 && n != 8 && n != 50) continue;
          if (n == 8) {
            for (final size in [const Size(720, 540), const Size(600, 450)]) {
              t.view.physicalSize = size;
              await t.pumpAndSettle();
              await tap('mesh-cell-7001-7006');
              expect(
                find.byKey(const Key('mesh-cell-7001-7006')).hitTestable(),
                findsOneWidget,
              );
              final reading = find.text('478 ms').last;
              expect(t.getRect(reading).bottom, lessThanOrEqualTo(size.height));
              expect(reading.hitTestable(), findsOneWidget);
              await capture('$name-pair-${size.width.toInt()}');
            }
          } else {
            final seats = List.of(controller.globalSeats);
            final reads = client.reads;
            watch.reset();
            await controller.refresh();
            await t.pumpAndSettle();
            expect(client.reads, reads + 1);
            expect(controller.globalSeats, seats);
            measure('$name-refresh');
            final table = find.byKey(const Key('mesh-cell-7001-7001'));
            expect(table, findsOneWidget);
            await t.ensureVisible(table);
            await t.pumpAndSettle();
            final rect = t.getRect(table);
            final axes = t
                .stateList<ScrollableState>(
                  find.ancestor(of: table, matching: find.byType(Scrollable)),
                )
                .toList();
            final positions = <Axis, ScrollPosition>{};
            for (final state in axes) {
              positions.putIfAbsent(state.position.axis, () => state.position);
            }
            for (final move in [const Offset(-380, 0), const Offset(0, -210)]) {
              final scroll =
                  positions[move.dx == 0 ? Axis.vertical : Axis.horizontal]!;
              final previous = scroll.pixels;
              watch.reset();
              await t.timedDragFrom(
                rect.center + const Offset(180, 120),
                move,
                const Duration(milliseconds: 300),
              );
              await t.pumpAndSettle();
              expect(scroll.pixels, greaterThan(previous));
              if (move.dx != 0) {
                final columns = scroll.pixels / rect.width;
                expect(columns, closeTo(columns.round(), .001));
              }
              measure('$name-scroll-${move.dx == 0 ? "y" : "x"}');
            }
            await capture('$name-scroll');
          }
        }
        await t.pumpWidget(const SizedBox());
        await t.runAsync(() async {
          await File(
            'build/ui-review/${brightness.name}-smoke.csv',
          ).writeAsString(metrics.toString());
        });
      },
      timeout: const Timeout(Duration(minutes: 6)),
    );
  }
}
