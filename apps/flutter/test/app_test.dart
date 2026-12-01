import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/app.dart';
import 'package:znet_flutter/mock_daemon_client.dart';

class PeerExitClient extends MockDaemonClient {
  PeerExitClient(this.onlinePeers);

  final List<Map<String, dynamic>> onlinePeers;
  Map<String, dynamic>? submittedOutbound;

  @override
  Future<Map<String, dynamic>> status() async => {
    ...await super.status(),
    'peers': onlinePeers,
  };

  @override
  Future<Map<String, dynamic>> upsertOutbound(
    Map<String, dynamic> outbound,
  ) async {
    submittedOutbound = Map<String, dynamic>.from(outbound);
    return super.upsertOutbound(outbound);
  }
}

void main() {
  void size(WidgetTester tester) {
    tester.view.physicalSize = const Size(920, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
  }

  Future<void> openPeerExit(WidgetTester tester) async {
    await tester.tap(find.byKey(const Key('add-outbound')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('outbound-type')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('组网对端出口 PeerExit').last);
    await tester.pumpAndSettle();
  }

  testWidgets('PeerExit lists VIP peers and submits the picked peer', (
    tester,
  ) async {
    size(tester);
    final client = PeerExitClient([
      {
        'hostname': 'zhzhdeMacBook-Pro',
        'vip': '10.144.144.11',
        'cost': 'p2p',
        'latency_ms': 12,
      },
      {'hostname': 'relay-only', 'vip': '-', 'cost': 'relay'},
      {'hostname': 'empty-vip', 'vip': '', 'cost': 'relay'},
    ]);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await openPeerExit(tester);

    expect(find.text('在线对端设备'), findsOneWidget);
    expect(
      find.byKey(const Key('peer-exit-pick-10.144.144.11')),
      findsOneWidget,
    );
    expect(find.text('zhzhdeMacBook-Pro'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('peer-exit-pick-10.144.144.11')),
        matching: find.textContaining('10.144.144.11'),
      ),
      findsOneWidget,
    );
    expect(find.text('relay-only'), findsNothing);
    expect(find.text('empty-vip'), findsNothing);

    await tester.tap(find.byKey(const Key('peer-exit-pick-10.144.144.11')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<TextField>(find.byKey(const Key('outbound-host')))
          .controller!
          .text,
      '10.144.144.11',
    );
    expect(
      tester
          .widget<TextField>(find.byKey(const Key('outbound-name')))
          .controller!
          .text,
      'zhzhdemacbook-pro',
    );
    await tester.enterText(find.byKey(const Key('outbound-port')), '7890');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('type', 'peer-exit'));
    expect(client.submittedOutbound, containsPair('peer', '10.144.144.11'));
    expect(client.submittedOutbound, containsPair('port', 7890));
    expect(tester.takeException(), isNull);
  });

  testWidgets('PeerExit without VIP peers allows manual entry', (tester) async {
    size(tester);
    final client = PeerExitClient([
      {'hostname': 'relay-only', 'vip': '-', 'cost': 'relay'},
    ]);
    await tester.pumpWidget(ZnetApp(client: client));
    await tester.pumpAndSettle();
    await openPeerExit(tester);
    expect(find.text('暂无带虚拟 IP 的在线对端设备，可在下方手动填写对端 VIP'), findsOneWidget);
    expect(find.text('relay-only'), findsNothing);
    await tester.enterText(find.byKey(const Key('outbound-name')), 'manual');
    await tester.enterText(
      find.byKey(const Key('outbound-host')),
      '10.144.144.12',
    );
    await tester.enterText(find.byKey(const Key('outbound-port')), '1080');
    await tester.tap(find.byKey(const Key('save-outbound')));
    await tester.pumpAndSettle();
    expect(client.submittedOutbound, containsPair('peer', '10.144.144.12'));
    expect(tester.takeException(), isNull);
  });
}
