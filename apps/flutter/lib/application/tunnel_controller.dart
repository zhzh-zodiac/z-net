import 'dart:async';

import 'package:flutter/widgets.dart';

import '../services/tunnel_service.dart';

/// Native events invalidate snapshots. Only visible telemetry pages need ticks.
class TunnelController {
  TunnelController({
    required this.refresh,
    required this.invalidate,
    required this.needsTelemetry,
  });
  final Future<void> Function({bool silent}) refresh;
  final VoidCallback invalidate;
  final bool Function() needsTelemetry;
  Timer? _timer;
  StreamSubscription<Object?>? _events;
  bool foreground = true;
  bool _polling = false;

  void lifecycle(AppLifecycleState state) {
    if (state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused) {
      foreground = false;
      _timer?.cancel();
      invalidate();
    } else if (state == AppLifecycleState.resumed) {
      foreground = true;
      start();
    }
  }

  void start() {
    _timer?.cancel();
    if (!foreground) return;
    unawaited(refresh());
    _timer = Timer.periodic(const Duration(seconds: 5), (_) async {
      if (_polling || !needsTelemetry()) return;
      _polling = true;
      try {
        await refresh(silent: true);
      } finally {
        _polling = false;
      }
    });
  }

  // Subscribe after the first successful method call. A missing native plugin
  // would otherwise report a FlutterError during EventChannel activation.
  void observe(MobileTunnelService tunnel) {
    void changed(Object? event) {
      if (foreground) unawaited(refresh());
    }

    _events ??= tunnel.events.listen(
      changed,
      onError: changed,
      onDone: () {
        _events = null;
      },
    );
  }

  void detach() {
    _events?.cancel();
    _events = null;
  }

  void dispose() {
    foreground = false;
    _timer?.cancel();
    detach();
  }
}
