import 'dart:convert';

import 'package:flutter/services.dart';

const tunnelModes = ['gateway-only', 'proxy-only', 'hybrid'];

abstract interface class MobileTunnelService {
  Stream<Object?> get events;
  Future<Map<String, dynamic>> getStatus();
  Future<void> startTunnel();
  Future<void> stopTunnel();
  Future<void> applyConfig(int generation);
  Future<void> selectOutbound(String outbound);
  Future<void> flushDns();
  Future<List<Map<String, dynamic>>> getConnections();
  Future<Map<String, dynamic>> getTraffic();
  Future<void> setMode(String mode);
}

class ChannelTunnelService implements MobileTunnelService {
  const ChannelTunnelService();
  static const channel = MethodChannel('com.znet/tunnel');
  static const eventChannel = EventChannel('com.znet/tunnel_events');
  @override
  Stream<Object?> get events => eventChannel.receiveBroadcastStream();
  // StandardMessageCodec returns nested Map<Object?, Object?> values.
  Future<dynamic> _snapshot(String method) async => jsonDecode(
    jsonEncode(
      await channel.invokeMethod(method).timeout(const Duration(seconds: 8)),
    ),
  );
  @override
  Future<Map<String, dynamic>> getStatus() async =>
      await _snapshot('getStatus');
  @override
  Future<Map<String, dynamic>> getTraffic() async =>
      await _snapshot('getTraffic');
  @override
  Future<List<Map<String, dynamic>>> getConnections() async =>
      (await _snapshot('getConnections') as List).cast<Map<String, dynamic>>();
  @override
  Future<void> startTunnel() => channel.invokeMethod('startTunnel');
  @override
  Future<void> stopTunnel() => channel.invokeMethod('stopTunnel');
  @override
  Future<void> selectOutbound(String outbound) =>
      channel.invokeMethod('selectOutbound', {'outbound': outbound});
  @override
  Future<void> applyConfig(int generation) =>
      channel.invokeMethod('applyConfig', {'generation': generation});
  @override
  Future<void> flushDns() => channel.invokeMethod('flushDns');
  @override
  Future<void> setMode(String mode) {
    if (!tunnelModes.contains(mode)) throw ArgumentError.value(mode);
    return channel.invokeMethod('setMode', {'mode': mode});
  }
}
