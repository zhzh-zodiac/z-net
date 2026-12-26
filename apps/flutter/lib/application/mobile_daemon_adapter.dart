import 'dart:convert';

import '../daemon_client.dart';
import '../services/credential_store.dart';
import '../services/profile_service.dart';
import '../services/remote_control_transport.dart';
import '../services/tunnel_service.dart';

class MobileDaemonAdapter with DaemonCommands {
  MobileDaemonAdapter(
    this.tunnel,
    this.credentials, {
    this.profile = const MobileProfileService(),
  });
  final MobileProfileService profile;
  final MobileTunnelService tunnel;
  final RemoteCredentialStore credentials;
  MobileGatewayTransport? _gateway;
  MobileGatewayTransport? get transport => _gateway;
  int _request = 0;
  @override
  Future<Map<String, dynamic>> status() async {
    final seq = ++_request;
    final data = {...await tunnel.getStatus()};
    if (seq != _request) throw const RemoteUnreachableException('隧道状态已变更');
    final gateway = data['gateway_vip'];
    final port = data['control_port'];
    final peers = DaemonProtocol.objects(data['peers'] ?? []);
    _gateway = null;
    if (gateway is String &&
        port is int &&
        data['phase'] == 'running' &&
        data['mode'] != 'proxy-only') {
      final id = '${data['gateway_id'] ?? gateway}';
      final identity = jsonEncode([data['network_name'] ?? '', id, gateway]);
      _gateway = MobileGatewayRemoteTransport(
        gateway,
        port,
        () => credentials.read(identity),
      );
      data['peers'] = [
        {'vip': gateway, 'peer_id': id, 'control_port': port},
        ...peers.where((p) => p['vip'] != gateway),
      ];
    } else {
      data['peers'] = [];
    }
    return {
      ...data,
      'overlay_generation': jsonEncode([
        data['generation'],
        data['gateway_id'],
        gateway,
        port,
        data['mode'],
        data['overlay_generation'],
      ]),
      'tun_available': true,
    };
  }

  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    switch (command) {
      case 'set-takeover':
        await (fields['enabled'] == true
            ? tunnel.startTunnel()
            : tunnel.stopTunnel());
      case 'exit-set':
        await tunnel.selectOutbound(fields['outbound'] as String);
      case 'subscription-list':
        return {
          'subscriptions': (await tunnel.getStatus())['subscriptions'] ?? [],
        };
      case 'subscription-upsert':
      case 'subscription-import-text':
        await profile.importSubscription(fields);
      case 'conns':
        return tunnel.getConnections();
      default:
        throw DaemonException('移动隧道暂不支持 $command');
    }
    return <String, dynamic>{};
  }

  @override
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  }) async {
    final gateway = _gateway;
    if (gateway == null) throw const RemoteUnreachableException('网关隧道未连接');
    return gateway.exchange(
      peer: peer,
      port: port,
      token: token,
      request: request,
      connectTimeout: connectTimeout,
      requestTimeout: requestTimeout,
    );
  }
}
