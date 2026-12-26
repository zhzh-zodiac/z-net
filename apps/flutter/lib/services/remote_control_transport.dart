import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../daemon_client.dart';

abstract interface class RemoteControlTransport {
  Future<Object?> exchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    required Duration connectTimeout,
    required Duration requestTimeout,
  });
}

class DesktopRelayTransport implements RemoteControlTransport {
  DesktopRelayTransport(this.local);
  final DaemonClient local;
  @override
  Future<Object?> exchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    required Duration connectTimeout,
    required Duration requestTimeout,
  }) => local.remoteControlExchange(
    peer: peer,
    port: port,
    token: token,
    request: request,
    connectTimeout: connectTimeout,
    requestTimeout: requestTimeout,
  );
}

class MobileGatewayTransport implements RemoteControlTransport {
  MobileGatewayTransport(this.gateway, this.controlPort, this.readGatewayToken);
  final String gateway;
  final int controlPort;
  final Future<String?> Function() readGatewayToken;

  @override
  Future<Object?> exchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    required Duration connectTimeout,
    required Duration requestTimeout,
  }) async {
    final address = InternetAddress(peer);
    final host = InternetAddress(gateway);
    final forward = address != host;
    if (!forward && port != controlPort) {
      throw const RemoteDeniedException('网关管理端口不匹配');
    }
    final gatewayKey = forward
        ? await readGatewayToken().timeout(connectTimeout)
        : token;
    if (gatewayKey == null || !RemoteDaemonClient.validToken(gatewayKey)) {
      throw const RemoteDeniedException('请先连接网关并保存管理密钥');
    }
    final socket = await Socket.connect(
      host,
      controlPort,
      timeout: connectTimeout,
    );
    final frames = StreamIterator(_lines(socket));
    Future<(Hmac, String)> send(
      String key,
      Map<String, dynamic> body, {
      bool relay = false,
    }) async {
      final hello = await frames.moveNext()
          ? controlChallenge.firstMatch(frames.current)
          : null;
      final mac = Hmac(sha256, utf8.encode(key));
      final nonce = hello?.group(2);
      if (nonce == null ||
          !controlProofMatches(
            mac,
            hello!.group(1)!,
            'challenge:$nonce\n$nonce',
          )) {
        if (relay) throw const RemoteDeniedException('网关鉴权失败');
        throw const RemoteAuthException();
      }
      final data = jsonEncode(body);
      final proof = mac.convert(utf8.encode('request:$nonce\n$data'));
      final bytes = utf8.encode('$proof $data\n');
      if (bytes.length > 6 * 1024 * 1024) {
        throw const RemoteDeniedException('远程请求超过 6 MiB');
      }
      socket.add(bytes);
      await socket.flush();
      return (mac, nonce);
    }

    try {
      return await (() async {
        if (forward) {
          await send(gatewayKey, {
            'mobile_forward': address.type == InternetAddressType.IPv6
                ? '[$peer]:$port'
                : '$peer:$port',
          }, relay: true);
        }
        final (mac, nonce) = await send(token, request);
        if (!await frames.moveNext()) {
          throw const RemoteUnreachableException('连接中断');
        }
        final line = frames.current;
        if (line.length < 65 ||
            line[64] != ' ' ||
            !controlProofMatches(
              mac,
              line.substring(0, 64),
              'response:$nonce\n${line.substring(65)}',
            )) {
          throw const RemoteAuthException();
        }
        return DaemonProtocol.decode(line.substring(65));
      })().timeout(requestTimeout);
    } finally {
      socket.destroy();
      await frames.cancel();
    }
  }

  Stream<String> _lines(Socket socket) async* {
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in socket) {
      for (final byte in chunk) {
        if (bytes.length >= 8 * 1024 * 1024) {
          throw const RemoteDeniedException('远程响应超过 8 MiB');
        }
        if (byte == 10) {
          yield utf8.decode(bytes.takeBytes());
        } else {
          bytes.addByte(byte);
        }
      }
    }
  }
}

typedef MobileGatewayRemoteTransport = MobileGatewayTransport;
