import 'package:flutter/services.dart';

import '../daemon_client.dart';

abstract interface class RemoteCredentialStore {
  Future<String?> read(String id);
  Future<void> save(String id, String token, {bool remember = false});
  Future<void> clear(String id);
  void close();
}

// Host-only. The tunnel extension must never have access to this channel.
class MobileCredentialStore implements RemoteCredentialStore {
  static const channel = MethodChannel('com.znet/credentials');
  final _session = <String, String>{};
  @override
  Future<String?> read(String id) async =>
      _session[id] ?? await channel.invokeMethod<String>('read', {'id': id});
  @override
  Future<void> save(String id, String token, {bool remember = false}) async {
    if (!RemoteDaemonClient.validToken(token)) {
      throw const RemoteAuthException();
    }
    if (remember) {
      await channel.invokeMethod<void>('save', {'id': id, 'token': token});
    }
    _session[id] = token;
  }

  @override
  Future<void> clear(String id) async {
    _session.remove(id);
    await channel.invokeMethod<void>('clear', {'id': id});
  }

  @override
  void close() => _session.clear();
}
