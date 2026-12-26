import 'dart:convert';
import 'dart:io';

import 'daemon_client.dart';
import 'services/credential_store.dart';

export 'services/credential_store.dart';

typedef ProbeKey = (String network, String id, String vip, Object generation);

class RemoteProbeCache {
  final _entries = <ProbeKey, Map<String, dynamic>>{};
  final _active = <ProbeKey, Object>{};
  final _retryAt = <ProbeKey, DateTime>{};
  bool due(ProbeKey key) => !(_retryAt[key]?.isAfter(DateTime.now()) ?? false);
  bool failed(ProbeKey key, Object session) {
    if (_active[key] != session) return false;
    _retryAt[key] = DateTime.now().add(const Duration(seconds: 30));
    _entries.remove(key);
    return true;
  }

  Object? session(ProbeKey key) => _active[key];
  Map<String, dynamic>? operator [](ProbeKey key) => _entries[key];
  void clear() {
    _active.clear();
    _retryAt.clear();
    _entries.clear();
  }

  void reconcile(Iterable<ProbeKey> keys) {
    final counts = <String, int>{};
    for (final k in keys) {
      counts.update(k.$3, (n) => n + 1, ifAbsent: () => 1);
    }
    final valid = keys.where((k) => counts[k.$3] == 1).toSet();
    _retryAt.removeWhere((k, _) => !valid.contains(k));
    _active.removeWhere((k, _) => !valid.contains(k));
    _entries.removeWhere((k, _) => !valid.contains(k));
    for (final k in valid) {
      _active.putIfAbsent(k, Object.new);
    }
  }

  bool put(ProbeKey key, Object session, Map<String, dynamic> data) {
    if (_active[key] != session || data['peer'] != key.$3) return false;
    _retryAt[key] = DateTime.now().add(const Duration(minutes: 1));
    _entries[key] = data;
    return true;
  }
}

typedef RemoteTokenStore = RemoteCredentialStore;

class RemoteCredentials implements RemoteTokenStore {
  RemoteCredentials({this.directory});
  final Directory? directory;
  final _memory = <String, String>{};
  File get _file {
    if (Platform.isIOS || Platform.isAndroid) {
      throw UnsupportedError("Desktop credentials only");
    }
    final env = Platform.environment;
    final home = env[Platform.isWindows ? 'APPDATA' : 'HOME'];
    if (directory == null && (home == null || home.isEmpty)) {
      throw const FileSystemException('未找到用户目录');
    }
    final root =
        directory?.path ??
        (Platform.isWindows
            ? '$home/z-net'
            : Platform.isMacOS
            ? '$home/Library/Application Support/z-net'
            : '$home/.config/z-net');
    return File('$root/remote_tokens.json');
  }

  Future<void> _protect(File file) async {
    if (!Platform.isWindows &&
        (await Process.run('/bin/chmod', ['600', file.path])).exitCode != 0) {
      throw const FileSystemException('无法保护密钥文件');
    }
  }

  Future<Map<String, dynamic>> _load() async {
    final file = _file;
    if (!file.existsSync()) return {};
    if (await FileSystemEntity.isLink(file.path)) {
      throw const FileSystemException('密钥文件不能是链接');
    }
    await _protect(file);
    return DaemonProtocol.object(jsonDecode(await file.readAsString()));
  }

  Future<void> _write(Map<String, dynamic> data) async {
    final file = _file;
    await file.parent.create(recursive: true);
    final temp = await file.parent.createTemp('.tokens-');
    try {
      final next = await File('${temp.path}/tokens').create(exclusive: true);
      await _protect(next);
      await next.writeAsString(jsonEncode(data), flush: true);
      await next.rename(file.path);
    } finally {
      await temp.delete(recursive: true);
    }
  }

  @override
  Future<String?> read(String id) async =>
      _memory[id] ?? (await _load())[id] as String?;
  @override
  Future<void> save(String id, String token, {bool remember = false}) async {
    if (!RemoteDaemonClient.validToken(token)) {
      throw const RemoteAuthException();
    }
    if (remember) {
      await _write(
        await _load()
          ..[id] = token,
      );
    }
    _memory[id] = token;
  }

  @override
  Future<void> clear(String id) async {
    _memory.remove(id);
    final data = await _load();
    if (data.remove(id) != null) await _write(data);
  }

  @override
  void close() => _memory.clear();
}
