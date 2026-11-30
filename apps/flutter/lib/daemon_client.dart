import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// A single daemon response. The daemon reports command failures with ok=false.
class DaemonException implements Exception {
  DaemonException(this.message);
  final String message;
  @override
  String toString() => message;
}

class DaemonProtocol {
  static String encode(
    String command, [
    Map<String, Object?> fields = const {},
  ]) => '${jsonEncode({'cmd': command, ...fields})}\n';

  static Object? decode(String line) {
    final Object? value = jsonDecode(line.trim());
    if (value is! Map<String, dynamic> || value['ok'] is! bool) {
      throw const FormatException('Invalid daemon response');
    }
    if (value['ok'] == false) {
      throw DaemonException(
        value['error']?.toString() ?? 'Daemon command failed',
      );
    }
    return value['data'];
  }

  static Map<String, dynamic> object(Object? value) =>
      value is Map<String, dynamic>
      ? value
      : throw const FormatException('Expected object');

  static List<Map<String, dynamic>> objects(Object? value) => value is List
      ? value.map((item) => object(item)).toList()
      : throw const FormatException('Expected list');
}

abstract class DaemonClient {
  Future<Map<String, dynamic>> status();
  Future<List<Map<String, dynamic>>> sceneList();
  Future<Map<String, dynamic>> sceneToggle(String id, {bool? enabled});
  Future<List<Map<String, dynamic>>> conns();
  Future<List<Map<String, dynamic>>> netRoutes();
  Future<Map<String, dynamic>> exitSet(String outbound);
  Future<Map<String, dynamic>> urltest({String? group});
  Future<Map<String, dynamic>> reload(String config);
}

/// One JSON request and one JSON response per Unix socket connection.
/// The server also permits persistent connections; independent calls avoid
/// interleaving responses when several views refresh concurrently.
class UdsDaemonClient implements DaemonClient {
  UdsDaemonClient(this.path, {this.timeout = const Duration(seconds: 5)});
  final String path;
  final Duration timeout;

  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
  ]) async {
    final socket = await Socket.connect(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
      timeout: timeout,
    );
    try {
      final reply = socket
          .cast<List<int>>()
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first
          .timeout(timeout);
      socket.add(utf8.encode(DaemonProtocol.encode(command, fields)));
      await socket.flush();
      return DaemonProtocol.decode(await reply);
    } finally {
      socket.destroy();
    }
  }

  @override
  Future<Map<String, dynamic>> status() async =>
      DaemonProtocol.object(await request('status'));
  @override
  Future<List<Map<String, dynamic>>> sceneList() async =>
      DaemonProtocol.objects(await request('scene-list'));
  @override
  Future<Map<String, dynamic>> sceneToggle(String id, {bool? enabled}) async {
    final fields = <String, Object?>{'id': id};
    if (enabled != null) fields['enabled'] = enabled;
    return DaemonProtocol.object(await request('scene-toggle', fields));
  }

  @override
  Future<List<Map<String, dynamic>>> conns() async =>
      DaemonProtocol.objects(await request('conns'));
  @override
  Future<List<Map<String, dynamic>>> netRoutes() async =>
      DaemonProtocol.objects(await request('net-routes'));
  @override
  Future<Map<String, dynamic>> exitSet(String outbound) async =>
      DaemonProtocol.object(await request('exit-set', {'outbound': outbound}));
  @override
  Future<Map<String, dynamic>> urltest({String? group}) async {
    final fields = <String, Object?>{};
    if (group != null) fields['group'] = group;
    return DaemonProtocol.object(await request('urltest', fields));
  }

  @override
  Future<Map<String, dynamic>> reload(String config) async =>
      DaemonProtocol.object(await request('reload', {'config': config}));
}
