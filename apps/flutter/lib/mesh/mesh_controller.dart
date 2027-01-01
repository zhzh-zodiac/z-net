import 'dart:async';
import 'package:flutter/foundation.dart';

import 'mesh_snapshot.dart';

enum MeshView { local, global, matrix }

enum MeshLayout { orbit, branch, list }

typedef ReadCenter = Future<MeshRow> Function();

/// Persists selection and seats across pages, but holds no widget contexts.
/// The card attaches the local-only loader while visible.
class MeshController extends ChangeNotifier {
  MeshView view = MeshView.local;
  MeshLayout layout = MeshLayout.orbit;
  bool dual = false, all = false, showPublic = true, details = false;
  String search = '', filter = '全部';
  String? selected, observer, target, terminal;
  String? _session;
  Object? _binding;
  String? get session => _session;
  DateTime? readAt, localAt;
  bool stale = true, failed = false, unsupported = false, timeout = false;
  bool get expired =>
      failed ||
      readAt != null &&
          DateTime.now().difference(readAt!) >= const Duration(seconds: 30);
  bool get hasCenter => _rows != null;
  bool get emptyCenter => _rows?.isEmpty == true;
  bool get busy => _request != null;
  bool get available => !unsupported && _loader != null;
  bool get supported =>
      available && _session != null && !snapshot.local.startsWith('@');
  Timer? _poll;
  Object? _request;
  bool _running = false;
  ReadCenter? _loader;
  bool _active = false, _disposed = false;
  List<MeshRow>? _rows;
  List<MeshRow> _peers = [];
  String _name = '', _ip = '', _local = '@local';
  bool _legacyDirect = false;
  MeshSnapshot snapshot = MeshSnapshot(
    local: '@local',
    peers: [],
    name: '',
    ip: '',
  );
  final localSeats = <String>[], globalSeats = <String>[];
  String get focusId => observer ?? snapshot.local;
  void _clear() {
    _request = null;
    _poll?.cancel();
    _poll = null;
    _rows = null;
    readAt = null;
    localAt = null;
    unsupported = timeout = false;
    failed = false;
    _peers = [];
    localSeats.clear();
    globalSeats.clear();
    search = '';
    filter = '全部';
    selected = observer = target = terminal = null;
    dual = all = details = false;
    showPublic = true;
    view = MeshView.local;
  }

  void syncLocal(MeshRow status, {List<MeshRow>? peers}) {
    final enabled = status['overlay_enabled'] != false;
    final session = meshId(status['mesh_session']);
    final local = meshId(status['local_peer_id']) ?? '@local';
    final binding = (
      session ?? status['overlay_generation'],
      status['instance_id'],
      status['network_name'],
      meshIp(status['virtual_ipv4']),
      local,
    );
    if (!enabled ||
        _running && status['overlay_running'] == false ||
        _binding != null && _binding != binding) {
      _clear();
    }
    _session = enabled ? session : null;
    _binding = enabled ? binding : null;
    _local = local;
    _name = (status['instance_name'] ?? '').toString();
    _ip = meshIp(status['virtual_ipv4']);
    _running = enabled && status['overlay_running'] != false;
    stale = !_running || status['overlay_snapshot_fresh'] == false;
    if (!stale) {
      _legacyDirect = status['latency_first'] == false;
      final data = status['peers'];
      _peers =
          peers ?? (data is List ? data.whereType<MeshRow>().toList() : []);
      final stamp = status['local_read_at'];
      if (stamp is int) localAt = DateTime.fromMillisecondsSinceEpoch(stamp);
    }
    _rebuild();
    _schedule();
  }

  void _rebuild() {
    snapshot = MeshSnapshot(
      local: _local,
      peers: _peers,
      name: _name,
      ip: _ip,
      rows: _rows,
      stale: stale,
      legacyDirect: _legacyDirect,
    );
    final nodes = snapshot.nodes;
    if (!nodes.containsKey(observer)) observer = _local;
    if (!nodes.containsKey(target) || target == observer) target = null;
    if (!nodes.containsKey(selected)) selected = null;
    if (!nodes.containsKey(terminal)) terminal = null;
    if (hasCenter && !snapshot.hasDual) {
      dual = false;
      terminal = null;
    }
    final peers = nodes.values.where((n) => n.fromRoute && !n.local).toList();
    String rank(MeshNode n) => n.route == RouteEvidence.direct
        ? '0'
        : n.hop == null
        ? '2'
        : '1${n.hop}';
    peers.sort((a, b) {
      final r = rank(a).compareTo(rank(b));
      return r != 0 ? r : a.id.compareTo(b.id);
    });
    void reconcile(List<String> slots, List<String> ids) {
      final current = ids.toSet();
      final old = slots.toSet();
      final free = ids.where((k) => !old.contains(k)).iterator;
      for (var i = 0; i < slots.length; i++) {
        if (!current.contains(slots[i]) && free.moveNext()) {
          slots[i] = free.current;
        }
      }
      slots.removeWhere((id) => !current.contains(id));
      while (free.moveNext()) {
        slots.add(free.current);
      }
    }

    reconcile(localSeats, peers.map((n) => n.id).toList());
    reconcile(globalSeats, snapshot.sorted);
    _swap();
  }

  void _swap() {
    final index = globalSeats.indexOf(focusId);
    if (index > 0) {
      final id = globalSeats[0];
      globalSeats[0] = focusId;
      globalSeats[index] = id;
    }
  }

  void attach(ReadCenter? loader, bool active) {
    _loader = loader;
    _active = active;
    _schedule();
  }

  void detach() {
    _active = false;
    _loader = null;
    _poll?.cancel();
    _poll = null;
  }

  // A stale local route sample says nothing about the freshness of
  // peer-center. Only the lifecycle and session authorize this separate read.
  bool get canRead =>
      _active && view != MeshView.local && supported && _running && !_disposed;
  void _schedule() {
    if (!canRead) {
      _poll?.cancel();
      _poll = null;
      return;
    }
    if (_poll != null) return;
    _poll = Timer.periodic(const Duration(seconds: 10), (_) => refresh());
    if (readAt == null ||
        DateTime.now().difference(readAt!) >= const Duration(seconds: 10)) {
      scheduleMicrotask(refresh);
    }
  }

  Future<void> refresh() async {
    if (!canRead || busy) return;
    final token = Object();
    _request = token;
    timeout = false;
    notifyListeners();
    try {
      final response = await _loader!().timeout(const Duration(seconds: 9));
      if (_disposed || _request != token || !_running) return;
      final rows = response['rows'];
      final at = response['fetched_at'];
      if (response['session'] != _session ||
          rows is! List ||
          at is! int ||
          rows.any((r) => r is! MeshRow || r['direct_peers'] is! List)) {
        failed = true;
        return;
      }
      final time = DateTime.fromMillisecondsSinceEpoch(at);
      if (readAt != null && time.isBefore(readAt!)) {
        failed = true;
        return;
      }
      _rows = rows.cast<MeshRow>();
      readAt = time;
      failed = false;
      _rebuild();
    } catch (error) {
      if (!_disposed && _request == token && _running) {
        failed = true;
        timeout =
            error is TimeoutException ||
            error.toString().contains('mesh_timeout');
        if (error.toString().contains('mesh_unsupported')) {
          unsupported = true;
          _schedule();
        }
      }
    } finally {
      if (!_disposed && _request == token) {
        _request = null;
        notifyListeners();
      }
    }
  }

  void showLocal() {
    selected = target == _local ? observer : target ?? observer;
    if (selected == _local) selected = null;
    dual = all = details = false;
    view = MeshView.local;
    _schedule();
    notifyListeners();
  }

  void changeView(MeshView next) {
    if (next == view) return;
    if (dual && terminal != null) {
      observer = terminal;
      selected = terminal;
      target = null;
      terminal = null;
      dual = false;
      _swap();
    }
    if (next == MeshView.local) {
      selected = target == _local ? observer : target ?? observer;
      if (selected == _local) selected = null;
    } else if (next == MeshView.matrix) {
      dual = false;
      terminal = null;
    }
    view = next;
    details = target != null && next != MeshView.local;
    _schedule();
    notifyListeners();
  }

  bool accepts(MeshNode n) => switch (filter) {
    '异常' when n.row.containsKey('issue') => n.row['issue'] != null,
    '异常' =>
      n.unidentified ||
          n.pending ||
          n.conflict ||
          n.highLoss ||
          n.route == RouteEvidence.unknown ||
          n.route == RouteEvidence.relay && n.hop == null,
    '可用出口' => n.exit,
    '子网' => n.subnets.isNotEmpty,
    _ => true,
  };
  void chooseLocal(String? id) {
    selected = id;
    final hub = snapshot.nodes[id]?.relay == true;
    observer = hub ? id : _local;
    target = hub || id == _local ? null : id;
    dual = false;
    terminal = null;
    _swap();
    notifyListeners();
  }

  void select(String from, [String? to]) {
    observer = from;
    target = from == to ? null : to;
    terminal = null;
    dual = false;
    details = true;
    _swap();
    notifyListeners();
  }

  void reset() {
    search = '';
    filter = '全部';
    dual = details = all = false;
    selected = terminal = target = null;
    observer = _local;
    _swap();
    notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    detach();
    _request = null;
    super.dispose();
  }
}
