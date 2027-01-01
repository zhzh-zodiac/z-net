/// Identity and paths are independent of artwork, latency, names and addresses.
typedef MeshRow = Map<String, dynamic>;
typedef MeshPair = (String, String);

enum RouteEvidence { direct, relay, unknown }

String meshIp(Object? raw) {
  final text = (raw ?? '').toString().split('/').first.trim();
  return text == '-' ? '' : text;
}

String? meshId(Object? value) {
  if (value is! int && value is! String) return null;
  final s = value.toString().trim();
  return s.isEmpty || s == '0' || s == '-' || s.startsWith('@') ? null : s;
}

class MeshNode {
  MeshNode(this.id, this.row, {this.local = false, this.fromRoute = false});
  final String id;
  final MeshRow row;
  final bool local, fromRoute;
  bool duplicate = false, conflict = false, relay = false;
  RouteEvidence route = RouteEvidence.unknown;
  String? hop;
  bool pending = false;
  bool get offline => row['offline'] == true;
  bool get exit => row['is_exit_node'] == true;
  bool get highLoss => row['high_loss'] == true;
  bool get unidentified => id.startsWith('@');
  String get name {
    final n = (row['hostname'] ?? '').toString().trim();
    if (n.isNotEmpty && n != '-') return n;
    return local
        ? '本机'
        : unidentified
        ? '未识别设备'
        : 'ID $id';
  }

  String get label => duplicate ? '$name #$id' : name;
  String get ip => meshIp(row['vip'] ?? row['virtualIp'] ?? row['ipv4']);
  String get info => [
    if (local) '本机',
    type,
    if (ip.isEmpty) '无虚拟 IP' else ip,
    if (!unidentified) 'ID $id',
    if (offline) '已离线',
    if (conflict) '地址冲突',
  ].join(' · ');
  String get kind => relay
      ? 'hop'
      : switch (row['device_type']) {
          'laptop' => 'local',
          'desktop' => 'home',
          'nas' || 'server' => 'nas',
          'mini' => 'mini',
          'mobile' || 'phone' || 'tablet' => 'mobile',
          _ => 'generic',
        };
  String get type => const {
    'local': '笔记本',
    'home': '台式机',
    'mini': '迷你主机',
    'nas': '服务器 / NAS',
    'mobile': '移动设备',
    'hop': '中继',
    'generic': '类型未知',
  }[kind]!;
  String get latency =>
      row['latency_ms'] is num ? "${row['latency_ms']} ms" : '—';
  String get loss => row['loss_rate'] is num
      ? '${((row['loss_rate'] as num) * 100).toStringAsFixed(1)}%'
      : '—';
  List<String> get subnets => row['subnet_routes'] is List
      ? (row['subnet_routes'] as List).map((e) => e.toString()).toList()
      : const [];
  bool get actionable =>
      fromRoute &&
      !local &&
      !unidentified &&
      row['identity_unknown'] != true &&
      ip.isNotEmpty &&
      !pending &&
      !conflict;
  bool matches(String query) {
    final q = query.trim().toLowerCase();
    if (RegExp(r'^\d+\.\d+\.\d+\.\d+$').hasMatch(q)) return ip == q;
    return '$label $ip $id $type'.toLowerCase().contains(q);
  }
}

class Reading {
  const Reading(this.mark, this.text, {this.ms, this.listed = false});
  final String mark, text;
  final int? ms;
  final bool listed;
}

/// Keep rows sparse. Presence of a key means an edge, including when RTT is null.
class MeshSnapshot {
  MeshSnapshot({
    required this.local,
    required List<MeshRow> peers,
    required String name,
    required String ip,
    List<MeshRow>? rows,
    this.stale = false,
    bool legacyDirect = false,
  }) {
    nodes[local] = MeshNode(
      local,
      {'hostname': name, 'vip': ip},
      local: true,
      fromRoute: true,
    );
    final ids = <String, int>{};
    for (final p in peers) {
      final id = meshId(p['peer_id_text'] ?? p['peer_id']);
      if (id != null) ids[id] = (ids[id] ?? 0) + 1;
    }
    var unrecognized = 0;
    for (final p in peers) {
      final real = meshId(p['peer_id_text'] ?? p['peer_id']);
      final key = real != null && real != local && ids[real] == 1
          ? real
          : '@peer${unrecognized++}';
      final node = MeshNode(key, p, fromRoute: true);
      node.relay = p['is_relay'] == true;
      nodes[key] = node;
    }
    for (final n in nodes.values) {
      if (n.local) continue;
      final p = n.row;
      // An old daemon's next_hop_peer_id may have been inferred by hostname.
      final kind = p['route_kind'] ?? p['cost'];
      // A direct connection alone is not a latency-first route. Never
      // promote a legacy P2P observation when the active policy is unknown.
      if (!n.unidentified &&
          (p['route_kind'] == 'direct' ||
              p['route_kind'] == null && kind == 'p2p' && legacyDirect)) {
        n.route = RouteEvidence.direct;
      } else if (kind == 'relay') {
        n.route = RouteEvidence.relay;
        final hop = meshId(p['route_next_hop_id']);
        if (!n.unidentified &&
            p['route_kind'] == 'relay' &&
            hop != null &&
            hop != n.id &&
            hop != local &&
            nodes.containsKey(hop)) {
          n.hop = hop;
          nodes[hop]!.relay = true;
        }
      }
      n.pending =
          stale ||
          n.offline ||
          nodes[n.hop]?.offline == true ||
          p['path_pending'] == true;
    }
    // ID-less reports cannot be matched to local rows or one another.
    for (final r in rows ?? const <MeshRow>[]) {
      final id = meshId(r['node_id']);
      if (id == null) {
        nodes['@report$unrecognized'] = MeshNode('@report${unrecognized++}', r);
        continue;
      }
      nodes.putIfAbsent(id, () => MeshNode(id, r));
    }
    for (final r in rows ?? const <MeshRow>[]) {
      final id = meshId(r['node_id']);
      final direct = r['direct_peers'];
      if (id == null || direct is! List || nodes[id]!.offline) continue;
      final row = reports.putIfAbsent(id, () => {});
      for (final entry in direct.whereType<MeshRow>()) {
        final other = meshId(entry['node_id']);
        if (other == null || other == id) continue;
        nodes.putIfAbsent(other, () => MeshNode(other, entry));
        if (nodes[other]!.offline) continue;
        final ms = entry['latency_ms'];
        final value = ms is int && ms >= 0 ? ms : null;
        if (row.containsKey(other) && row[other] != value) {
          conflicts.add((id, other));
          row[other] = null;
        } else {
          row[other] = value;
        }
      }
    }
    final names = <String, int>{}, addresses = <String, int>{};
    for (final n in nodes.values) {
      names[n.name] = (names[n.name] ?? 0) + 1;
      if (n.ip.isNotEmpty) addresses[n.ip] = (addresses[n.ip] ?? 0) + 1;
    }
    for (final n in nodes.values) {
      n.conflict = n.row['vip_conflict'] == true || (addresses[n.ip] ?? 0) > 1;
      n.duplicate = n.conflict || names[n.name]! > 1;
    }
    for (final entry in reports.entries) {
      final a = entry.key;
      for (final b in entry.value.keys) {
        if (reports[b]?.containsKey(a) ?? false) {
          if (a.compareTo(b) < 0) bilateral++;
        } else {
          single++;
        }
        edges.add(a.compareTo(b) < 0 ? (a, b) : (b, a));
      }
    }
  }
  final String local;
  final bool stale;
  final nodes = <String, MeshNode>{};
  final reports = <String, Map<String, int?>>{};
  final conflicts = <MeshPair>{};
  final edges = <MeshPair>{};
  int bilateral = 0, single = 0;

  List<String> get sorted => [
    local,
    ...(nodes.keys.where((i) => i != local).toList()..sort()),
  ];
  List<String> get relays =>
      nodes.values.where((n) => n.relay).map((n) => n.id).toList()..sort();
  bool get hasDual {
    final h = relays;
    return nodes.length > 20 &&
        h.length == 2 &&
        links(h.first, h.last) == 0 &&
        h.every((id) => !nodes[id]!.offline);
  }

  int links(String a, String b) =>
      (reports[a]?.containsKey(b) == true ? 1 : 0) +
      (reports[b]?.containsKey(a) == true ? 1 : 0);
  int count(String a, int num) =>
      nodes.keys.where((i) => i != a && links(a, i) == num).length;
  Iterable<MeshNode> via(String id) =>
      nodes.values.where((n) => n.hop == id && !n.pending);
  String path(String id) {
    final n = nodes[id]!;
    if (n.local) return '本机';
    if (n.pending) return '路径待确认';
    if (!n.fromRoute) return '无本机路径记录';
    return switch (n.route) {
      RouteEvidence.direct => 'P2P 直连',
      RouteEvidence.relay => nodes[n.hop]?.label ?? '下一跳未知',
      RouteEvidence.unknown => '路径待确认',
    };
  }

  Reading read(String a, String b) {
    if (a == b) return const Reading('·', '自身');
    if (nodes[a]?.offline == true || nodes[b]?.offline == true) {
      return const Reading('离线', '节点离线');
    }
    final row = reports[a];
    if (row == null) return const Reading('···', '整行缺报');
    if (!row.containsKey(b)) return const Reading('—', '未列出');
    if (conflicts.contains((a, b))) {
      return const Reading('冲突', '重复读数待确认', listed: true);
    }
    final ms = row[b];
    return ms == null
        ? const Reading('缺值', '直连，RTT 缺值', listed: true)
        : Reading('$ms', '$ms ms', ms: ms, listed: true);
  }

  String relation(String a, String b) {
    if (a == b) return '自身';
    if (nodes[a]?.offline == true) return '观察点离线';
    if (nodes[b]?.offline == true) return '设备离线';
    return switch (links(a, b)) {
      2 => '双向直连',
      1 => '单侧上报',
      _ =>
        reports.containsKey(a) && reports.containsKey(b) ? '未见直连' : '缺报，无法确认',
    };
  }

  String group(String id) {
    final hubs = relays;
    if (hubs.length != 2) return '待确认';
    if (nodes[id]!.offline) return '离线';
    if (!reports.containsKey(id) ||
        !hubs.every(reports.containsKey) ||
        hubs.any((h) => links(h, id) == 1)) {
      return '待确认';
    }
    final a = links(hubs.first, id) == 2, b = links(hubs.last, id) == 2;
    return a && b
        ? '共同直连'
        : a
        ? '仅第一台'
        : b
        ? '仅第二台'
        : '均未列出';
  }
}
