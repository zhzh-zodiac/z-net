import 'dart:io';

typedef DeviceRow = Map<String, dynamic>;

String deviceId(DeviceRow p) {
  final raw = p['peer_id_text'] ?? p['peer_id'];
  if (raw is! int && raw is! String) return '';
  final id = raw.toString().trim();
  return RegExp(r'^[1-9][0-9]*$').hasMatch(id) ? id : '';
}

Object? credentialPeerId(DeviceRow row) {
  final id = deviceId(row);
  if (id.isEmpty) return null;
  return int.tryParse(id) ?? id;
}

String deviceIp(Object? ip) =>
    InternetAddress.tryParse('${ip ?? ''}'.split('/').first.trim())?.address ??
    '';

/// A loss warning uses independent, sustained samples, never a single slow RTT.
class _LossWindow {
  bool active = false;
  int samples = 0;
  DateTime? last;
  bool observe(Object? raw, DateTime now) {
    if (raw is! num || !raw.isFinite || raw < 0 || raw > 1) {
      last = null;
      samples = 0;
      return false;
    }
    if (active ? raw >= .03 : raw < .05) {
      samples = 0;
      last = null;
    } else if (last == null ||
        now.difference(last!) >= const Duration(seconds: 5)) {
      last = now;
      samples++;
      if (samples >= (active ? 2 : 3)) {
        active = !active;
        samples = 0;
        last = null;
      }
    }
    return active;
  }
}

/// Local reachability is independent of peer-center availability.
class DeviceSnapshot {
  DeviceRow status = {};
  List<DeviceRow> peers = [];
  Object? session;
  bool fresh = false;
  final _loss = <Object, _LossWindow>{};
  DateTime? readAt;
  void clear() {
    peers = [];
    session = null;
    fresh = false;
    readAt = null;
    status = {};
    _loss.clear();
  }

  bool update(DeviceRow next, DateTime now) {
    final identity = (
      next['instance_id'],
      next['mesh_session'] ?? next['overlay_generation'],
      next['network_name'],
      next['virtual_ipv4'],
      next['local_peer_id'],
    );
    final running =
        next['overlay_enabled'] != false &&
        (next['overlay_running'] ?? next['overlay_wired']) == true;
    final reset = identity != session || !running;
    if (reset) clear();
    session = identity;
    fresh = running && next['overlay_snapshot_fresh'] != false;
    if (fresh) {
      readAt = now;
      final previous = {for (final p in peers) deviceId(p): p};
      final incoming = [
        for (final p in (next['peers'] as List? ?? const []).whereType<Map>())
          Map<String, dynamic>.from(p),
      ];
      final ips = <String, int>{deviceIp(next['virtual_ipv4']): 1};
      final ids = <String, int>{
        if (next['local_peer_id'] != null) next['local_peer_id'].toString(): 1,
      };
      final offline = <String>{};
      final used = <Object>{};
      for (final p in incoming) {
        final ip = deviceIp(p['vip']);
        if (ip.isNotEmpty) ips[ip] = (ips[ip] ?? 0) + 1;
        final id = deviceId(p);
        ids[id] = (ids[id] ?? 0) + 1;
        if (p['offline'] == true && id.isNotEmpty) offline.add(id);
      }
      for (final p in incoming) {
        final id = deviceId(p);
        final ip = deviceIp(p['vip']);
        if (ip.isNotEmpty && ips[ip]! > 1) p['vip_conflict'] = true;
        if (id.isEmpty || id == '0' || ids[id] != 1) {
          p['identity_unknown'] = true;
        }
        final hop = p['route_next_hop_id']?.toString();
        final kind =
            p['route_kind'] ??
            switch (p['cost']) {
              'p2p' when next['latency_first'] == false => 'direct',
              'relay' => 'relay',
              _ => 'unknown',
            };
        p['route_kind'] = kind;
        final old = previous[id];
        final lost =
            p['offline'] == true || (kind == 'relay' && offline.contains(hop));
        if (lost) {
          p['path_pending'] = true;
          if (old != null &&
              p['identity_unknown'] != true &&
              deviceIp(old['vip']) == ip) {
            for (final k in ['last_read_at', 'latency_ms', 'loss_rate']) {
              p[k] = old[k];
            }
          } else {
            p.remove('latency_ms');
            p.remove('loss_rate');
          }
        } else {
          p['last_read_at'] = now.millisecondsSinceEpoch;
          final key = (id, ip, kind, hop);
          used.add(key);
          p['high_loss'] = _loss
              .putIfAbsent(key, _LossWindow.new)
              .observe(p['loss_rate'], now);
        }
        p['issue'] = switch (p) {
          {'vip_conflict': true} => '地址冲突',
          {'identity_unknown': true} => '身份待确认',
          {'offline': true} => '设备离线',
          {'path_pending': true} => '路径待确认',
          {'high_loss': true} => '高丢包',
          _
              when kind == 'relay' &&
                  (hop == null || hop == id || ids[hop] != 1) =>
            '下一跳未知',
          _ when kind == 'unknown' => '路径待确认',
          _ => null,
        };
      }
      _loss.removeWhere((key, _) => !used.contains(key));
      peers = incoming;
    } else {
      for (final window in _loss.values) {
        window.observe(null, now);
      }
    }
    status = {
      ...next,
      'peers': peers,
      'local_read_at': readAt?.millisecondsSinceEpoch,
      'overlay_snapshot_fresh': fresh,
    };
    return reset;
  }

  bool allows(DeviceRow p) {
    final ip = deviceIp(p['vip']);
    if (!fresh || ip.isEmpty || status['vip_conflict'] == true) return false;
    return peers.any(
      (q) =>
          deviceId(q) == deviceId(p) &&
          deviceIp(q['vip']) == ip &&
          q['identity_unknown'] != true &&
          q['vip_conflict'] != true &&
          q['path_pending'] != true &&
          q['offline'] != true,
    );
  }

  int get issues =>
      peers.where((p) => p['issue'] != null).map(deviceId).toSet().length;
}
