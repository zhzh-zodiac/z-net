import 'package:znet_flutter/mesh_topology.dart';

/// Mirrors docs/ui-v3/network-data.js. All metadata and generated edges are
/// test-only. The 8-node directed readings are the anonymised reference.
typedef MeshFixture = ({MeshRow status, List<MeshRow> peers, MeshRow center});
MeshFixture meshFixture(int size, {String scenario = 'normal'}) {
  final dual = size == 52, crowd = size == 50 && scenario == 'crowd';
  const capture = [
    [null, 7, 4, 6, 31, 708, null, 21],
    [7, null, 9, 2, null, 592, null, 24],
    [3, 10, null, 7, 29, 426, null, 23],
    [5, 1, 8, null, 29, 438, null, 21],
    [31, null, 29, 29, null, 400, null, 25],
    [478, 444, 485, 437, 362, null, 514, 327],
    [null, null, null, null, null, 526, null, 30],
    [21, 22, 24, 21, 25, 327, 30, null],
  ];
  const devices = [
    ('MacBook Pro', 'laptop'),
    ('Studio PC', 'desktop'),
    ('Dev PC', 'desktop'),
    ('Home NAS', 'nas'),
    ('Build Server', 'nas'),
    ('SG Linux', 'mini'),
    ('Travel PC', 'laptop'),
    ('Office 08', 'desktop'),
    ('剪辑台', 'desktop'),
    ('青竹 NAS', 'nas'),
    ('小米 14', 'mobile'),
    ('前台电脑', 'desktop'),
    ('测试主机', 'mini'),
    ('相册备份', 'nas'),
    ('ThinkPad', 'laptop'),
    ('客厅主机', 'mini'),
    ('Pixel 9', 'mobile'),
    ('构建节点', 'nas'),
    ('研发一组', 'desktop'),
    ('Mac mini', 'mini'),
    ('会议室', 'desktop'),
    ('财务电脑', 'desktop'),
    ('移动测试', 'mobile'),
    ('存储池 A', 'nas'),
    ('小林的 Air', 'laptop'),
    ('渲染机 A', 'desktop'),
    ('上海 NAS', 'nas'),
    ('渲染机 B', 'desktop'),
    ('工作室', 'mini'),
    ('出差电脑', 'laptop'),
    ('iPhone 15', 'mobile'),
    ('设计工位', 'desktop'),
    ('资料库', 'nas'),
    ('NUC 02', 'mini'),
    ('家庭影院', 'mini'),
    ('小周的手机', 'mobile'),
    ('备份节点', 'nas'),
    ('Surface', 'laptop'),
    ('研发二组', 'desktop'),
    ('实验室', 'mini'),
    ('M2 Air', 'laptop'),
    ('素材盘', 'nas'),
    ('直播台', 'desktop'),
    ('调试手机', 'mobile'),
    ('采集主机', 'mini'),
    ('随身本', 'laptop'),
    ('文档服务器', 'nas'),
    ('Office 48', 'mini'),
    ('Office 49', 'laptop'),
    ('Office 50', 'desktop'),
    ('Studio Air', 'laptop'),
  ];
  final mixed = size == 18 && scenario.startsWith('mixed');
  final hubs = mixed
      ? [17]
      : size == 54
      ? [51, 52, 53]
      : dual
      ? [7, 51]
      : size >= 8
      ? [7]
      : [2];
  String id(int i) => (7001 + i).toString();
  String name(int i) => hubs.contains(i)
      ? 'Relay 0${hubs.indexOf(i) + 1}'
      : i < devices.length
      ? devices[i].$1
      : 'Office ${i + 1}';
  final peers = <MeshRow>[];
  for (var i = 1; i < size; i++) {
    final hub = hubs.contains(i);
    final via = mixed && !hub && i > (scenario == 'mixed4' ? 4 : 12)
        ? 17
        : size == 54 && i >= 21 && i <= 49
        ? (i <= 31
              ? 51
              : i <= 42
              ? 52
              : 53)
        : null;
    peers.add({
      'peer_id_text': id(i),
      'hostname': name(i),
      if (!hub && i != 3) 'vip': '10.20.0.${i >= 4 && i < 7 ? i : i + 1}',
      'route_kind': via == null && !(size == 54 && i == 50)
          ? 'direct'
          : 'relay',
      if (via != null) 'route_next_hop_id': id(via),
      if (hub) 'is_relay': true,
      if (!hub && i < devices.length) 'device_type': devices[i].$2,
      'latency_ms': i * 3,
      'loss_rate': 0.0,
    });
  }
  final rows = List.generate(size, (i) => <int, int?>{});
  final terminals = [
    for (var i = 0; i < size; i++)
      if (!hubs.contains(i)) i,
  ];
  for (var i = 0; i < size; i++) {
    for (var j = i + 1; j < size; j++) {
      if (size == 8) {
        if (capture[i][j] != null) rows[i][j] = capture[i][j];
        if (capture[j][i] != null) rows[j][i] = capture[j][i];
        continue;
      }
      final relay = hubs.contains(i) || hubs.contains(j);
      if (dual && relay) {
        if (hubs.contains(i) && hubs.contains(j)) continue;
        final k = terminals.indexOf(hubs.contains(i) ? j : i),
            r = hubs.contains(i) ? i : j;
        if (scenario == 'split' &&
            k >= 30 &&
            !(r == 7 ? k < 42 : k >= 42 && k < 48)) {
          continue;
        }
      } else {
        final extra =
            crowd &&
            relay &&
            !{1, 6, 10, 18, 23, 29, 37, 43, 48}.contains(i == 7 ? j : i);
        if (size != 3 &&
            !extra &&
            ((i + 1) * 31 + (j + 1) * 17 + i * j) % 11 >= (size > 24 ? 2 : 6)) {
          continue;
        }
      }
      rows[i][j] = (i * 29 + j * 11) % 161 + 1;
      rows[j][i] = (i * 23 + j * 13) % 183 + 1;
    }
  }
  if (scenario == 'partial' && size > 4) rows[4].remove(0);
  return (
    status: {
      'instance_name': name(0),
      'virtual_ipv4': '10.20.0.1',
      'mesh_session': 'fixture',
      'local_peer_id': id(0),
      'peers': peers,
      'overlay_running': true,
      'overlay_enabled': true,
      'overlay_snapshot_fresh': true,
      'capabilities': ['mesh-peer-center'],
    },
    peers: peers,
    center: {
      'session': 'fixture',
      'fetched_at': DateTime.now().millisecondsSinceEpoch,
      'rows': <MeshRow>[
        for (var i = 0; i < size; i++)
          if (scenario != 'partial' || i != 6)
            {
              'node_id': id(i),
              'hostname': name(i),
              'direct_peers': <MeshRow>[
                for (final entry in rows[i].entries)
                  {'node_id': id(entry.key), 'latency_ms': entry.value},
              ],
            },
      ],
    },
  );
}
