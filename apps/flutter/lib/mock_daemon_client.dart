import 'daemon_client.dart';

/// Local demo with the same response shapes as api.rs and state.rs.
class MockDaemonClient implements DaemonClient {
  final List<Map<String, dynamic>> _scenes = [
    {
      'id': 'company-vpn',
      'name': '公司内网',
      'enabled': true,
      'outbound': 'docker-atrust',
      'rules': ['DOMAIN-SUFFIX,corp.example'],
      'fake_ip_filter': [],
    },
    {
      'id': 'ai-direct',
      'name': 'AI 专线',
      'enabled': true,
      'outbound': 'OpenClash-ET',
      'rules': ['DOMAIN-SUFFIX,openai.com'],
      'fake_ip_filter': [],
    },
    {
      'id': 'home-subnet',
      'name': '家庭网段',
      'enabled': true,
      'outbound': 'Direct',
      'rules': ['IP-CIDR,192.168.31.0/24'],
      'fake_ip_filter': [],
    },
    {
      'id': 'overseas',
      'name': '常规出海',
      'enabled': false,
      'outbound': 'AnyTLS-URLTest',
      'rules': ['GEOIP,!CN'],
      'fake_ip_filter': [],
    },
  ];
  final List<Map<String, dynamic>> _connections = [
    {
      'id': 1,
      'target': 'git.corp.example:443',
      'scene': 'company-vpn',
      'outbound': 'docker-atrust',
      'opened_millis': 1764400000000,
    },
    {
      'id': 2,
      'target': 'api.openai.com:443',
      'scene': 'ai-direct',
      'outbound': 'OpenClash-ET',
      'opened_millis': 1764400001000,
    },
    {
      'id': 3,
      'target': 'example.org:443',
      'scene': 'overseas',
      'outbound': 'AnyTLS-URLTest',
      'opened_millis': 1764400002000,
    },
  ];
  final List<Map<String, dynamic>> _routes = [
    {
      'cidr': '192.168.31.0/24',
      'kind': 'home-subnet',
      'via_peer': 2,
      'via_vip': '10.144.0.2',
    },
  ];
  final List<Map<String, dynamic>> _peers = [
    {
      'peer_id': 2,
      'hostname': 'OpenWrt · 家庭旁路由',
      'vip': '10.144.0.2',
      'cost': 'p2p',
      'latency_ms': 9,
      'is_exit_node': true,
      'subnet_routes': ['192.168.31.0/24'],
    },
    {
      'peer_id': 3,
      'hostname': 'MacBook · 远端出口',
      'vip': '10.144.0.3',
      'cost': 'relay',
      'latency_ms': 38,
      'is_exit_node': false,
      'subnet_routes': <String>[],
    },
  ];
  final List<Map<String, dynamic>> _nodes = [
    {'name': 'AnyTLS · 东京', 'latency_ms': 72, 'available': true},
    {'name': 'AnyTLS · 新加坡', 'latency_ms': 46, 'available': true},
    {'name': 'AnyTLS · 洛杉矶', 'latency_ms': 169, 'available': true},
  ];
  String? _exit = 'AnyTLS-URLTest';
  int _epoch = 0;
  int testRuns = 0;

  @override
  Future<Map<String, dynamic>> status() async => {
    'phase': 'running',
    'tun': 'utun7',
    'virtual_ipv4': '10.144.0.8/24',
    'overlay_wired': true,
    'platform': 'macos-utun',
    'tun_available': true,
    'exit': _exit,
    'peers': _peers.map((p) => Map<String, dynamic>.from(p)).toList(),
    'routes': await netRoutes(),
    'scenes': await sceneList(),
    'connections': _connections.length,
    'epoch': _epoch,
  };

  @override
  Future<List<Map<String, dynamic>>> sceneList() async =>
      _scenes.map((s) => Map<String, dynamic>.from(s)).toList();

  @override
  Future<Map<String, dynamic>> sceneToggle(String id, {bool? enabled}) async {
    final index = _scenes.indexWhere((s) => s['id'] == id || s['name'] == id);
    if (index < 0) throw DaemonException('unknown scene: $id');
    final scene = _scenes[index];
    final next = enabled ?? !(scene['enabled'] as bool);
    final changed = next != scene['enabled'];
    final cancelled = changed
        ? _connections.where((c) => c['scene'] == scene['id']).length
        : 0;
    if (changed) {
      scene['enabled'] = next;
      _connections.removeWhere((c) => c['scene'] == scene['id']);
      _epoch++;
    }
    return {
      'id_hash': 0,
      'enabled': next,
      'changed': changed,
      'epoch': _epoch,
      'connections_cancelled': cancelled,
    };
  }

  @override
  Future<List<Map<String, dynamic>>> conns() async =>
      _connections.map((c) => Map<String, dynamic>.from(c)).toList();
  @override
  Future<List<Map<String, dynamic>>> netRoutes() async =>
      _routes.map((r) => Map<String, dynamic>.from(r)).toList();

  @override
  Future<Map<String, dynamic>> exitSet(String outbound) async {
    if (![
      'Direct',
      'docker-atrust',
      'OpenClash-ET',
      'AnyTLS-URLTest',
    ].contains(outbound)) {
      throw DaemonException('unknown outbound: $outbound');
    }
    _exit = outbound;
    _connections.clear();
    _epoch++;
    return {'exit': outbound, 'epoch': _epoch, 'connections': 0};
  }

  @override
  Future<Map<String, dynamic>> urltest({String? group}) async {
    if (group != null && group != 'AnyTLS-URLTest') {
      throw DaemonException('unknown urltest group: $group');
    }
    testRuns++;
    return {
      'triggered': true,
      'groups': [
        {
          'name': 'AnyTLS-URLTest',
          'fastest': 'AnyTLS · 新加坡',
          'tested_at_millis': DateTime.now().millisecondsSinceEpoch,
          'nodes': _nodes.map((n) => Map<String, dynamic>.from(n)).toList(),
        },
      ],
    };
  }

  @override
  Future<Map<String, dynamic>> reload(String config) async {
    if (config.trim().isEmpty) {
      throw DaemonException('reload requires the config text');
    }
    final cancelled = _connections.length;
    _connections.clear();
    _epoch++;
    return {
      'epoch': _epoch,
      'outbounds': [
        'Direct',
        'docker-atrust',
        'OpenClash-ET',
        'AnyTLS-URLTest',
      ],
      'scenes': _scenes.length,
      'connections_cancelled': cancelled,
      'dns_cleared': true,
      'runtime_rebuilt': true,
    };
  }

  @override
  Future<Map<String, dynamic>> exportSnapshot() async => {
    'version': 1,
    'outbounds': [
      for (final name in [
        'Direct',
        'docker-atrust',
        'OpenClash-ET',
        'AnyTLS-URLTest',
      ])
        {'type': 'direct', 'name': name, 'no_resolve': false},
    ],
    'urltest': <Map<String, dynamic>>[],
    'scenes': _scenes.map((s) => Map<String, dynamic>.from(s)).toList(),
    'fake_ip_filter': <String>[],
    'bypass': {
      'cidrs': <String>[],
      'include_defaults': true,
      'no_resolve': true,
    },
    'shared_lines': <Map<String, dynamic>>[],
  };

  @override
  Future<Map<String, dynamic>> importSnapshot(
    Map<String, dynamic> snapshot, {
    bool replace = false,
  }) async {
    if (snapshot['version'] != 1 || snapshot['scenes'] is! List) {
      throw DaemonException('invalid snapshot');
    }
    final incoming = DaemonProtocol.objects(snapshot['scenes']);
    if (replace) _scenes.clear();
    for (final scene in incoming) {
      final index = _scenes.indexWhere((s) => s['id'] == scene['id']);
      if (index < 0) {
        _scenes.add(Map<String, dynamic>.from(scene));
      } else {
        _scenes[index] = Map<String, dynamic>.from(scene);
      }
    }
    _connections.clear();
    _epoch++;
    return {
      'epoch': _epoch,
      'outbounds': [
        'Direct',
        'docker-atrust',
        'OpenClash-ET',
        'AnyTLS-URLTest',
      ],
      'scenes': _scenes.length,
      'connections_cancelled': 0,
      'dns_cleared': true,
      'runtime_rebuilt': true,
    };
  }
}
