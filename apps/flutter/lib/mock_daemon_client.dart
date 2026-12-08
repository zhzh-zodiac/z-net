import 'dart:convert';
import 'daemon_client.dart';

/// Local demo with the same response shapes as api.rs and state.rs.
class MockDaemonClient implements DaemonClient {
  final List<Map<String, dynamic>> _subscriptions = [
    _demoSubscription('demo', 'AnyTLS 订阅'),
  ];
  static Map<String, dynamic> _demoSubscription(String id, String name) => {
    'id': id,
    'name': name,
    'enabled': true,
    'url_masked': 'https://demo.example/…',
    'region_groups': true,
    'import_rules': true,
    'direct_rule_count': 1077,
    'proxy_rule_count': 3567,
    'select_mode': 'auto-urltest',
    'selected_node': null,
    'region_selections': <String, dynamic>{},
    'fetched_at_millis': DateTime.now().millisecondsSinceEpoch,
    'node_count': 3,
    'skipped_count': 1,
    'skipped': [
      {'name': '旧节点', 'protocol': 'vmess', 'reason': 'unsupported protocol'},
    ],
    'userinfo': {
      'upload': 1073741824,
      'download': 21474836480,
      'total': 107374182400,
      'expire': 1893456000,
    },
    'regions': [
      for (final r in [('hk', '香港'), ('sg', '新加坡'), ('tw', '台湾')])
        {
          'code': r.$1,
          'label': r.$2,
          'group_name': 'sub:$id:${r.$1}',
          'nodes': ['sub:$id/${r.$1}-01'],
        },
    ],
    'nodes': [
      for (final r in [('hk', '香港', 32), ('sg', '新加坡', 46), ('tw', '台湾', 58)])
        {
          'raw_name': '${r.$2} 01',
          'outbound_name': 'sub:$id/${r.$1}-01',
          'region_code': r.$1,
          'region_label': r.$2,
          'protocol': 'anytls',
          'latency_ms': r.$3,
          'available': true,
        },
    ],
  };
  List<Map<String, dynamic>> get _subscriptionGroups => [
    for (final sub in _subscriptions.where((s) => s['enabled'] == true)) ...[
      {
        'name': 'sub:${sub['id']}',
        'type': 'subscription',
        'subscription_id': sub['id'],
      },
      if (sub['region_groups'] == true)
        for (final region in DaemonProtocol.objects(sub['regions']))
          {
            'name': region['group_name'],
            'type': 'subscription',
            'subscription_id': sub['id'],
            'region': region['code'],
          },
    ],
  ];
  bool _isSubscriptionGroup(Object? name) =>
      _subscriptionGroups.any((g) => g['name'] == name);
  bool _isOutbound(Object? name) =>
      _outbounds.any((o) => o['name'] == name) ||
      name == 'AnyTLS-URLTest' ||
      _isSubscriptionGroup(name) ||
      _subscriptions
          .where((sub) => sub['enabled'] == true)
          .any(
            (sub) => DaemonProtocol.objects(
              sub['nodes'],
            ).any((node) => node['outbound_name'] == name),
          );

  @override
  Future<List<Map<String, dynamic>>> subscriptionList() async =>
      DaemonProtocol.objects(jsonDecode(jsonEncode(_subscriptions)));
  @override
  Future<Map<String, dynamic>> subscriptionUpsert(
    Map<String, dynamic> subscription, {
    bool refresh = true,
  }) async {
    final id = '${subscription['id']}';
    if (!RegExp(r'^[a-zA-Z0-9_-]+$').hasMatch(id)) {
      throw DaemonException('invalid subscription ID');
    }
    final uri = Uri.tryParse('${subscription['url']}');
    if (uri == null ||
        !['http', 'https'].contains(uri.scheme) ||
        uri.host.isEmpty) {
      throw DaemonException('invalid subscription URL');
    }
    final index = _subscriptions.indexWhere((s) => s['id'] == id);
    final value = {
      ..._demoSubscription(id, '${subscription['name'] ?? id}'),
      ...subscription,
    };
    value.remove('url');
    value['url_masked'] = '${uri.scheme}://${uri.host}/…';
    if (!refresh) {
      value['nodes'] = [];
      value['regions'] = [];
      value['node_count'] = 0;
    }
    if (index < 0) {
      _subscriptions.add(value);
    } else {
      _subscriptions[index] = value;
    }
    _pruneSceneGroups();
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> subscriptionDelete(String id) async {
    bool references(Object? name) =>
        name is String &&
        (name == 'sub:$id' ||
            name.startsWith('sub:$id:') ||
            name.startsWith('sub:$id/'));
    if (_scenes.any((s) => references(s['outbound'])) ||
        _sharedExits.any((s) => references(s['outbound']))) {
      throw DaemonException('订阅正在被场景或共享出口使用，请先修改对应引用');
    }
    if (references(_exit)) {
      _exit = 'direct';
    }
    _subscriptions.removeWhere((s) => s['id'] == id);
    _pruneSceneGroups();
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> subscriptionRefresh({String? id}) async {
    for (final sub in _subscriptions.where(
      (s) => id == null || s['id'] == id,
    )) {
      sub['fetched_at_millis'] = DateTime.now().millisecondsSinceEpoch;
    }
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> subscriptionSelect({
    required String id,
    String? region,
    required String mode,
    String? node,
  }) async {
    final sub = _subscriptions.firstWhere((s) => s['id'] == id);
    if (node != null &&
        !DaemonProtocol.objects(sub['nodes']).any(
          (n) =>
              n['outbound_name'] == node &&
              (region == null || n['region_code'] == region),
        )) {
      throw DaemonException('node is not a member');
    }
    if (region == null) {
      sub['select_mode'] = mode;
      sub['selected_node'] = mode == 'manual-select' ? node : null;
    } else {
      final selections = sub['region_selections'] as Map<String, dynamic>;
      if (mode == 'manual-select') {
        selections[region] = node;
      } else {
        selections.remove(region);
      }
    }
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> subscriptionImportText({
    required String id,
    String? name,
    required String content,
    bool? importRules,
  }) async {
    if (content.trim().isEmpty) throw DaemonException('empty subscription');
    _subscriptions.removeWhere((s) => s['id'] == id);
    _subscriptions.add({
      ..._demoSubscription(id, name ?? id),
      'url_masked': '',
      'import_rules': importRules ?? true,
      if (!content.contains('rules:')) ...{
        'direct_rule_count': 0,
        'proxy_rule_count': 0,
      },
    });
    _pruneSceneGroups();
    return {'epoch': ++_epoch};
  }

  Map<String, dynamic> _sharingAcl = {
    'allow_any': false,
    'allow_loopback': true,
    'peers': <String>[],
  };
  String? _sharingAclPassword;
  final List<Map<String, dynamic>> _sharedExits = [];
  final List<Map<String, dynamic>> _outbounds = [
    {'type': 'direct', 'name': 'Direct', 'no_resolve': false},
    {'type': 'socks5', 'name': 'docker-atrust', 'server': '127.0.0.1:1080'},
    {'type': 'http', 'name': 'OpenClash-ET', 'server': '10.144.0.2:7890'},
    {
      'type': 'anytls',
      'name': 'AnyTLS · 新加坡',
      'server': 'sg.example:443',
      'password': 'demo',
    },
  ];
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
  bool _takeover = true;
  int testRuns = 0;
  String? _networkName = 'rea-home';
  String? _overlayError;
  String _instanceName = 'znet-desktop';
  String _virtualIpv4 = '10.144.0.8/24';
  bool _overlayWired = true;
  bool _overlayEnabled = true;
  bool _enableExitNode = false;
  List<String> _peersConfig = ['tcp://router.lan:11010'];
  List<String> _subnetsConfig = ['192.168.31.0/24'];
  bool _debugLogging = false;
  final List<String> _logs = [];

  String? _activeSceneGroup;
  final Map<(String, String), Map<String, dynamic>> _subSceneOverrides = {};

  bool _hasSceneGroup(Map<String, dynamic> sub) =>
      sub['enabled'] == true &&
      sub['import_rules'] != false &&
      (sub['direct_rule_count'] != 0 || sub['proxy_rule_count'] != 0);

  void _pruneSceneGroups() {
    final ids = _subscriptions
        .where(_hasSceneGroup)
        .map((sub) => 'sub:${sub['id']}')
        .toSet();
    if (!ids.contains(_activeSceneGroup)) _activeSceneGroup = null;
    _subSceneOverrides.removeWhere((key, _) => !ids.contains(key.$1));
  }

  List<Map<String, dynamic>> _sceneGroupViews({bool includeRules = false}) => [
    for (final sub in _subscriptions.where(_hasSceneGroup))
      {
        'id': 'sub:${sub['id']}',
        'name': '${sub['name']} 分流规则',
        'enabled': _activeSceneGroup == 'sub:${sub['id']}',
        'source': {'kind': 'subscription', 'subscription_id': sub['id']},
        'skipped_rule_count': 1,
        'skipped_samples': ['MATCH,节点选择'],
        'scenes': [
          for (final rule in [
            ('direct', '直连规则', 'direct'),
            ('proxy', '代理规则', 'sub:${sub['id']}'),
          ])
            if (sub['${rule.$1}_rule_count'] != 0)
              _subSceneView(
                ('sub:${sub['id']}', rule.$1),
                name: rule.$2,
                outbound: rule.$3,
                ruleCount: sub['${rule.$1}_rule_count'],
                includeRules: includeRules,
              ),
        ],
      },
  ];

  Map<String, dynamic> _subSceneView(
    (String, String) key, {
    required String name,
    required String outbound,
    required Object? ruleCount,
    required bool includeRules,
  }) {
    final overrides = _subSceneOverrides[key];
    final rules = overrides?['rules'] as List<String>?;
    return {
      'id': key.$2,
      'name': overrides?['name'] ?? name,
      'enabled': overrides?['enabled'] ?? true,
      'outbound': overrides?['outbound'] ?? outbound,
      'rule_count': rules?.length ?? ruleCount,
      if (includeRules) 'rules': rules ?? ['DOMAIN,example.test'],
    };
  }

  @override
  Future<List<SceneGroupSummary>> listSceneGroups({
    bool includeRules = false,
  }) async => _sceneGroupViews(
    includeRules: includeRules,
  ).map(SceneGroupSummary.fromJson).toList();

  @override
  Future<Map<String, dynamic>> toggleSceneGroup(
    String id, {
    bool? enabled,
  }) async {
    final group = (await listSceneGroups()).firstWhere(
      (group) => group.id == id || group.name == id,
      orElse: () => throw DaemonException('unknown scene group'),
    );
    if (enabled ?? !group.enabled) {
      _activeSceneGroup = group.id;
    } else if (_activeSceneGroup == group.id) {
      _activeSceneGroup = null;
    }
    _connections.clear();
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> toggleSceneGroupSub(
    String groupId,
    String sceneId, {
    bool? enabled,
  }) => _updateSubScene(groupId, sceneId, toggle: true, enabled: enabled);

  @override
  Future<Map<String, dynamic>> updateSceneGroupSub(
    String groupId,
    String sceneId, {
    String? name,
    bool? enabled,
    String? outbound,
    List<String>? rules,
  }) => _updateSubScene(
    groupId,
    sceneId,
    name: name,
    enabled: enabled,
    outbound: outbound,
    rules: rules,
  );

  Future<Map<String, dynamic>> _updateSubScene(
    String groupId,
    String sceneId, {
    bool toggle = false,
    String? name,
    bool? enabled,
    String? outbound,
    List<String>? rules,
  }) async {
    final group = _sceneGroupViews()
        .map(SceneGroupSummary.fromJson)
        .firstWhere(
          (group) => group.id == groupId,
          orElse: () => throw DaemonException('unknown scene group'),
        );
    final scene = group.scenes.firstWhere(
      (scene) => scene.id == sceneId,
      orElse: () => throw DaemonException('unknown sub-scene'),
    );
    if (outbound != null &&
        !_isOutbound(outbound) &&
        !(group.isSubscription && outbound == 'direct')) {
      throw DaemonException('unknown outbound: $outbound');
    }
    final nextEnabled = enabled ?? (toggle ? !scene.enabled : null);
    _subSceneOverrides.putIfAbsent((groupId, sceneId), () => {}).addAll({
      'name': ?name,
      'enabled': ?nextEnabled,
      'outbound': ?outbound,
      if (rules != null) 'rules': List<String>.of(rules),
    });
    _connections.clear();
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> subscriptionSetImportRules(
    String id,
    bool enabled,
  ) async {
    final sub = _subscriptions.firstWhere((sub) => sub['id'] == id);
    sub['import_rules'] = enabled;
    _pruneSceneGroups();
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> status() async => {
    'phase': _takeover ? 'running' : 'paused',
    'takeover': _takeover,
    'debug_logging': _debugLogging,
    'log_path': '/Library/Logs/z-net/znetd.log',
    'tun': 'utun7',
    'virtual_ipv4': _virtualIpv4,
    'overlay_wired': _overlayEnabled && _overlayWired,
    'overlay_running': _overlayEnabled && _peersConfig.isNotEmpty,
    'overlay_enabled': _overlayEnabled,
    'enable_exit_node': _enableExitNode,
    'sharing_acl': {
      ..._sharingAcl,
      'auth_required': _sharingAclPassword != null,
      'peers': List<String>.from(_sharingAcl['peers']),
    },
    'shared_exit_status': [
      if (_enableExitNode)
        {
          'id': 'default',
          'port': 10801,
          'listen_addr': '${_virtualIpv4.split('/').first}:10801',
          'running': true,
        },
      for (final exit in _sharedExits)
        if (exit['enabled'] != false)
          {
            'id': exit['id'],
            'port': exit['port'],
            'listen_addr': '${_virtualIpv4.split('/').first}:${exit['port']}',
            'running': true,
          },
    ],
    'discovery_running':
        _enableExitNode || _sharedExits.any((exit) => exit['enabled'] != false),
    'shared_exits': _sharedExits
        .map((e) => Map<String, dynamic>.from(e))
        .toList(),
    'overlay_error': _overlayError,
    'instance_name': _instanceName,
    'network_name': _networkName,
    'peers_config': List<String>.from(_peersConfig),
    'subnets_config': List<String>.from(_subnetsConfig),
    'platform': 'macos-utun',
    'tun_available': true,
    'exit': _exit,
    'peers': _overlayEnabled
        ? _peers.map((p) => Map<String, dynamic>.from(p)).toList()
        : <Map<String, dynamic>>[],
    'routes': await netRoutes(),
    'scenes': await sceneList(),
    'scene_groups': _sceneGroupViews(),
    'connections': _connections.length,
    'epoch': _epoch,
  };

  @override
  Future<List<Map<String, dynamic>>> sceneList() async =>
      _scenes.map((s) => Map<String, dynamic>.from(s)).toList();

  @override
  Future<List<Map<String, dynamic>>> outboundList() async =>
      _outbounds.map((o) {
        final server = o['server'];
        return <String, dynamic>{
          'name': o['name'],
          'type': o['type'],
          'server': server,
          'peer': o['peer'],
          'port':
              o['port'] ??
              (server is String ? int.tryParse(server.split(':').last) : null),
          'sni': o['sni'],
          'skip_cert_verify': o['skip_cert_verify'] ?? false,
          'has_auth':
              o['type'] == 'anytls' ||
              o['username'] != null ||
              o['password'] != null,
        };
      }).toList()..addAll(_subscriptionGroups);

  @override
  Future<Map<String, dynamic>> sharingAclSet(
    Map<String, dynamic> acl, {
    bool keepPassword = false,
  }) async {
    final username = acl['username'];
    final password =
        acl['password'] ??
        (keepPassword && username != null ? _sharingAclPassword : null);
    if ((username != null || password != null) &&
        (username is! String ||
            username.trim().isEmpty ||
            password is! String ||
            password.isEmpty)) {
      throw DaemonException('请同时填写用户名和密码');
    }
    _sharingAcl = {
      'allow_any': acl['allow_any'] == true,
      'allow_loopback': acl['allow_loopback'] != false,
      'peers': List<String>.from(acl['peers'] ?? const []),
      'username': ?username,
    };
    _sharingAclPassword = password as String?;
    return {'epoch': ++_epoch};
  }

  @override
  Future<Map<String, dynamic>> sharedExitUpsert(
    Map<String, dynamic> exit,
  ) async {
    final port = exit['port'];
    if (port is! int ||
        port < 1 ||
        port == 10800 ||
        port == 10801 ||
        _sharedExits.any(
          (item) => item['id'] != exit['id'] && item['port'] == port,
        ) ||
        !(_outbounds.any((item) => item['name'] == exit['outbound']) ||
            _isSubscriptionGroup(exit['outbound']))) {
      throw DaemonException('invalid shared exit');
    }
    final index = _sharedExits.indexWhere((item) => item['id'] == exit['id']);
    if (index < 0) {
      _sharedExits.add(Map<String, dynamic>.from(exit));
    } else {
      _sharedExits[index] = Map<String, dynamic>.from(exit);
    }
    return {'id': exit['id']};
  }

  @override
  Future<Map<String, dynamic>> sharedExitDelete(String id) async {
    _sharedExits.removeWhere((item) => item['id'] == id);
    return {'id': id};
  }

  @override
  Future<Map<String, dynamic>> discoverPeerExits(String peerVip) async => {
    'peer': peerVip,
    'exits': peerVip == '10.144.0.2'
        ? [
            {
              'id': 'default',
              'name': '默认直连出口',
              'outbound': 'direct',
              'port': 10801,
              'auth_required': false,
              'udp': true,
            },
            {
              'id': 'atrust',
              'name': 'atrust',
              'outbound': 'docker-atrust',
              'port': 10802,
              'auth_required': false,
              'udp': true,
            },
          ]
        : <Map<String, dynamic>>[],
  };

  @override
  Future<Map<String, dynamic>> upsertOutbound(
    Map<String, dynamic> outbound,
  ) async {
    final type = outbound['type'];
    final name = outbound['name'];
    if (!['direct', 'socks5', 'http', 'anytls', 'peer-exit'].contains(type) ||
        name is! String ||
        name.trim().isEmpty) {
      throw DaemonException('invalid outbound');
    }
    final index = _outbounds.indexWhere((o) => o['name'] == name);
    if (index < 0) {
      _outbounds.add(Map<String, dynamic>.from(outbound));
    } else {
      _outbounds[index] = Map<String, dynamic>.from(outbound);
    }
    _epoch++;
    return {'name': name, 'epoch': _epoch, 'runtime_rebuilt': true};
  }

  @override
  Future<Map<String, dynamic>> deleteOutbound(String name) async {
    if (_outbounds.any((o) => o['name'] == name && o['type'] == 'direct')) {
      throw DaemonException('cannot delete direct outbound $name');
    }
    if (_scenes.any((s) => s['outbound'] == name)) {
      throw DaemonException('outbound $name is referenced by a scene');
    }
    if (name == 'AnyTLS · 新加坡' || name == 'OpenClash-ET') {
      throw DaemonException(
        'outbound $name is referenced by urltest AnyTLS-URLTest',
      );
    }
    if (_exit == name) {
      throw DaemonException('outbound $name is the default exit');
    }
    if (!_outbounds.any((o) => o['name'] == name)) {
      throw DaemonException('unknown outbound: $name');
    }
    _outbounds.removeWhere((o) => o['name'] == name);
    _epoch++;
    return {'name': name, 'epoch': _epoch, 'runtime_rebuilt': true};
  }

  @override
  Future<Map<String, dynamic>> upsertScene(Map<String, dynamic> scene) async {
    final id = scene['id'];
    final target = scene['outbound'];
    if (id is! String ||
        id.trim().isEmpty ||
        scene['name'] is! String ||
        !_isOutbound(target)) {
      throw DaemonException('invalid scene or unknown outbound: $target');
    }
    final index = _scenes.indexWhere((s) => s['id'] == id);
    if (index < 0) {
      _scenes.add(Map<String, dynamic>.from(scene));
    } else {
      _scenes[index] = Map<String, dynamic>.from(scene);
    }
    _epoch++;
    return {'id': id, 'epoch': _epoch, 'runtime_rebuilt': true};
  }

  @override
  Future<Map<String, dynamic>> deleteScene(String id) async {
    if (!_scenes.any((s) => s['id'] == id)) {
      throw DaemonException('unknown scene: $id');
    }
    _scenes.removeWhere((s) => s['id'] == id);
    _connections.removeWhere((c) => c['scene'] == id);
    _epoch++;
    return {'id': id, 'epoch': _epoch, 'runtime_rebuilt': true};
  }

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
  Future<List<Map<String, dynamic>>> netRoutes() async => _overlayEnabled
      ? _routes.map((r) => Map<String, dynamic>.from(r)).toList()
      : <Map<String, dynamic>>[];

  @override
  Future<Map<String, dynamic>> exitSet(String outbound) async {
    if (!_isOutbound(outbound)) {
      throw DaemonException('unknown outbound: $outbound');
    }
    _exit = outbound;
    _connections.clear();
    _epoch++;
    return {'exit': outbound, 'epoch': _epoch, 'connections': 0};
  }

  @override
  Future<Map<String, dynamic>> urltest({String? group}) async {
    if (group != null &&
        group != 'AnyTLS-URLTest' &&
        !_isSubscriptionGroup(group)) {
      throw DaemonException('unknown urltest group: $group');
    }
    testRuns++;
    return {
      'triggered': true,
      'groups': [
        for (final sub in _subscriptions)
          for (final g in _subscriptionGroups.where(
            (g) =>
                g['subscription_id'] == sub['id'] &&
                (group == null || g['name'] == group),
          ))
            {
              'name': g['name'],
              'fastest': sub['selected_node'] ?? 'sub:${sub['id']}/hk-01',
              'nodes': [
                for (final n in DaemonProtocol.objects(sub['nodes']).where(
                  (n) => g['region'] == null || n['region_code'] == g['region'],
                ))
                  {...n, 'name': n['outbound_name']},
              ],
            },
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
  Future<Map<String, dynamic>> setTakeover(bool enabled) async {
    _takeover = enabled;
    // 暂停接管后 TUN 已经不在，存量连接不可能还活着。
    if (!enabled) _connections.clear();
    return {'enabled': enabled, 'phase': _takeover ? 'running' : 'paused'};
  }

  @override
  Future<Map<String, dynamic>> setOverlay(bool enabled) async {
    _overlayEnabled = enabled;
    _epoch++;
    return {'enabled': enabled};
  }

  @override
  Future<Map<String, dynamic>> resetNetwork() async {
    _takeover = false;
    _overlayEnabled = false;
    _connections.clear();
    _epoch++;
    return {
      'takeover_disabled': true,
      'overlay_disabled': true,
      'system_reset_executed': true,
      'phase': 'paused',
      'executed': [
        'cleanup-managed-nrpt',
        'route delete 0.0.0.0 mask 128.0.0.0',
        'route delete 128.0.0.0 mask 128.0.0.0',
        'route delete 198.18.0.0 mask 255.254.0.0',
        'ipconfig /flushdns',
      ],
      'succeeded': 5,
      'warnings': <String>[],
    };
  }

  @override
  Future<Map<String, dynamic>> netJoin({
    String? instanceName,
    required String networkName,
    String? networkSecret,
    required String virtualIpv4,
    required List<String> peers,
    List<String>? subnets,
    bool? enableExitNode,
  }) async {
    if (networkName.trim().isEmpty || virtualIpv4.trim().isEmpty) {
      throw DaemonException('network name and virtual ipv4 are required');
    }
    if (instanceName != null && instanceName.trim().isNotEmpty) {
      _instanceName = instanceName.trim();
    }
    _networkName = networkName;
    _virtualIpv4 = virtualIpv4;
    _peersConfig = List<String>.from(peers);
    _subnetsConfig = List<String>.from(subnets ?? const <String>[]);
    _overlayError = null;
    if (enableExitNode != null) _enableExitNode = enableExitNode;
    _overlayWired = peers.isNotEmpty;
    _epoch++;
    return {
      'instance_name': _instanceName,
      'network_name': networkName,
      'virtual_ipv4': virtualIpv4,
      'peers': peers,
      'subnets': subnets ?? const <String>[],
      'applied': true,
    };
  }

  @override
  Future<Map<String, dynamic>> exportSnapshot() async => {
    'version': 1,
    'outbounds': _outbounds.map((o) => Map<String, dynamic>.from(o)).toList(),
    'urltest': [
      {
        'name': 'AnyTLS-URLTest',
        'nodes': ['AnyTLS · 新加坡', 'OpenClash-ET'],
      },
    ],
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

  @override
  Future<Map<String, dynamic>> setLogging(bool enabled) async {
    _debugLogging = enabled;
    _logs.add(
      '${DateTime.now().toUtc().toIso8601String()} [INFO] [logging] '
      'diagnostic logging turned ${enabled ? "ON" : "OFF"}',
    );
    return {
      'enabled': _debugLogging,
      'log_path': '/Library/Logs/z-net/znetd.log',
    };
  }

  @override
  Future<Map<String, dynamic>> logs({
    int limit = 200,
    bool clear = false,
  }) async {
    if (clear) _logs.clear();
    final start = _logs.length > limit ? _logs.length - limit : 0;
    return {
      'enabled': _debugLogging,
      'log_path': '/Library/Logs/z-net/znetd.log',
      'lines': _logs.sublist(start),
    };
  }
}
