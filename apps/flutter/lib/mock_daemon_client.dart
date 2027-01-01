import 'dart:convert';
import 'daemon_client.dart';

/// Local demo with the same response shapes as api.rs and state.rs.
class MockDaemonClient implements DaemonClient {
  MockDaemonClient({
    this.remote,
    this.headless = true,
    this.remotePort = 10798,
    this.remoteToken,
  });
  final MockDaemonClient? remote;
  final int? remotePort;
  final String? remoteToken;
  final bool headless;
  String version = '0.1.0';
  String? downloadedPlatform;
  @override
  Future<Map<String, dynamic>> updateApply() async {
    if (!headless || _updateState != 'ready') {
      throw const DaemonException('remote_denied');
    }
    version = '0.2.0';
    _updateState = 'idle';
    return {'applying': true, 'version': version};
  }

  @override
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  }) async {
    final target = remote;
    if (target == null || peer != '10.144.0.2' || target.remotePort != port) {
      throw const DaemonException('peer_offline');
    }
    if (!RemoteDaemonClient.validToken(token) || target.remoteToken != token) {
      throw const DaemonException('auth_failed');
    }
    final r = request;
    final Object? result = await (switch (r['cmd']) {
      'status' => Future.value({
        'version': target.version,
        'headless': target.headless,
        'platform': target.headless ? 'linux-headless' : 'macos',
        'can_remote_apply': target.headless,
      }),
      'update-apply' => target.updateApply(),
      'update-check' => target.updateCheck(),
      'update-status' => target.updateStatus(),
      'update-download' => target.updateDownload(platform: r['platform']),
      'update-cancel' => target.updateCancel(),
      'outbound-list' => target.outboundList(),
      'shared-exit-upsert' => target.sharedExitUpsert(r['exit']),
      'shared-exit-delete' => target.sharedExitDelete(r['id']),
      'sharing-acl-set' when r['acl']['allow_any'] != true =>
        target.sharingAclSet(
          r['acl'],
          keepPassword: r['keep_password'] == true,
        ),
      'subscription-list' => target.subscriptionList().then(
        (s) => {'subscriptions': s},
      ),
      'subscription-refresh' => target.subscriptionRefresh(id: r['id']),
      'subscription-delete' => target.subscriptionDelete(r['id']),
      'subscription-upsert' when r['subscription']['import_rules'] == false =>
        target.subscriptionUpsert(r['subscription'], refresh: r['refresh']),
      'subscription-import-text' when r['import_rules'] != true =>
        target.subscriptionImportText(
          id: r['id'],
          name: r['name'],
          content: r['content'],
          importRules: false,
        ),
      'subscription-select' => target.subscriptionSelect(
        id: r['id'],
        region: r['region'],
        mode: r['mode'],
        node: r['node'],
      ),
      'url-test' => target.urltest(
        group: r['group'],
        nodes: (r['nodes'] as List?)?.cast<String>(),
      ),
      'metrics-overview' => target.metricsOverview(
        seriesSecs: r['series_secs'],
      ),
      'metrics-breakdown' => target.metricsBreakdown(
        dim: r['dim'],
        range: r['range'],
        origin: r['origin'],
        outbound: r['outbound'],
        limit: r['limit'],
        sort: r['sort'],
      ),
      'metrics-history' => target.metricsHistory(
        scopeType: r['scope_type'],
        scopeKey: r['scope_key'],
        range: r['range'],
      ),
      'net-routes' => target.netRoutes(),
      'conns' => target.conns(),
      'closed-conns' => target.closedConns(limit: r['limit']),
      'logs' when r['clear'] != true =>
        target.logs(limit: r['limit']).then((data) => data..remove('log_path')),
      'diagnostics' => Future.value({
        'summary': {
          'observed_at_millis': 0,
          'health': 'healthy',
          'active_count': 0,
          'top_alerts': [],
        },
        'alerts': [],
        'counters': [],
        'counter_names': [],
        'direct_exits': [],
        'dropped_observations': 0,
        'takeover_epoch': 0,
        'network_generation': 0,
      }),
      _ => throw const DaemonException('remote_denied'),
    });
    if (result is Map &&
        result.containsKey('config') &&
        (r['cmd'] as String).startsWith('update-')) {
      return Map<String, dynamic>.from(result)
        ..['channel'] = result['config']['channel']
        ..remove('config')
        ..remove('manifest');
    }
    return jsonDecode(jsonEncode(result));
  }

  final Map<String, dynamic> _updateConfig = {
    'enabled': true,
    'channel': 'stable',
    'auto_check': true,
    'check_interval_hours': 24,
    'feed_url': stableUpdateFeed,
    'fallback_urls': <String>[],
    'ignored_version': null,
  };
  String _updateState = 'idle';
  @override
  Future<Map<String, dynamic>> updateStatus() async => {
    'state': _updateState,
    'current_version': version,
    'manifest': _updateState == 'idle'
        ? null
        : {
            'version': '0.2.0',
            'notes': '体验改进',
            'channel': _updateConfig['channel'],
          },
    'downloaded': _updateState == 'ready' ? 100 : 0,
    'total': 100,
    'last_check': 0,
    'config': Map<String, dynamic>.from(_updateConfig),
  };
  @override
  Future<Map<String, dynamic>> updateCheck() async {
    _updateState = 'available';
    return updateStatus();
  }

  @override
  Future<Map<String, dynamic>> updateDownload({String? platform}) async {
    downloadedPlatform = platform;
    _updateState = 'ready';
    return updateStatus();
  }

  @override
  Future<Map<String, dynamic>> updateCancel() async {
    _updateState = 'idle';
    return updateStatus();
  }

  @override
  Future<Map<String, dynamic>> updateIgnore(String? version) async {
    _updateConfig['ignored_version'] = version;
    return updateStatus();
  }

  @override
  Future<Map<String, dynamic>> updateConfigSet(
    Map<String, dynamic> config,
  ) async {
    // Mirror the daemon's effective settings while only stable updates are offered.
    _updateConfig.addAll(
      Map.of(config)
        ..remove('channel')
        ..remove('feed_url')
        ..remove('fallback_urls'),
    );
    return updateStatus();
  }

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
      'protocol': 'TCP',
      'target': 'git.corp.example:443',
      'domain': 'git.corp.example',
      'dst_ip': '10.20.1.15',
      'scene': 'company-vpn',
      'outbound': 'docker-atrust',
      'process_name': 'git-remote-https',
      'rule': 'DOMAIN-SUFFIX,corp.example',
      'origin': 'local',
      'opened_millis': 1764400000000,
      'bytes_up': 1843200,
      'bytes_down': 12582912,
      'speed_up_bps': 12400,
      'speed_down_bps': 86400,
      'dial_latency_ms': 18,
    },
    {
      'id': 2,
      'protocol': 'TCP',
      'target': 'api.openai.com:443',
      'peer': '10.144.0.2',
      'domain': 'api.openai.com',
      'dst_ip': '104.18.7.192',
      'scene': 'ai-direct',
      'outbound': 'OpenClash-ET',
      'process_name': 'Cursor',
      'rule': 'DOMAIN-SUFFIX,openai.com',
      'origin': 'local',
      'opened_millis': 1764400001000,
      'bytes_up': 524288,
      'bytes_down': 4194304,
      'speed_up_bps': 4800,
      'speed_down_bps': 245760,
      'dial_latency_ms': 38,
    },
    {
      'id': 3,
      'protocol': 'UDP',
      'target': 'example.org:443',
      'domain': 'example.org',
      'dst_ip': '93.184.216.34',
      'scene': 'overseas',
      'outbound': 'AnyTLS-URLTest',
      'process_name': 'Chrome',
      'rule': 'GEOIP,!CN',
      'origin': 'shared',
      'opened_millis': 1764400002000,
      'bytes_up': 262144,
      'bytes_down': 3145728,
      'speed_up_bps': 2100,
      'speed_down_bps': 153600,
      'dial_latency_ms': 46,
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
      'route_kind': 'direct',
      'nat_type': 'PortRestricted',
      'tunnel_proto': 'udp',
      'latency_ms': 9,
      'is_exit_node': true,
      'subnet_routes': ['192.168.31.0/24'],
    },
    {
      'peer_id': 3,
      'hostname': 'MacBook · 远端出口',
      'vip': '10.144.0.3',
      'cost': 'relay',
      'route_kind': 'relay',
      'nat_type': 'Symmetric',
      'tunnel_proto': 'tcp',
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
  bool _disableSymHolePunching = true;
  bool _latencyFirst = false;
  bool _enableKcpProxy = false;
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
  Future<DiagnosticsDetail> fetchDiagnostics({
    int? limit,
    String? alertId,
  }) async => throw const DaemonException('演示模式未提供诊断数据');

  @override
  Future<void> addFakeIpFilter(String pattern) async =>
      throw const DaemonException('演示模式无法修改 Fake-IP 过滤');

  @override
  Future<Map<String, dynamic>> status() async => {
    'version': version,
    'urltest_groups': ['AnyTLS-URLTest'],
    'phase': _takeover ? 'running' : 'paused',
    'takeover': _takeover,
    'debug_logging': _debugLogging,
    'log_path': '/Library/Logs/z-net/znetd.log',
    'tun': 'utun7',
    'virtual_ipv4': _virtualIpv4,
    'overlay_wired': _overlayEnabled && _overlayWired,
    'overlay_running': _overlayEnabled && _peersConfig.isNotEmpty,
    'overlay_enabled': _overlayEnabled,
    'disable_sym_hole_punching': _disableSymHolePunching,
    'latency_first': _latencyFirst,
    'enable_kcp_proxy': _enableKcpProxy,
    'nat_type': 'FullCone',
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
    final index = _sharedExits.indexWhere((item) => item['id'] == exit['id']);
    if (port is! int ||
        port < 1 ||
        port == 10798 ||
        port == remotePort ||
        (port == DaemonProtocol.speedtestPort &&
            (index < 0 || _sharedExits[index]['port'] != port)) ||
        port == 10800 ||
        port == 10801 ||
        _sharedExits.any(
          (item) => item['id'] != exit['id'] && item['port'] == port,
        ) ||
        !(_outbounds.any((item) => item['name'] == exit['outbound']) ||
            _isSubscriptionGroup(exit['outbound']))) {
      throw DaemonException('invalid shared exit');
    }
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
    if (peerVip == '10.144.0.2' && remote != null)
      'remote_control_port': ?remote!.remotePort,
    'exits': remote != null && peerVip == '10.144.0.2'
        ? [
            for (final e in remote!._sharedExits)
              if (e['enabled'] != false)
                {
                  for (final k in ['name', 'id', 'port', 'outbound']) k: e[k],
                  'auth_required': remote!._sharingAclPassword != null,
                },
          ]
        : peerVip == '10.144.0.2'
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
  Future<Map<String, dynamic>> createOutbound(
    Map<String, dynamic> outbound,
  ) async {
    final name = outbound['name']?.toString().trim();
    if (_outbounds.any((line) => line['name'].toString().trim() == name)) {
      throw const DaemonException('线路名称已存在，请更换名称');
    }
    return upsertOutbound(outbound);
  }

  @override
  Future<Map<String, dynamic>> upsertOutbound(
    Map<String, dynamic> outbound,
  ) async {
    final type = outbound['type'];
    final name = outbound['name'];
    if (![
          'direct',
          'direct-interface',
          'socks5',
          'http',
          'anytls',
          'peer-exit',
        ].contains(type) ||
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
  Future<Map<String, dynamic>> urltest({
    String? group,
    List<String>? nodes,
  }) async {
    if (nodes != null && nodes.isNotEmpty) {
      final known = {
        for (final o in _outbounds) o['name'],
        for (final s in _subscriptions)
          if (s['enabled'] == true)
            for (final n in DaemonProtocol.objects(s['nodes']))
              n['outbound_name'],
      };
      for (final name in nodes) {
        if (!known.contains(name)) {
          throw DaemonException('unknown outbound: $name');
        }
      }
      testRuns++;
      final results = [
        for (final name in nodes.toSet())
          _nodes.where((n) => n['name'] == name).firstOrNull ??
              {'name': name, 'latency_ms': 24, 'available': true},
      ];
      return {
        'triggered': true,
        'groups': [
          {
            'name': 'outbounds',
            'nodes': results,
            'fastest': results.first['name'],
          },
        ],
      };
    }
    if (group != null &&
        group != 'AnyTLS-URLTest' &&
        !_isSubscriptionGroup(group)) {
      throw DaemonException('unknown urltest group: $group');
    }
    testRuns++;
    Map<String, dynamic> subscriptionResult(
      Map<String, dynamic> sub,
      Map<String, dynamic> g,
    ) {
      final members = [
        for (final n in DaemonProtocol.objects(sub['nodes']))
          if (g['region'] == null || n['region_code'] == g['region'])
            {...n, 'name': n['outbound_name']},
      ];
      final available = members.where((n) => n['available'] == true).toList()
        ..sort((a, b) => (a['latency_ms'] as num).compareTo(b['latency_ms']));
      return {
        'name': g['name'],
        'fastest': available.firstOrNull?['name'],
        'nodes': members,
      };
    }

    return {
      'triggered': true,
      'groups': [
        for (final sub in _subscriptions)
          for (final g in _subscriptionGroups.where(
            (g) =>
                g['subscription_id'] == sub['id'] &&
                (group == null || g['name'] == group),
          ))
            subscriptionResult(sub, g),
        if (group == null || group == 'AnyTLS-URLTest')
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
  Future<Map<String, dynamic>> setSymHolePunching(bool enabled) async {
    _disableSymHolePunching = !enabled;
    return {'disable_sym_hole_punching': _disableSymHolePunching};
  }

  @override
  Future<Map<String, dynamic>> setLatencyFirst(bool enabled) async {
    _latencyFirst = enabled;
    return {'latency_first': _latencyFirst};
  }

  @override
  Future<Map<String, dynamic>> setKcpProxy(bool enabled) async {
    _enableKcpProxy = enabled;
    return {'enable_kcp_proxy': _enableKcpProxy};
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
      'outcome': 'success',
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

  // --------------------------------------------------------- 流量监控模拟状态

  bool _metricsEnabled = true;
  bool _recordDomains = true;
  bool _recordProcesses = true;
  int _minutelyRetentionHours = 24;
  int _hourlyRetentionDays = 30;
  int _dailyRetentionDays = 365;
  int _maxDbSizeMb = 50;
  int _dbSizeBytes = 2457600;
  bool _historyCleared = false;
  final Map<String, Map<String, int>> _outboundBilling = {
    'OpenClash-ET': {'up': 18874368, 'down': 157286400, 'reset_at': 1764300000},
    'AnyTLS-URLTest': {'up': 9437184, 'down': 83886080, 'reset_at': 1764300000},
    'docker-atrust': {'up': 6291456, 'down': 41943040, 'reset_at': 1764300000},
    'Direct': {'up': 3145728, 'down': 20971520, 'reset_at': 1764300000},
  };
  final List<Map<String, dynamic>> _closedConns = [
    {
      'id': 101,
      'protocol': 'TCP',
      'target': 'cdn.jsdelivr.net:443',
      'domain': 'cdn.jsdelivr.net',
      'dst_ip': '104.16.86.20',
      'scene': 'overseas',
      'outbound': 'AnyTLS-URLTest',
      'peer': null,
      'process_name': 'Chrome',
      'rule': 'GEOIP,!CN',
      'origin': 'local',
      'opened_millis': 1764399800000,
      'closed_millis': 1764399860000,
      'bytes_up': 45056,
      'bytes_down': 2621440,
      'dial_latency_ms': 44,
      'close_reason': 'eof',
    },
    {
      'id': 102,
      'protocol': 'TCP',
      'target': 'chat.openai.com:443',
      'domain': 'chat.openai.com',
      'dst_ip': '104.18.32.47',
      'scene': 'ai-direct',
      'outbound': 'OpenClash-ET',
      'peer': '10.144.0.2',
      'process_name': 'Safari',
      'rule': 'DOMAIN-SUFFIX,openai.com',
      'origin': 'shared',
      'opened_millis': 1764399900000,
      'closed_millis': 1764399955000,
      'bytes_up': 131072,
      'bytes_down': 1572864,
      'dial_latency_ms': 36,
      'close_reason': 'eof',
    },
  ];

  List<Map<String, dynamic>> _demoSeries(
    int count, {
    required int baseUp,
    required int baseDown,
  }) {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return List.generate(count, (i) {
      final wave = (i % 7) * 0.14;
      final spike = (i % 13 == 0) ? 1.45 : 1.0;
      return {
        'ts': now - (count - 1 - i),
        'up_bps': _historyCleared ? 0 : (baseUp * (0.7 + wave) * spike).round(),
        'down_bps': _historyCleared
            ? 0
            : (baseDown * (0.65 + wave * 1.1) * spike).round(),
      };
    });
  }

  @override
  Future<Map<String, dynamic>> metricsOverview({int seriesSecs = 60}) async {
    final pts = seriesSecs.clamp(10, 300);
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final empty = _historyCleared;
    return {
      'ts': now,
      'enabled': _metricsEnabled,
      'host_physical': {
        'up_bps': empty ? 0 : 98304,
        'down_bps': empty ? 0 : 1258291,
        'bytes_up': empty ? 0 : 52428800,
        'bytes_down': empty ? 0 : 419430400,
        'peak_up_bps': empty ? 0 : 327680,
        'peak_down_bps': empty ? 0 : 4194304,
      },
      'proxy_total': {
        'up_bps': empty ? 0 : 65536,
        'down_bps': empty ? 0 : 838860,
        'bytes_up': empty ? 0 : 37748736,
        'bytes_down': empty ? 0 : 304087040,
        'peak_up_bps': empty ? 0 : 212992,
        'peak_down_bps': empty ? 0 : 2621440,
      },
      'proxy_local': {
        'up_bps': empty ? 0 : 49152,
        'down_bps': empty ? 0 : 629145,
        'bytes_up': empty ? 0 : 29360128,
        'bytes_down': empty ? 0 : 230686720,
        'peak_up_bps': empty ? 0 : 180224,
        'peak_down_bps': empty ? 0 : 2097152,
      },
      'proxy_shared': {
        'up_bps': empty ? 0 : 16384,
        'down_bps': empty ? 0 : 209715,
        'bytes_up': empty ? 0 : 8388608,
        'bytes_down': empty ? 0 : 73400320,
        'peak_up_bps': empty ? 0 : 65536,
        'peak_down_bps': empty ? 0 : 786432,
      },
      'easytier': {
        'up_bps': empty ? 0 : 24576,
        'down_bps': empty ? 0 : 262144,
        'bytes_up': empty ? 0 : 12582912,
        'bytes_down': empty ? 0 : 94371840,
        'peak_up_bps': empty ? 0 : 131072,
        'peak_down_bps': empty ? 0 : 1048576,
      },
      'active_connections': _connections.length,
      'closed_connections_buffered': _closedConns.length,
      'dns': {
        'queries': empty ? 0 : 1428,
        'fake_ip_hits': empty ? 0 : 612,
        'cache_hits': empty ? 0 : 984,
        'failures': empty ? 0 : 3,
        'nxdomain': empty ? 0 : 14,
        'qps': empty ? 0 : 6,
        'avg_latency_ms': empty ? 0 : 12,
      },
      'series_host': _demoSeries(pts, baseUp: 82000, baseDown: 1050000),
      'series_proxy': _demoSeries(pts, baseUp: 54000, baseDown: 720000),
      'series_easytier': _demoSeries(pts, baseUp: 20000, baseDown: 220000),
      'db_size_bytes': _dbSizeBytes,
      'db_max_bytes': _maxDbSizeMb * 1024 * 1024,
      'retention': {
        'minutely_retention_hours': _minutelyRetentionHours,
        'hourly_retention_days': _hourlyRetentionDays,
        'daily_retention_days': _dailyRetentionDays,
        'max_db_size_mb': _maxDbSizeMb,
        'record_domains': _recordDomains,
        'record_processes': _recordProcesses,
      },
    };
  }

  @override
  Future<Map<String, dynamic>> metricsBreakdown({
    required String dim,
    String range = 'session',
    String? origin,
    String? outbound,
    int limit = 50,
    String sort = 'total',
  }) async {
    final ob = outbound?.trim() ?? '';
    final rangeScale = switch (range) {
      'today' => 3,
      '7d' => 14,
      '30d' => 45,
      _ => 1,
    };
    // 线路汇总模拟 L0 的本机计数，其他维度从连接逐条聚合。
    final List<Map<String, dynamic>> rawItems;
    if (_historyCleared && range != 'session') {
      rawItems = [];
    } else if (dim == 'outbound') {
      rawItems =
          [
            _demoBreakdownItem(
              key: 'OpenClash-ET',
              up: 18874368 * rangeScale,
              down: 157286400 * rangeScale,
              upBps: 28672,
              downBps: 421888,
              active: 1,
              total: 42 * rangeScale,
              avgDial: 38,
              rtt: 25,
              billing: _outboundBilling['OpenClash-ET'],
            ),
            _demoBreakdownItem(
              key: 'AnyTLS-URLTest',
              up: 9437184 * rangeScale,
              down: 83886080 * rangeScale,
              upBps: 18432,
              downBps: 262144,
              active: 1,
              total: 29 * rangeScale,
              avgDial: 46,
              rtt: 46,
              billing: _outboundBilling['AnyTLS-URLTest'],
            ),
            _demoBreakdownItem(
              key: 'docker-atrust',
              up: 6291456 * rangeScale,
              down: 41943040 * rangeScale,
              upBps: 12288,
              downBps: 114688,
              active: 1,
              total: 18 * rangeScale,
              avgDial: 18,
              rtt: 15,
              billing: _outboundBilling['docker-atrust'],
            ),
            _demoBreakdownItem(
              key: 'Direct',
              up: 3145728 * rangeScale,
              down: 20971520 * rangeScale,
              upBps: 6144,
              downBps: 40140,
              active: 0,
              total: 64 * rangeScale,
              avgDial: 9,
              rtt: 8,
              billing: _outboundBilling['Direct'],
            ),
          ]..removeWhere(
            (item) =>
                origin == 'shared' || (ob.isNotEmpty && ob != item['key']),
          );
    } else {
      final groups = <String, List<Map<String, dynamic>>>{};
      for (final conn in [...await conns(), ...await closedConns()]) {
        if (ob.isNotEmpty && conn['outbound'] != ob) continue;
        if (origin != null && origin != 'all' && conn['origin'] != origin) {
          continue;
        }
        final domain = '${conn['domain'] ?? ''}';
        final key = switch (dim) {
          'root_domain' =>
            domain.split('.').reversed.take(2).toList().reversed.join('.'),
          'ip' => conn['dst_ip'],
          'process' => conn['process_name'],
          _ => conn[dim],
        };
        if (key == null || '$key'.trim().isEmpty) continue;
        (groups['$key'] ??= []).add(conn);
      }
      rawItems = groups.entries.map((group) {
        final rows = group.value;
        int sum(String field) =>
            rows.fold<int>(0, (n, row) => n + (row[field] as int? ?? 0));
        final byOutbound = <String, int>{};
        for (final row in rows) {
          final line = '${row['outbound'] ?? ''}';
          byOutbound[line] =
              (byOutbound[line] ?? 0) +
              (row['bytes_up'] as int? ?? 0) +
              (row['bytes_down'] as int? ?? 0);
        }
        return _demoBreakdownItem(
          key: group.key,
          up: sum('bytes_up') * rangeScale,
          down: sum('bytes_down') * rangeScale,
          upBps: sum('speed_up_bps'),
          downBps: sum('speed_down_bps'),
          active: rows.where((row) => row['closed_millis'] == null).length,
          total: rows.length * rangeScale,
          avgDial: sum('dial_latency_ms') ~/ rows.length,
          primaryOutbound: byOutbound.entries
              .reduce((a, b) => a.value >= b.value ? a : b)
              .key,
        );
      }).toList();
    }

    int rank(Map<String, dynamic> item) => switch (sort) {
      'speed' => (item['up_bps'] as int) + (item['down_bps'] as int),
      'conns' => item['total_conns'] as int,
      'up' => item['bytes_up'] as int,
      'down' => item['bytes_down'] as int,
      _ => item['total_bytes'] as int,
    };
    rawItems.sort((a, b) => rank(b).compareTo(rank(a)));
    var totalUp = 0;
    var totalDown = 0;
    for (final item in rawItems) {
      totalUp += (item['bytes_up'] as int);
      totalDown += (item['bytes_down'] as int);
    }
    final grand = totalUp + totalDown;
    for (final item in rawItems) {
      final total = item['total_bytes'] as int;
      item['share_pct'] = grand > 0 ? (total * 100.0 / grand) : 0.0;
    }
    return {
      'dim': dim,
      'range': range,
      if (ob.isNotEmpty) 'outbound': ob,
      'total_bytes_up': totalUp,
      'total_bytes_down': totalDown,
      'items': limit == 0 ? rawItems : rawItems.take(limit).toList(),
    };
  }

  Map<String, dynamic> _demoBreakdownItem({
    required String key,
    required int up,
    required int down,
    required int upBps,
    required int downBps,
    required int active,
    required int total,
    required int avgDial,
    int? rtt,
    String? primaryOutbound,
    Map<String, int>? billing,
  }) => {
    'key': key,
    'bytes_up': up,
    'bytes_down': down,
    'total_bytes': up + down,
    'up_bps': upBps,
    'down_bps': downBps,
    'peak_up_bps': upBps * 2,
    'peak_down_bps': downBps * 2,
    'share_pct': 0.0,
    'active_conns': active,
    'total_conns': total,
    'fail_count': 0,
    'avg_dial_ms': avgDial,
    'last_rtt_ms': rtt,
    'billing_bytes_up': billing?['up'] ?? 0,
    'billing_bytes_down': billing?['down'] ?? 0,
    'billing_reset_at': billing?['reset_at'] ?? 0,
    'primary_outbound': primaryOutbound ?? key,
  };

  @override
  Future<Map<String, dynamic>> metricsHistory({
    required String scopeType,
    String scopeKey = 'all',
    String range = '1h',
  }) async => {
    'scope_type': scopeType,
    'scope_key': scopeKey,
    'range': range,
    'points': _demoSeries(30, baseUp: 54000, baseDown: 720000),
  };

  @override
  Future<Map<String, dynamic>> metricsReset({
    required String target,
    String? key,
  }) async {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    switch (target) {
      case 'closed_conns':
        _closedConns.clear();
      case 'history':
        _historyCleared = true;
        _dbSizeBytes = 16384;
      case 'all':
        _historyCleared = true;
        _closedConns.clear();
        _dbSizeBytes = 16384;
        for (final entry in _outboundBilling.values) {
          entry['up'] = 0;
          entry['down'] = 0;
          entry['reset_at'] = now;
        }
      case 'outbound_counter':
        if (key != null && _outboundBilling.containsKey(key)) {
          _outboundBilling[key] = {'up': 0, 'down': 0, 'reset_at': now};
        }
    }
    return {'target': target, 'key': key, 'db_size_bytes': _dbSizeBytes};
  }

  @override
  Future<Map<String, dynamic>> metricsConfigSet({
    bool? enabled,
    bool? recordDomains,
    bool? recordProcesses,
    int? minutelyRetentionHours,
    int? hourlyRetentionDays,
    int? dailyRetentionDays,
    int? maxDbSizeMb,
  }) async {
    if (enabled != null) _metricsEnabled = enabled;
    if (recordDomains != null) _recordDomains = recordDomains;
    if (recordProcesses != null) _recordProcesses = recordProcesses;
    if (minutelyRetentionHours != null) {
      _minutelyRetentionHours = minutelyRetentionHours;
    }
    if (hourlyRetentionDays != null) {
      _hourlyRetentionDays = hourlyRetentionDays;
    }
    if (dailyRetentionDays != null) _dailyRetentionDays = dailyRetentionDays;
    if (maxDbSizeMb != null) _maxDbSizeMb = maxDbSizeMb;
    return {
      'enabled': _metricsEnabled,
      'retention': {
        'minutely_retention_hours': _minutelyRetentionHours,
        'hourly_retention_days': _hourlyRetentionDays,
        'daily_retention_days': _dailyRetentionDays,
        'max_db_size_mb': _maxDbSizeMb,
        'record_domains': _recordDomains,
        'record_processes': _recordProcesses,
      },
    };
  }

  @override
  Future<List<Map<String, dynamic>>> closedConns({int limit = 200}) async =>
      _closedConns
          .take(limit)
          .map((c) => Map<String, dynamic>.from(c))
          .toList();

  @override
  Future<Map<String, dynamic>> discoverActive() async => {
    'apps': [
      {
        'name': 'Cursor',
        'rule': 'PROCESS-NAME,Cursor',
        'executable': '/Applications/Cursor.app/Contents/MacOS/Cursor',
        'active_conns': 3,
        'recent_conns': 12,
        'current_outbound': 'OpenClash-ET',
        'sources': ['active_conn', 'system'],
        'is_system': false,
      },
      {
        'name': 'Google Chrome',
        'rule': 'PROCESS-NAME,Google Chrome',
        'executable':
            '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        'active_conns': 5,
        'recent_conns': 24,
        'current_outbound': 'Direct',
        'sources': ['active_conn', 'recent', 'system'],
        'is_system': false,
      },
      {
        'name': 'Slack',
        'rule': 'PROCESS-NAME,Slack',
        'executable': '/Applications/Slack.app/Contents/MacOS/Slack',
        'active_conns': 1,
        'recent_conns': 4,
        'current_outbound': 'Direct',
        'sources': ['recent', 'system'],
        'is_system': false,
      },
      {
        'name': 'mDNSResponder',
        'rule': 'PROCESS-NAME,mDNSResponder',
        'executable': '/usr/sbin/mDNSResponder',
        'active_conns': 0,
        'recent_conns': 0,
        'sources': ['system'],
        'is_system': true,
      },
    ],
    'domains': [
      {
        'domain': 'openai.com',
        'rule': 'DOMAIN-SUFFIX,openai.com',
        'subdomains': ['api.openai.com', 'chatgpt.com'],
        'active_conns': 2,
        'recent_conns': 8,
        'current_outbound': 'OpenClash-ET',
        'sources': ['active_conn'],
      },
      {
        'domain': 'github.com',
        'rule': 'DOMAIN-SUFFIX,github.com',
        'subdomains': ['api.github.com', 'gist.github.com'],
        'active_conns': 1,
        'recent_conns': 6,
        'current_outbound': 'Direct',
        'sources': ['active_conn', 'recent'],
      },
      {
        'domain': 'google.com',
        'rule': 'DOMAIN-SUFFIX,google.com',
        'subdomains': ['www.google.com'],
        'active_conns': 0,
        'recent_conns': 3,
        'current_outbound': 'Direct',
        'sources': ['recent'],
      },
    ],
  };

  Future<Map<String, dynamic>> Function(
    String target, {
    int durationSecs,
    int streams,
    String mode,
  })?
  onNetSpeedtest;

  @override
  Future<Map<String, dynamic>> netSpeedtest(
    String target, {
    int durationSecs = 3,
    int streams = 4,
    String mode = 'both',
  }) async {
    if (onNetSpeedtest != null) {
      return onNetSpeedtest!(
        target,
        durationSecs: durationSecs,
        streams: streams,
        mode: mode,
      );
    }
    if (!_overlayEnabled) {
      throw const DaemonException('组网尚未启动，无法测速');
    }
    final normalized = target.trim();
    if (normalized.isEmpty) {
      throw const DaemonException('测速目标不能为空，请传入虚拟 IP 或节点名');
    }
    final localVip = _virtualIpv4.split('/').first;
    if (normalized == localVip) {
      throw const DaemonException('不能对本机执行测速');
    }
    final peer = _peers.cast<Map<String, dynamic>?>().firstWhere(
      (item) =>
          item != null &&
          (item['vip'] == normalized ||
              '${item['hostname'] ?? ''}'.toLowerCase() ==
                  normalized.toLowerCase()),
      orElse: () => null,
    );
    if (peer == null) {
      throw const DaemonException('未找到在线节点');
    }
    final isRelay = peer['route_kind'] == 'relay';
    final baseRtt =
        (peer['latency_ms'] as num?)?.toDouble() ?? (isRelay ? 68.0 : 9.6);
    final upMbps = isRelay ? 28.4 : 124.6;
    final downMbps = isRelay ? 34.8 : 142.3;
    final elapsedMs = durationSecs * 1000 + 18;
    return <String, dynamic>{
      'target_vip': '${peer['vip'] ?? normalized}',
      'hostname': peer['hostname'],
      'topology_snapshot': {
        'route_cost': switch (peer['route_kind']) {
          'direct' => 'p2p',
          'relay' => 'relay',
          _ => null,
        },
        'next_hop': isRelay ? peer['route_next_hop_id']?.toString() : null,
        'tunnel_proto': peer['tunnel_proto'] ?? 'udp',
      },
      'mode': mode,
      'duration_secs': durationSecs,
      'streams': streams,
      'rtt': {
        'samples': 10,
        'min_ms': (baseRtt * 0.92).clamp(0.5, 9999.0),
        'avg_ms': baseRtt,
        'max_ms': baseRtt * 1.14,
        'jitter_ms': isRelay ? 4.2 : 0.4,
      },
      if (mode == 'both' || mode == 'upload')
        'upload': {
          'bytes': ((upMbps * 1000000 / 8) * durationSecs).round(),
          'elapsed_ms': elapsedMs,
          'mbps': upMbps,
        },
      if (mode == 'both' || mode == 'download')
        'download': {
          'bytes': ((downMbps * 1000000 / 8) * durationSecs).round(),
          'elapsed_ms': elapsedMs,
          'mbps': downMbps,
        },
    };
  }
}
