import 'dart:async';

import 'package:flutter/material.dart';

import 'daemon_client.dart';

const _ink = Color(0xFF142231);
const _muted = Color(0xFF637486);
const _accent = Color(0xFF277A71);
const _canvas = Color(0xFFF5F8F7);

class ZnetApp extends StatelessWidget {
  const ZnetApp({super.key, required this.client, this.demoClient});
  final DaemonClient client;
  final DaemonClient? demoClient;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'z-net',
    debugShowCheckedModeBanner: false,
    theme: ThemeData(
      useMaterial3: true,
      scaffoldBackgroundColor: _canvas,
      colorScheme: ColorScheme.fromSeed(
        seedColor: _accent,
        surface: Colors.white,
      ),
      textTheme: Theme.of(
        context,
      ).textTheme.apply(bodyColor: _ink, displayColor: _ink),
      cardTheme: CardThemeData(
        color: Colors.white,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: const BorderSide(color: Color(0xFFE5ECEA)),
        ),
      ),
    ),
    home: Dashboard(client: client, demoClient: demoClient),
  );
}

class Dashboard extends StatefulWidget {
  const Dashboard({super.key, required this.client, this.demoClient});
  final DaemonClient client;
  final DaemonClient? demoClient;
  @override
  State<Dashboard> createState() => _DashboardState();
}

class _DashboardState extends State<Dashboard> {
  late DaemonClient _client = widget.client;
  int _page = 0;
  bool _loading = true;
  bool _busy = false;
  String? _error;
  String? _notice;
  String _query = '';
  String _sceneFilter = 'all';
  Map<String, dynamic> _status = {};
  List<Map<String, dynamic>> _scenes = [];
  List<Map<String, dynamic>> _routes = [];
  List<Map<String, dynamic>> _conns = [];
  List<Map<String, dynamic>> _groups = [];
  Timer? _poll;
  int _refreshVersion = 0;

  static const _titles = ['总览', '场景', '出口与测速', '实时连接'];
  static const _icons = [
    Icons.dashboard_outlined,
    Icons.tune,
    Icons.speed,
    Icons.list_alt,
  ];

  @override
  void initState() {
    super.initState();
    _refresh();
    _poll = Timer.periodic(
      const Duration(seconds: 3),
      (_) => _refresh(silent: true),
    );
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  Future<void> _refresh({bool silent = false}) async {
    if (silent && _busy) return;
    final version = ++_refreshVersion;
    if (!silent && mounted) setState(() => _loading = true);
    try {
      final results = await Future.wait<Object>([
        _client.status(),
        _client.sceneList(),
        _client.netRoutes(),
        _client.conns(),
      ]);
      if (!mounted || version != _refreshVersion) return;
      setState(() {
        _status = results[0] as Map<String, dynamic>;
        _scenes = results[1] as List<Map<String, dynamic>>;
        _routes = results[2] as List<Map<String, dynamic>>;
        _conns = results[3] as List<Map<String, dynamic>>;
        _error = null;
        _loading = false;
      });
    } catch (e) {
      if (!mounted || silent || version != _refreshVersion) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  Future<void> _mutate(
    Future<Map<String, dynamic>> Function() action,
    String Function(Map<String, dynamic>) notice,
  ) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final result = await action();
      if (!mounted) return;
      setState(() {
        _notice = notice(result);
        _error = null;
      });
      await _refresh();
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _test() async {
    await _mutate(() => _client.urltest(), (r) {
      _groups = DaemonProtocol.objects(r['groups']);
      return '测速已完成';
    });
  }

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final desktop = constraints.maxWidth >= 760;
      final content = _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null && _status.isEmpty
          ? _offline()
          : SingleChildScrollView(
              child: Center(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 980),
                  child: Padding(
                    padding: EdgeInsets.all(desktop ? 32 : 18),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          _titles[_page],
                          style: Theme.of(context).textTheme.headlineMedium
                              ?.copyWith(fontWeight: FontWeight.w700),
                        ),
                        const SizedBox(height: 5),
                        Text(
                          [
                            '组网与设备状态',
                            '为常用线路设定清晰的开关',
                            '选择默认出口并查看节点延迟',
                            '查看当前流量走向',
                          ][_page],
                          style: const TextStyle(color: _muted),
                        ),
                        if (_error != null) ...[
                          const SizedBox(height: 14),
                          _banner(_error!, error: true),
                        ],
                        if (_notice != null) ...[
                          const SizedBox(height: 14),
                          _banner(_notice!),
                        ],
                        const SizedBox(height: 24),
                        switch (_page) {
                          0 => _overview(),
                          1 => _sceneView(),
                          2 => _exitView(),
                          _ => _connectionsView(),
                        },
                      ],
                    ),
                  ),
                ),
              ),
            );
      return Scaffold(
        body: SafeArea(
          child: Row(
            children: [
              if (desktop) _sidebar(),
              Expanded(child: content),
            ],
          ),
        ),
        bottomNavigationBar: desktop
            ? null
            : NavigationBar(
                selectedIndex: _page,
                onDestinationSelected: (i) => setState(() {
                  _page = i;
                  _error = null;
                  _notice = null;
                }),
                destinations: List.generate(
                  4,
                  (i) => NavigationDestination(
                    icon: Icon(_icons[i]),
                    label: _titles[i],
                  ),
                ),
              ),
      );
    },
  );

  Widget _sidebar() => Material(
    color: Colors.white,
    child: Container(
      width: 210,
      decoration: const BoxDecoration(
        border: Border(right: BorderSide(color: Color(0xFFE5ECEA))),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Padding(
            padding: EdgeInsets.fromLTRB(24, 30, 16, 32),
            child: Row(
              children: [
                Icon(Icons.hub_outlined, color: _accent),
                SizedBox(width: 12),
                Text(
                  'z-net',
                  style: TextStyle(fontSize: 23, fontWeight: FontWeight.bold),
                ),
              ],
            ),
          ),
        ...List.generate(
          4,
          (i) => Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 2),
            child: ListTile(
              leading: Icon(_icons[i]),
              title: Text(_titles[i]),
              selected: _page == i,
              selectedTileColor: const Color(0xFFEAF4F0),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
              ),
              onTap: () => setState(() {
                _page = i;
                _error = null;
                _notice = null;
              }),
            ),
          ),
        ),
        const Spacer(),
        Padding(
          padding: const EdgeInsets.all(20),
          child: Text(
            '控制面板 · ${_status['phase'] ?? '离线'}',
            style: const TextStyle(color: _muted, fontSize: 12),
          ),
        ),
      ],
    ),
    ),
  );

  Widget _banner(String text, {bool error = false}) => Container(
    width: double.infinity,
    padding: const EdgeInsets.all(14),
    decoration: BoxDecoration(
      color: error ? const Color(0xFFFFF0EC) : const Color(0xFFE6F4EE),
      borderRadius: BorderRadius.circular(12),
    ),
    child: Text(
      text,
      style: TextStyle(color: error ? const Color(0xFF9B3E2D) : _accent),
    ),
  );

  Widget _offline() => Center(
    child: Padding(
      padding: const EdgeInsets.all(24),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.wifi_off_outlined, size: 50, color: _muted),
          const SizedBox(height: 16),
          const Text(
            '无法连接 znet daemon',
            style: TextStyle(fontSize: 20, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          Text(
            _error ?? '',
            textAlign: TextAlign.center,
            style: const TextStyle(color: _muted),
          ),
          const SizedBox(height: 18),
          Wrap(
            spacing: 12,
            children: [
              OutlinedButton(onPressed: _refresh, child: const Text('重试')),
              if (widget.demoClient != null)
                FilledButton(
                  onPressed: () {
                    setState(() {
                      _client = widget.demoClient!;
                      _error = null;
                      _loading = true;
                    });
                    _refresh();
                  },
                  child: const Text('体验演示'),
                ),
            ],
          ),
        ],
      ),
    ),
  );

  Widget _section(String title, Widget body) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        title,
        style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 12),
      body,
      const SizedBox(height: 24),
    ],
  );

  Widget _card(Widget child) => Card(
    child: Padding(padding: const EdgeInsets.all(20), child: child),
  );

  Widget _overview() {
    final peers = DaemonProtocol.objects(_status['peers'] ?? []);
    final homes = _routes.where((r) => r['kind'] == 'home-subnet').toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _section(
          '本机组网',
          _card(
            Wrap(
              spacing: 36,
              runSpacing: 14,
              children: [
                _metric(
                  '连接状态',
                  _status['phase'] == 'running'
                      ? '已连接'
                      : '${_status['phase'] ?? '未知'}',
                ),
                _metric('本机 VIP', '${_status['virtual_ipv4'] ?? '未分配'}'),
                _metric('对端设备', '${peers.length} 台'),
                _metric('活跃连接', '${_status['connections'] ?? 0} 条'),
              ],
            ),
          ),
        ),
        _section(
          '对端设备',
          peers.isEmpty
              ? _card(const Text('暂无对端设备'))
              : Column(
                  children: peers
                      .map(
                        (peer) => _card(
                          Row(
                            children: [
                              const CircleAvatar(
                                backgroundColor: Color(0xFFEAF4F0),
                                child: Icon(
                                  Icons.devices_outlined,
                                  color: _accent,
                                ),
                              ),
                              const SizedBox(width: 14),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      '${peer['hostname']}',
                                      style: const TextStyle(
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    Text(
                                      '${peer['vip'] ?? '无 VIP'} · ${peer['cost']}',
                                      style: const TextStyle(color: _muted),
                                    ),
                                  ],
                                ),
                              ),
                              Text(
                                peer['latency_ms'] == null
                                    ? '—'
                                    : '${peer['latency_ms']} ms',
                                style: const TextStyle(color: _accent),
                              ),
                            ],
                          ),
                        ),
                      )
                      .toList(),
                ),
        ),
        _section(
          '家庭网段',
          homes.isEmpty
              ? _card(const Text('暂无家庭网段'))
              : Column(
                  children: homes
                      .map(
                        (route) => _card(
                          Row(
                            children: [
                              const Icon(Icons.home_outlined, color: _accent),
                              const SizedBox(width: 12),
                              Expanded(child: Text('${route['cidr']}')),
                              Text(
                                '经 ${route['via_vip'] ?? route['via_peer']}',
                                style: const TextStyle(color: _muted),
                              ),
                            ],
                          ),
                        ),
                      )
                      .toList(),
                ),
        ),
      ],
    );
  }

  Widget _metric(String label, String value) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(label, style: const TextStyle(color: _muted, fontSize: 13)),
      const SizedBox(height: 5),
      Text(
        value,
        style: const TextStyle(fontSize: 21, fontWeight: FontWeight.w700),
      ),
    ],
  );

  Widget _sceneView() => Column(
    children: _scenes
        .map(
          (scene) => _card(
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${scene['name']}',
                        style: const TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 5),
                      Text(
                        '线路 · ${scene['outbound']}',
                        style: const TextStyle(color: _muted),
                      ),
                      const SizedBox(height: 8),
                      Text(
                        scene['enabled'] == true ? '已生效' : '已关闭',
                        style: TextStyle(
                          color: scene['enabled'] == true ? _accent : _muted,
                        ),
                      ),
                    ],
                  ),
                ),
                Switch(
                  key: Key('scene-${scene['id']}'),
                  value: scene['enabled'] == true,
                  onChanged: _busy
                      ? null
                      : (value) => _mutate(
                          () => _client.sceneToggle(
                            '${scene['id']}',
                            enabled: value,
                          ),
                          (result) =>
                              '${scene['name']}已${value ? '开启' : '关闭'} · 收敛断开 ${result['connections_cancelled'] ?? 0} 条连接',
                        ),
                ),
              ],
            ),
          ),
        )
        .toList(),
  );

  Widget _exitView() {
    final exit = '${_status['exit'] ?? '未设置'}';
    final choices = <String>{exit, ..._scenes.map((s) => '${s['outbound']}')}
      ..remove('未设置');
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _section(
          '默认出口',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('未命中场景规则的流量使用此线路', style: TextStyle(color: _muted)),
                const SizedBox(height: 14),
                DropdownButtonFormField<String>(
                  key: const Key('exit-select'),
                  initialValue: choices.contains(exit) ? exit : null,
                  decoration: const InputDecoration(
                    labelText: '当前出口',
                    border: OutlineInputBorder(),
                  ),
                  items: choices
                      .map(
                        (choice) => DropdownMenuItem(
                          value: choice,
                          child: Text(choice),
                        ),
                      )
                      .toList(),
                  onChanged: _busy
                      ? null
                      : (value) {
                          if (value != null) {
                            _mutate(
                              () => _client.exitSet(value),
                              (_) => '默认出口已切换为 $value',
                            );
                          }
                        },
                ),
              ],
            ),
          ),
        ),
        _section(
          'URLTest 节点',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Align(
                  alignment: Alignment.centerLeft,
                  child: FilledButton.icon(
                    key: const Key('urltest-button'),
                    onPressed: _busy ? null : _test,
                    icon: const Icon(Icons.refresh),
                    label: const Text('一键重测'),
                  ),
                ),
                const SizedBox(height: 12),
                if (_groups.isEmpty)
                  const Text('点击重测以获取节点延迟', style: TextStyle(color: _muted)),
                ..._groups.expand(
                  (group) => [
                    Text(
                      '${group['name']} · 最快 ${group['fastest'] ?? '暂无'}',
                      style: const TextStyle(fontWeight: FontWeight.w600),
                    ),
                    ...DaemonProtocol.objects(group['nodes'] ?? []).map(
                      (node) => ListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Text('${node['name']}'),
                        trailing: Text(
                          node['latency_ms'] == null
                              ? '不可用'
                              : '${node['latency_ms']} ms',
                          style: const TextStyle(color: _accent),
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _connectionsView() {
    final filtered = _conns.where((conn) {
      final sceneMatches =
          _sceneFilter == 'all' || conn['scene'] == _sceneFilter;
      final query = _query.toLowerCase();
      return sceneMatches &&
          ('${conn['target']} ${conn['scene']} ${conn['outbound']}')
              .toLowerCase()
              .contains(query);
    }).toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            SizedBox(
              width: 280,
              child: TextField(
                key: const Key('connection-search'),
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.search),
                  labelText: '搜索目标或线路',
                  border: OutlineInputBorder(),
                ),
                onChanged: (value) => setState(() => _query = value),
              ),
            ),
            SizedBox(
              width: 210,
              child: DropdownButtonFormField<String>(
                key: const Key('scene-filter'),
                initialValue: _sceneFilter,
                decoration: const InputDecoration(
                  labelText: '场景',
                  border: OutlineInputBorder(),
                ),
                items: [
                  const DropdownMenuItem(value: 'all', child: Text('全部场景')),
                  ..._scenes.map(
                    (scene) => DropdownMenuItem(
                      value: '${scene['id']}',
                      child: Text('${scene['name']}'),
                    ),
                  ),
                ],
                onChanged: (value) =>
                    setState(() => _sceneFilter = value ?? 'all'),
              ),
            ),
          ],
        ),
        const SizedBox(height: 18),
        Text('${filtered.length} 条活跃连接', style: const TextStyle(color: _muted)),
        const SizedBox(height: 10),
        if (filtered.isEmpty) _card(const Text('没有符合条件的连接')),
        ...filtered.map(
          (conn) => _card(
            Row(
              children: [
                const Icon(Icons.arrow_outward, color: _accent),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${conn['target']}',
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '场景 · ${_sceneName(conn['scene'])}    线路 · ${conn['outbound'] ?? '默认'}',
                        style: const TextStyle(color: _muted),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  String _sceneName(Object? id) {
    for (final scene in _scenes) {
      if (scene['id'] == id) return '${scene['name']}';
    }
    return id?.toString() ?? '默认';
  }
}
