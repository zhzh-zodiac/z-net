import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'daemon_client.dart';
import 'theme.dart';

class ZnetApp extends StatefulWidget {
  const ZnetApp({super.key, required this.client, this.demoClient});
  final DaemonClient client;
  final DaemonClient? demoClient;

  @override
  State<ZnetApp> createState() => _ZnetAppState();
}

class _ZnetAppState extends State<ZnetApp> {
  ThemeMode mode = ThemeMode.system;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'z-net',
    debugShowCheckedModeBanner: false,
    theme: znetTheme(Brightness.light),
    darkTheme: znetTheme(Brightness.dark),
    themeMode: mode,
    home: Dashboard(
      client: widget.client,
      demoClient: widget.demoClient,
      themeMode: mode,
      onThemeChanged: (next) => setState(() => mode = next),
    ),
  );
}

class Dashboard extends StatefulWidget {
  const Dashboard({
    super.key,
    required this.client,
    this.demoClient,
    this.themeMode = ThemeMode.system,
    this.onThemeChanged,
  });
  final DaemonClient client;
  final DaemonClient? demoClient;
  final ThemeMode themeMode;
  final ValueChanged<ThemeMode>? onThemeChanged;

  @override
  State<Dashboard> createState() => _DashboardState();
}

class _DashboardState extends State<Dashboard> {
  final _scaffold = GlobalKey<ScaffoldState>();
  late DaemonClient _client = widget.client;
  bool _demo = false;
  bool _loading = true;
  bool _busy = false;
  bool _testing = false;
  int _page = 0;
  int _version = 0;
  String? _loadError;
  String _query = '';
  String _filter = 'all';
  Map<String, dynamic> _status = {};
  List<Map<String, dynamic>> _scenes = [];
  List<Map<String, dynamic>> _routes = [];
  List<Map<String, dynamic>> _conns = [];
  List<Map<String, dynamic>> _groups = [];
  Map<String, dynamic>? _snapshot;
  Map<String, dynamic>? _editing;
  String _draftOutbound = '';
  List<String> _draftRules = [];
  final _ruleInput = TextEditingController();
  Timer? _poll;

  static const _titles = ['主控台', '组网与设备', '实时连接', '同步与设置'];
  static const _shortTitles = ['主控台', '组网', '连接', '设置'];
  static const _icons = [
    Icons.dashboard_outlined,
    Icons.hub_outlined,
    Icons.route_outlined,
    Icons.settings_outlined,
  ];

  @override
  void initState() {
    super.initState();
    _refresh();
    _poll = Timer.periodic(const Duration(seconds: 5), (_) {
      if (!_busy) _refresh(silent: true);
    });
  }

  @override
  void dispose() {
    _poll?.cancel();
    _ruleInput.dispose();
    super.dispose();
  }

  void _toast(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(message),
          duration: const Duration(seconds: 3),
          behavior: SnackBarBehavior.floating,
        ),
      );
  }

  Future<void> _refresh({bool silent = false}) async {
    final version = ++_version;
    if (!silent && mounted) setState(() => _loading = true);
    try {
      final result = await Future.wait<Object>([
        _client.status(),
        _client.sceneList(),
        _client.netRoutes(),
        _client.conns(),
      ]);
      if (!mounted || version != _version) return;
      setState(() {
        _status = result[0] as Map<String, dynamic>;
        _scenes = result[1] as List<Map<String, dynamic>>;
        _routes = result[2] as List<Map<String, dynamic>>;
        _conns = result[3] as List<Map<String, dynamic>>;
        _loadError = null;
        _loading = false;
      });
    } catch (error) {
      if (!mounted || version != _version || silent) return;
      setState(() {
        _loadError = error.toString();
        _loading = false;
      });
      if (_status.isNotEmpty) _toast('刷新失败：$error');
    }
  }

  Future<void> _action(
    Future<Map<String, dynamic>> Function() run,
    String Function(Map<String, dynamic>) success,
  ) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final result = await run();
      if (!mounted) return;
      _toast(success(result));
      await _refresh(silent: true);
    } catch (error) {
      _toast('操作失败：$error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _runTest() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _testing = true;
    });
    try {
      final result = await _client.urltest();
      if (!mounted) return;
      setState(() => _groups = DaemonProtocol.objects(result['groups']));
      _toast('测速已完成');
    } catch (error) {
      _toast('测速失败：$error');
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _testing = false;
        });
      }
    }
  }

  Future<void> _switchDemo(bool value) async {
    if (value && widget.demoClient == null) return;
    ++_version;
    setState(() {
      _demo = value;
      _client = value ? widget.demoClient! : widget.client;
      _status = {};
      _snapshot = null;
      _groups = [];
    });
    await _refresh();
    _toast(value ? '已进入演示模式' : '已返回本机 daemon');
  }

  String get _phase => switch (_status['phase']) {
    'running' => '已接管',
    'degraded' => '仅控制面（空跑）',
    'starting' => '正在连接',
    'stopping' => '正在停止',
    _ => '未连接',
  };

  List<String> get _outbounds {
    final names = <String>{
      if (_status['exit'] is String) _status['exit'] as String,
      ..._scenes.map((scene) => '${scene['outbound']}'),
    };
    final snapshot = _snapshot;
    if (snapshot != null) {
      for (final outbound in DaemonProtocol.objects(
        snapshot['outbounds'] ?? [],
      )) {
        names.add('${outbound['name']}');
      }
      for (final group in DaemonProtocol.objects(snapshot['urltest'] ?? [])) {
        names.add('${group['name']}');
      }
      for (final line in DaemonProtocol.objects(
        snapshot['shared_lines'] ?? [],
      )) {
        names.add('${line['name']}');
      }
    }
    names.remove('null');
    return names.toList();
  }

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, size) {
      final desktop = size.maxWidth >= 700;
      final theme = Theme.of(context);
      return Scaffold(
        key: _scaffold,
        endDrawer: _editing == null
            ? null
            : SizedBox(width: 380, child: _editDrawer()),
        body: SafeArea(
          child: Row(
            children: [
              if (desktop) _sidebar(),
              Expanded(
                child: _loading && _status.isEmpty
                    ? const Center(child: CircularProgressIndicator())
                    : _loadError != null && _status.isEmpty
                    ? _offline()
                    : SingleChildScrollView(
                        child: Center(
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 1040),
                            child: Padding(
                              padding: const EdgeInsets.all(20),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Row(
                                    children: [
                                      Expanded(
                                        child: Text(
                                          _titles[_page],
                                          style: theme.textTheme.headlineSmall
                                              ?.copyWith(
                                                fontWeight: FontWeight.w700,
                                              ),
                                        ),
                                      ),
                                      if (_demo)
                                        _pill(
                                          '演示模式',
                                          theme.colorScheme.primary,
                                        ),
                                    ],
                                  ),
                                  const SizedBox(height: 18),
                                  switch (_page) {
                                    0 => _console(desktop),
                                    1 => _network(),
                                    2 => _connections(desktop),
                                    _ => _settings(),
                                  },
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
              ),
            ],
          ),
        ),
        bottomNavigationBar: desktop
            ? null
            : NavigationBar(
                selectedIndex: _page,
                onDestinationSelected: (index) => setState(() => _page = index),
                destinations: List.generate(
                  4,
                  (index) => NavigationDestination(
                    icon: Icon(_icons[index]),
                    label: _shortTitles[index],
                  ),
                ),
              ),
      );
    },
  );

  Widget _sidebar() {
    final theme = Theme.of(context);
    return Material(
      color: theme.colorScheme.surface,
      child: Container(
        width: 184,
        decoration: BoxDecoration(
          border: Border(right: BorderSide(color: theme.dividerColor)),
        ),
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 25, 12, 28),
              child: Row(
                children: [
                  Icon(Icons.hub, color: theme.colorScheme.primary),
                  const SizedBox(width: 9),
                  const Text(
                    'z-net',
                    style: TextStyle(fontSize: 22, fontWeight: FontWeight.w700),
                  ),
                ],
              ),
            ),
            ...List.generate(
              4,
              (index) => Padding(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                child: ListTile(
                  dense: true,
                  leading: Icon(_icons[index], size: 20),
                  title: Text(
                    _titles[index],
                    style: const TextStyle(fontSize: 13),
                  ),
                  selected: _page == index,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(8),
                  ),
                  onTap: () => setState(() => _page = index),
                ),
              ),
            ),
            const Spacer(),
            const Divider(height: 1),
            Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(
                        Icons.circle,
                        size: 9,
                        color: latencyColor(
                          context,
                          _phase == '已接管' ? 20 : 180,
                        ),
                      ),
                      const SizedBox(width: 7),
                      Expanded(
                        child: Text(
                          _phase,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 5),
                  Text(
                    '${_status['virtual_ipv4'] ?? '未分配虚拟 IP'}',
                    style: tabular.copyWith(fontSize: 11),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _offline() => Center(
    child: Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.wifi_off_outlined, size: 44),
          const SizedBox(height: 12),
          const Text(
            '无法连接本机服务',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 5),
          Text(_loadError ?? '', textAlign: TextAlign.center),
          const SizedBox(height: 15),
          Wrap(
            spacing: 8,
            children: [
              OutlinedButton(onPressed: _refresh, child: const Text('重试')),
              if (widget.demoClient != null)
                FilledButton(
                  onPressed: () => _switchDemo(true),
                  child: const Text('体验演示'),
                ),
            ],
          ),
        ],
      ),
    ),
  );

  Widget _section(String title, Widget body, {Widget? action}) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      Row(
        children: [
          Expanded(
            child: Text(
              title,
              style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
            ),
          ),
          ?action,
        ],
      ),
      const SizedBox(height: 10),
      body,
      const SizedBox(height: 20),
    ],
  );

  Widget _card(Widget child, {EdgeInsets padding = const EdgeInsets.all(16)}) =>
      Card(
        child: Padding(padding: padding, child: child),
      );

  Widget _pill(String text, Color color) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.12),
      borderRadius: BorderRadius.circular(50),
    ),
    child: Text(
      text,
      style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w600),
    ),
  );

  Widget _console(bool desktop) {
    final theme = Theme.of(context);
    final peers = DaemonProtocol.objects(_status['peers'] ?? []);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _card(
          Row(
            children: [
              Icon(
                Icons.circle,
                size: 11,
                color: _status['phase'] == 'running'
                    ? theme.colorScheme.primary
                    : latencyColor(context, 180),
              ),
              const SizedBox(width: 10),
              _pill(
                _phase,
                _status['phase'] == 'running'
                    ? theme.colorScheme.primary
                    : latencyColor(context, 180),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  '${_status['virtual_ipv4'] ?? '未分配虚拟 IP'} · ${peers.length} 台设备',
                  overflow: TextOverflow.ellipsis,
                  style: tabular.copyWith(fontSize: 12),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 20),
        _section(
          '快捷场景',
          LayoutBuilder(
            builder: (context, size) {
              final columns = size.maxWidth >= 470 ? 2 : 1;
              final gap = 10.0;
              return Wrap(
                spacing: gap,
                runSpacing: gap,
                children: _scenes
                    .map(
                      (scene) => SizedBox(
                        width: (size.maxWidth - gap * (columns - 1)) / columns,
                        child: _sceneCard(scene),
                      ),
                    )
                    .toList(),
              );
            },
          ),
        ),
        _section(
          '默认出口与测速',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: _outbounds
                        .map(
                          (name) => Padding(
                            padding: const EdgeInsets.only(right: 8),
                            child: ChoiceChip(
                              key: Key('exit-$name'),
                              label: Text(name, style: tabular),
                              selected: _status['exit'] == name,
                              onSelected: _busy
                                  ? null
                                  : (_) => _action(
                                      () => _client.exitSet(name),
                                      (_) => '默认出口已切换为 $name',
                                    ),
                            ),
                          ),
                        )
                        .toList(),
                  ),
                ),
                const SizedBox(height: 12),
                Divider(color: theme.dividerColor),
                Row(
                  children: [
                    const Expanded(
                      child: Text(
                        'URLTest 节点延迟',
                        style: TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ),
                    TextButton.icon(
                      key: const Key('urltest-button'),
                      onPressed: _busy ? null : _runTest,
                      icon: _testing
                          ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.refresh, size: 18),
                      label: const Text('一键测速'),
                    ),
                  ],
                ),
                if (_groups.isEmpty) const Text('点击一键测速查看节点延迟'),
                ..._groups.expand(
                  (group) => [
                    Text(
                      '${group['name']} · 最快 ${group['fastest'] ?? '暂无'}',
                      style: const TextStyle(fontSize: 12),
                    ),
                    const SizedBox(height: 6),
                    ...DaemonProtocol.objects(group['nodes'] ?? []).map((node) {
                      final ms = node['available'] == false
                          ? null
                          : node['latency_ms'];
                      return Padding(
                        padding: const EdgeInsets.symmetric(vertical: 4),
                        child: Row(
                          children: [
                            SizedBox(
                              width: desktop ? 160 : 112,
                              child: Text(
                                '${node['name']}',
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(fontSize: 12),
                              ),
                            ),
                            Expanded(
                              child: LinearProgressIndicator(
                                value: ms is num
                                    ? (1 - ms / 300).clamp(0.08, 1.0)
                                    : 0.02,
                                minHeight: 5,
                                backgroundColor: theme.dividerColor,
                                color: latencyColor(context, ms),
                                borderRadius: BorderRadius.circular(4),
                              ),
                            ),
                            SizedBox(
                              width: 70,
                              child: Text(
                                ms == null ? '不可用' : '$ms ms',
                                textAlign: TextAlign.right,
                                style: tabular.copyWith(
                                  color: latencyColor(context, ms),
                                  fontSize: 12,
                                ),
                              ),
                            ),
                          ],
                        ),
                      );
                    }),
                  ],
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _sceneCard(Map<String, dynamic> scene) {
    final enabled = scene['enabled'] == true;
    final active = _conns.where((conn) => conn['scene'] == scene['id']).length;
    final theme = Theme.of(context);
    return Card(
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(
          color: enabled
              ? theme.colorScheme.primary.withValues(alpha: 0.55)
              : theme.dividerColor,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(15),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  Icons.circle,
                  size: 8,
                  color: enabled
                      ? theme.colorScheme.primary
                      : theme.disabledColor,
                ),
                const SizedBox(width: 7),
                Expanded(
                  child: Text(
                    '${scene['name']}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                ),
                Switch(
                  key: Key('scene-${scene['id']}'),
                  value: enabled,
                  onChanged: _busy
                      ? null
                      : (value) => _action(
                          () => _client.sceneToggle(
                            '${scene['id']}',
                            enabled: value,
                          ),
                          (result) =>
                              '已${value ? '开启' : '关闭'}「${scene['name']}」，断开 ${result['connections_cancelled'] ?? 0} 条旧连接',
                        ),
                ),
              ],
            ),
            Text(
              '线路：${scene['outbound']}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: tabular.copyWith(fontSize: 12),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: Text(
                    '${(scene['rules'] as List?)?.length ?? 0} 条规则 · $active 条活跃连接',
                    style: tabular.copyWith(
                      fontSize: 11,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ),
                TextButton(
                  key: Key('edit-${scene['id']}'),
                  onPressed: () => _openEditor(scene),
                  child: const Text('编辑 ›'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _openEditor(Map<String, dynamic> scene) async {
    try {
      final snapshot = await _client.exportSnapshot();
      if (!mounted) return;
      setState(() {
        _snapshot = snapshot;
        _editing = scene;
        _draftOutbound = '${scene['outbound']}';
        _draftRules = List<String>.from(scene['rules'] ?? []);
        _ruleInput.clear();
      });
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _scaffold.currentState?.openEndDrawer();
      });
    } catch (error) {
      _toast('无法打开编辑：$error');
    }
  }

  Widget _editDrawer() {
    final scene = _editing!;
    final options = <String>{_draftOutbound, ..._outbounds}.toList();
    return Material(
      color: Theme.of(context).colorScheme.surface,
      child: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      '编辑「${scene['name']}」',
                      style: const TextStyle(
                        fontSize: 19,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                  IconButton(
                    onPressed: () => Navigator.pop(context),
                    icon: const Icon(Icons.close),
                  ),
                ],
              ),
              const SizedBox(height: 20),
              const Text('目标线路'),
              const SizedBox(height: 8),
              DropdownButtonFormField<String>(
                key: const Key('edit-outbound'),
                initialValue: _draftOutbound,
                items: options
                    .map(
                      (name) =>
                          DropdownMenuItem(value: name, child: Text(name)),
                    )
                    .toList(),
                onChanged: (value) =>
                    setState(() => _draftOutbound = value ?? _draftOutbound),
              ),
              const SizedBox(height: 20),
              const Text('域名后缀 / 进程名 / 规则'),
              const SizedBox(height: 8),
              Expanded(
                child: ListView(
                  children: _draftRules
                      .asMap()
                      .entries
                      .map(
                        (entry) => ListTile(
                          contentPadding: EdgeInsets.zero,
                          title: Text(
                            entry.value,
                            style: const TextStyle(fontSize: 13),
                          ),
                          trailing: IconButton(
                            tooltip: '删除规则',
                            onPressed: () =>
                                setState(() => _draftRules.removeAt(entry.key)),
                            icon: const Icon(Icons.close, size: 18),
                          ),
                        ),
                      )
                      .toList(),
                ),
              ),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      key: const Key('new-rule'),
                      controller: _ruleInput,
                      decoration: const InputDecoration(
                        hintText: 'DOMAIN-SUFFIX,example.com',
                      ),
                    ),
                  ),
                  IconButton(
                    key: const Key('add-rule'),
                    onPressed: () {
                      final value = _ruleInput.text.trim();
                      if (value.isEmpty) return;
                      setState(() {
                        _draftRules.add(value);
                        _ruleInput.clear();
                      });
                    },
                    icon: const Icon(Icons.add),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  key: const Key('save-scene'),
                  onPressed: _busy ? null : _saveScene,
                  child: const Text('保存并热生效'),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _saveScene() async {
    final snapshot = _snapshot;
    final editing = _editing;
    if (snapshot == null || editing == null) return;
    final copy = jsonDecode(jsonEncode(snapshot)) as Map<String, dynamic>;
    final scenes = DaemonProtocol.objects(copy['scenes']);
    final index = scenes.indexWhere((scene) => scene['id'] == editing['id']);
    if (index < 0) {
      _toast('快照中找不到该场景');
      return;
    }
    scenes[index] = {
      ...scenes[index],
      'outbound': _draftOutbound,
      'rules': List<String>.from(_draftRules),
    };
    copy['scenes'] = scenes;
    Navigator.pop(context);
    setState(() => _editing = null);
    await _action(
      () => _client.importSnapshot(copy),
      (_) => '「${editing['name']}」已保存并热生效',
    );
  }

  Widget _network() {
    final peers = DaemonProtocol.objects(_status['peers'] ?? []);
    final homes = _routes
        .where((route) => route['kind'] == 'home-subnet')
        .toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _section(
          '本机虚拟 IP',
          _card(
            Text(
              '${_status['virtual_ipv4'] ?? '未分配'}',
              style: tabular.copyWith(
                fontSize: 22,
                fontWeight: FontWeight.w700,
              ),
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
                        (peer) => Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: _card(
                            Row(
                              children: [
                                const Icon(Icons.devices_outlined),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        '${peer['hostname']}',
                                        style: const TextStyle(
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                      Text(
                                        '${peer['vip'] ?? '无虚拟 IP'}',
                                        style: tabular.copyWith(fontSize: 12),
                                      ),
                                    ],
                                  ),
                                ),
                                _pill(
                                  peer['cost'] == 'relay' ? '经中继' : 'P2P 直连',
                                  latencyColor(
                                    context,
                                    peer['cost'] == 'relay' ? 180 : 20,
                                  ),
                                ),
                                const SizedBox(width: 10),
                                Text(
                                  peer['latency_ms'] == null
                                      ? '—'
                                      : '${peer['latency_ms']} ms',
                                  style: tabular.copyWith(fontSize: 12),
                                ),
                              ],
                            ),
                          ),
                        ),
                      )
                      .toList(),
                ),
        ),
        _section(
          '家庭子网',
          homes.isEmpty
              ? _card(const Text('暂无家庭子网'))
              : Column(
                  children: homes
                      .map(
                        (route) => Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: _card(
                            Row(
                              children: [
                                const Icon(Icons.home_outlined),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Text(
                                    '${route['cidr']}',
                                    style: tabular,
                                  ),
                                ),
                                Text(
                                  '经 ${route['via_vip'] ?? route['via_peer']}',
                                  style: tabular.copyWith(fontSize: 12),
                                ),
                              ],
                            ),
                          ),
                        ),
                      )
                      .toList(),
                ),
        ),
      ],
    );
  }

  Widget _connections(bool desktop) {
    final query = _query.toLowerCase();
    final visible = _conns
        .where(
          (conn) =>
              (_filter == 'all' || conn['scene'] == _filter) &&
              '${conn['target']} ${conn['scene']} ${conn['outbound']}'
                  .toLowerCase()
                  .contains(query),
        )
        .toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: const Key('connection-search'),
          decoration: const InputDecoration(
            prefixIcon: Icon(Icons.search),
            hintText: '搜索目标或线路',
          ),
          onChanged: (value) => setState(() => _query = value),
        ),
        const SizedBox(height: 10),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            children: [
              _filterChip('all', '全部场景'),
              ..._scenes.map(
                (scene) => _filterChip('${scene['id']}', '${scene['name']}'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Text('${visible.length} 条活跃连接', style: tabular.copyWith(fontSize: 12)),
        const SizedBox(height: 10),
        if (visible.isEmpty) _card(const Text('没有符合条件的连接')),
        if (desktop && visible.isNotEmpty)
          _card(
            Column(
              children: [
                const Row(
                  children: [
                    Expanded(flex: 4, child: Text('目标')),
                    Expanded(flex: 2, child: Text('场景')),
                    Expanded(flex: 2, child: Text('实际线路')),
                  ],
                ),
                const Divider(),
                ...visible.map(
                  (conn) => Padding(
                    padding: const EdgeInsets.symmetric(vertical: 8),
                    child: Row(
                      children: [
                        Expanded(
                          flex: 4,
                          child: Text(
                            '${conn['target']}',
                            style: tabular.copyWith(fontSize: 12),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            _sceneName(conn['scene']),
                            style: const TextStyle(fontSize: 12),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            '${conn['outbound'] ?? '默认'}',
                            style: tabular.copyWith(fontSize: 12),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        if (!desktop)
          ...visible.map(
            (conn) => Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: _card(
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '${conn['target']}',
                      style: tabular.copyWith(fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 7),
                    Row(
                      children: [
                        _pill(
                          _sceneName(conn['scene']),
                          Theme.of(context).colorScheme.primary,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            '线路 ${conn['outbound'] ?? '默认'}',
                            style: tabular.copyWith(fontSize: 12),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
      ],
    );
  }

  Widget _filterChip(String id, String label) => Padding(
    padding: const EdgeInsets.only(right: 8),
    child: ChoiceChip(
      key: Key('filter-$id'),
      label: Text(label),
      selected: _filter == id,
      onSelected: (_) => setState(() => _filter = id),
    ),
  );

  String _sceneName(Object? id) {
    for (final scene in _scenes) {
      if (scene['id'] == id) return '${scene['name']}';
    }
    return id?.toString() ?? '默认';
  }

  Future<void> _export() async {
    try {
      final snapshot = await _client.exportSnapshot();
      if (!mounted) return;
      setState(() => _snapshot = snapshot);
      _toast('脱敏快照已生成');
    } catch (error) {
      _toast('导出失败：$error');
    }
  }

  Future<void> _showImport() async {
    String raw = '';
    bool replace = false;
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          title: const Text('导入配置快照'),
          content: SizedBox(
            width: 500,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  key: const Key('snapshot-input'),
                  onChanged: (value) => raw = value,
                  minLines: 6,
                  maxLines: 12,
                  decoration: const InputDecoration(hintText: '粘贴脱敏 JSON 快照'),
                ),
                CheckboxListTile(
                  title: const Text('替换现有可同步配置'),
                  value: replace,
                  onChanged: (value) =>
                      setDialogState(() => replace = value ?? false),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext),
              child: const Text('取消'),
            ),
            FilledButton(
              key: const Key('confirm-import'),
              onPressed: () async {
                try {
                  final snapshot = jsonDecode(raw);
                  if (snapshot is! Map<String, dynamic>) {
                    throw const FormatException('请输入 JSON 对象');
                  }
                  Navigator.pop(dialogContext);
                  await _action(
                    () => _client.importSnapshot(snapshot, replace: replace),
                    (_) => '快照已导入并热生效',
                  );
                } catch (error) {
                  _toast('导入失败：$error');
                }
              },
              child: const Text('导入'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _settings() {
    final json = _snapshot == null
        ? null
        : const JsonEncoder.withIndent('  ').convert(_snapshot);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _section(
          '配置同步',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      key: const Key('export-snapshot'),
                      onPressed: _export,
                      icon: const Icon(Icons.ios_share),
                      label: const Text('导出配置快照'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('import-snapshot'),
                      onPressed: _showImport,
                      icon: const Icon(Icons.download),
                      label: const Text('导入快照'),
                    ),
                    if (json != null)
                      OutlinedButton.icon(
                        key: const Key('copy-snapshot'),
                        onPressed: () async {
                          await Clipboard.setData(ClipboardData(text: json));
                          _toast('已复制快照 JSON');
                        },
                        icon: const Icon(Icons.copy),
                        label: const Text('复制 JSON'),
                      ),
                  ],
                ),
                if (json != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    constraints: const BoxConstraints(maxHeight: 250),
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: Theme.of(context).scaffoldBackgroundColor,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: SingleChildScrollView(
                      child: SelectableText(
                        json,
                        key: const Key('snapshot-json'),
                        style: tabular.copyWith(fontSize: 11),
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        _section(
          '外观与模式',
          _card(
            Column(
              children: [
                const Align(
                  alignment: Alignment.centerLeft,
                  child: Text('主题模式'),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  children: [
                    _themeChip(ThemeMode.system, '跟随系统'),
                    _themeChip(ThemeMode.light, '浅色'),
                    _themeChip(ThemeMode.dark, '深色'),
                  ],
                ),
                const Divider(),
                SwitchListTile(
                  key: const Key('demo-switch'),
                  contentPadding: EdgeInsets.zero,
                  title: const Text('演示模式'),
                  subtitle: const Text('使用本地示例数据体验界面'),
                  value: _demo,
                  onChanged: widget.demoClient == null ? null : _switchDemo,
                ),
              ],
            ),
          ),
        ),
        _section(
          '诊断信息',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('状态：$_phase'),
                Text('平台：${_status['platform'] ?? '未知'}'),
                Text('虚拟接口：${_status['tun'] ?? '无'}', style: tabular),
                Text(
                  '本机虚拟 IP：${_status['virtual_ipv4'] ?? '未分配'}',
                  style: tabular,
                ),
                Text('活跃连接：${_status['connections'] ?? 0}', style: tabular),
                Text('旁路：${_status['tun_available'] == true ? '可用' : '不可用'}'),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _themeChip(ThemeMode mode, String label) => ChoiceChip(
    key: Key('theme-${mode.name}'),
    label: Text(label),
    selected: widget.themeMode == mode,
    onSelected: (_) {
      widget.onThemeChanged?.call(mode);
      _toast('已切换为$label主题');
    },
  );
}
