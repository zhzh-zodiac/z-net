import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'daemon_client.dart';
import 'daemon_launcher.dart';
import 'theme.dart';
import 'subscription_ui.dart';

class ZnetApp extends StatefulWidget {
  const ZnetApp({
    super.key,
    required this.client,
    this.demoClient,
    this.launcher,
    this.onEnsureDaemon,
    this.onInstallService,
    this.onDisposeDaemon,
  });
  final DaemonClient client;
  final DaemonClient? demoClient;
  final DaemonLauncher? launcher;
  final Future<void> Function()? onEnsureDaemon;
  final Future<bool> Function()? onInstallService;
  final VoidCallback? onDisposeDaemon;

  @override
  State<ZnetApp> createState() => _ZnetAppState();
}

class _ZnetAppState extends State<ZnetApp> {
  // 桌面端默认深色：这是「精密仪器」气质的主场；浅色 / 跟随系统仍可在设置里切换。
  ThemeMode mode = ThemeMode.dark;
  AppLifecycleListener? _lifecycle;

  @override
  void initState() {
    super.initState();
    final launcher = widget.launcher;
    if (launcher != null) {
      _lifecycle = AppLifecycleListener(
        onExitRequested: () async {
          await launcher.shutdownGracefully();
          return AppExitResponse.exit;
        },
      );
    }
  }

  @override
  void dispose() {
    _lifecycle?.dispose();
    _lifecycle = null;
    widget.onDisposeDaemon?.call();
    super.dispose();
  }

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
      onEnsureDaemon: widget.onEnsureDaemon,
      onInstallService: widget.onInstallService,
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
    this.onEnsureDaemon,
    this.onInstallService,
    this.themeMode = ThemeMode.system,
    this.onThemeChanged,
  });
  final DaemonClient client;
  final DaemonClient? demoClient;
  final Future<void> Function()? onEnsureDaemon;
  final Future<bool> Function()? onInstallService;
  final ThemeMode themeMode;
  final ValueChanged<ThemeMode>? onThemeChanged;

  @override
  State<Dashboard> createState() => _DashboardState();
}

class _DashboardState extends State<Dashboard> {
  static const int _defaultPeerExitPort = 10801;
  final _scaffold = GlobalKey<ScaffoldState>();
  late DaemonClient _client = widget.client;
  bool _demo = false;
  bool _loading = true;
  bool _busy = false;
  bool? _takeoverPendingTarget;
  bool _testing = false;
  int _page = 0;
  int _version = 0;
  String? _loadError;
  String _query = '';
  String _filter = 'all';
  Map<String, dynamic> _status = {};
  List<Map<String, dynamic>> _scenes = [];
  List<Map<String, dynamic>> _lines = [];
  List<Map<String, dynamic>> _routes = [];
  List<Map<String, dynamic>> _conns = [];
  List<Map<String, dynamic>> _groups = [];
  List<Map<String, dynamic>> _subscriptions = [];
  Map<String, dynamic>? _snapshot;
  Map<String, dynamic>? _editing;
  String _draftId = '';
  String _draftName = '';
  bool _draftEnabled = false;
  String _draftOutbound = '';
  String _draftRuleType = 'DOMAIN-SUFFIX';
  List<String> _draftRules = [];
  final _ruleInput = TextEditingController();
  Timer? _poll;

  static const _titles = ['主控台', '组网与设备', '实时连接', '同步与设置'];
  static const _shortTitles = ['主控台', '组网', '连接', '设置'];
  static const _icons = [
    Icons.dashboard_outlined,
    Icons.hub_outlined,
    Icons.swap_vert_rounded,
    Icons.tune_rounded,
  ];

  @override
  void initState() {
    super.initState();
    _refresh();
    _poll = Timer.periodic(const Duration(seconds: 5), (_) {
      if (!_busy && !_loading) _refresh(silent: true);
    });
  }

  @override
  void dispose() {
    _poll?.cancel();
    _ruleInput.dispose();
    super.dispose();
  }

  // ---------------------------------------------------------------- 基础行为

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
    if (!silent && !_demo && _status.isEmpty && widget.onEnsureDaemon != null) {
      try {
        await widget.onEnsureDaemon!();
      } catch (_) {}
    }
    try {
      final result = await Future.wait<Object>([
        _client.status(),
        _client.sceneList(),
        _client.outboundList(),
        _client.netRoutes(),
        _client.conns(),
        _client.subscriptionList(),
      ]);
      if (!mounted || version != _version) return;
      setState(() {
        _status = result[0] as Map<String, dynamic>;
        _scenes = result[1] as List<Map<String, dynamic>>;
        _lines = result[2] as List<Map<String, dynamic>>;
        _routes = result[3] as List<Map<String, dynamic>>;
        _conns = result[4] as List<Map<String, dynamic>>;
        _subscriptions = result[5] as List<Map<String, dynamic>>;
        if (_takeoverPendingTarget != null) {
          final expected = _takeoverPendingTarget! ? 'running' : 'paused';
          if (_status['phase'] == expected) {
            _takeoverPendingTarget = null;
          }
        }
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
      await _refresh(silent: true);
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

  /// 暂停 / 恢复单 TUN 接管。
  ///
  /// Windows 真实 TUN 的还原（删路由、删 NRPT 规则）与重新下发都由 daemon
  /// 异步完成，所以这里轮询到阶段落定为止；演示 / 空跑模式一次刷新即可。
  Future<void> _toggleTakeover(bool enabled) async {
    if (_busy) return;
    // Invalidate any in-flight background poll started before this toggle so
    // an older `running` snapshot can never overwrite the new state.
    _version++;
    setState(() {
      _busy = true;
      _takeoverPendingTarget = enabled;
    });
    var settled = false;
    var failed = false;
    try {
      await _client.setTakeover(enabled);
      final expected = enabled ? 'running' : 'paused';
      final waiting = !_demo && _status['tun_available'] == true;
      final attempts = waiting ? 40 : 1;
      String? takeoverError;
      for (var attempt = 0; attempt < attempts; attempt++) {
        await _client.status();
        await _refresh(silent: true);
        if (!mounted) return;
        final err = '${_status['takeover_error'] ?? ''}'.trim();
        if (enabled && err.isNotEmpty) {
          takeoverError = err;
          break;
        }
        if (!waiting || _status['phase'] == expected) {
          settled = true;
          break;
        }
        if (attempt + 1 < attempts) {
          await Future<void>.delayed(const Duration(milliseconds: 350));
        }
      }
      if (!mounted) return;
      if (enabled &&
          takeoverError?.toLowerCase().contains('administrator') == true &&
          widget.onInstallService != null) {
        _toast('正在请求管理员权限安装后台服务（仅需一次）...');
        final installed = await widget.onInstallService!();
        if (!mounted) return;
        if (!installed) {
          failed = true;
          await _refresh(silent: true);
          _toast('已取消授权；如需开启接管，请允许安装系统服务或右键以管理员运行 z-net.exe');
          return;
        }
        takeoverError = null;
        await _client.setTakeover(true);
        for (var attempt = 0; attempt < 40; attempt++) {
          await _refresh(silent: true);
          if (!mounted) return;
          if (_status['phase'] == 'running') {
            settled = true;
            break;
          }
          final err = '${_status['takeover_error'] ?? ''}'.trim();
          if (err.isNotEmpty) {
            takeoverError = err;
            break;
          }
          if (attempt < 39) {
            await Future<void>.delayed(const Duration(milliseconds: 350));
          }
        }
        if (settled) {
          _toast('已自动安装系统服务并开启单 TUN 接管（后续免 UAC 弹窗）');
          return;
        }
      }
      if (takeoverError != null) {
        failed = true;
        final hint = takeoverError.toLowerCase().contains('administrator')
            ? '开启接管失败：需要管理员权限（请安装后台服务，或右键以管理员身份运行 z-net.exe）'
            : '开启接管失败：$takeoverError';
        _toast(hint);
      } else if (settled) {
        _toast(enabled ? '已恢复单 TUN 接管' : '已暂停接管，路由与 DNS 已还原');
      } else {
        if (enabled && widget.onInstallService != null) failed = true;
        _toast(enabled ? '正在后台开启接管，请稍候...' : '正在后台还原网络，请稍候...');
      }
    } catch (error) {
      failed = true;
      _toast('操作失败：$error');
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          if (settled || failed) {
            _takeoverPendingTarget = null;
          }
        });
      }
    }
  }

  Future<void> _installService() async {
    if (_busy || widget.onInstallService == null) return;
    setState(() => _busy = true);
    _toast('正在请求管理员权限安装后台服务（仅需一次）...');
    try {
      final installed = await widget.onInstallService!();
      if (!mounted) return;
      await _refresh(silent: true);
      _toast(installed ? '后台服务已安装并启动' : '后台服务安装未完成，请检查授权或重试');
    } catch (error) {
      _toast('后台服务安装失败：$error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // -------------------------------------------------------------- 派生状态

  bool? get _effectiveTakeoverPending {
    if (_takeoverPendingTarget != null) return _takeoverPendingTarget;
    if (_status['phase'] == 'starting') return true;
    if (_status['phase'] == 'stopping') return false;
    return null;
  }

  String get _phase => _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? '正在开启单 TUN 接管...' : '正在暂停并还原系统网络...')
      : switch (_status['phase']) {
          'running' =>
            '${_status['platform']}' == 'windows-wintun'
                ? '单 TUN 已接管'
                : '已接管 · Wintun / utun',
          'degraded' => '仅控制面（空跑）',
          'paused' => '已暂停接管（系统直连）',
          _ => '未连接',
        };

  /// 侧栏底部状态胶囊使用的短标签。
  String get _phaseShort => _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? '开启中' : '还原中')
      : switch (_status['phase']) {
          'running' => '单 TUN 已接管',
          'paused' => '已暂停接管',
          'degraded' => '仅控制面（空跑）',
          _ => '未连接',
        };

  /// 当前接管开关状态；老版本 daemon 没有 `takeover` 字段时按 phase 推断。
  bool get _takeoverOn {
    final takeover = _status['takeover'];
    if (takeover is bool) return takeover;
    return _status['phase'] != 'paused';
  }

  bool get _showTakeoverSwitch =>
      _demo ||
      _status['tun_available'] == true ||
      _status['phase'] == 'running' ||
      _status['phase'] == 'paused';

  List<String> get _outbounds {
    final names = <String>{
      ..._lines.map((line) => '${line['name']}'),
      ..._scenes.map((scene) => '${scene['outbound']}'),
      if (_status['exit'] is String) _status['exit'] as String,
    };
    names.remove('null');
    return names.toList();
  }

  bool _isBuiltinLine(Map<String, dynamic> line) => line['type'] == 'direct';

  String _protocolTag(Map<String, dynamic> line) => switch ('${line['type']}') {
    'direct' => 'DIRECT',
    'socks5' => 'SOCKS5',
    'http' => 'HTTP',
    'anytls' => 'ANYTLS',
    'peer-exit' => 'PEER',
    'urltest' => 'URLTEST',
    final other => other.toUpperCase(),
  };

  /// 线路第二行的地址 / 描述。
  String _lineAddress(Map<String, dynamic> line) {
    if (line['type'] == 'urltest') {
      final group = _groupOf('${line['name']}');
      final fastest = group?['fastest'];
      return fastest == null ? '自动选择最快节点' : '自动选择 · 最快 $fastest';
    }
    if (line['type'] == 'direct') return '直连 · 不经过任何代理';
    if (line['type'] == 'peer-exit') {
      return '${line['peer'] ?? ''}:${line['port'] ?? ''}';
    }
    return '${line['server'] ?? ''}';
  }

  Map<String, dynamic>? _groupOf(String name) {
    for (final group in _groups) {
      if ('${group['name']}' == name) return group;
    }
    return null;
  }

  /// URLTest 结果按节点名索引：有数值表示测得的延迟，`null` 表示已探测但
  /// 不可用（失败 / 超时），键不存在表示尚未测速。
  Map<String, num?> get _nodeLatency {
    final map = <String, num?>{};
    for (final group in _groups) {
      for (final node in DaemonProtocol.objects(group['nodes'] ?? [])) {
        final name = '${node['name']}';
        final ms = node['latency_ms'];
        map[name] = node['available'] != false && ms is num ? ms : null;
      }
    }
    return map;
  }

  /// 一体化「默认出口与线路」的固定顺序行：配置里的 outbound 在前，
  /// 场景 / 默认出口引用的 URLTest 组补在末尾；永远不因选中而跳位。
  List<Map<String, dynamic>> get _routeRows {
    final rows = _lines
        .where((l) => l['type'] != 'subscription')
        .map(Map<String, dynamic>.from)
        .toList();
    final seen = rows.map((row) => '${row['name']}').toSet();
    final referenced = <String>{
      ..._scenes.map((scene) => '${scene['outbound']}'),
      if (_status['exit'] is String) _status['exit'] as String,
    };
    for (final name in referenced) {
      if (name.isEmpty ||
          name == 'null' ||
          name.startsWith('sub:') ||
          seen.contains(name)) {
        continue;
      }
      seen.add(name);
      rows.add({'name': name, 'type': 'urltest'});
    }
    return rows;
  }

  int get _peerCount => DaemonProtocol.objects(_status['peers'] ?? []).length;

  int _activeFor(Object? sceneId) =>
      _conns.where((conn) => conn['scene'] == sceneId).length;

  // ------------------------------------------------------------------ 布局

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, size) {
      final desktop = size.maxWidth >= 700;
      final palette = ZnetColors.of(context);
      return Scaffold(
        key: _scaffold,
        backgroundColor: palette.bg,
        endDrawer: _editing == null
            ? null
            : SizedBox(width: 400, child: _editDrawer()),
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
                              padding: const EdgeInsets.fromLTRB(
                                20,
                                18,
                                20,
                                24,
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  _pageHeader(palette),
                                  const SizedBox(height: 16),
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
            : Container(
                decoration: BoxDecoration(
                  color: palette.sidebar,
                  border: Border(top: BorderSide(color: palette.border)),
                ),
                child: NavigationBar(
                  selectedIndex: _page,
                  onDestinationSelected: (index) =>
                      setState(() => _page = index),
                  destinations: List.generate(
                    4,
                    (index) => NavigationDestination(
                      icon: Icon(_icons[index], size: 20),
                      label: _shortTitles[index],
                    ),
                  ),
                ),
              ),
      );
    },
  );

  Widget _pageHeader(ZnetPalette palette) => Row(
    children: [
      Expanded(
        child: Text(
          _titles[_page],
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w600,
            letterSpacing: -0.2,
            color: palette.textPrimary,
          ),
        ),
      ),
      if (_demo) ...[_pill('演示模式', palette.accent), const SizedBox(width: 8)],
      if (_page == 1) ...[
        _headerAction(
          icon: Icons.refresh_rounded,
          label: '刷新',
          onPressed: () => _refresh(),
        ),
        const SizedBox(width: 8),
        _headerAction(
          key: const Key('mesh-config-button'),
          icon: Icons.tune_rounded,
          label: '配置组网',
          accent: true,
          onPressed: _showMeshConfig,
        ),
        const SizedBox(width: 10),
      ],
      _pill(_phaseShort, _phaseColor(palette)),
    ],
  );

  /// 顶栏上的紧凑动作按钮，沿用仪器面板的描边 / 主色风格。
  Widget _headerAction({
    Key? key,
    required IconData icon,
    required String label,
    required VoidCallback onPressed,
    bool accent = false,
  }) {
    final palette = ZnetColors.of(context);
    final color = accent ? palette.accent : palette.textSecondary;
    return SizedBox(
      height: 30,
      child: OutlinedButton.icon(
        key: key,
        onPressed: onPressed,
        icon: Icon(icon, size: 14, color: color),
        label: Text(
          label,
          style: TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w600,
            color: color,
          ),
        ),
        style: OutlinedButton.styleFrom(
          padding: const EdgeInsets.symmetric(horizontal: 10),
          visualDensity: VisualDensity.compact,
          backgroundColor: accent ? palette.accentSoft : null,
          side: BorderSide(
            color: accent ? palette.accentBorder : palette.border,
          ),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(9)),
        ),
      ),
    );
  }

  Color _phaseColor(ZnetPalette palette) => _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? palette.accent : palette.amber)
      : switch (_status['phase']) {
          'running' => palette.accent,
          'paused' => palette.textMuted,
          _ => palette.amber,
        };

  // -------------------------------------------------------------- 桌面侧栏

  Widget _sidebar() {
    final palette = ZnetColors.of(context);
    final dark = Theme.of(context).brightness == Brightness.dark;
    final platform = '${_status['platform'] ?? ''}';
    final subtitle = platform == 'windows-wintun'
        ? 'v0.2 · Wintun'
        : platform.isEmpty
        ? 'v0.2 · local'
        : 'macOS';
    final counts = <int, int>{1: _peerCount, 2: _conns.length};
    return Container(
      key: const Key('sidebar'),
      width: 212,
      decoration: BoxDecoration(
        color: palette.sidebar,
        border: Border(right: BorderSide(color: palette.border)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 18, 8, 16),
            child: Row(
              children: [
                _brandBadge(palette),
                const SizedBox(width: 9),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        'z-net',
                        style: TextStyle(
                          fontSize: 14.5,
                          fontWeight: FontWeight.w700,
                          letterSpacing: -0.2,
                          height: 1.15,
                          color: palette.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: monoStyle(
                          fontSize: 9.5,
                          color: palette.textMuted,
                          letterSpacing: 0.2,
                        ),
                      ),
                    ],
                  ),
                ),
                Tooltip(
                  message: dark ? '切换到浅色' : '切换到深色',
                  child: InkWell(
                    key: const Key('theme-toggle'),
                    borderRadius: BorderRadius.circular(7),
                    onTap: () => widget.onThemeChanged?.call(
                      dark ? ThemeMode.light : ThemeMode.dark,
                    ),
                    child: Container(
                      width: 26,
                      height: 26,
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(7),
                        border: Border.all(color: palette.border),
                      ),
                      child: Icon(
                        dark
                            ? Icons.light_mode_outlined
                            : Icons.dark_mode_outlined,
                        size: 14,
                        color: palette.textSecondary,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
          ...List.generate(
            4,
            (index) => _navItem(index, palette, counts[index]),
          ),
          const Spacer(),
          _daemonCard(palette),
          const SizedBox(height: 10),
        ],
      ),
    );
  }

  Widget _brandBadge(ZnetPalette palette) => Container(
    width: 28,
    height: 28,
    decoration: BoxDecoration(
      borderRadius: BorderRadius.circular(8),
      gradient: const LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: [Color(0xFF1D2432), Color(0xFF0A0D13)],
      ),
      border: Border.all(
        color: palette.isDark
            ? Colors.white.withValues(alpha: 0.14)
            : const Color(0xFF0F172A).withValues(alpha: 0.18),
        width: 1,
      ),
      boxShadow: [
        BoxShadow(
          color: palette.accent.withValues(alpha: 0.22),
          blurRadius: 8,
          offset: const Offset(0, 2),
        ),
      ],
    ),
    child: CustomPaint(painter: _ZnetLogoMarkPainter(accent: palette.accent)),
  );

  Widget _navItem(int index, ZnetPalette palette, int? count) {
    final selected = _page == index;
    return Padding(
      padding: const EdgeInsets.fromLTRB(10, 2, 10, 2),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(10),
        child: InkWell(
          borderRadius: BorderRadius.circular(10),
          onTap: () => setState(() => _page = index),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            curve: Curves.easeOutCubic,
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: selected ? palette.surface : Colors.transparent,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(
                color: selected ? palette.border : Colors.transparent,
              ),
            ),
            child: Row(
              children: [
                Icon(
                  _icons[index],
                  size: 15,
                  color: selected ? palette.accent : palette.textSecondary,
                ),
                const SizedBox(width: 9),
                Expanded(
                  child: Text(
                    _titles[index],
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                      color: selected
                          ? palette.textPrimary
                          : palette.textSecondary,
                    ),
                  ),
                ),
                if (count != null && count > 0) ...[
                  const SizedBox(width: 6),
                  Container(
                    constraints: const BoxConstraints(minWidth: 18),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 5,
                      vertical: 1,
                    ),
                    decoration: BoxDecoration(
                      color: selected
                          ? palette.accentSoft
                          : palette.surfaceHover,
                      borderRadius: BorderRadius.circular(20),
                      border: Border.all(
                        color: selected ? palette.accentBorder : palette.border,
                      ),
                    ),
                    child: Text(
                      '$count',
                      textAlign: TextAlign.center,
                      style: monoStyle(
                        fontSize: 9.5,
                        fontWeight: FontWeight.w600,
                        color: selected
                            ? palette.accent
                            : palette.textSecondary,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _daemonCard(ZnetPalette palette) {
    final running = _status['phase'] == 'running';
    final exit = _status['exit'] ?? '未设置';
    return Container(
      margin: const EdgeInsets.symmetric(horizontal: 10),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: palette.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 6,
                height: 6,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: _phaseColor(palette),
                  boxShadow: running
                      ? [
                          BoxShadow(
                            color: palette.accent.withValues(alpha: 0.45),
                            blurRadius: 6,
                          ),
                        ]
                      : null,
                ),
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  _phaseShort,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: palette.textPrimary,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 7),
          Row(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
                decoration: BoxDecoration(
                  color: palette.surfaceHover,
                  borderRadius: BorderRadius.circular(5),
                  border: Border.all(color: palette.border),
                ),
                child: Text(
                  'znet0',
                  style: monoStyle(fontSize: 9, color: palette.textSecondary),
                ),
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  '${_status['virtual_ipv4'] ?? '未分配'}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  textAlign: TextAlign.right,
                  style: monoStyle(fontSize: 9.5, color: palette.textSecondary),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            '→ $exit',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            textDirection: TextDirection.ltr,
            style: monoStyle(fontSize: 9.5, color: palette.textMuted),
          ),
        ],
      ),
    );
  }

  // ---------------------------------------------------------------- 通用件

  Widget _card(
    Widget child, {
    EdgeInsets padding = const EdgeInsets.all(16),
    Color? color,
    Color? borderColor,
    double radius = 16,
  }) {
    final palette = ZnetColors.of(context);
    return Container(
      decoration: BoxDecoration(
        color: color ?? palette.surface,
        borderRadius: BorderRadius.circular(radius),
        border: Border.all(color: borderColor ?? palette.border),
      ),
      child: Padding(padding: padding, child: child),
    );
  }

  Widget _section(String title, Widget body, {Widget? action}) {
    final palette = ZnetColors.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                  letterSpacing: -0.1,
                  color: palette.textPrimary,
                ),
              ),
            ),
            ?action,
          ],
        ),
        const SizedBox(height: 9),
        body,
        const SizedBox(height: 18),
      ],
    );
  }

  Widget _pill(String text, Color color) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.13),
      borderRadius: BorderRadius.circular(20),
      border: Border.all(color: color.withValues(alpha: 0.28)),
    ),
    child: Text(
      text,
      style: TextStyle(
        color: color,
        fontSize: 10,
        fontWeight: FontWeight.w600,
        letterSpacing: 0.1,
      ),
    ),
  );

  Widget _microTag(String text, Color color, {Color? border, Color? fill}) {
    final palette = ZnetColors.of(context);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
      decoration: BoxDecoration(
        color: fill ?? palette.surfaceHover,
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: border ?? palette.border),
      ),
      child: Text(
        text,
        style: monoStyle(
          fontSize: 9,
          fontWeight: FontWeight.w600,
          letterSpacing: 0.3,
          color: color,
        ),
      ),
    );
  }

  Widget _offline() {
    final palette = ZnetColors.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Container(
              width: 48,
              height: 48,
              decoration: BoxDecoration(
                color: palette.surfaceHover,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: palette.border),
              ),
              child: Icon(
                Icons.wifi_off_rounded,
                size: 22,
                color: palette.textSecondary,
              ),
            ),
            const SizedBox(height: 14),
            Text(
              '无法连接本机服务',
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w600,
                color: palette.textPrimary,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              _loadError ?? '',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
            ),
            const SizedBox(height: 16),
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
  }

  // -------------------------------------------------------------- 主控台 Hero

  Widget _takeoverControls(ZnetPalette palette) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Column(
        crossAxisAlignment: CrossAxisAlignment.end,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            '系统接管',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: palette.textPrimary,
            ),
          ),
          const SizedBox(height: 2),
          Text(
            _effectiveTakeoverPending == null
                ? '关闭将还原路由与 DNS'
                : _effectiveTakeoverPending!
                ? '正在创建 znet0 与下发路由...'
                : '正在撤销路由与 NRPT DNS...',
            style: TextStyle(fontSize: 10, color: palette.textMuted),
          ),
        ],
      ),
      const SizedBox(width: 12),
      ZnetSwitch(
        key: const Key('takeover-switch'),
        value: _effectiveTakeoverPending ?? _takeoverOn,
        loading: _effectiveTakeoverPending != null,
        activeColor: _effectiveTakeoverPending == false ? palette.amber : null,
        width: 42,
        height: 24,
        onChanged: _busy || _effectiveTakeoverPending != null
            ? null
            : _toggleTakeover,
      ),
    ],
  );

  Widget _hero() {
    final palette = ZnetColors.of(context);
    final phase = _status['phase'];
    final pending = _effectiveTakeoverPending;
    final running = phase == 'running';
    final paused = phase == 'paused';
    final accent = pending != null
        ? (pending ? palette.accent : palette.amber)
        : running
        ? palette.accent
        : paused
        ? palette.textMuted
        : palette.amber;
    final title = pending != null
        ? (pending ? '正在开启单 TUN 接管...' : '正在暂停并还原系统网络...')
        : running
        ? '单 TUN 接管运行中'
        : paused
        ? '已暂停接管（系统直连）'
        : phase == 'degraded'
        ? '仅控制面（空跑）'
        : '未连接';
    final summary =
        '虚拟 IP ${_status['virtual_ipv4'] ?? '未分配'} · '
        '活跃连接 ${_conns.length} · '
        '默认出口 ${_status['exit'] ?? '未设置'}';
    final left = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Container(
          width: 40,
          height: 40,
          decoration: BoxDecoration(
            color: pending == true || (pending == null && running)
                ? palette.accentSoft
                : palette.surfaceHover,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
              color: pending == true || (pending == null && running)
                  ? palette.accentBorder
                  : palette.border,
            ),
          ),
          child: Center(
            child: pending == null
                ? Icon(Icons.shield_outlined, size: 19, color: accent)
                : SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: accent,
                    ),
                  ),
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 14.5,
                  fontWeight: FontWeight.w600,
                  letterSpacing: -0.2,
                  color: palette.textPrimary,
                ),
              ),
              const SizedBox(height: 5),
              Row(
                children: [
                  _microTag('znet0 · Wintun', palette.textSecondary),
                  const SizedBox(width: 6),
                  _pill(
                    pending != null
                        ? (pending ? '开启中' : '还原中')
                        : paused
                        ? '系统直连'
                        : running
                        ? '运行中'
                        : '空跑',
                    accent,
                  ),
                ],
              ),
              const SizedBox(height: 7),
              Text(
                summary,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(fontSize: 10.5, color: palette.textSecondary),
              ),
            ],
          ),
        ),
      ],
    );
    return AnimatedContainer(
      duration: const Duration(milliseconds: 220),
      curve: Curves.easeOutCubic,
      clipBehavior: Clip.antiAlias,
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: running ? palette.accentBorder : palette.border,
        ),
        boxShadow: running
            ? [
                BoxShadow(
                  color: palette.accent.withValues(alpha: 0.07),
                  blurRadius: 22,
                  offset: const Offset(0, 6),
                ),
              ]
            : null,
      ),
      child: Stack(
        children: [
          Padding(
            padding: const EdgeInsets.all(16),
            child: LayoutBuilder(
              builder: (context, size) {
                if (!_showTakeoverSwitch) return left;
                final controls = _takeoverControls(palette);
                if (size.maxWidth < 460) {
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      left,
                      const SizedBox(height: 12),
                      Align(alignment: Alignment.centerRight, child: controls),
                    ],
                  );
                }
                return Row(
                  children: [
                    Expanded(child: left),
                    const SizedBox(width: 14),
                    controls,
                  ],
                );
              },
            ),
          ),
          if (pending != null)
            Positioned(
              left: 0,
              right: 0,
              bottom: 0,
              child: LinearProgressIndicator(
                minHeight: 2,
                color: accent,
                backgroundColor: pending
                    ? palette.accentSoft
                    : palette.amber.withValues(alpha: 0.13),
              ),
            ),
        ],
      ),
    );
  }

  Widget _console(bool desktop) {
    final palette = ZnetColors.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _hero(),
        const SizedBox(height: 18),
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
          action: TextButton.icon(
            key: const Key('add-scene'),
            onPressed: _busy ? null : () => _openEditor(null),
            icon: const Icon(Icons.add_rounded, size: 15),
            label: const Text('新增场景'),
            style: TextButton.styleFrom(foregroundColor: palette.textSecondary),
          ),
        ),
        _section(
          '默认出口与线路',
          _outboundPanel(),
          action: Wrap(
            spacing: 2,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              TextButton.icon(
                key: const Key('urltest-button'),
                onPressed: _busy ? null : _runTest,
                icon: _testing
                    ? SizedBox(
                        width: 13,
                        height: 13,
                        child: CircularProgressIndicator(
                          strokeWidth: 1.8,
                          color: palette.accent,
                        ),
                      )
                    : const Icon(Icons.bolt_rounded, size: 15),
                label: const Text('一键测速'),
                style: TextButton.styleFrom(foregroundColor: palette.accent),
              ),
              TextButton.icon(
                key: const Key('add-outbound'),
                onPressed: _busy ? null : _openOutboundDialog,
                icon: const Icon(Icons.add_rounded, size: 15),
                label: const Text('新增线路'),
                style: TextButton.styleFrom(
                  foregroundColor: palette.textSecondary,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  // ---------------------------------------------------------- 2×2 场景磁贴

  Widget _sceneCard(Map<String, dynamic> scene) {
    final palette = ZnetColors.of(context);
    final enabled = scene['enabled'] == true;
    final active = _activeFor(scene['id']);
    final paused = _status['phase'] == 'paused';
    // `enabled` 是配置态，`paused` 是总闸：两者都为真时必须显示「已开启 ·
    // 待接管」，否则用户点了卡片却仍看到「未开启」。
    final lit = enabled && !paused;
    final pending = enabled && paused;
    final dotColor = lit
        ? palette.accent
        : pending
        ? palette.accent.withValues(alpha: 0.65)
        : palette.textMuted;
    final rules = (scene['rules'] as List?)?.length ?? 0;
    return Material(
      color: Colors.transparent,
      child: InkWell(
        key: Key('scene-${scene['id']}'),
        borderRadius: BorderRadius.circular(16),
        onTap: _busy
            ? null
            : () => _action(
                () => _client.sceneToggle('${scene['id']}', enabled: !enabled),
                (result) =>
                    '已${enabled ? '关闭' : '开启'}「${scene['name']}」，'
                    '断开 ${result['connections_cancelled'] ?? 0} 条旧连接',
              ),
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.all(13),
          decoration: BoxDecoration(
            color: lit || pending ? palette.accentSoft : palette.surface,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(
              color: lit
                  ? palette.accentBorder
                  : pending
                  ? palette.accentBorder.withValues(alpha: 0.35)
                  : palette.border,
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Row(
                children: [
                  Container(
                    width: 6,
                    height: 6,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: dotColor,
                      boxShadow: lit
                          ? [
                              BoxShadow(
                                color: palette.accent.withValues(alpha: 0.5),
                                blurRadius: 6,
                              ),
                            ]
                          : null,
                    ),
                  ),
                  const SizedBox(width: 7),
                  Expanded(
                    child: Text(
                      '${scene['name']}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: enabled
                            ? palette.textPrimary
                            : palette.textSecondary,
                      ),
                    ),
                  ),
                  const SizedBox(width: 6),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 7,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: lit
                          ? palette.accent
                          : pending
                          ? palette.accentSoft
                          : palette.surfaceHover,
                      borderRadius: BorderRadius.circular(20),
                      border: Border.all(
                        color: lit
                            ? palette.accent
                            : pending
                            ? palette.accentBorder
                            : palette.border,
                      ),
                    ),
                    child: Text(
                      !enabled
                          ? '未开启'
                          : pending
                          ? '已开启 · 待接管'
                          : '已开启',
                      style: TextStyle(
                        fontSize: 9,
                        fontWeight: FontWeight.w600,
                        letterSpacing: 0.2,
                        color: lit
                            ? Colors.white
                            : pending
                            ? palette.accent
                            : palette.textMuted,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 9),
              Row(
                children: [
                  Expanded(
                    child: Align(
                      alignment: Alignment.centerLeft,
                      child: _routePill('→ ${scene['outbound']}', palette),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Text(
                    '$rules 条规则',
                    style: monoStyle(fontSize: 10, color: palette.textMuted),
                  ),
                ],
              ),
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 9),
                child: Container(height: 1, color: palette.border),
              ),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      !enabled
                          ? '点击卡片开启'
                          : pending
                          ? '恢复接管后生效'
                          : '$active 条活跃连接',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: monoStyle(
                        fontSize: 10.5,
                        color: lit && active > 0
                            ? palette.accent
                            : palette.textMuted,
                      ),
                    ),
                  ),
                  const SizedBox(width: 6),
                  Material(
                    color: Colors.transparent,
                    child: InkWell(
                      key: Key('edit-scene-${scene['id']}'),
                      borderRadius: BorderRadius.circular(6),
                      onTap: () => _openEditor(scene),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 2,
                        ),
                        child: Text(
                          '编辑 ↗',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                            color: palette.accent,
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _routePill(String text, ZnetPalette palette) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
    decoration: BoxDecoration(
      color: palette.surfaceHover,
      borderRadius: BorderRadius.circular(5),
      border: Border.all(color: palette.border),
    ),
    child: Text(
      text,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: monoStyle(fontSize: 10, color: palette.textSecondary),
    ),
  );

  // ------------------------------------------------- 一体化默认出口与线路面板

  Widget _subscriptionRow(Map<String, dynamic> sub) {
    final palette = ZnetColors.of(context);
    final group = 'sub:${sub['id']}';
    final currentExit = '${_status['exit'] ?? ''}';
    final selected =
        currentExit == group || currentExit.startsWith('$group:');
    final activeRegion = currentExit.startsWith('$group:')
        ? currentExit.substring(group.length + 1)
        : null;
    final activeGroup = activeRegion == null ? group : '$group:$activeRegion';
    final regionSelections = sub['region_selections'] as Map? ?? {};
    final active =
        (activeRegion == null
            ? sub['selected_node']
            : regionSelections[activeRegion]) ??
        _groupOf(activeGroup)?['fastest'] ??
        _groupOf(group)?['fastest'];
    final nodes = DaemonProtocol.objects(sub['nodes'] ?? []);
    final current = nodes
        .where((n) => n['outbound_name'] == active)
        .firstOrNull;
    final regions = DaemonProtocol.objects(sub['regions'] ?? []);
    final regionLabel = activeRegion == null
        ? (current?['region_label'] ?? '全部地区')
        : (regions
                  .where((r) => r['code'] == activeRegion)
                  .firstOrNull?['label'] ??
              activeRegion);
    final ms = current?['latency_ms'];
    return InkWell(
      key: Key('exit-$group'),
      onTap: _busy
          ? null
          : () =>
                _action(() => _client.exitSet(group), (_) => '默认出口已切换为 $group'),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
        decoration: BoxDecoration(
          color: selected ? palette.accentSoft : null,
          border: Border(top: BorderSide(color: palette.border)),
        ),
        child: Row(
          children: [
            _radioCircle(selected, palette),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '${sub['name']}  ·  SUB · ${sub['node_count']} 节点',
                    style: const TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Text(
                    '${current?['raw_name'] ?? '自动选优'} · $regionLabel',
                    style: monoStyle(fontSize: 10, color: palette.textMuted),
                  ),
                ],
              ),
            ),
            Text(
              ms == null ? '—' : '$ms ms',
              style: monoStyle(
                fontSize: 11,
                color: latencyColor(context, ms as num?),
              ),
            ),
            IconButton(
              tooltip: '刷新 ${sub['name']}',
              onPressed: _busy
                  ? null
                  : () => _action(
                      () => _client.subscriptionRefresh(id: '${sub['id']}'),
                      (_) => '订阅已刷新',
                    ),
              icon: const Icon(Icons.refresh, size: 16),
            ),
            IconButton(
              key: Key('manage-subscription-${sub['id']}'),
              tooltip: '管理订阅',
              onPressed: () =>
                  showSubscriptionDetail(context, _client, sub, () {
                    _refresh(silent: true);
                  }),
              icon: const Icon(Icons.tune, size: 16),
            ),
          ],
        ),
      ),
    );
  }

  Widget _outboundPanel() {
    final palette = ZnetColors.of(context);
    final rows = _routeRows;
    final latency = _nodeLatency;
    final nodes = _groups
        .where((group) => !'${group['name'] ?? ''}'.startsWith('sub:'))
        .expand((group) => DaemonProtocol.objects(group['nodes'] ?? []))
        .toList();
    return _card(
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Align(
            alignment: Alignment.centerRight,
            child: TextButton.icon(
              key: const Key('import-subscription'),
              onPressed: () => showSubscriptionImport(context, _client, () {
                _refresh(silent: true);
              }),
              icon: const Icon(Icons.playlist_add, size: 16),
              label: const Text('导入订阅'),
            ),
          ),
          for (final sub in _subscriptions.where((s) => s['enabled'] == true))
            _subscriptionRow(sub),
          if (rows.isEmpty)
            Padding(
              padding: const EdgeInsets.all(16),
              child: Text(
                '暂无可用线路，点击右上角新增',
                style: TextStyle(fontSize: 11.5, color: palette.textMuted),
              ),
            ),
          ...rows.asMap().entries.map((entry) {
            final line = entry.value;
            final name = '${line['name']}';
            final selected = _status['exit'] == name;
            final deletable =
                !_isBuiltinLine(line) && line['type'] != 'urltest';
            final measured = latency.containsKey(name);
            final ms = latency[name];
            final latencyText = !measured
                ? '—'
                : ms is num
                ? '$ms ms'
                : '不可用';
            final latencyTint = !measured
                ? latencyColor(context, null)
                : ms is num
                ? latencyColor(context, ms)
                : palette.amber;
            return Container(
              decoration: BoxDecoration(
                color: selected ? palette.accentSoft : Colors.transparent,
                border: entry.key == 0
                    ? null
                    : Border(top: BorderSide(color: palette.border)),
                borderRadius: entry.key == 0
                    ? const BorderRadius.vertical(top: Radius.circular(16))
                    : entry.key == rows.length - 1
                    ? const BorderRadius.vertical(bottom: Radius.circular(16))
                    : null,
              ),
              child: Material(
                color: Colors.transparent,
                child: InkWell(
                  key: Key('exit-$name'),
                  borderRadius: BorderRadius.circular(10),
                  onTap: _busy
                      ? null
                      : () => _action(
                          () => _client.exitSet(name),
                          (_) => '默认出口已切换为 $name',
                        ),
                  child: Padding(
                    padding: const EdgeInsets.fromLTRB(14, 10, 8, 10),
                    child: Row(
                      children: [
                        _radioCircle(selected, palette),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Row(
                                children: [
                                  Flexible(
                                    child: Text(
                                      name,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w600,
                                        color: palette.textPrimary,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 6),
                                  _microTag(
                                    _protocolTag(line),
                                    selected
                                        ? palette.accent
                                        : palette.textSecondary,
                                    border: selected
                                        ? palette.accentBorder
                                        : palette.border,
                                    fill: selected
                                        ? palette.accentSoft
                                        : palette.surfaceHover,
                                  ),
                                  if (selected) ...[
                                    const SizedBox(width: 6),
                                    _microTag(
                                      '当前默认',
                                      palette.accent,
                                      border: palette.accentBorder,
                                      fill: palette.accentSoft,
                                    ),
                                  ],
                                ],
                              ),
                              const SizedBox(height: 3),
                              Text(
                                _lineAddress(line),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: monoStyle(
                                  fontSize: 10,
                                  color: palette.textMuted,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 8),
                        SizedBox(
                          width: 62,
                          child: Text(
                            latencyText,
                            textAlign: TextAlign.right,
                            style: monoStyle(
                              fontSize: 10.5,
                              fontWeight: FontWeight.w600,
                              color: latencyTint,
                            ),
                          ),
                        ),
                        SizedBox(
                          width: 30,
                          child: deletable
                              ? IconButton(
                                  key: Key('delete-outbound-$name'),
                                  tooltip: '删除线路',
                                  padding: EdgeInsets.zero,
                                  constraints: const BoxConstraints(
                                    minWidth: 28,
                                    minHeight: 28,
                                  ),
                                  iconSize: 15,
                                  onPressed: _busy
                                      ? null
                                      : () => _action(
                                          () => _client.deleteOutbound(name),
                                          (_) => '已删除线路「$name」',
                                        ),
                                  icon: Icon(
                                    Icons.delete_outline_rounded,
                                    color: palette.textMuted,
                                  ),
                                )
                              : null,
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          }),
          if (nodes.isNotEmpty) ...[
            Container(height: 1, color: palette.border),
            Padding(
              padding: const EdgeInsets.fromLTRB(14, 9, 14, 11),
              child: Wrap(
                spacing: 6,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    'URLTest',
                    style: monoStyle(
                      fontSize: 9,
                      fontWeight: FontWeight.w600,
                      letterSpacing: 0.3,
                      color: palette.textMuted,
                    ),
                  ),
                  ...nodes.map((node) {
                    final available = node['available'] != false;
                    final ms = available ? node['latency_ms'] : null;
                    return Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 6,
                        vertical: 2,
                      ),
                      decoration: BoxDecoration(
                        color: palette.surfaceHover,
                        borderRadius: BorderRadius.circular(5),
                        border: Border.all(color: palette.border),
                      ),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Container(
                            width: 4,
                            height: 4,
                            decoration: BoxDecoration(
                              shape: BoxShape.circle,
                              color: latencyColor(context, ms),
                            ),
                          ),
                          const SizedBox(width: 5),
                          Text(
                            '${node['name']}',
                            style: monoStyle(
                              fontSize: 9.5,
                              color: palette.textSecondary,
                            ),
                          ),
                          const SizedBox(width: 5),
                          Text(
                            ms is num ? '$ms ms' : '不可用',
                            style: monoStyle(
                              fontSize: 9.5,
                              fontWeight: FontWeight.w600,
                              color: latencyColor(context, ms),
                            ),
                          ),
                        ],
                      ),
                    );
                  }),
                ],
              ),
            ),
          ],
        ],
      ),
      padding: EdgeInsets.zero,
    );
  }

  Widget _radioCircle(bool selected, ZnetPalette palette) => AnimatedContainer(
    duration: const Duration(milliseconds: 160),
    width: 16,
    height: 16,
    decoration: BoxDecoration(
      shape: BoxShape.circle,
      color: selected ? palette.accent : Colors.transparent,
      border: Border.all(
        color: selected ? palette.accent : palette.borderStrong,
        width: 1.5,
      ),
    ),
    child: selected
        ? Center(
            child: Container(
              width: 5,
              height: 5,
              decoration: const BoxDecoration(
                shape: BoxShape.circle,
                color: Colors.white,
              ),
            ),
          )
        : null,
  );

  // -------------------------------------------------------------- 新增线路

  Future<void> _openOutboundDialog() async {
    final palette = ZnetColors.of(context);
    var type = 'socks5';
    final nameController = TextEditingController();
    final hostController = TextEditingController();
    String? autoFilledName;
    var host = '';
    var port = '';
    var username = '';
    var password = '';
    var sni = '';
    var skipVerify = false;
    var peerExitAdvanced = false;
    var discoveryLoading = false;
    var discoveredExits = <Map<String, dynamic>>[];
    var selectedPeerName = '';
    final peers = DaemonProtocol.objects(_status['peers'] ?? const []).where((
      peer,
    ) {
      final vip = '${peer['virtualIp'] ?? peer['vip'] ?? ''}'.trim();
      return vip.isNotEmpty && InternetAddress.tryParse(vip) != null;
    }).toList();
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => _DisposeOnUnmount(
        controllers: [nameController, hostController],
        child: StatefulBuilder(
          builder: (dialogContext, update) => AlertDialog(
            title: const Text(
              '新增线路',
              style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
            ),
            content: SizedBox(
              width: 400,
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    DropdownButtonFormField<String>(
                      key: const Key('outbound-type'),
                      initialValue: type,
                      decoration: const InputDecoration(labelText: '线路类型'),
                      items: const [
                        DropdownMenuItem(
                          value: 'socks5',
                          child: Text('SOCKS5'),
                        ),
                        DropdownMenuItem(value: 'http', child: Text('HTTP')),
                        DropdownMenuItem(
                          value: 'peer-exit',
                          child: Text('组网对端出口 PeerExit'),
                        ),
                        DropdownMenuItem(
                          value: 'anytls',
                          child: Text('AnyTLS'),
                        ),
                      ],
                      onChanged: (value) => update(() => type = value ?? type),
                    ),
                    if (type == 'peer-exit') ...[
                      const SizedBox(height: 12),
                      Align(
                        alignment: Alignment.centerLeft,
                        child: Text(
                          '在线对端设备',
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            color: palette.textSecondary,
                          ),
                        ),
                      ),
                      const SizedBox(height: 7),
                      if (peers.isEmpty)
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: palette.surfaceHover,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: palette.border),
                          ),
                          child: Text(
                            '暂无带虚拟 IP 的在线对端设备，可在下方手动填写对端 VIP',
                            style: TextStyle(
                              fontSize: 11.5,
                              color: palette.textMuted,
                            ),
                          ),
                        )
                      else
                        ...peers.map((peer) {
                          final vip = '${peer['virtualIp'] ?? peer['vip']}'
                              .trim();
                          final hostname = '${peer['hostname'] ?? ''}'.trim();
                          final selected = hostController.text.trim() == vip;
                          final relay =
                              peer['direct'] == false ||
                              peer['cost'] == 'relay';
                          final latency =
                              peer['latencyMs'] ?? peer['latency_ms'];
                          final isExitNode =
                              peer['is_exit_node'] == true ||
                              peer['isExitNode'] == true;
                          return Padding(
                            padding: const EdgeInsets.only(bottom: 6),
                            child: InkWell(
                              key: Key('peer-exit-pick-$vip'),
                              borderRadius: BorderRadius.circular(8),
                              onTap: () {
                                update(() {
                                  discoveryLoading = true;
                                  discoveredExits = [];
                                  port = '';
                                  selectedPeerName = hostname.isEmpty
                                      ? 'peer-$vip'
                                      : hostname.toLowerCase();
                                });
                                _client
                                    .discoverPeerExits(vip)
                                    .then((result) {
                                      if (!dialogContext.mounted ||
                                          hostController.text.trim() != vip) {
                                        return;
                                      }
                                      update(() {
                                        discoveredExits =
                                            DaemonProtocol.objects(
                                              result['exits'] ?? [],
                                            );
                                        discoveryLoading = false;
                                      });
                                    })
                                    .catchError((Object _) {
                                      if (dialogContext.mounted) {
                                        update(() {
                                          discoveryLoading = false;
                                          discoveredExits = [];
                                        });
                                      }
                                    });
                                update(() {
                                  final defaultName = hostname.isEmpty
                                      ? 'peer-$vip'
                                      : hostname.toLowerCase();
                                  if (nameController.text.trim().isEmpty ||
                                      nameController.text.trim() ==
                                          autoFilledName) {
                                    nameController.text = defaultName;
                                    autoFilledName = defaultName;
                                  }
                                  hostController.text = vip;
                                  host = vip;
                                });
                              },
                              child: Container(
                                width: double.infinity,
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 12,
                                  vertical: 9,
                                ),
                                decoration: BoxDecoration(
                                  color: selected
                                      ? palette.accentSoft
                                      : palette.surfaceHover,
                                  borderRadius: BorderRadius.circular(8),
                                  border: Border.all(
                                    color: selected
                                        ? palette.accentBorder
                                        : palette.border,
                                  ),
                                ),
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Row(
                                      children: [
                                        Flexible(
                                          child: Text(
                                            hostname.isEmpty
                                                ? 'peer-$vip'
                                                : hostname,
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: TextStyle(
                                              fontSize: 12.5,
                                              fontWeight: FontWeight.w600,
                                              color: selected
                                                  ? palette.accent
                                                  : palette.textPrimary,
                                            ),
                                          ),
                                        ),
                                        if (isExitNode) ...[
                                          const SizedBox(width: 8),
                                          Text(
                                            '共享出口',
                                            style: TextStyle(
                                              fontSize: 10,
                                              color: palette.accent,
                                            ),
                                          ),
                                        ],
                                      ],
                                    ),
                                    const SizedBox(height: 3),
                                    Text(
                                      '$vip  ·  ${relay ? '中继' : 'P2P'}${latency == null ? '' : '  ·  $latency ms'}',
                                      style: monoStyle(
                                        fontSize: 10.5,
                                        color: palette.textSecondary,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          );
                        }),
                    ],
                    if (type == 'peer-exit' && discoveryLoading)
                      const Padding(
                        padding: EdgeInsets.all(6),
                        child: Text('正在探测该设备的共享出口...'),
                      ),
                    if (type == 'peer-exit' && discoveredExits.isNotEmpty)
                      Wrap(
                        spacing: 6,
                        children: discoveredExits
                            .map(
                              (exit) => ActionChip(
                                key: Key(
                                  'peer-exit-discovered-${exit['port']}',
                                ),
                                label: Text(
                                  '${exit['name']} (${exit['port']})',
                                ),
                                onPressed: () => update(() {
                                  port = '${exit['port']}';
                                  final suffix = exit['id'] == 'default'
                                      ? ''
                                      : '-${exit['id']}';
                                  final nextName = '$selectedPeerName$suffix';
                                  if (nameController.text.trim().isEmpty ||
                                      nameController.text.trim() ==
                                          autoFilledName) {
                                    nameController.text = nextName;
                                    autoFilledName = nextName;
                                  }
                                }),
                              ),
                            )
                            .toList(),
                      ),
                    const SizedBox(height: 10),
                    TextField(
                      key: const Key('outbound-name'),
                      controller: nameController,
                      decoration: const InputDecoration(labelText: '名称'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      key: const Key('outbound-host'),
                      controller: hostController,
                      decoration: InputDecoration(
                        labelText: type == 'peer-exit' ? '对端 VIP' : '地址',
                        hintText: type == 'peer-exit'
                            ? '例如 10.144.144.11'
                            : null,
                      ),
                      onChanged: (value) => update(() => host = value),
                    ),
                    const SizedBox(height: 10),
                    if (type == 'peer-exit') ...[
                      Align(
                        alignment: Alignment.centerLeft,
                        child: Text(
                          '默认使用 z-net 内置共享出口，无需填写端口',
                          style: TextStyle(
                            fontSize: 11,
                            color: palette.textMuted,
                          ),
                        ),
                      ),
                      TextButton.icon(
                        key: const Key('peer-exit-advanced-toggle'),
                        onPressed: () =>
                            update(() => peerExitAdvanced = !peerExitAdvanced),
                        icon: Icon(
                          peerExitAdvanced
                              ? Icons.expand_less
                              : Icons.expand_more,
                          size: 16,
                        ),
                        label: const Text('高级选项（自定义端口 / 第三方 SOCKS5 代理）'),
                      ),
                    ],
                    if (type != 'peer-exit' || peerExitAdvanced)
                      TextField(
                        key: const Key('outbound-port'),
                        keyboardType: TextInputType.number,
                        decoration: InputDecoration(
                          labelText: '端口',
                          hintText: type == 'peer-exit'
                              ? '对端 SOCKS5 代理端口，如 7890 / 1080'
                              : null,
                        ),
                        onChanged: (value) => port = value,
                      ),
                    if (type == 'socks5' ||
                        type == 'http' ||
                        (type == 'peer-exit' && peerExitAdvanced)) ...[
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('outbound-username'),
                        decoration: const InputDecoration(labelText: '用户名（可选）'),
                        onChanged: (value) => username = value,
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('outbound-password'),
                        decoration: const InputDecoration(labelText: '密码（可选）'),
                        obscureText: true,
                        onChanged: (value) => password = value,
                      ),
                    ],
                    if (type == 'anytls') ...[
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('outbound-sni'),
                        decoration: const InputDecoration(labelText: 'SNI（可选）'),
                        onChanged: (value) => sni = value,
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        key: const Key('outbound-password'),
                        decoration: const InputDecoration(labelText: '密码'),
                        obscureText: true,
                        onChanged: (value) => password = value,
                      ),
                      const SizedBox(height: 6),
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              '跳过证书校验',
                              style: TextStyle(
                                fontSize: 12.5,
                                color: palette.textSecondary,
                              ),
                            ),
                          ),
                          ZnetSwitch(
                            key: const Key('outbound-skip-cert'),
                            value: skipVerify,
                            onChanged: (value) =>
                                update(() => skipVerify = value),
                          ),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext),
                child: const Text('取消'),
              ),
              FilledButton(
                key: const Key('save-outbound'),
                onPressed: () async {
                  final name = nameController.text;
                  host = hostController.text;
                  final parsedPort = type == 'peer-exit' && port.trim().isEmpty
                      ? _defaultPeerExitPort
                      : int.tryParse(port.trim());
                  if (name.trim().isEmpty ||
                      host.trim().isEmpty ||
                      parsedPort == null ||
                      parsedPort < 1 ||
                      parsedPort > 65535 ||
                      (type == 'anytls' && password.isEmpty)) {
                    _toast('请填写有效的名称、地址、端口及必需密码');
                    return;
                  }
                  final outbound = <String, dynamic>{
                    'type': type,
                    'name': name.trim(),
                  };
                  if (type == 'peer-exit') {
                    outbound['peer'] = host.trim();
                    outbound['port'] = parsedPort;
                  } else {
                    outbound['server'] = '${host.trim()}:$parsedPort';
                  }
                  if (type == 'anytls') {
                    outbound['password'] = password;
                    if (sni.trim().isNotEmpty) outbound['sni'] = sni.trim();
                    outbound['skip_cert_verify'] = skipVerify;
                  } else {
                    if (username.trim().isNotEmpty) {
                      outbound['username'] = username.trim();
                    }
                    if (password.isNotEmpty) outbound['password'] = password;
                  }
                  Navigator.pop(dialogContext);
                  await _action(
                    () => _client.upsertOutbound(outbound),
                    (_) => '已新增线路「${name.trim()}」',
                  );
                },
                child: const Text('保存并热生效'),
              ),
            ],
          ),
        ),
      ),
    );
  }

  // ---------------------------------------------------------------- 编辑抽屉

  void _openEditor(Map<String, dynamic>? scene) {
    setState(() {
      _editing = scene ?? <String, dynamic>{};
      _draftId = '${scene?['id'] ?? ''}';
      _draftName = '${scene?['name'] ?? ''}';
      _draftEnabled = scene?['enabled'] == true;
      _draftOutbound =
          '${scene?['outbound'] ?? (_outbounds.isEmpty ? '' : _outbounds.first)}';
      _draftRules = List<String>.from(scene?['rules'] ?? []);
      _ruleInput.clear();
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _scaffold.currentState?.openEndDrawer();
    });
  }

  Widget _editDrawer() {
    final palette = ZnetColors.of(context);
    final scene = _editing!;
    final options = <String>{_draftOutbound, ..._outbounds}.toList();
    return Material(
      color: palette.surface,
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
                      scene.isEmpty ? '新增场景' : '编辑「${scene['name']}」',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                        letterSpacing: -0.2,
                        color: palette.textPrimary,
                      ),
                    ),
                  ),
                  IconButton(
                    onPressed: () => Navigator.pop(context),
                    iconSize: 18,
                    icon: const Icon(Icons.close_rounded),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              TextFormField(
                key: const Key('scene-id'),
                initialValue: _draftId,
                enabled: scene.isEmpty,
                decoration: const InputDecoration(labelText: '场景 ID'),
                onChanged: (value) => _draftId = value,
              ),
              const SizedBox(height: 10),
              TextFormField(
                key: const Key('scene-name'),
                initialValue: _draftName,
                decoration: const InputDecoration(labelText: '场景名称'),
                onChanged: (value) => _draftName = value,
              ),
              const SizedBox(height: 6),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      '启用场景',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: palette.textSecondary,
                      ),
                    ),
                  ),
                  ZnetSwitch(
                    value: _draftEnabled,
                    onChanged: (value) => setState(() => _draftEnabled = value),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Text(
                '目标线路',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: palette.textSecondary,
                ),
              ),
              const SizedBox(height: 6),
              DropdownButtonFormField<String>(
                key: const Key('edit-outbound'),
                isExpanded: true,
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
              const SizedBox(height: 14),
              Text(
                '域名后缀 / 进程名 / 规则',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: palette.textSecondary,
                ),
              ),
              const SizedBox(height: 6),
              Expanded(
                child: ListView(
                  children: _draftRules
                      .asMap()
                      .entries
                      .map(
                        (entry) => Container(
                          margin: const EdgeInsets.only(bottom: 4),
                          padding: const EdgeInsets.fromLTRB(8, 2, 2, 2),
                          decoration: BoxDecoration(
                            color: palette.surfaceHover,
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(color: palette.border),
                          ),
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  entry.value,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: monoStyle(
                                    fontSize: 11,
                                    color: palette.textPrimary,
                                  ),
                                ),
                              ),
                              IconButton(
                                tooltip: '删除规则',
                                padding: EdgeInsets.zero,
                                constraints: const BoxConstraints(
                                  minWidth: 26,
                                  minHeight: 26,
                                ),
                                iconSize: 14,
                                onPressed: () => setState(
                                  () => _draftRules.removeAt(entry.key),
                                ),
                                icon: const Icon(Icons.close_rounded),
                              ),
                            ],
                          ),
                        ),
                      )
                      .toList(),
                ),
              ),
              const SizedBox(height: 6),
              Row(
                children: [
                  SizedBox(
                    width: 138,
                    child: DropdownButtonFormField<String>(
                      key: const Key('rule-type'),
                      isExpanded: true,
                      initialValue: _draftRuleType,
                      items:
                          const [
                                'DOMAIN-SUFFIX',
                                'DOMAIN',
                                'IP-CIDR',
                                'PROCESS-PATH',
                                'PROCESS-NAME',
                                'GEOIP',
                              ]
                              .map(
                                (type) => DropdownMenuItem(
                                  value: type,
                                  child: Text(
                                    type,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 11),
                                  ),
                                ),
                              )
                              .toList(),
                      onChanged: (value) => setState(
                        () => _draftRuleType = value ?? _draftRuleType,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      key: const Key('new-rule'),
                      controller: _ruleInput,
                      decoration: const InputDecoration(
                        hintText: 'example.com',
                      ),
                    ),
                  ),
                  const SizedBox(width: 4),
                  IconButton(
                    key: const Key('add-rule'),
                    onPressed: () {
                      final value = _ruleInput.text.trim();
                      if (value.isEmpty) return;
                      setState(() {
                        _draftRules.add(
                          value.contains(',')
                              ? value
                              : '$_draftRuleType,$value',
                        );
                        _ruleInput.clear();
                      });
                    },
                    icon: const Icon(Icons.add_rounded, size: 18),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  key: const Key('save-scene'),
                  onPressed: _busy ? null : _saveScene,
                  child: const Text('保存并热生效'),
                ),
              ),
              if (scene.isNotEmpty)
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    key: const Key('delete-scene'),
                    onPressed: _busy
                        ? null
                        : () async {
                            final id = '${scene['id']}';
                            Navigator.pop(context);
                            setState(() => _editing = null);
                            await _action(
                              () => _client.deleteScene(id),
                              (_) => '已删除场景「${scene['name']}」',
                            );
                          },
                    icon: const Icon(Icons.delete_outline_rounded, size: 16),
                    label: const Text('删除场景'),
                    style: TextButton.styleFrom(
                      foregroundColor: const Color(0xFFF87171),
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _saveScene() async {
    final editing = _editing;
    if (editing == null) return;
    if (_draftId.trim().isEmpty ||
        _draftName.trim().isEmpty ||
        _draftOutbound.isEmpty) {
      _toast('请填写场景 ID、名称并选择目标线路');
      return;
    }
    final scene = <String, dynamic>{
      'id': _draftId.trim(),
      'name': _draftName.trim(),
      'enabled': _draftEnabled,
      'outbound': _draftOutbound,
      'rules': List<String>.from(_draftRules),
      'fake_ip_filter': List<String>.from(editing['fake_ip_filter'] ?? []),
    };
    Navigator.pop(context);
    setState(() => _editing = null);
    await _action(
      () => _client.upsertScene(scene),
      (_) => '「${scene['name']}」已保存并热生效',
    );
  }

  // ------------------------------------------------------------ 组网与设备

  List<String> _stringList(Object? value) => value is List
      ? value
            .map((item) => '$item'.trim())
            .where((item) => item.isNotEmpty)
            .toList()
      : const <String>[];

  List<String> _splitLines(String raw) => raw
      .split('\n')
      .map((line) => line.trim())
      .where((line) => line.isNotEmpty)
      .toList();

  Future<void> _showMeshConfig() async {
    final palette = ZnetColors.of(context);
    var enableExitNode = _status['enable_exit_node'] == true;
    final nameController = TextEditingController(
      text: '${_status['network_name'] ?? ''}'.trim(),
    );
    final secretController = TextEditingController();
    final ipController = TextEditingController(
      text: '${_status['virtual_ipv4'] ?? ''}'.trim(),
    );
    final peersController = TextEditingController(
      text: _stringList(_status['peers_config']).join('\n'),
    );
    final subnetsController = TextEditingController(
      text: _stringList(_status['subnets_config']).join('\n'),
    );
    String? error;
    await showGeneralDialog<void>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '配置组网',
      barrierColor: Colors.black.withValues(alpha: 0.45),
      transitionDuration: const Duration(milliseconds: 200),
      pageBuilder: (dialogContext, _, _) => _DisposeOnUnmount(
        controllers: [
          nameController,
          secretController,
          ipController,
          peersController,
          subnetsController,
        ],
        child: StatefulBuilder(
          builder: (dialogContext, setDialogState) {
            final width = MediaQuery.sizeOf(dialogContext).width;
            final panelWidth = width >= 560 ? 420.0 : width;

            Widget field({
              required Key key,
              required TextEditingController controller,
              required String label,
              required String tooltip,
              String? hint,
              int minLines = 1,
              int maxLines = 1,
              bool obscure = false,
            }) => Padding(
              padding: const EdgeInsets.only(bottom: 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Flexible(
                        child: Text(
                          label,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w600,
                            color: palette.textSecondary,
                          ),
                        ),
                      ),
                      const SizedBox(width: 4),
                      Tooltip(
                        message: tooltip,
                        waitDuration: const Duration(milliseconds: 150),
                        child: Icon(
                          Icons.help_outline_rounded,
                          size: 14,
                          color: palette.textMuted,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    key: key,
                    controller: controller,
                    obscureText: obscure,
                    minLines: minLines,
                    maxLines: maxLines,
                    style: monoStyle(fontSize: 12, color: palette.textPrimary),
                    decoration: InputDecoration(hintText: hint, isDense: true),
                  ),
                ],
              ),
            );

            void save() {
              final name = nameController.text.trim();
              final ip = ipController.text.trim();
              if (name.isEmpty || ip.isEmpty) {
                setDialogState(() => error = '网络名称与本机虚拟 IP 不能为空');
                return;
              }
              final secret = secretController.text.trim();
              final peers = _splitLines(peersController.text);
              final subnets = _splitLines(subnetsController.text);
              Navigator.pop(dialogContext);
              _saveMeshConfig(
                networkName: name,
                networkSecret: secret.isEmpty ? null : secret,
                virtualIpv4: ip,
                peers: peers,
                subnets: subnets,
                enableExitNode: enableExitNode,
              );
            }

            return Align(
              alignment: Alignment.centerRight,
              child: Material(
                color: palette.bg,
                child: Container(
                  width: panelWidth,
                  height: double.infinity,
                  decoration: BoxDecoration(
                    border: Border(left: BorderSide(color: palette.border)),
                  ),
                  child: SafeArea(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Padding(
                          padding: const EdgeInsets.fromLTRB(18, 16, 10, 14),
                          child: Row(
                            children: [
                              Container(
                                width: 32,
                                height: 32,
                                decoration: BoxDecoration(
                                  color: palette.accentSoft,
                                  borderRadius: BorderRadius.circular(9),
                                  border: Border.all(
                                    color: palette.accentBorder,
                                  ),
                                ),
                                child: Icon(
                                  Icons.hub_outlined,
                                  size: 16,
                                  color: palette.accent,
                                ),
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Text(
                                      '配置组网',
                                      style: TextStyle(
                                        fontSize: 14.5,
                                        fontWeight: FontWeight.w600,
                                        color: palette.textPrimary,
                                      ),
                                    ),
                                    const SizedBox(height: 2),
                                    Text(
                                      'EasyTier Mesh 网络与节点',
                                      style: TextStyle(
                                        fontSize: 10,
                                        color: palette.textMuted,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              IconButton(
                                onPressed: () => Navigator.pop(dialogContext),
                                icon: const Icon(Icons.close_rounded, size: 18),
                                color: palette.textSecondary,
                                visualDensity: VisualDensity.compact,
                              ),
                            ],
                          ),
                        ),
                        Divider(height: 1, color: palette.border),
                        Expanded(
                          child: SingleChildScrollView(
                            padding: const EdgeInsets.fromLTRB(18, 16, 18, 8),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                field(
                                  key: const Key('mesh-network-name'),
                                  controller: nameController,
                                  label: '网络名称',
                                  hint: 'rea-home',
                                  tooltip:
                                      '同一虚拟内网的标识，网络名称与密钥一致的节点才会互相发现。'
                                      '示例：rea-home（公司内所有电脑 / 服务器填写相同名称）。',
                                ),
                                field(
                                  key: const Key('mesh-network-secret'),
                                  controller: secretController,
                                  label: '网络密钥（留空保持不变）',
                                  hint: '••••••',
                                  obscure: true,
                                  tooltip:
                                      '节点入网校验口令，必须与网络内其它节点完全一致。'
                                      '留空表示沿用当前密钥；示例：n3t-2024-secret。',
                                ),
                                field(
                                  key: const Key('mesh-virtual-ip'),
                                  controller: ipController,
                                  label: '本机虚拟 IP/CIDR',
                                  hint: '10.144.0.3/24',
                                  tooltip:
                                      '本机在虚拟内网中的地址与前缀长度，需在同一网段内唯一。'
                                      '示例：10.144.0.3/24（/24 表示 10.144.0.x 同网段）。',
                                ),
                                field(
                                  key: const Key('mesh-peers'),
                                  controller: peersController,
                                  label: '连接节点（中继 / 入口服务器）',
                                  hint: 'tcp://public.easytier.top:11010',
                                  minLines: 3,
                                  maxLines: 6,
                                  tooltip:
                                      '用于发现其它节点的中继 / 入口服务器地址，每行一个。'
                                      '公网节点直接填公共中继，纯内网组网填公司服务器地址。'
                                      '示例：tcp://public.easytier.top:11010 或 tcp://172.20.63.125:11010。',
                                ),
                                field(
                                  key: const Key('mesh-subnets'),
                                  controller: subnetsController,
                                  label: '发布的本地子网（可选，每行一个）',
                                  hint: '192.168.1.0/24',
                                  minLines: 2,
                                  maxLines: 4,
                                  tooltip:
                                      '把本机所在的真实局域网共享给其它节点访问，填写本地网段即可。'
                                      '示例：192.168.1.0/24（对端可直接访问 192.168.1.x 设备）。',
                                ),
                                Row(
                                  children: [
                                    const Expanded(
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        children: [
                                          Text('允许作为共享出口节点'),
                                          SizedBox(height: 3),
                                          Text(
                                            '开启后，同组网的其他 z-net 设备可直接选择本机作为出口，无需填写端口',
                                            style: TextStyle(fontSize: 11),
                                          ),
                                        ],
                                      ),
                                    ),
                                    ZnetSwitch(
                                      key: const Key('mesh-enable-exit-node'),
                                      value: enableExitNode,
                                      onChanged: (value) => setDialogState(
                                        () => enableExitNode = value,
                                      ),
                                    ),
                                  ],
                                ),
                                if (error != null)
                                  Padding(
                                    padding: const EdgeInsets.only(bottom: 6),
                                    child: Text(
                                      error!,
                                      style: TextStyle(
                                        fontSize: 11,
                                        color: palette.amber,
                                      ),
                                    ),
                                  ),
                              ],
                            ),
                          ),
                        ),
                        Divider(height: 1, color: palette.border),
                        Padding(
                          padding: const EdgeInsets.fromLTRB(18, 12, 18, 16),
                          child: FilledButton.icon(
                            key: const Key('mesh-save'),
                            onPressed: save,
                            icon: const Icon(Icons.link_rounded, size: 16),
                            label: const Text('保存并连接'),
                            style: FilledButton.styleFrom(
                              minimumSize: const Size.fromHeight(40),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          },
        ),
      ),
      transitionBuilder: (dialogContext, animation, _, child) {
        final curved = CurvedAnimation(
          parent: animation,
          curve: Curves.easeOutCubic,
        );
        return SlideTransition(
          position: Tween<Offset>(
            begin: const Offset(1, 0),
            end: Offset.zero,
          ).animate(curved),
          child: FadeTransition(opacity: curved, child: child),
        );
      },
    );
  }

  Future<void> _saveMeshConfig({
    required String networkName,
    String? networkSecret,
    required String virtualIpv4,
    required List<String> peers,
    required List<String> subnets,
    required bool enableExitNode,
  }) async {
    try {
      await _client.netJoin(
        networkName: networkName,
        networkSecret: networkSecret,
        virtualIpv4: virtualIpv4,
        peers: peers,
        subnets: subnets,
        enableExitNode: enableExitNode,
      );
      await _refresh(silent: true);
      _toast('组网配置已保存，正在连接 EasyTier...');
    } catch (error) {
      _toast('组网失败：$error');
    }
  }

  Future<void> _openSharedExitDialog() async {
    final choices = _lines
        .where((line) => line['type'] != 'peer-exit')
        .toList();
    if (choices.isEmpty) return;
    var outbound = '${choices.first['name']}';
    var name = outbound;
    final used = DaemonProtocol.objects(_status['shared_exits'] ?? []);
    var nextPort = 10802;
    while (used.any((item) => item['port'] == nextPort)) {
      nextPort++;
    }
    var port = '$nextPort';
    var allowed = '';
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (dialogContext, update) => AlertDialog(
          key: const Key('shared-exit-dialog'),
          title: const Text(
            '新增共享出口',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
          ),
          content: SizedBox(
            width: 400,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  DropdownButtonFormField<String>(
                    key: const Key('shared-exit-outbound'),
                    isExpanded: true,
                    initialValue: outbound,
                    decoration: const InputDecoration(labelText: '本机线路'),
                    items: choices
                        .map(
                          (line) => DropdownMenuItem<String>(
                            value: '${line['name']}',
                            child: Text('${line['name']}'),
                          ),
                        )
                        .toList(),
                    onChanged: (value) => update(() {
                      if (value != null) {
                        outbound = value;
                        name = value;
                      }
                    }),
                  ),
                  const SizedBox(height: 12),
                  TextFormField(
                    key: ValueKey('shared-exit-name-$outbound'),
                    initialValue: name,
                    decoration: const InputDecoration(labelText: '共享名称'),
                    onChanged: (value) => name = value,
                  ),
                  const SizedBox(height: 12),
                  TextFormField(
                    key: const Key('shared-exit-port'),
                    initialValue: port,
                    keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: '组网端口'),
                    onChanged: (value) => port = value,
                  ),
                  const SizedBox(height: 12),
                  TextFormField(
                    key: const Key('shared-exit-peers'),
                    decoration: const InputDecoration(
                      labelText: '允许访问的对端 VIP（可选）',
                      hintText: '留空允许同组网所有设备，多个用逗号分隔',
                    ),
                    onChanged: (value) => allowed = value,
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext),
              child: const Text('取消'),
            ),
            FilledButton(
              key: const Key('save-shared-exit'),
              onPressed: () async {
                final selectedPort = int.tryParse(port.trim());
                final peers = allowed
                    .split(RegExp(r'[,\s]+'))
                    .where((value) => value.isNotEmpty)
                    .toList();
                if (name.trim().isEmpty ||
                    selectedPort == null ||
                    selectedPort < 1 ||
                    selectedPort > 65535 ||
                    selectedPort == 10800 ||
                    selectedPort == 10801 ||
                    peers.any(
                      (value) => InternetAddress.tryParse(value) == null,
                    )) {
                  _toast('请填写有效的名称、端口和对端 VIP');
                  return;
                }
                Navigator.pop(dialogContext);
                await _action(
                  () => _client.sharedExitUpsert({
                    'id': '$outbound-$selectedPort',
                    'name': name.trim(),
                    'outbound': outbound,
                    'port': selectedPort,
                    'enabled': true,
                    'allowed_peers': peers,
                  }),
                  (_) => '已新增共享出口',
                );
              },
              child: const Text('保存并热生效'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _sharedExitsSection() {
    final palette = ZnetColors.of(context);
    final exits = DaemonProtocol.objects(_status['shared_exits'] ?? []);
    return _section(
      '本机共享出口',
      exits.isEmpty
          ? _card(
              Text(
                '尚未共享本机线路，点击右上角「新增共享出口」可将本机直连或 atrust 等线路共享给同组网设备。',
                style: TextStyle(fontSize: 12.5, color: palette.textMuted),
              ),
            )
          : _card(
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  ...exits.map((exit) {
                    final peers = exit['allowed_peers'] is List
                        ? exit['allowed_peers'] as List
                        : const [];
                    return Padding(
                      padding: const EdgeInsets.symmetric(vertical: 4),
                      child: Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  '${exit['name']}',
                                  style: TextStyle(
                                    color: palette.textPrimary,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  '${exit['outbound']}  ·  :${exit['port']}  ·  ${peers.isEmpty ? '同组网全部设备' : '仅 ${peers.length} 台白名单设备'}',
                                  style: TextStyle(
                                    color: palette.textSecondary,
                                    fontSize: 11,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          ZnetSwitch(
                            key: Key('shared-exit-toggle-${exit['id']}'),
                            value: exit['enabled'] != false,
                            onChanged: (value) => _action(
                              () => _client.sharedExitUpsert({
                                ...exit,
                                'enabled': value,
                              }),
                              (_) => '共享出口已更新',
                            ),
                          ),
                          IconButton(
                            key: Key('shared-exit-delete-${exit['id']}'),
                            icon: const Icon(Icons.delete_outline, size: 18),
                            onPressed: () => _action(
                              () => _client.sharedExitDelete('${exit['id']}'),
                              (_) => '已删除共享出口',
                            ),
                          ),
                        ],
                      ),
                    );
                  }),
                ],
              ),
            ),
      action: TextButton.icon(
        key: const Key('add-shared-exit'),
        onPressed: _busy ? null : _openSharedExitDialog,
        icon: const Icon(Icons.add, size: 16),
        label: const Text('新增共享出口'),
      ),
    );
  }

  Widget _network() {
    final palette = ZnetColors.of(context);
    final peers = DaemonProtocol.objects(_status['peers'] ?? []);
    final homes = _routes
        .where((route) => route['kind'] == 'home-subnet')
        .toList();
    final networkName = '${_status['network_name'] ?? ''}'.trim();
    final overlayError = '${_status['overlay_error'] ?? ''}'.trim();
    final overlayEnabled = _status['overlay_enabled'] != false;
    final overlayRunning =
        overlayEnabled &&
        (_status['overlay_running'] == true ||
            _status['overlay_wired'] == true);
    final peersConfig = _stringList(_status['peers_config']);
    final overlayLabel = !overlayEnabled
        ? '组网已关闭'
        : overlayRunning
        ? 'overlay 已联通'
        : overlayError.isNotEmpty
        ? 'overlay 未联通'
        : 'overlay 未配置';
    final overlayColor = !overlayEnabled
        ? palette.textMuted
        : overlayRunning
        ? palette.accent
        : overlayError.isNotEmpty
        ? palette.amber
        : palette.textMuted;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _section(
          '本机虚拟 IP',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: palette.accentSoft,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: palette.accentBorder),
                      ),
                      child: Icon(
                        Icons.lan_outlined,
                        size: 17,
                        color: palette.accent,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(
                            '${_status['virtual_ipv4'] ?? '未分配'}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                              color: palette.textPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            'znet0 · EasyTier Mesh',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 10.5,
                              color: palette.textMuted,
                            ),
                          ),
                        ],
                      ),
                    ),
                    Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          'EasyTier 组网',
                          style: TextStyle(
                            fontSize: 10.5,
                            color: palette.textSecondary,
                          ),
                        ),
                        const SizedBox(height: 4),
                        ZnetSwitch(
                          key: const Key('overlay-toggle'),
                          value: overlayEnabled,
                          width: 42,
                          height: 24,
                          onChanged: _busy
                              ? null
                              : (value) => _action(
                                  () => _client.setOverlay(value),
                                  (_) => value
                                      ? '已开启 EasyTier 组网'
                                      : '已关闭 EasyTier 组网',
                                ),
                        ),
                      ],
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    if (networkName.isNotEmpty)
                      _pill('网络 $networkName', palette.accent),
                    _pill(overlayLabel, overlayColor),
                    if (peersConfig.isNotEmpty)
                      _microTag(
                        '已配置 ${peersConfig.length} 个节点',
                        palette.textSecondary,
                      ),
                  ],
                ),
                if (overlayEnabled && !overlayRunning) ...[
                  const SizedBox(height: 8),
                  Text(
                    overlayError.isNotEmpty
                        ? overlayError
                        : '点击右上角「配置组网」填写网络与节点',
                    style: TextStyle(
                      fontSize: 10.5,
                      color: overlayError.isNotEmpty
                          ? palette.amber
                          : palette.textMuted,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        _sharedExitsSection(),
        _section(
          '对端设备',
          peers.isEmpty
              ? _card(
                  Text(
                    overlayEnabled ? '暂无对端设备' : '组网已关闭，开启上方开关即可重新连接',
                    style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                  ),
                )
              : _card(
                  Column(
                    children: peers.asMap().entries.map((entry) {
                      final peer = entry.value;
                      final relay = peer['cost'] == 'relay';
                      final ms = peer['latency_ms'];
                      return Container(
                        padding: const EdgeInsets.fromLTRB(14, 11, 14, 11),
                        decoration: BoxDecoration(
                          border: entry.key == 0
                              ? null
                              : Border(top: BorderSide(color: palette.border)),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              Icons.devices_rounded,
                              size: 16,
                              color: palette.textSecondary,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    '${peer['hostname']}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 12.5,
                                      fontWeight: FontWeight.w600,
                                      color: palette.textPrimary,
                                    ),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    '${peer['vip'] ?? '无虚拟 IP'}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: monoStyle(
                                      fontSize: 10,
                                      color: palette.textMuted,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(width: 8),
                            _pill(
                              relay ? '经中继' : 'P2P 直连',
                              relay ? palette.amber : palette.accent,
                            ),
                            const SizedBox(width: 10),
                            SizedBox(
                              width: 54,
                              child: Text(
                                ms == null ? '—' : '$ms ms',
                                textAlign: TextAlign.right,
                                style: monoStyle(
                                  fontSize: 10.5,
                                  fontWeight: FontWeight.w600,
                                  color: latencyColor(context, ms),
                                ),
                              ),
                            ),
                          ],
                        ),
                      );
                    }).toList(),
                  ),
                  padding: EdgeInsets.zero,
                ),
        ),
        _section(
          '家庭子网',
          homes.isEmpty
              ? _card(
                  Text(
                    '暂无家庭子网',
                    style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                  ),
                )
              : _card(
                  Column(
                    children: homes.asMap().entries.map((entry) {
                      final route = entry.value;
                      return Container(
                        padding: const EdgeInsets.fromLTRB(14, 11, 14, 11),
                        decoration: BoxDecoration(
                          border: entry.key == 0
                              ? null
                              : Border(top: BorderSide(color: palette.border)),
                        ),
                        child: Row(
                          children: [
                            Icon(
                              Icons.home_outlined,
                              size: 16,
                              color: palette.textSecondary,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(
                                '${route['cidr']}',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: monoStyle(
                                  fontSize: 12,
                                  color: palette.textPrimary,
                                ),
                              ),
                            ),
                            Text(
                              '经 ${route['via_vip'] ?? route['via_peer']}',
                              style: monoStyle(
                                fontSize: 10,
                                color: palette.textMuted,
                              ),
                            ),
                          ],
                        ),
                      );
                    }).toList(),
                  ),
                ),
        ),
      ],
    );
  }

  // ---------------------------------------------------------------- 实时连接

  Widget _connections(bool desktop) {
    final palette = ZnetColors.of(context);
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
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('connection-search'),
                style: const TextStyle(fontSize: 12.5),
                decoration: InputDecoration(
                  prefixIcon: Icon(
                    Icons.search_rounded,
                    size: 17,
                    color: palette.textMuted,
                  ),
                  prefixIconConstraints: const BoxConstraints(
                    minWidth: 36,
                    minHeight: 32,
                  ),
                  hintText: '搜索目标或线路',
                ),
                onChanged: (value) => setState(() => _query = value),
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            children: [
              _filterPill('all', '全部场景'),
              ..._scenes.map(
                (scene) => _filterPill('${scene['id']}', '${scene['name']}'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Text(
          '${visible.length} 条活跃连接',
          style: monoStyle(fontSize: 10.5, color: palette.textMuted),
        ),
        const SizedBox(height: 8),
        if (visible.isEmpty)
          _card(
            Text(
              '没有符合条件的连接',
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
            ),
          ),
        if (desktop && visible.isNotEmpty)
          _card(
            Column(
              children: [
                Container(
                  padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
                  decoration: BoxDecoration(
                    color: palette.surfaceHover,
                    borderRadius: const BorderRadius.vertical(
                      top: Radius.circular(16),
                    ),
                  ),
                  child: Row(
                    children: [
                      Expanded(flex: 4, child: _columnLabel('目标', palette)),
                      Expanded(flex: 2, child: _columnLabel('场景', palette)),
                      Expanded(flex: 2, child: _columnLabel('实际线路', palette)),
                    ],
                  ),
                ),
                ...visible.map((conn) {
                  return Container(
                    padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
                    decoration: BoxDecoration(
                      border: Border(top: BorderSide(color: palette.border)),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          flex: 4,
                          child: Text(
                            '${conn['target']}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 11.5,
                              color: palette.textPrimary,
                            ),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            _sceneName(conn['scene']),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 11.5,
                              color: palette.textSecondary,
                            ),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            '${conn['outbound'] ?? '默认'}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 11,
                              color: palette.accent,
                            ),
                          ),
                        ),
                      ],
                    ),
                  );
                }),
              ],
            ),
            padding: EdgeInsets.zero,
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
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: monoStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: palette.textPrimary,
                      ),
                    ),
                    const SizedBox(height: 7),
                    Row(
                      children: [
                        _pill(_sceneName(conn['scene']), palette.accent),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            '线路 ${conn['outbound'] ?? '默认'}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            textAlign: TextAlign.right,
                            style: monoStyle(
                              fontSize: 10,
                              color: palette.textMuted,
                            ),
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

  Widget _columnLabel(String text, ZnetPalette palette) => Text(
    text,
    style: TextStyle(
      fontSize: 10,
      fontWeight: FontWeight.w600,
      letterSpacing: 0.3,
      color: palette.textMuted,
    ),
  );

  Widget _filterPill(String id, String label) {
    final palette = ZnetColors.of(context);
    final selected = _filter == id;
    return Padding(
      padding: const EdgeInsets.only(right: 6),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(20),
        child: InkWell(
          key: Key('filter-$id'),
          borderRadius: BorderRadius.circular(20),
          onTap: () => setState(() => _filter = id),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 150),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
            decoration: BoxDecoration(
              color: selected ? palette.accentSoft : palette.surface,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(
                color: selected ? palette.accentBorder : palette.border,
              ),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontSize: 11,
                fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                color: selected ? palette.accent : palette.textSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }

  String _sceneName(Object? id) {
    for (final scene in _scenes) {
      if (scene['id'] == id) return '${scene['name']}';
    }
    return id?.toString() ?? '默认';
  }

  // ------------------------------------------------------------- 同步与设置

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
    final palette = ZnetColors.of(context);
    String raw = '';
    bool replace = false;
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          title: const Text(
            '导入配置快照',
            style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
          ),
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
                  style: monoStyle(fontSize: 11.5),
                  decoration: const InputDecoration(hintText: '粘贴脱敏 JSON 快照'),
                ),
                const SizedBox(height: 6),
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        '替换现有可同步配置',
                        style: TextStyle(
                          fontSize: 12.5,
                          color: palette.textSecondary,
                        ),
                      ),
                    ),
                    ZnetSwitch(
                      value: replace,
                      onChanged: (value) =>
                          setDialogState(() => replace = value),
                    ),
                  ],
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
    final palette = ZnetColors.of(context);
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
                      icon: const Icon(Icons.ios_share_rounded, size: 16),
                      label: const Text('导出配置快照'),
                    ),
                    OutlinedButton.icon(
                      key: const Key('import-snapshot'),
                      onPressed: _showImport,
                      icon: const Icon(Icons.download_rounded, size: 16),
                      label: const Text('导入快照'),
                    ),
                    if (widget.onInstallService != null)
                      OutlinedButton.icon(
                        key: const Key('install-windows-service'),
                        onPressed: _busy ? null : _installService,
                        icon: const Icon(Icons.security_rounded, size: 16),
                        label: const Text('安装 / 重装后台服务（免 UAC）'),
                      ),
                    if (json != null)
                      OutlinedButton.icon(
                        key: const Key('copy-snapshot'),
                        onPressed: () async {
                          await Clipboard.setData(ClipboardData(text: json));
                          _toast('已复制快照 JSON');
                        },
                        icon: const Icon(Icons.copy_rounded, size: 16),
                        label: const Text('复制 JSON'),
                      ),
                  ],
                ),
                if (json != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    constraints: const BoxConstraints(maxHeight: 250),
                    width: double.infinity,
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: palette.surfaceHover,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: palette.border),
                    ),
                    child: SingleChildScrollView(
                      child: SelectableText(
                        json,
                        key: const Key('snapshot-json'),
                        style: monoStyle(
                          fontSize: 10.5,
                          color: palette.textSecondary,
                          height: 1.5,
                        ),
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
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  '主题模式',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: palette.textPrimary,
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    _themeSegment(ThemeMode.system, '跟随系统'),
                    const SizedBox(width: 6),
                    _themeSegment(ThemeMode.light, '浅色'),
                    const SizedBox(width: 6),
                    _themeSegment(ThemeMode.dark, '深色'),
                  ],
                ),
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 12),
                  child: Container(height: 1, color: palette.border),
                ),
                Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(
                            '演示模式',
                            style: TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w600,
                              color: palette.textPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '使用本地示例数据体验界面',
                            style: TextStyle(
                              fontSize: 10.5,
                              color: palette.textMuted,
                            ),
                          ),
                        ],
                      ),
                    ),
                    ZnetSwitch(
                      key: const Key('demo-switch'),
                      value: _demo,
                      onChanged: widget.demoClient == null ? null : _switchDemo,
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        _section(
          '诊断信息',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _diagRow('状态', _phase, palette, mono: false),
                _diagRow('平台', '${_status['platform'] ?? '未知'}', palette),
                _diagRow('虚拟接口', '${_status['tun'] ?? '无'}', palette),
                _diagRow(
                  '本机虚拟 IP',
                  '${_status['virtual_ipv4'] ?? '未分配'}',
                  palette,
                ),
                _diagRow('活跃连接', '${_status['connections'] ?? 0}', palette),
                _diagRow(
                  '旁路',
                  _status['tun_available'] == true ? '可用' : '不可用',
                  palette,
                  last: true,
                  mono: false,
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _diagRow(
    String label,
    String value,
    ZnetPalette palette, {
    bool last = false,
    bool mono = true,
  }) => Container(
    padding: const EdgeInsets.symmetric(vertical: 7),
    decoration: BoxDecoration(
      border: last ? null : Border(bottom: BorderSide(color: palette.border)),
    ),
    child: Row(
      children: [
        Expanded(
          child: Text(
            label,
            style: TextStyle(fontSize: 11.5, color: palette.textSecondary),
          ),
        ),
        Flexible(
          child: Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            textAlign: TextAlign.right,
            style: mono
                ? monoStyle(fontSize: 11, color: palette.textPrimary)
                : TextStyle(fontSize: 11.5, color: palette.textPrimary),
          ),
        ),
      ],
    ),
  );

  Widget _themeSegment(ThemeMode mode, String label) {
    final palette = ZnetColors.of(context);
    final selected = widget.themeMode == mode;
    return Expanded(
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(8),
        child: InkWell(
          key: Key('theme-${mode.name}'),
          borderRadius: BorderRadius.circular(8),
          onTap: () {
            widget.onThemeChanged?.call(mode);
            _toast('已切换为$label主题');
          },
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            padding: const EdgeInsets.symmetric(vertical: 8),
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: selected ? palette.accentSoft : palette.surfaceHover,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: selected ? palette.accentBorder : palette.border,
              ),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                color: selected ? palette.accent : palette.textSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Disposes text controllers only once the route subtree is actually removed,
/// so the slide-over's exit transition never touches a disposed controller.
class _DisposeOnUnmount extends StatefulWidget {
  const _DisposeOnUnmount({required this.controllers, required this.child});

  final List<TextEditingController> controllers;
  final Widget child;

  @override
  State<_DisposeOnUnmount> createState() => _DisposeOnUnmountState();
}

class _DisposeOnUnmountState extends State<_DisposeOnUnmount> {
  @override
  void dispose() {
    for (final controller in widget.controllers) {
      controller.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

/// Precision geometric "Z" routing node mark matching the z-net app icon.
class _ZnetLogoMarkPainter extends CustomPainter {
  const _ZnetLogoMarkPainter({required this.accent});

  final Color accent;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;

    final railPaint = Paint()
      ..color = const Color(0xFFF1F5F9)
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;

    final beamPaint = Paint()
      ..color = accent
      ..style = PaintingStyle.stroke
      ..strokeWidth = w * 0.115
      ..strokeCap = StrokeCap.round
      ..isAntiAlias = true;

    final nodeRingPaint = Paint()
      ..color = accent
      ..style = PaintingStyle.stroke
      ..strokeWidth = w * 0.08
      ..isAntiAlias = true;

    final nodeCorePaint = Paint()
      ..color = const Color(0xFF0E131D)
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;

    // Top horizontal rail (left-chamfered)
    final topRail = RRect.fromLTRBR(
      w * 0.22,
      h * 0.24,
      w * 0.56,
      h * 0.37,
      Radius.circular(w * 0.03),
    );
    canvas.drawRRect(topRail, railPaint);

    // Bottom horizontal rail (180-degree symmetric)
    final bottomRail = RRect.fromLTRBR(
      w * 0.44,
      h * 0.63,
      w * 0.78,
      h * 0.76,
      Radius.circular(w * 0.03),
    );
    canvas.drawRRect(bottomRail, railPaint);

    // Emerald diagonal routing beam
    final topNode = Offset(w * 0.70, h * 0.305);
    final bottomNode = Offset(w * 0.30, h * 0.695);
    canvas.drawLine(bottomNode, topNode, beamPaint);

    // Dual hollow circular node terminals
    final nodeRadius = w * 0.095;
    for (final center in [topNode, bottomNode]) {
      canvas.drawCircle(center, nodeRadius, nodeCorePaint);
      canvas.drawCircle(center, nodeRadius, nodeRingPaint);
    }
  }

  @override
  bool shouldRepaint(covariant _ZnetLogoMarkPainter oldDelegate) =>
      oldDelegate.accent != accent;
}
