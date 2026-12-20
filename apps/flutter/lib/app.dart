import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'auto_start.dart';
import 'browser_tabs.dart';
import 'updater_applier.dart';
import 'update_widgets.dart';
import 'daemon_client.dart';
import 'daemon_launcher.dart';
import 'metrics_widgets.dart';
import 'theme.dart';
import 'mesh_topology.dart';
import 'scene_rule_lookup.dart';
import 'subscription_ui.dart';
import 'target_picker.dart';

part 'pages/capture_sheet.dart';
part 'pages/console_page.dart';
part 'pages/network_page.dart';
part 'pages/connections_page.dart';
part 'pages/settings_page.dart';

class ZnetApp extends StatefulWidget {
  const ZnetApp({
    super.key,
    required this.client,
    this.demoClient,
    this.launcher,
    this.onEnsureDaemon,
    this.onLoadAutoStart,
    this.onSetAutoStart,
    this.onOpenAutoStartSettings,
    this.onInstallService,
    this.onStopService,
    this.onUninstallService,
    this.onEmergencyResetNetwork,
    this.onDisposeDaemon,
  });
  final DaemonClient client;
  final DaemonClient? demoClient;
  final DaemonLauncher? launcher;
  final Future<void> Function()? onEnsureDaemon;
  final Future<AutoStartStatus> Function()? onLoadAutoStart;
  final Future<AutoStartChangeResult> Function({bool? daemon, bool? gui})?
  onSetAutoStart;
  final Future<void> Function()? onOpenAutoStartSettings;
  final Future<bool> Function()? onInstallService;
  final Future<bool> Function()? onStopService;
  final Future<bool> Function()? onUninstallService;
  final Future<bool> Function()? onEmergencyResetNetwork;
  final VoidCallback? onDisposeDaemon;

  @override
  State<ZnetApp> createState() => _ZnetAppState();
}

class _ZnetAppState extends State<ZnetApp> {
  // 默认跟随系统外观；浅色 / 深色可在侧栏快捷按钮或设置页切换。
  ThemeMode mode = ThemeMode.system;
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
      launcher: widget.launcher,
      onEnsureDaemon: widget.onEnsureDaemon,
      onLoadAutoStart: widget.onLoadAutoStart,
      onSetAutoStart: widget.onSetAutoStart,
      onOpenAutoStartSettings: widget.onOpenAutoStartSettings,
      onInstallService: widget.onInstallService,
      onStopService: widget.onStopService,
      onUninstallService: widget.onUninstallService,
      onEmergencyResetNetwork: widget.onEmergencyResetNetwork,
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
    this.launcher,
    this.onEnsureDaemon,
    this.onLoadAutoStart,
    this.onSetAutoStart,
    this.onOpenAutoStartSettings,
    this.onInstallService,
    this.onStopService,
    this.onUninstallService,
    this.onEmergencyResetNetwork,
    this.themeMode = ThemeMode.system,
    this.onThemeChanged,
  });
  final DaemonClient client;
  final DaemonClient? demoClient;
  final DaemonLauncher? launcher;
  final Future<void> Function()? onEnsureDaemon;
  final Future<AutoStartStatus> Function()? onLoadAutoStart;
  final Future<AutoStartChangeResult> Function({bool? daemon, bool? gui})?
  onSetAutoStart;
  final Future<void> Function()? onOpenAutoStartSettings;
  final Future<bool> Function()? onInstallService;
  final Future<bool> Function()? onStopService;
  final Future<bool> Function()? onUninstallService;
  final Future<bool> Function()? onEmergencyResetNetwork;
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
  bool _installingUpdate = false;
  AutoStartStatus? _autoStartStatus;
  bool _autoStartLoading = false;
  String? _autoStartError;
  int _autoStartGeneration = 0;
  AppLifecycleListener? _resumeListener;
  bool? _takeoverPendingTarget;
  bool _testing = false;
  String? _speedtestRunningKey;
  int _speedtestSeq = 0;
  final Map<String, Map<String, dynamic>> _speedtestResults = {};
  bool _topologyExpanded = true;
  bool _helperOutdated = false;
  bool _loadingLogs = false;
  List<String> _logLines = [];
  String? _logPath;
  int _page = 0;
  int _version = 0;
  int _metricsGeneration = 0;
  String? _loadError;
  String _filter = 'all';
  Map<String, dynamic> _status = {};
  DiagnosticsSummary? _diagnostics;
  int _diagnosticsSession = 0;
  final _diagnosticsSessionChanges = ValueNotifier(0);
  final _diagnosticNotices = <(String, String), (AlertSummary, int, int)>{};
  List<Map<String, dynamic>> _scenes = [];
  List<Map<String, dynamic>> _lines = [];
  List<Map<String, dynamic>> _routes = [];
  List<Map<String, dynamic>> _conns = [];
  List<Map<String, dynamic>> _groups = [];
  List<Map<String, dynamic>> _subscriptions = [];
  Map<String, dynamic>? _metricsOverview;
  Map<String, dynamic>? _metricsBreakdown;
  (String, String, String, String, String)? _metricsBreakdownFilter;
  String? _metricsBreakdownError;
  String _metricsSort = 'total';
  String? _connOutboundFilter;
  String _connSort = 'time';
  String? _expandedOutbound;
  String _outboundDetailDim = 'domain';
  Map<String, dynamic>? _outboundDetailBreakdown;
  (String, String, String, String)? _outboundDetailFilter;
  bool _outboundDetailLoading = false;
  String? _outboundDetailError;
  int _outboundDetailGeneration = 0;

  Map<String, Map<String, dynamic>> _outboundMetrics = {};
  List<Map<String, dynamic>> _closedConns = [];
  String _metricsTab = 'overview';
  String _metricsRange = 'session';
  String _metricsOrigin = 'all';
  String _domainMode = 'domain';
  bool _showClosedConns = false;
  Map<String, dynamic>? _snapshot;
  Map<String, dynamic>? _editing;
  String? _inspectedSceneGroup;
  Future<SceneGroupSummary>? _sceneGroupDetails;
  Future<_SubSceneDraft>? _subSceneEditor;
  String _draftId = '';
  String _draftName = '';
  bool _draftEnabled = false;
  String _draftOutbound = '';
  String _draftRuleType = 'DOMAIN-SUFFIX';
  List<String> _draftRules = [];
  final _ruleInput = TextEditingController();
  final _connSearchController = TextEditingController();
  Timer? _poll;
  Timer? _updateStartup;
  Map<String, dynamic> _update = {};
  bool _updatePolling = false;
  int _lastAutoCheckAttemptSec = 0;
  String get _appVersion {
    const version = String.fromEnvironment('ZNET_VERSION');
    return version.isNotEmpty ? version : '${_status['version'] ?? '未知'}';
  }

  Future<void> _pollUpdate({bool startup = false}) async {
    if (_updatePolling) return;
    _updatePolling = true;
    try {
      final data = await _client.updateStatus();
      if (!mounted) return;
      setState(() => _update = data);
      final config = data['config'] as Map? ?? {};
      final last = (data['last_check'] as num?)?.toInt() ?? 0;
      final hours = (config['check_interval_hours'] as num?)?.toInt() ?? 24;
      final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final state = data['state'] as String? ?? 'idle';
      final busy = ['checking', 'downloading', 'verifying'].contains(state);
      final due = nowSec - last >= hours * 3600;
      final attemptCooldownOk =
          startup || nowSec - _lastAutoCheckAttemptSec >= 3600;
      if (!busy &&
          config['enabled'] == true &&
          config['auto_check'] == true &&
          due &&
          attemptCooldownOk) {
        _lastAutoCheckAttemptSec = nowSec;
        await _client.updateCheck();
      }
    } catch (_) {
      // Older daemons do not expose update commands.
    } finally {
      _updatePolling = false;
    }
  }

  Future<void> _updateAction(Future<void> Function() action) async {
    try {
      await action();
      await _pollUpdate();
    } catch (e) {
      _toast('更新失败：$e');
    }
  }

  Future<void> _downloadUpdate() async {
    String? platform;
    if (Platform.isWindows) {
      platform =
          await File(
            '${File(Platform.resolvedExecutable).parent.path}\\unins000.exe',
          ).exists()
          ? 'windows-x64-installer'
          : 'windows-x64-portable';
    }
    await _updateAction(() => _client.updateDownload(platform: platform));
  }

  Future<void> _installUpdate() async {
    if (_busy || _installingUpdate) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('重启并安装更新'),
        content: const Text('应用将退出并安装已下载的更新。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(c, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(c, true),
            child: const Text('重启并安装'),
          ),
        ],
      ),
    );
    if (!mounted || confirmed != true || _busy || _installingUpdate) return;
    setState(() => _installingUpdate = true);
    try {
      await _updateAction(() async {
        final latest = await _client.updateStatus();
        if (latest['state'] != 'ready' || latest['path'] is! String) {
          throw StateError('更新包尚未就绪');
        }
        final asset = latest['manifest']['platforms'][latest['platform']] as Map;
        await UpdaterApplier.apply(
          latest['path'] as String,
          expectedPlatform: latest['platform'] as String?,
          sha256: asset['sha256'] as String,
          size: asset['size'] as int,
          beforeExit: () async {
            await widget.launcher?.shutdownGracefully(forUpdate: true);
          },
        );
      });
    } finally {
      if (mounted) setState(() => _installingUpdate = false);
    }
  }

  void _showUpdateDetails() {
    showDialog<void>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text('新版本 ${_update['manifest']?['version'] ?? ''}'),
        content: SingleChildScrollView(
          child: Text('${_update['manifest']?['notes'] ?? ''}'),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(c),
            child: const Text('关闭'),
          ),
        ],
      ),
    );
  }

  Widget _softwareUpdateCard() => SoftwareUpdateCard(
    appVersion: _appVersion,
    daemonVersion: '${_status['version'] ?? '未知'}',
    status: _update,
    onCheck: () => _updateAction(() => _client.updateCheck()),
    onConfig: (config) => _updateAction(() => _client.updateConfigSet(config)),
    onDownload: _downloadUpdate,
    onInstall: _installUpdate,
    onCancel: () => _updateAction(() => _client.updateCancel()),
  );

  static const _titles = ['主控台', '组网与设备', '监控与连接', '同步与设置'];
  static const _shortTitles = ['主控台', '组网', '监控', '设置'];
  static const _icons = [
    Icons.dashboard_outlined,
    Icons.hub_outlined,
    Icons.speed_outlined,
    Icons.tune_rounded,
  ];

  @override
  void initState() {
    super.initState();
    if (widget.onLoadAutoStart != null) unawaited(_refreshAutoStart());
    _resumeListener = AppLifecycleListener(
      onResume: () {
        if (_page == 3 && widget.onLoadAutoStart != null) {
          unawaited(_refreshAutoStart(silent: true));
        }
      },
    );
    _helperOutdated = widget.launcher?.isMacosHelperOutdated() ?? false;
    _refresh();
    _updateStartup = Timer(
      const Duration(seconds: 5),
      () => _pollUpdate(startup: true),
    );
    _poll = Timer.periodic(const Duration(seconds: 5), (_) {
      unawaited(_pollUpdate());
      if (!_busy && !_loading) _refresh(silent: true);
    });
  }

  @override
  void didUpdateWidget(covariant Dashboard oldWidget) {
    super.didUpdateWidget(oldWidget);
    final useDemo = _demo && widget.demoClient != null;
    final client = useDemo ? widget.demoClient! : widget.client;
    if (identical(client, _client) && useDemo == _demo) return;
    ++_version;
    ++_metricsGeneration;
    ++_speedtestSeq;
    _demo = useDemo;
    _client = client;
    _resetMetricsClient();
    _speedtestRunningKey = null;
    _speedtestResults.clear();
    _status = {};
    _resetDiagnostics();
    unawaited(_refresh());
  }

  @override
  void dispose() {
    _resumeListener?.dispose();
    _poll?.cancel();
    _updateStartup?.cancel();
    _ruleInput.dispose();
    _connSearchController.dispose();
    _diagnosticsSessionChanges.dispose();
    super.dispose();
  }

  // ---------------------------------------------------------------- 基础行为

  void _toast(String message, {SnackBarAction? action}) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(message),
          action: action,
          duration: const Duration(seconds: 3),
          behavior: SnackBarBehavior.floating,
        ),
      );
  }

  void _resetDiagnostics() {
    _diagnostics = null;
    _diagnosticNotices.clear();
    ++_diagnosticsSession;
    // A daemon switch can happen during didUpdateWidget while the dialog is
    // mounted on a separate route. Invalidate callbacks now, then rebuild it.
    scheduleMicrotask(() {
      if (mounted) _diagnosticsSessionChanges.value = _diagnosticsSession;
    });
  }

  String? _updateDiagnostics(DiagnosticsSummary? next) {
    if (_demo || next == null) {
      if (_diagnostics != null) _resetDiagnostics();
      return null;
    }
    final previousObservation = _diagnostics?.observedAtMillis;
    // The first snapshot after connecting can contain alerts from before this session.
    final baseline =
        previousObservation == null ||
        next.observedAtMillis < previousObservation;
    if (baseline) _resetDiagnostics();
    _diagnostics = next;
    final messages = <String>[];
    const ranks = {'info': 0, 'warn': 1, 'error': 2};
    const cooldown = Duration(minutes: 5);
    const retention = Duration(minutes: 10);
    const maxNotices = 128;
    _diagnosticNotices.removeWhere(
      (_, notice) =>
          next.observedAtMillis - notice.$3 >= retention.inMilliseconds,
    );
    for (final alert in next.topAlerts.where(
      (alert) => alert.state == 'active',
    )) {
      final key = (alert.code, alert.scope);
      final previous = _diagnosticNotices.remove(key);
      final escalated =
          previous != null &&
          (ranks[alert.severity] ?? 0) > (ranks[previous.$1.severity] ?? 0);
      final newActivation =
          previous == null ||
          previous.$1.id != alert.id ||
          (alert.lastNotificationMillis != null &&
              previous.$1.lastNotificationMillis !=
                  alert.lastNotificationMillis);
      final cooledDown =
          previous == null ||
          next.observedAtMillis - previous.$2 >= cooldown.inMilliseconds;
      final activationTime =
          alert.lastNotificationMillis ?? alert.firstSeenMillis;
      final notify =
          !baseline &&
          (escalated ||
              (newActivation &&
                  cooledDown &&
                  activationTime >= previousObservation));
      _diagnosticNotices[key] = (
        alert,
        notify
            ? next.observedAtMillis
            : previous?.$2 ??
                  alert.lastNotificationMillis ??
                  next.observedAtMillis,
        next.observedAtMillis,
      );
      if (notify) messages.add(alert.summary);
    }
    while (_diagnosticNotices.length > maxNotices) {
      _diagnosticNotices.remove(_diagnosticNotices.keys.first);
    }
    return messages.isEmpty ? null : '诊断告警 · ${messages.join('；')}';
  }

  Future<DiagnosticsDetail> fetchDiagnostics({int? limit, String? alertId}) =>
      _client.fetchDiagnostics(limit: limit, alertId: alertId);

  Future<void> addFakeIpFilter(String pattern) async {
    final session = _diagnosticsSession;
    await _client.addFakeIpFilter(pattern);
    if (mounted && session == _diagnosticsSession) {
      unawaited(_refresh(silent: true));
    }
  }

  Future<void> _refresh({bool silent = false}) async {
    final version = ++_version;
    final client = _client;
    if (!silent && mounted) setState(() => _loading = true);
    if (!silent && !_demo && _status.isEmpty && widget.onEnsureDaemon != null) {
      try {
        await widget.onEnsureDaemon!();
      } catch (_) {}
    }
    if (!mounted || version != _version) return;
    var statusReceived = false;
    try {
      final status = await client.status();
      if (!mounted || version != _version) return;
      final diagnostics = DaemonStatus.fromJson(status).diagnostics;
      String? notice;
      setState(() {
        _status = status;
        notice = _updateDiagnostics(diagnostics);
      });
      statusReceived = true;
      if (notice != null) _toast(notice!);
      final result = await Future.wait([
        client.sceneList(),
        client.outboundList(),
        client.netRoutes(),
        client.conns(),
        client.subscriptionList(),
      ]);
      if (!mounted || version != _version) return;
      setState(() {
        _scenes = result[0];
        _lines = result[1];
        _routes = result[2];
        _conns = result[3];
        _subscriptions = result[4];
        if (_takeoverPendingTarget != null) {
          final expected = _takeoverPendingTarget! ? 'running' : 'paused';
          if (_status['phase'] == expected) {
            _takeoverPendingTarget = null;
          }
        }
        _loadError = null;
        _loading = false;
        _helperOutdated = widget.launcher?.isServiceOutdated(_status) ?? false;
        if (_status['log_path'] is String) {
          _logPath = _status['log_path'] as String;
        }
      });
      if (_page == 3 &&
          (_status['debug_logging'] == true || _logLines.isNotEmpty)) {
        unawaited(_refreshLogs(silent: true));
      }
      await _refreshMetrics();
    } catch (error) {
      if (!mounted || version != _version) return;
      if (!statusReceived && _diagnostics != null) setState(_resetDiagnostics);
      if (silent) return;
      setState(() {
        _loadError = error.toString();
        _loading = false;
      });
      if (_status.isNotEmpty) _toast('刷新失败：$error');
    }
  }

  (String, String, String, String, String) get _metricsFilter =>
      (_metricsTab, _metricsRange, _metricsOrigin, _domainMode, _metricsSort);

  void _resetMetricsClient() {
    _metricsOverview = null;
    _metricsBreakdown = null;
    _metricsBreakdownFilter = null;
    _metricsBreakdownError = null;
    _outboundMetrics = {};
    _closedConns = [];
    _conns = [];
    _expandedOutbound = null;
    _invalidateOutboundDetail();
  }

  void _invalidateOutboundDetail() {
    ++_outboundDetailGeneration;
    _outboundDetailBreakdown = null;
    _outboundDetailFilter = null;
    _outboundDetailLoading = false;
    _outboundDetailError = null;
  }

  void _changeMetricsFilter(VoidCallback change) {
    setState(() {
      final old = _metricsFilter;
      change();
      if (old == _metricsFilter) return;
      _metricsBreakdownError = null;
      if (old.$1 != _metricsTab) _expandedOutbound = null;
      if (old.$1 != _metricsTab ||
          old.$2 != _metricsRange ||
          old.$3 != _metricsOrigin ||
          old.$4 != _domainMode) {
        _invalidateOutboundDetail();
      }
    });
    unawaited(_refreshMetrics());
  }

  void _toggleOutboundDetail(String outboundKey) {
    if (outboundKey.trim().isEmpty) return;
    setState(() {
      _invalidateOutboundDetail();
      _expandedOutbound = _expandedOutbound == outboundKey ? null : outboundKey;
    });
    if (_expandedOutbound != null) unawaited(_refreshOutboundDetail());
  }

  Future<void> _refreshOutboundDetail({bool silent = false}) async {
    final rawKey = _expandedOutbound;
    if (rawKey == null || (silent && _outboundDetailLoading)) return;
    final ob = rawKey.trim();
    final filter = (rawKey, _outboundDetailDim, _metricsRange, _metricsOrigin);
    final generation = ++_outboundDetailGeneration;
    setState(() {
      _outboundDetailFilter = filter;
      _outboundDetailLoading = true;
      if (!silent) _outboundDetailError = null;
    });
    Map<String, dynamic>? response;
    String? error;
    try {
      response = await _client.metricsBreakdown(
        dim: _outboundDetailDim,
        range: _metricsRange,
        origin: _metricsOrigin == 'all' ? null : _metricsOrigin,
        outbound: ob,
      );
    } catch (e) {
      error = '加载线路明细失败：$e';
    }
    if (!mounted ||
        generation != _outboundDetailGeneration ||
        filter != _outboundDetailFilter) {
      return;
    }
    // 旧 daemon 会忽略未知参数，只有回显线路才可以使用响应。
    if (error == null && response?['outbound'] != ob) {
      error = '当前 daemon 版本不支持按线路下钻，请升级后重试';
    }
    setState(() {
      _outboundDetailLoading = false;
      _outboundDetailError = error;
      _outboundDetailBreakdown = error == null ? response : null;
    });
  }

  void _jumpToConnections({String? outbound, String? scene, String? query}) {
    _changeMetricsFilter(() {
      _metricsTab = 'connections';
      _showClosedConns = false;
      _connOutboundFilter = outbound;
      _filter = scene ?? 'all';
      _connSearchController.text = query ?? '';
    });
  }

  String _outboundDisplayName(String? rawKey) {
    if (rawKey == null || rawKey.trim().isEmpty) return '默认';
    final title = _targetLabel(rawKey).title;
    return title.trim().isEmpty ? rawKey : title;
  }

  Future<void> _refreshMetrics() async {
    final generation = ++_metricsGeneration;
    final filter = _metricsFilter;
    final (tab, range, originFilter, domainMode, sort) = filter;
    final client = _client;
    if (tab == 'outbound' && _expandedOutbound != null) {
      unawaited(_refreshOutboundDetail(silent: true));
    }
    final origin = originFilter == 'all' ? null : originFilter;
    final dim = tab == 'domain' ? domainMode : tab;
    final loadClosed = _showClosedConns || (_page == 2 && tab == 'connections');
    final isBreakdownTab =
        tab == 'outbound' ||
        tab == 'domain' ||
        tab == 'process' ||
        tab == 'scene' ||
        tab == 'peer';

    final reuseOutbound =
        isBreakdownTab &&
        dim == 'outbound' &&
        range == 'session' &&
        origin == null &&
        sort == 'total';
    String? breakdownError;
    Map<String, dynamic>? overview;
    Map<String, dynamic>? breakdown;
    Map<String, Map<String, dynamic>>? outboundMap;
    List<Map<String, dynamic>>? closed;

    try {
      overview = await client.metricsOverview(seriesSecs: 60);
    } catch (_) {
      // 老版 daemon 不支持监控命令时静默降级，不影响主控台与连接列表。
    }

    try {
      final ob = await client.metricsBreakdown(
        dim: 'outbound',
        range: 'session',
        sort: 'total',
        limit: 50,
      );
      final items = DaemonProtocol.objects(ob['items'] ?? const []);
      outboundMap = {
        for (final item in items)
          if (item['key'] is String) item['key'] as String: item,
      };
      if (reuseOutbound) breakdown = ob;
    } catch (e) {
      if (reuseOutbound) breakdownError = '加载排行失败：$e';
    }

    if (isBreakdownTab && !reuseOutbound) {
      try {
        breakdown = await client.metricsBreakdown(
          dim: dim,
          range: range,
          origin: origin,
          sort: sort,
          limit: 50,
        );
      } catch (e) {
        breakdownError = '加载排行失败：$e';
      }
    }

    if (loadClosed) {
      try {
        closed = await client.closedConns(limit: 200);
      } catch (_) {}
    }

    if (!mounted ||
        generation != _metricsGeneration ||
        filter != _metricsFilter) {
      return;
    }
    setState(() {
      if (overview != null) _metricsOverview = overview;
      if (outboundMap != null) _outboundMetrics = outboundMap;
      if (isBreakdownTab) {
        _metricsBreakdown = breakdown;
        _metricsBreakdownFilter = breakdown == null ? null : filter;
        _metricsBreakdownError = breakdownError;
      }
      if (closed != null) _closedConns = closed;
    });
  }

  Future<void> _action(
    Future<Map<String, dynamic>> Function() run,
    String Function(Map<String, dynamic>) success, {
    SnackBarAction? action,
  }) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final result = await run();
      if (!mounted) return;
      _toast(success(result), action: action);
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

  void _selectPage(int index) {
    setState(() => _page = index);
    if (index == 2 || index == 3) unawaited(_refreshMetrics());
    if (index == 3) unawaited(_refreshAutoStart(silent: true));
  }

  Future<bool> _changeService(Future<bool> Function() action) async {
    try {
      return await action();
    } finally {
      if (mounted) unawaited(_refreshAutoStart(silent: true));
    }
  }

  Future<void> _refreshAutoStart({bool silent = false}) async {
    final load = widget.onLoadAutoStart;
    if (load == null) return;
    final gen = ++_autoStartGeneration;
    if (!silent || _autoStartStatus == null) {
      setState(() => _autoStartLoading = true);
    }
    try {
      final status = await load();
      if (!mounted || gen != _autoStartGeneration) return;
      setState(() {
        _autoStartStatus = status;
        _autoStartError = null;
        _autoStartLoading = false;
      });
    } catch (error) {
      if (!mounted || gen != _autoStartGeneration) return;
      setState(() {
        _autoStartError = '查询开机启动状态失败：$error';
        _autoStartLoading = false;
      });
    }
  }

  Future<void> _setAutoStart({bool? daemon, bool? gui}) async {
    if (_busy || widget.onSetAutoStart == null || _installingUpdate) return;
    setState(() => _busy = true);
    try {
      final result = await widget.onSetAutoStart!(daemon: daemon, gui: gui);
      if (!mounted) return;
      setState(() {
        ++_autoStartGeneration;
        _autoStartStatus = result.status;
        _autoStartError = null;
        _autoStartLoading = false;
      });
      _toast(
        result.cancelled
            ? '已取消授权'
            : result.error ?? result.message ?? '开机自启设置已更新',
      );
    } catch (error) {
      _toast('开机自启设置失败：$error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _openAutoStartSettings() async {
    try {
      await widget.onOpenAutoStartSettings?.call();
    } catch (error) {
      _toast('打开系统设置失败：$error');
    }
  }

  Future<void> _switchDemo(bool value) async {
    if (_busy || _installingUpdate) return;
    if (value && widget.demoClient == null) return;
    ++_version;
    ++_metricsGeneration;
    ++_speedtestSeq;
    setState(() {
      _demo = value;
      _client = value ? widget.demoClient! : widget.client;
      _speedtestRunningKey = null;
      _speedtestResults.clear();
      _resetDiagnostics();
      _status = {};
      _snapshot = null;
      _groups = [];
      _resetMetricsClient();
    });
    await _refresh();
    _toast(value ? '已进入演示模式' : '已返回本机 daemon');
  }

  /// 暂停 / 恢复单 TUN 接管。
  ///
  /// Windows 真实 TUN 的还原（删路由、删 NRPT 规则）与重新下发都由 daemon
  /// 异步完成，所以这里轮询到阶段落定为止；演示 / 空跑模式一次刷新即可。
  String? _takeoverStatusError() {
    for (final field in ['restore_error', 'takeover_error']) {
      final error = '${_status[field] ?? ''}'.trim();
      if (error.isNotEmpty) return error;
    }
    return null;
  }

  Future<void> _toggleTakeover(bool enabled) async {
    if (_busy) return;
    if (!enabled) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          key: const Key('takeover-disable-dialog'),
          title: const Text('暂停系统接管？'),
          content: const Text('关闭后将断开当前代理连接，并还原系统路由与 DNS。'),
          actions: [
            TextButton(
              key: const Key('takeover-disable-cancel'),
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('取消'),
            ),
            TextButton(
              key: const Key('takeover-disable-confirm'),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: const Text('确认暂停'),
            ),
          ],
        ),
      );
      if (!mounted || confirmed != true || _busy) return;
    }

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
      var needsInstall = enabled && !_demo && _status['phase'] == 'degraded';
      String? takeoverError;
      if (!needsInstall) {
        await _client.setTakeover(enabled);
        final expected = enabled ? 'running' : 'paused';
        final waiting = !_demo && _status['tun_available'] == true;
        final attempts = waiting ? 40 : 1;
        for (var attempt = 0; attempt < attempts; attempt++) {
          await _refresh(silent: true);
          if (!mounted) return;
          final err = _takeoverStatusError();
          if (err != null && _status['restore_retry_pending'] != true) {
            takeoverError = err;
            break;
          }
          if (enabled && !_demo && _status['phase'] == 'degraded') {
            needsInstall = true;
            break;
          }
          if (_status['phase'] == expected || (_demo && !waiting)) {
            settled = true;
            break;
          }
          if (attempt + 1 < attempts) {
            await Future<void>.delayed(const Duration(milliseconds: 350));
          }
        }
      }
      if (!mounted) return;
      final shouldInstallService =
          enabled &&
          (needsInstall ||
              takeoverError?.toLowerCase().contains('administrator') == true);
      if (shouldInstallService && widget.onInstallService != null) {
        _toast('正在请求管理员权限安装后台服务（仅需一次）...');
        final installed = await _changeService(widget.onInstallService!);
        if (!mounted) return;
        if (!installed) {
          failed = true;
          await _refresh(silent: true);
          _toast(
            Platform.isMacOS
                ? '已取消授权；如需开启接管，请允许安装后台服务或手动运行 install-macos-helper.sh'
                : '已取消授权；如需开启接管，请允许安装系统服务或右键以管理员运行 z-net.exe',
          );
          return;
        }
        takeoverError = null;
        await _client.setTakeover(true);
        for (var attempt = 0; attempt < 40; attempt++) {
          await _refresh(silent: true);
          if (!mounted) return;
          final err = _takeoverStatusError();
          if (err != null && _status['restore_retry_pending'] != true) {
            takeoverError = err;
            break;
          }
          if (_status['phase'] == 'running') {
            settled = true;
            break;
          }
          if (attempt < 39) {
            await Future<void>.delayed(const Duration(milliseconds: 350));
          }
        }
        if (settled) {
          _toast(
            Platform.isMacOS
                ? '已自动安装系统服务并开启单 TUN 接管（后续免密码授权）'
                : '已自动安装系统服务并开启单 TUN 接管（后续免 UAC 弹窗）',
          );
          return;
        }
      } else if (needsInstall) {
        failed = true;
        _toast('当前为空跑模式（无 TUN 权限），请以管理员/root 权限启动后台服务后再开启接管');
        return;
      }
      if (takeoverError != null) {
        failed = true;
        final hint = !enabled
            ? '还原系统网络失败：$takeoverError'
            : takeoverError.toLowerCase().contains('administrator')
            ? '开启接管失败：需要管理员权限（请安装后台服务，或右键以管理员身份运行 z-net.exe）'
            : '开启接管失败：$takeoverError';
        _toast(hint);
      } else if (settled) {
        _toast(enabled ? '已恢复单 TUN 接管' : '已暂停接管，路由与 DNS 已还原');
      } else {
        final stillTransitioning =
            _status['phase'] == 'starting' ||
            _status['phase'] == 'stopping' ||
            _status['phase'] == 'restoring';
        if (!stillTransitioning ||
            (enabled && widget.onInstallService != null)) {
          failed = true;
        }
        _toast(
          stillTransitioning
              ? (enabled ? '正在后台开启接管，请稍候...' : '正在后台还原网络，请稍候...')
              : (enabled ? '开启接管超时，请检查后台服务状态' : '暂停接管超时，请检查后台服务状态'),
        );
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
      final installed = await _changeService(widget.onInstallService!);
      if (!mounted) return;
      await _refresh(silent: true);
      if (!mounted) return;
      setState(() {
        _helperOutdated = widget.launcher?.isServiceOutdated(_status) ?? false;
      });
      _toast(installed ? '后台服务已安装并启动' : '后台服务安装未完成，请检查授权或重试');
    } catch (error) {
      _toast('后台服务安装失败：$error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _stopService() => _runServiceRemoval(widget.onStopService, '停止');

  Future<void> _uninstallService() async {
    if (_busy || widget.onUninstallService == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('停止并卸载后台服务'),
        content: const Text('后台服务将停止并移除开机自启，现有配置会保留。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('取消'),
          ),
          FilledButton(
            key: const Key('confirm-uninstall-background-service'),
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('确认卸载'),
          ),
        ],
      ),
    );
    if (!mounted || confirmed != true) return;
    await _runServiceRemoval(widget.onUninstallService, '卸载');
  }

  Future<void> _runServiceRemoval(
    Future<bool> Function()? action,
    String verb,
  ) async {
    if (_busy || action == null) return;
    setState(() => _busy = true);
    try {
      final succeeded = await _changeService(action);
      if (!mounted) return;
      if (succeeded && !_demo) {
        ++_version;
        setState(() {
          _status = {};
          _loading = false;
          _takeoverPendingTarget = null;
          _helperOutdated = false;
          _loadError = '后台服务已$verb';
          _resetDiagnostics();
        });
      }
      _toast(succeeded ? '后台服务已$verb' : '已取消授权');
    } catch (error) {
      _toast('后台服务$verb失败：$error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // -------------------------------------------------------------- 派生状态

  bool? get _effectiveTakeoverPending {
    if (_takeoverPendingTarget != null) return _takeoverPendingTarget;
    if (_status['phase'] == 'starting') return true;
    if (_status['phase'] == 'stopping' || _status['phase'] == 'restoring') {
      return false;
    }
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
          'restore-failed' => '系统网络还原失败',
          _ => '未连接',
        };

  /// 侧栏底部状态胶囊使用的短标签。
  String get _phaseShort => _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? '开启中' : '还原中')
      : switch (_status['phase']) {
          'running' => '单 TUN 已接管',
          'paused' => '已暂停接管',
          'restore-failed' => '还原失败',
          'degraded' => '仅控制面（空跑）',
          _ => '未连接',
        };

  /// 当前接管开关状态；优先与 `phase == 'running'` 保持一致，避免老版 helper 漏设 `takeover` 导致状态错位。
  bool get _takeoverOn {
    if (_status['phase'] == 'running') return true;
    final takeover = _status['takeover'];
    if (takeover is bool) return takeover;
    return _status['phase'] != 'paused' && _status['phase'] != 'degraded';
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
        endDrawer: _inspectedSceneGroup != null
            ? _sceneGroupDrawer(_inspectedSceneGroup!, size.maxWidth)
            : _editing == null
            ? null
            : SizedBox(width: 400, child: _editDrawer()),
        body: SafeArea(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (desktop) _sidebar(),
              Expanded(
                child: _loading && _status.isEmpty
                    ? const Center(child: CircularProgressIndicator())
                    : _loadError != null && _status.isEmpty && _page != 3
                    ? _offline()
                    : SingleChildScrollView(
                        child: Align(
                          alignment: Alignment.topCenter,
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
                                  if (_update['state'] == 'available' &&
                                      isVersionNewer(
                                        '${_update['manifest']?['version'] ?? ''}',
                                        _appVersion,
                                      ) &&
                                      _update['manifest']?['version'] !=
                                          _update['config']?['ignored_version'])
                                    UpdateBanner(
                                      version:
                                          '${_update['manifest']?['version']}',
                                      onDetails: _showUpdateDetails,
                                      onDownload: _downloadUpdate,
                                      onIgnore: () => _updateAction(
                                        () => _client.updateIgnore(
                                          _update['manifest']?['version']
                                              as String?,
                                        ),
                                      ),
                                    ),
                                  if (_helperOutdated &&
                                      !_demo &&
                                      widget.onInstallService != null) ...[
                                    const SizedBox(height: 12),
                                    _helperUpgradeBanner(palette),
                                  ],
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
                  onDestinationSelected: _selectPage,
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
          onTap: () => _selectPage(index),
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
                  '${_status['platform']}' == 'macos-utun'
                      ? '${_status['tun'] ?? 'utun'}'
                      : '${_status['tun'] ?? 'znet0'}',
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
            if (action == null)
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
              )
            else ...[
              Text(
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
              const SizedBox(width: 8),
              Expanded(
                child: Align(
                  alignment: Alignment.centerRight,
                  child: action,
                ),
              ),
            ],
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
                    onPressed: _busy || _installingUpdate
                        ? null
                        : () => _switchDemo(true),
                    child: const Text('体验演示'),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  void _updateState(VoidCallback fn) => setState(fn);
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
