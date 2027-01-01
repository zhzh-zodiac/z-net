import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'application/mobile_daemon_adapter.dart';
import 'application/tunnel_controller.dart';
import 'auto_start.dart';
import 'browser_tabs.dart';
import 'daemon_client.dart';
import 'daemon_launcher.dart';
import 'desktop_upgrade.dart';
import 'desktop_maintenance.dart';
import 'device_snapshot.dart';
import 'latency.dart';
import 'mesh_topology.dart';
import 'metrics_widgets.dart';
import 'pages/console/diagnostics.dart';
import 'pages/console/domain_lookup_dialog.dart';
import 'pages/console/hero_card.dart';
import 'pages/console/outbound_dialog.dart';
import 'pages/console/outbound_panel.dart';
import 'pages/console/scene_cards.dart';
import 'pages/console/scene_drafts.dart';
import 'pages/console/scene_editor.dart';
import 'pages/console/scene_group_drawer.dart';
import 'pages/desktop_sync.dart';
import 'remote_credentials.dart';
import 'services/platform_capabilities.dart';
import 'services/tunnel_service.dart';
import 'shell/responsive_shell.dart';
import 'subscription_ui.dart';
import 'target_picker.dart';
import 'theme.dart';
import 'update_widgets.dart';
import 'updater_applier.dart';
import 'widgets/badges.dart';
import 'widgets/dispose_on_unmount.dart';
import 'widgets/znet_logo_mark.dart';

export 'services/platform_capabilities.dart';

part 'macos_menu.dart';
part 'pages/desktop_actions.dart';
part 'pages/mesh_state.dart';
part 'pages/capture_sheet.dart';
part 'pages/console_page.dart';
part 'pages/remote_peer_console_page.dart';
part 'pages/network_page.dart';
part 'pages/connections_page.dart';
part 'pages/settings_page.dart';

class ZnetApp extends StatefulWidget {
  const ZnetApp({
    super.key,
    required this.client,
    this.capabilities = PlatformCapabilities.desktop,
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
  final PlatformCapabilities capabilities;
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
    if (launcher != null && !Platform.isMacOS) {
      _lifecycle = AppLifecycleListener(
        onExitRequested: () async {
          if (launcher.updatingClient || DesktopUpgrade.serviceBusy.value) {
            return AppExitResponse.cancel;
          }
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
    builder: (context, child) =>
        PlatformScope(capabilities: widget.capabilities, child: child!),
    home: Dashboard(
      capabilities: widget.capabilities,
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
    this.capabilities = PlatformCapabilities.desktop,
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
  final PlatformCapabilities capabilities;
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

class _DashboardState extends State<Dashboard> with _PanelStyle {
  bool get _mobile => widget.capabilities.isMobile;
  bool _supportsDesktop(String capability) =>
      !_mobile &&
      _client is! RemoteDaemonClient &&
      (_status['capabilities'] as List?)?.contains(capability) == true;
  MobileTunnelService? get _tunnel => _client is MobileDaemonAdapter
      ? (_client as MobileDaemonAdapter).tunnel
      : null;
  TunnelController? _controller;
  String _demoMode = 'gateway-only';
  List<String> get _labels => _mobile
      ? const ['控制台', '组网', '连接', '设置']
      : [for (final p in DesktopPage.values) p.shortTitle];
  final _probes = RemoteProbeCache();
  final _probing = <Object>{};
  final _scaffold = GlobalKey<ScaffoldState>();
  late DaemonClient _client = widget.client;
  bool _demo = false;
  bool _loading = true;
  bool _busy = false;
  bool _menuOnline = false;
  bool get _hasMacMenu =>
      Platform.isMacOS && !_mobile && widget.launcher != null;
  bool _installingUpdate = false;
  bool _confirmingUpdate = false;
  AutoStartStatus? _autoStartStatus;
  bool _autoStartLoading = false;
  String? _autoStartError;
  int _autoStartGeneration = 0;
  AppLifecycleListener? _resumeListener;
  bool? _takeoverPendingTarget;
  String? _speedtestRunningKey;
  int _speedtestSeq = 0;
  final Map<String, Map<String, dynamic>> _speedtestResults = {};
  MeshController _topology = MeshController();
  final _devices = DeviceSnapshot();
  _MeshSection _meshSection = _MeshSection.topology;
  bool _onlyIssues = false;
  final _deviceSearch = TextEditingController();
  String? _deviceDetails;
  final _expandedDevice = GlobalKey();
  int _settingsTab = 0;
  DateTime? _receivedAt;
  final _failedReads = <String>{};
  final _readTimes = <String, DateTime>{};
  bool _choosingExit = false;
  bool get _statusFresh =>
      _mobile ||
      (_menuOnline &&
          _receivedAt != null &&
          DateTime.now().difference(_receivedAt!) <
              const Duration(seconds: 15));
  bool _foreground = true;

  bool _helperOutdated = false;
  bool _installingService = false;
  int _serviceSeconds = 0;
  String? _serviceFailure;
  String? _failedInstallInstance;
  bool _checkingRepair = false;
  bool get _serviceStopped => widget.launcher?.serviceStopped == true;
  bool get _serviceDisabled => _autoStartStatus?.daemonSystemDisabled == true;
  bool get _rollbackPending => _status['service_rollback_pending'] == true;
  bool get _servicePending =>
      _rollbackPending || _status['service_handoff_pending'] == true;
  bool get _serviceFault =>
      _status['launch_mode'] == 'service' && _takeoverStatusError() != null;
  bool get _serviceRegistered =>
      _status['launch_mode'] == 'service' ||
      _autoStartStatus?.daemonInstalled == true ||
      _serviceStopped;
  int _logRequest = 0;
  bool _loadingLogs = false;
  List<String> _logLines = [];
  String? _logPath;
  DesktopPage _page = DesktopPage.overview;
  static const _mobilePages = [
    DesktopPage.overview,
    DesktopPage.mesh,
    DesktopPage.monitor,
    DesktopPage.settings,
  ];
  int get _navIndex => _mobile ? _mobilePages.indexOf(_page) : _page.index;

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
  late LatencyController _latency = LatencyController(_client.urltest);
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

  final _sceneDraft = SceneDraft();
  final _ruleInput = TextEditingController();
  final _connSearchController = TextEditingController();
  Timer? _poll;
  Timer? _updateStartup;
  Map<String, dynamic> _update = {};
  bool _updatePolling = false;
  LocalDesktopUpdate? _localDownload;
  bool get _systemUpdating => !_demo && DesktopUpgrade.serviceBusy.value;
  DesktopUpgrade? get _retryServiceUpdate {
    final op = DesktopUpgrade.retryService.value;
    return !_demo && op != null && identical(op.client, _client) ? op : null;
  }

  void _maintenanceChanged() {
    if (!mounted || _demo) return;
    setState(() {
      // The pre-upgrade daemon may be gone. Wait for its replacement's status.
      if (!_systemUpdating) _helperOutdated = false;
    });
    _publishMenu();
    if (!_systemUpdating && !_busy) unawaited(_refresh(silent: true));
  }

  // An administrator may complete the update outside this window. A status
  // poll alone cannot prove the maintenance service was installed too.
  Future<void> _checkExternalRepair(int generation) async {
    final launcher = widget.launcher;
    final previous = _failedInstallInstance;
    final status = _status;
    final instance = status['instance_id'];
    final version = status['version'];
    const bundled = String.fromEnvironment('ZNET_VERSION');
    if (previous == null ||
        previous.isEmpty ||
        _checkingRepair ||
        launcher == null ||
        launcher.isCustomEndpoint ||
        launcher.maintenance == null ||
        _demo ||
        _busy ||
        _systemUpdating ||
        _serviceDisabled ||
        _serviceFault ||
        _helperOutdated ||
        status['launch_mode'] != 'service' ||
        instance is! String ||
        instance.isEmpty ||
        instance == previous ||
        version is! String ||
        version.isEmpty ||
        (bundled.isNotEmpty &&
            version != bundled.replaceFirst(RegExp('^v'), '')) ||
        status['service_handoff_pending'] != false ||
        status['service_rollback_pending'] != false ||
        status['phase'] == 'restore-failed') {
      return;
    }

    bool current() =>
        mounted &&
        generation == _version &&
        _failedInstallInstance == previous &&
        !_demo &&
        !_busy &&
        !_systemUpdating &&
        !_serviceDisabled &&
        identical(widget.launcher, launcher);
    _checkingRepair = true;
    try {
      // Read without changing launcher flags until both replies are current.
      final receipt = await launcher.maintenance!.request('status');
      if (!current() ||
          receipt == null ||
          receipt['version'] != version ||
          receipt['running'] != true ||
          receipt['pending_start'] != false) {
        return;
      }
      final live = DaemonProtocol.object(
        await _client.desktopRequest('upgrade-status'),
      );
      if (!current() ||
          live['instance_id'] != instance ||
          live['version'] != version ||
          live['launch_mode'] != 'service' ||
          live['service_protocol'] != 2 ||
          live['service_ready'] != true ||
          !live.containsKey('handoff') ||
          live['handoff'] != null ||
          !const {'paused', 'running', 'offline'}.contains(live['state'])) {
        return;
      }
      setState(() {
        launcher.acceptServiceStatus(receipt);
        _serviceFailure = null;
        _failedInstallInstance = null;
      });
    } catch (_) {
      // Keep the original error until a later refresh can verify recovery.
    } finally {
      _checkingRepair = false;
    }
  }

  Future<void> _loadMaintenance() async {
    final launcher = widget.launcher;
    if (launcher?.maintenance == null || _demo || _systemUpdating) return;
    try {
      await launcher!.maintenanceStatus();
      if (mounted) setState(() {});
    } on RecoveryRequired {
      launcher!.maintenanceRegistered = true;
      if (mounted) setState(() => launcher.serviceProblem = '上次维护中断，请继续修复后台。');
    } catch (e) {
      if (mounted && !_installingService && _failedInstallInstance == null) {
        setState(() => _serviceFailure = '无法确认维护登记。$e');
      }
    }
  }

  Future<void> _localUpdate({required bool download}) async {
    final launcher = widget.launcher;
    if (launcher == null ||
        launcher.maintenance == null ||
        _demo ||
        _systemUpdating ||
        _localDownload != null ||
        _busy ||
        _installingUpdate) {
      return;
    }
    final client = _client;
    final old = _update;
    final job = LocalDesktopUpdate();
    _localDownload = job;
    setState(() => _update = {'state': download ? 'downloading' : 'checking'});
    try {
      final registered = await launcher.maintenanceStatus();
      if (registered == null) throw StateError('尚未登记维护程序，请从可信完整安装包迁移');
      if (registered['pending_start'] == true) {
        throw StateError('请先启动后台，验证上次更新');
      }
      final info = old['local'] == true && download
          ? old
          : await job.fetch(_appVersion);
      final platform = info['platform'];
      final version = info['manifest']['version'];
      if (download && version != old['manifest']?['version']) {
        throw StateError('更新版本已变化，请重新检查');
      }
      if (download &&
          registered['version'] != version &&
          info['service_update_ready'] != true) {
        throw StateError('此版本缺少已签名的后台文件清单，请使用可信完整安装包迁移');
      }
      final data = download
          ? await job.fetch(
              _appVersion,
              digest:
                  info['manifest']['platforms'][platform]['sha256'] as String,
            )
          : info;
      if (!mounted || client != _client) return;
      _acceptUpdateStatus(client, {
        ...data,
        if (old['config'] != null) 'config': old['config'],
      });
    } catch (e) {
      if (mounted && client == _client) {
        setState(
          () => _update = {
            'state': 'error',
            'error': e.toString(),
            'config': old['config'],
          },
        );
        _toast('更新未完成。$e');
      }
    } finally {
      _localDownload = null;
    }
  }

  int _lastAutoCheckAttemptSec = 0;
  String get _appVersion {
    const version = String.fromEnvironment('ZNET_VERSION');
    if (version.isNotEmpty) return version;
    return widget.launcher == null ? '${_status['version'] ?? '未知'}' : '开发版';
  }

  // The installed service can change while a banner or install dialog is open.
  bool _acceptUpdateStatus(DaemonClient client, Map<String, dynamic> data) {
    if (!mounted || client != _client) return false;
    final supported = usesStableUpdateFeed(data);
    setState(() {
      _update = supported
          ? clientUpdateStatus(
              data,
              _appVersion,
              canDownload:
                  data['local'] == true ||
                  widget.launcher == null ||
                  (!widget.launcher!.isCustomEndpoint &&
                      _supportsDesktop('client-update') &&
                      _supportsDesktop('upgrade-handoff')),
            )
          : {
              'config': data['config'],
              'state': 'service-required',
              'error': '请先升级后台服务，再检查稳定版更新',
            };
    });
    return supported;
  }

  // Keep an explicit local selection until it is used, but resume the
  // daemon's scheduled checks after a stopped service comes back online.
  bool get _hasLocalSelection =>
      _update['local'] == true &&
      const ['available', 'ready'].contains(_update['state']);

  Future<void> _pollUpdate({bool startup = false, bool manual = false}) async {
    if (_confirmingUpdate ||
        _updatePolling ||
        _localDownload != null ||
        _systemUpdating ||
        _installingUpdate) {
      return;
    }
    if (!_demo &&
        widget.launcher?.maintenance != null &&
        (_serviceStopped || _hasLocalSelection)) {
      if (manual) await _localUpdate(download: false);
      return;
    }
    _updatePolling = true;
    final client = _client;
    try {
      final data = await client.updateStatus();
      if (_localDownload != null ||
          _hasLocalSelection ||
          !_acceptUpdateStatus(client, data)) {
        return;
      }
      final config = data['config'] as Map? ?? {};
      final last = (data['last_check'] as num?)?.toInt() ?? 0;
      final hours = (config['check_interval_hours'] as num?)?.toInt() ?? 24;
      final nowSec = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final state = data['state'] as String? ?? 'idle';
      final busy = ['checking', 'downloading', 'verifying'].contains(state);
      final due = nowSec - last >= hours * 3600;
      final attemptCooldownOk =
          startup || nowSec - _lastAutoCheckAttemptSec >= 3600;
      final auto =
          config['enabled'] == true &&
          config['auto_check'] == true &&
          due &&
          attemptCooldownOk;
      if (!busy && (manual || auto)) {
        _lastAutoCheckAttemptSec = nowSec;
        final checked = await client.updateCheck();
        if (_localDownload == null && !_hasLocalSelection) {
          _acceptUpdateStatus(client, checked);
        }
      }
    } catch (e) {
      if (manual && mounted && client == _client) _toast('检查更新失败：$e');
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
    if (_busy ||
        _systemUpdating ||
        _installingUpdate ||
        _localDownload != null) {
      return;
    }
    if (!_demo && _serviceRegistered && widget.launcher?.maintenance != null) {
      try {
        if (await widget.launcher!.maintenanceStatus() != null) {
          await _localUpdate(download: true);
          if (mounted && _update['state'] == 'ready') await _installUpdate();
          return;
        }
      } catch (e) {
        _toast('无法确认后台状态。$e');
        return;
      }
    }
    final client = _client;
    String? platform;
    if (Platform.isWindows) {
      platform =
          await File(
            '${File(Platform.resolvedExecutable).parent.path}\\unins000.exe',
          ).exists()
          ? 'windows-x64-installer'
          : 'windows-x64-portable';
    }
    await _updateAction(() async {
      final latest = await client.updateStatus();
      if (!_acceptUpdateStatus(client, latest) ||
          _update['state'] != 'available') {
        return;
      }
      if (_supportsDesktop('client-update')) {
        await client.desktopRequest('client-update-download', {
          'platform': platform,
          'version': _appVersion,
        });
      } else {
        await client.updateDownload(platform: platform);
      }
    });
  }

  Future<void> _installUpdate() async {
    if (_confirmingUpdate) return;
    _confirmingUpdate = true;
    try {
      await _confirmAndInstall();
    } finally {
      _confirmingUpdate = false;
    }
  }

  Future<void> _confirmAndInstall() async {
    if (_busy ||
        _installingUpdate ||
        _systemUpdating ||
        _localDownload != null) {
      return;
    }
    final client = _client;
    final selection = _update;
    final local = selection['local'] == true && !_demo;
    var managed = false;
    var serviceCurrent = false;
    if (!_demo &&
        widget.launcher?.maintenance != null &&
        !widget.launcher!.ownsProcess) {
      try {
        final status = await widget.launcher!.maintenanceStatus();
        if (status == null && local) throw StateError('维护程序已取消登记');
        if (status != null) {
          final target = selection['manifest']['version'] as String;
          final installed = status['version'] as String;
          if (isVersionNewer(installed, target) ||
              status['pending_start'] == true) {
            throw StateError('请先核对已安装后台的版本和启动验证状态');
          }
          managed = isVersionNewer(target, installed);
          serviceCurrent = !managed;
          if (managed && selection['service_update_ready'] != true) {
            throw StateError('此安装包缺少签名后台清单，请使用可信完整安装包迁移');
          }
        }
      } catch (e) {
        _toast('无法确认本机升级条件。$e');
        return;
      }
    }
    if (!mounted || _busy || client != _client) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('重启并安装更新'),
        content: Text(
          managed
              ? '将更新客户端和后台至 ${selection['manifest']['version']}。'
                    '${_serviceStopped ? '后台将保持停止，首次启动时验证。' : '更新后台时网络连接会短暂中断。'}应用目录不可写时系统可能要求授权。'
              : widget.launcher?.ownsProcess == true
              ? '将同时更新客户端和自管后台。先暂停接管并还原网络，连接会中断。'
              : _serviceStopped
              ? '仅更新客户端，已安装的后台保持停止。'
              : '仅更新客户端，独立后台服务继续运行。',
        ),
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
    if (!mounted ||
        confirmed != true ||
        _busy ||
        _installingUpdate ||
        _systemUpdating ||
        client != _client) {
      return;
    }
    setState(() => _installingUpdate = true);
    try {
      await _updateAction(() async {
        final latest = local ? selection : await client.updateStatus();
        if (latest['manifest']?['version'] !=
                selection['manifest']?['version'] ||
            (local && !identical(selection, _update)) ||
            (managed &&
                (latest['service_update_ready'] != true ||
                    latest['platform'] != selection['platform'] ||
                    latest['manifest']?['platforms']?[latest['platform']]?['sha256'] !=
                        selection['manifest']?['platforms']?[selection['platform']]?['sha256']))) {
          throw StateError('更新选择已变化，请重新确认');
        }
        if (!_acceptUpdateStatus(client, latest)) return;
        if (latest['state'] != 'ready' || latest['path'] is! String) {
          throw StateError('更新包尚未就绪');
        }
        final asset =
            latest['manifest']['platforms'][latest['platform']] as Map;
        final launcher = widget.launcher;
        if (launcher == null ||
            latest['signature_verified'] != true ||
            _update['state'] != 'ready' ||
            (!managed &&
                !serviceCurrent &&
                !_supportsDesktop('upgrade-handoff'))) {
          throw StateError('无法确认签名、版本或交接能力，请使用正式安装包并先核对后台');
        }
        final operation = await DesktopUpgrade.create(
          client,
          launcher,
          _appVersion,
          latest['manifest']['version'] as String,
          latest['platform'] as String,
          serviceArchive: managed ? latest['path'] as String : null,
          serviceCurrent: serviceCurrent,
        );
        await UpdaterApplier.apply(
          latest['path'] as String,
          expectedPlatform: latest['platform'] as String?,
          sha256: asset['sha256'] as String,
          size: asset['size'] as int,
          upgrade: operation,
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
    daemonVersion:
        '${_status['version'] ?? widget.launcher?.serviceVersion ?? '未连接'}',
    status: _update,
    onCheck: () => _pollUpdate(manual: true),
    onConfig: (config) {
      if (_serviceStopped) {
        _toast('后台已停止，请启动后再修改自动检查设置');
        return;
      }
      unawaited(_updateAction(() => _client.updateConfigSet(config)));
    },
    onDownload: _downloadUpdate,
    onInstall: _installUpdate,
    installing: _installingUpdate,
    onCancel: () {
      if (_localDownload != null) {
        _localDownload!.cancel();
        return;
      }
      unawaited(_updateAction(() => _client.updateCancel()));
    },
  );

  static const _titles = ['主控台', '组网与设备', '监控与连接', '同步与设置'];
  List<IconData> get _icons =>
      _mobile ? _mobileIcons : [for (final p in DesktopPage.values) p.icon];
  static const _mobileIcons = [
    Icons.dashboard_outlined,
    Icons.hub_outlined,
    Icons.speed_outlined,
    Icons.tune_rounded,
  ];

  @override
  void initState() {
    super.initState();
    if (_mobile) {
      final controller = TunnelController(
        refresh: _refresh,
        invalidate: () {
          ++_version;
        },
        needsTelemetry: () =>
            !_busy &&
            !_loading &&
            (_page == DesktopPage.overview || _page == DesktopPage.monitor) &&
            _status.isNotEmpty,
      );
      _controller = controller;
      _resumeListener = AppLifecycleListener(
        onStateChange: controller.lifecycle,
      );
      controller.start();
      return;
    }
    _metricsTab = 'connections';
    DesktopUpgrade.serviceBusy.addListener(_maintenanceChanged);
    if (_hasMacMenu) {
      _macChannel.setMethodCallHandler(_menuCommand);
      _publishMenu();
    }
    if (widget.onLoadAutoStart != null) unawaited(_refreshAutoStart());
    _resumeListener = AppLifecycleListener(
      onStateChange: (state) {
        final visible =
            state != AppLifecycleState.hidden &&
            state != AppLifecycleState.paused &&
            state != AppLifecycleState.detached;
        if (mounted && _foreground != visible) {
          setState(() => _foreground = visible);
        }
      },
      onResume: () {
        if (!_busy && !_loading) {
          unawaited(_refresh(silent: true));
        }
        if (_page == DesktopPage.settings && widget.onLoadAutoStart != null) {
          unawaited(_refreshAutoStart(silent: true));
        }
      },
    );
    _helperOutdated = widget.launcher?.isMacosHelperOutdated() ?? false;
    _refresh();
    _updateStartup = Timer(const Duration(seconds: 5), () {
      unawaited(_loadMaintenance());
      unawaited(_pollUpdate(startup: true));
    });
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
    _update = {};
    _lastAutoCheckAttemptSec = 0;
    _resetDesktopSession();
    _status = {};
    if (_mobile) {
      _controller
        ?..detach()
        ..start();
      return;
    }
    unawaited(_refresh());
  }

  @override
  void dispose() {
    if (_hasMacMenu) _macChannel.setMethodCallHandler(null);
    _topology.dispose();
    _controller?.dispose();
    _resumeListener?.dispose();
    _poll?.cancel();
    _updateStartup?.cancel();
    DesktopUpgrade.serviceBusy.removeListener(_maintenanceChanged);
    _localDownload?.cancel();
    _deviceSearch.dispose();
    _ruleInput.dispose();
    _connSearchController.dispose();
    _latency.dispose();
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
    if (_controller?.foreground == false) return;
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
        if (!_mobile &&
            _status.isNotEmpty &&
            _status['instance_id'] != status['instance_id']) {
          _resetDesktopSession();
          _takeoverPendingTarget = null;
        }
        _status = status;
        // Publish the version and its update decision in the same frame,
        // before waiting for unrelated dashboard requests.
        if (!_mobile) {
          _helperOutdated = widget.launcher?.isServiceOutdated(status) ?? false;
        }
        _receivedAt = DateTime.now();
        _menuOnline = true;
        if (!_mobile) _acceptMesh(status);
        if (status['launch_mode'] == 'service') {
          widget.launcher?.serviceStopped = false;
          widget.launcher?.serviceProblem = null;
          if (_takeoverStatusError() != null) _takeoverPendingTarget = null;
        }
        notice = _updateDiagnostics(diagnostics);
      });
      if (widget.launcher != null &&
          !_demo &&
          identical(client, widget.client)) {
        unawaited(DesktopUpgrade.retryPending(client, _appVersion));
      }
      final background =
          _hasMacMenu &&
          WidgetsBinding.instance.lifecycleState == AppLifecycleState.hidden;
      if (!background) {
        _probePeers(_mobile ? status : _devices.status);
      } else if (!_mobile) {
        _probes.reconcile(_devices.peers.where(_devices.allows).map(_probeKey));
      }
      statusReceived = true;
      if (notice != null) _toast(notice!);
      if (_tunnel case final tunnel?) {
        _controller?.observe(tunnel);
        final page = _page;
        setState(() {
          _scenes = DaemonProtocol.objects(status['scenes'] ?? []);
          _lines = DaemonProtocol.objects(status['outbounds'] ?? []);
          _subscriptions = DaemonProtocol.objects(
            status['subscriptions'] ?? [],
          );
          _loading = false;
          _loadError = null;
        });
        if (page == DesktopPage.overview || page == DesktopPage.monitor) {
          final traffic = await tunnel.getTraffic();
          if (!mounted || version != _version) return;
          final connections = page == DesktopPage.monitor
              ? await tunnel.getConnections()
              : null;
          if (!mounted || version != _version) return;
          setState(() {
            _metricsOverview = traffic;
            if (connections != null) _conns = connections;
          });
        }
        return;
      }
      // Keep good sections live even if a sibling endpoint is temporarily down.
      final failed = <String>{};
      final times = <String, DateTime>{};
      Future<List<Map<String, dynamic>>> read(
        String key,
        Future<List<Map<String, dynamic>>> Function() load,
        List<Map<String, dynamic>> previous,
      ) async {
        try {
          final value = await load();
          times[key] = DateTime.now();
          return value;
        } catch (_) {
          failed.add(key);
          return previous;
        }
      }

      final result = await Future.wait([
        read('场景', client.sceneList, _scenes),
        read('线路', client.outboundList, _lines),
        read('路由', client.netRoutes, _routes),
        if (background)
          Future.value(_conns)
        else
          read('连接', client.conns, _conns),
        read('订阅', client.subscriptionList, _subscriptions),
      ]);
      if (!mounted || version != _version || !identical(client, _client)) {
        return;
      }
      setState(() {
        _failedReads.removeAll(times.keys);
        _failedReads.addAll(failed);
        _readTimes.addAll(times);
        _scenes = result[0];
        _lines = result[1];
        _routes = result[2];
        _conns = result[3];
        _subscriptions = result[4];
        _latency.syncSubscriptions(_subscriptions);
        if (_takeoverPendingTarget != null) {
          final expected = _takeoverPendingTarget! ? 'running' : 'paused';
          if (_status['phase'] == expected ||
              (_takeoverPendingTarget == true && _waitingForNetwork)) {
            _takeoverPendingTarget = null;
          }
        }
        _loadError = null;
        _loading = false;
        if (_status['log_path'] is String) {
          _logPath = _status['log_path'] as String;
        }
      });
      if (_failedInstallInstance != null) {
        unawaited(_checkExternalRepair(version));
      }
      _menuOnline = true;
      _publishMenu();
      if (background) return;
      if (_page == DesktopPage.diagnostics &&
          (_status['debug_logging'] == true || _logLines.isNotEmpty)) {
        unawaited(_refreshLogs(silent: true));
      }
      if (_page == DesktopPage.overview ||
          _page == DesktopPage.monitor ||
          (_page == DesktopPage.settings && _settingsTab == 3)) {
        await _refreshMetrics();
      }
    } catch (error) {
      if (!mounted || version != _version) return;
      if (!statusReceived) {
        setState(() {
          _menuOnline = false;
          if (!_mobile) {
            _invalidateMeshReads();
            _acceptMesh({..._status, 'overlay_snapshot_fresh': false});
          }
        });
      }
      if (silent) _publishMenu();
      if (!statusReceived && _status.containsKey('direct_interface')) {
        setState(() => _status = {..._status}..remove('direct_interface'));
      }
      if (!statusReceived && _diagnostics != null) setState(_resetDiagnostics);
      if (_mobile && !statusReceived) {
        _probes.clear();
        setState(() {
          _status = {};
          _loading = false;
          _loadError = '隧道状态不可用，请检查原生 VPN 服务后重试';
        });
        return;
      }
      if (silent && !_loading) return;
      setState(() {
        _loadError = _serviceStopped
            ? '后台服务已停止'
            : widget.launcher?.serviceProblem ?? error.toString();
        _loading = false;
      });
      _publishMenu();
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
    if (_page == DesktopPage.monitor &&
        tab == 'outbound' &&
        _expandedOutbound != null) {
      unawaited(_refreshOutboundDetail(silent: true));
    }
    final origin = originFilter == 'all' ? null : originFilter;
    final dim = tab == 'domain' ? domainMode : tab;
    final loadClosed = _page == DesktopPage.monitor && tab == 'connections';
    final isBreakdownTab =
        _page == DesktopPage.monitor &&
        (tab == 'outbound' ||
            tab == 'domain' ||
            tab == 'process' ||
            tab == 'scene' ||
            tab == 'peer');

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

    final times = <String, DateTime>{};
    try {
      overview = await client.metricsOverview(seriesSecs: 60);
      times['速率'] = DateTime.now();
    } catch (_) {
      // Keep the prior reading and mark this endpoint separately.
    }

    try {
      final ob = await client.metricsBreakdown(
        dim: 'outbound',
        range: 'session',
        sort: 'total',
        // Zero disables ranking truncation for the console's live filter.
        limit: _page == DesktopPage.overview ? 0 : 50,
      );
      final items = DaemonProtocol.objects(ob['items'] ?? const []);
      outboundMap = {
        for (final item in items)
          if (item['key'] is String) item['key'] as String: item,
      };
      times['线路统计'] = DateTime.now();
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
        times['已关闭连接'] = DateTime.now();
      } catch (_) {}
    }

    if (!mounted ||
        generation != _metricsGeneration ||
        filter != _metricsFilter) {
      return;
    }
    setState(() {
      for (final key in ['速率', '线路统计', if (loadClosed) '已关闭连接']) {
        if (times.containsKey(key)) {
          _failedReads.remove(key);
        } else {
          _failedReads.add(key);
        }
      }
      _readTimes.addAll(times);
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
      _publishMenu();
    }
  }

  void _resetLatency() {
    _latency.dispose();
    _latency = LatencyController(_client.urltest);
    _subscriptions = [];
  }

  Future<void> _runTest() async {
    final controller = _latency;
    const all = LatencyTarget.all();
    if (_busy || !controller.canTest(all)) return;
    try {
      await controller.measure(all);
      if (mounted && controller == _latency) _toast('测速已完成');
    } catch (error) {
      if (mounted && controller == _latency) _toast('测速失败：$error');
    }
  }

  void _selectPage(int index) =>
      _goTo(_mobile ? _mobilePages[index] : DesktopPage.values[index]);

  void _goTo(DesktopPage page) {
    if (_mobile && !_mobilePages.contains(page)) return;
    if (_scaffold.currentState?.isEndDrawerOpen == true) return;
    setState(() => _page = page);
    if (_mobile) {
      unawaited(_refresh());
      return;
    }
    if (page == DesktopPage.monitor || page == DesktopPage.overview) {
      unawaited(_refreshMetrics());
    }
    if (page == DesktopPage.settings) {
      unawaited(_refreshAutoStart(silent: true));
    }
    if (page == DesktopPage.diagnostics && _statusFresh) {
      unawaited(_refreshLogs(silent: true));
    }
  }

  void _openTopology() {
    _meshSection = _MeshSection.topology;
    _topology.showLocal();
    _goTo(DesktopPage.mesh);
  }

  Future<bool> _authorizedInstall() async {
    final installed = await widget.onInstallService!();
    final launcher = widget.launcher;
    if (!installed || launcher == null || launcher.maintenance == null) {
      return installed;
    }
    final status = await launcher.maintenanceStatus();
    if (status == null) {
      throw StateError('后台已处理，维护程序尚未登记。请使用可信完整安装包修复');
    }
    if (mounted) {
      await _retryServiceUpdate?.supersedeAfterRepair(status, _appVersion);
    }
    return true;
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
    if (_busy ||
        _systemUpdating ||
        widget.onSetAutoStart == null ||
        _installingUpdate) {
      return;
    }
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
    if (_busy ||
        _installingUpdate ||
        _systemUpdating ||
        _localDownload != null) {
      return;
    }
    if (value && widget.demoClient == null) return;
    ++_version;
    ++_metricsGeneration;
    ++_speedtestSeq;
    setState(() {
      _controller?.detach();
      _demo = value;
      _client = value ? widget.demoClient! : widget.client;
      _update = {};
      _lastAutoCheckAttemptSec = 0;
      _status = {};
      _resetDesktopSession();
    });
    _publishMenu();
    await _refresh();
    _toast(
      value
          ? '已进入演示模式'
          : _mobile
          ? '已返回移动隧道'
          : '已返回本机 daemon',
    );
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

  Future<void> _toggleTakeover(
    bool enabled, {
    bool confirmedInMenu = false,
  }) async {
    if (_mobile) {
      return _action(
        () => _client.setTakeover(enabled),
        (_) => enabled ? '已请求连接' : '已请求断开',
      );
    }
    if (_busy || !_statusFresh || _status['phase'] == 'restore-failed') return;
    if (enabled && _servicePending) {
      _toast(_rollbackPending ? '请先完成后台回滚' : '请先完成后台更新');
      return;
    }
    if (!enabled && !confirmedInMenu) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          key: const Key('takeover-disable-dialog'),
          title: Text(_waitingForNetwork ? '取消联网后自动接管？' : '暂停系统接管？'),
          content: Text(
            _waitingForNetwork
                ? '关闭后，网络恢复时将继续使用系统直连。'
                : '关闭后将断开当前代理连接，并还原系统路由与 DNS。',
          ),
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
    _publishMenu();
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
          if (_status['phase'] == expected ||
              (enabled && _waitingForNetwork) ||
              (_demo && !waiting)) {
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
          needsInstall &&
          !_serviceRegistered &&
          (widget.launcher == null ||
              (await widget.launcher!.probeDaemonAutoStart()).installed ==
                  false);
      if (!mounted) return;
      if (shouldInstallService && widget.onInstallService != null) {
        if (!await _confirmTrustedInstall() || !mounted) {
          failed = true;
          return;
        }
        _toast('安装后台服务需要系统授权');
        final installed = await _changeService(_authorizedInstall);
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
          if (_status['phase'] == 'running' || _waitingForNetwork) {
            settled = true;
            break;
          }
          if (attempt < 39) {
            await Future<void>.delayed(const Duration(milliseconds: 350));
          }
        }
        if (settled) {
          _toast(
            _waitingForNetwork
                ? '后台已安装，联网后将自动接管'
                : _verifyingNetwork
                ? '后台已安装，正在核对接管状态'
                : '已安装后台服务并开启单 TUN 接管',
          );
          return;
        }
      } else if (needsInstall) {
        failed = true;
        _toast(
          _serviceRegistered
              ? '后台已登记，请检查驱动和服务状态'
              : '当前为空跑模式（无 TUN 权限），请检查后台服务状态',
        );
        return;
      }
      if (takeoverError != null) {
        failed = true;
        final hint = !enabled
            ? '还原系统网络失败：$takeoverError'
            : '开启接管失败：$takeoverError';
        _toast(hint);
      } else if (settled) {
        _toast(
          !enabled
              ? '已暂停接管，路由与 DNS 已还原'
              : _waitingForNetwork
              ? '已保留接管设置，联网后自动恢复'
              : _verifyingNetwork
              ? '正在核对接管状态'
              : '已恢复单 TUN 接管',
        );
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
        _publishMenu();
      }
    }
  }

  Future<bool> _confirmTrustedInstall() async {
    if (widget.launcher?.maintenance == null) return true;
    return await showDialog<bool>(
          context: context,
          builder: (c) => AlertDialog(
            title: const Text('安装或修复系统服务'),
            content: const Text(
              '将以管理员权限安装后台和维护程序，并登记当前用户。请先独立核对官方完整安装包的来源和校验值。旧版迁移后接管可能保持暂停。',
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(c, false),
                child: const Text('暂不安装'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(c, true),
                child: const Text('已核对，继续授权'),
              ),
            ],
          ),
        ) ==
        true;
  }

  Future<void> _installService({
    bool startOnly = false,
    bool restart = false,
    bool repair = false,
  }) async {
    if (_busy ||
        _installingUpdate ||
        widget.onInstallService == null ||
        _serviceDisabled) {
      return;
    }
    if (_systemUpdating) return;
    final launcher = widget.launcher;
    final retry = _retryServiceUpdate;
    if (!startOnly && !restart && !repair && retry != null) {
      await retry.continueService(retry: true);
      return;
    }
    final recover =
        !startOnly &&
        !restart &&
        !repair &&
        launcher?.maintenanceRegistered == true &&
        (_servicePending ||
            launcher?.maintenanceNeedsRecovery == true ||
            launcher?.serviceProblem != null);
    final admin = !recover && !startOnly && !restart;
    if (admin && !await _confirmTrustedInstall()) return;
    if (!mounted || _busy || _systemUpdating) return;
    final previous = _status['instance_id'];
    final action = restart
        ? () => launcher!.restartBackgroundService(_client)
        : recover
        ? () => launcher!.recoverBackgroundService(_client)
        : startOnly
        ? () => launcher!.startBackgroundService(_client)
        : _authorizedInstall;
    setState(() {
      _busy = _installingService = true;
      _serviceSeconds = 0;
      _failedInstallInstance = null;
      _serviceFailure = null;
    });
    final elapsed = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (mounted) setState(() => _serviceSeconds = timer.tick);
    });
    try {
      final installed = await _changeService(action);
      if (!mounted) return;
      if (!installed) {
        _toast('已取消授权');
        return;
      }
      if (_serviceStopped) {
        _toast('后台文件已更新，服务保持停止，启动后验证');
        return;
      }
      _helperOutdated = false;
      await _refresh(silent: true);
      if (!mounted) return;
      _toast(
        _serviceFault
            ? '后台已启动，请检查网络诊断'
            : _waitingForNetwork
            ? '后台已启动，等待联网'
            : _verifyingNetwork || _status['phase'] == 'starting'
            ? '后台已启动，网络待核对'
            : _status['phase'] == 'paused'
            ? '后台已启动，接管已暂停。如需恢复，请在主控台开启接管。'
            : '后台服务已启动',
      );
    } catch (error) {
      if (mounted) {
        setState(() {
          _serviceFailure = '后台服务${startOnly ? "启动" : "维护"}失败：$error';
          _failedInstallInstance = admin && previous is String
              ? previous
              : null;
        });
        _toast('后台操作未完成，请查看顶部提示');
      }
    } finally {
      elapsed.cancel();
      if (mounted) {
        setState(() {
          _busy = false;
          _installingService = false;
        });
      }
    }
  }

  Future<void> _stopService() async {
    if (!_systemUpdating) return _runServiceRemoval(widget.onStopService, '停止');
    try {
      await DesktopUpgrade.queueStop(_client);
      if (mounted) _toast('已记录停止请求，切换结束后核实停服结果。');
    } catch (e) {
      if (mounted) _toast('停止请求未确认。$e');
    }
  }

  Future<void> _uninstallService() async {
    if (_busy || _systemUpdating || widget.onUninstallService == null) return;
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
    if (_busy || action == null || (_systemUpdating && verb == '卸载')) return;
    setState(() => _busy = true);
    try {
      final succeeded = await _changeService(action);
      if (!mounted) return;
      if (succeeded && !_demo) {
        ++_version;
        setState(() {
          _status = {};
          _probes.clear();
          _loading = false;
          _takeoverPendingTarget = null;
          _helperOutdated = false;
          _failedInstallInstance = null;
          _serviceFailure = null;
          _loadError = '后台服务已$verb';
          _resetDesktopSession();
        });
      }
      _publishMenu();
      _toast(succeeded ? '后台服务已$verb' : '已取消授权');
    } catch (error) {
      _toast('后台服务$verb失败：$error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  // -------------------------------------------------------------- 派生状态

  // A saved request can wait for a physical network indefinitely. Keep
  // the switch actionable even while the next interface probe is running.
  bool get _waitingForNetwork =>
      !_mobile &&
      _status['waiting_network'] == true &&
      _status['takeover_requested'] == true &&
      _status['takeover'] != true &&
      (_status['phase'] == 'paused' || _status['phase'] == 'starting');

  bool get _verifyingNetwork =>
      !_mobile &&
      _status['phase'] == 'running' &&
      _status['network_verified'] == false;

  bool? get _effectiveTakeoverPending {
    if (_takeoverPendingTarget != null) return _takeoverPendingTarget;
    if (_waitingForNetwork) return null;
    if (_status['phase'] == 'starting') return true;
    if (_status['phase'] == 'stopping' || _status['phase'] == 'restoring') {
      return false;
    }
    return null;
  }

  String get _phase => !_statusFresh
      ? '后台不可用'
      : _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? '正在开启系统接管…' : '正在暂停并还原系统网络...')
      : _waitingForNetwork
      ? '等待网络恢复后接管'
      : _verifyingNetwork
      ? '接管已启动，正在核对网络'
      : switch (_status['phase']) {
          'running' => '系统已接管',
          'degraded' => '仅控制面',
          'paused' => '已暂停接管（系统直连）',
          'restore-failed' => '系统网络还原失败',
          _ => '未连接',
        };

  /// 侧栏底部状态胶囊使用的短标签。
  String get _phaseShort => !_statusFresh
      ? '后台不可用'
      : _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? '开启中' : '还原中')
      : _waitingForNetwork
      ? '等待网络'
      : _verifyingNetwork
      ? '核对中'
      : switch (_status['phase']) {
          'running' => '已接管',
          'paused' => '已暂停接管',
          'restore-failed' => '还原失败',
          'degraded' => '仅控制面',
          _ => '未连接',
        };

  /// 当前接管开关状态；优先与 `phase == 'running'` 保持一致，避免老版 helper 漏设 `takeover` 导致状态错位。
  bool get _takeoverOn {
    if (_waitingForNetwork || _status['phase'] == 'running') return true;
    final takeover = _status['takeover'];
    if (takeover is bool) return takeover;
    if (_mobile) return false;
    return _status['phase'] != 'paused' && _status['phase'] != 'degraded';
  }

  bool get _showTakeoverSwitch =>
      _demo ||
      _status['tun_available'] == true ||
      _status['phase'] == 'running' ||
      _status['phase'] == 'paused';

  int get _peerCount => DaemonProtocol.objects(_status['peers'] ?? []).length;

  int _activeFor(Object? sceneId) =>
      _conns.where((conn) => conn['scene'] == sceneId).length;

  // ------------------------------------------------------------------ 布局

  @override
  Widget build(BuildContext context) => ResponsiveShell(
    mobile: _mobile,
    select: _selectPage,
    refresh: () => _refresh(),
    scaffoldKey: _scaffold,
    page: _navIndex,
    icons: _icons,
    labels: _labels,
    sidebar: _sidebar,
    drawer: (width) => _inspectedSceneGroup != null
        ? _sceneGroupDrawer(_inspectedSceneGroup!, width)
        : null,
    content: (desktop, palette) => _loading && _status.isEmpty
        ? const Center(child: CircularProgressIndicator())
        : _loadError != null &&
              _status.isEmpty &&
              _page != DesktopPage.settings &&
              _page != DesktopPage.diagnostics
        ? _offline()
        : SingleChildScrollView(
            key: PageStorageKey((
              _page,
              _page == DesktopPage.mesh ? _meshSection : null,
              _page == DesktopPage.settings ? _settingsTab : null,
            )),
            child: Align(
              alignment: Alignment.topCenter,
              child: ConstrainedBox(
                constraints: BoxConstraints(maxWidth: _mobile ? 1040 : 1320),
                child: Padding(
                  padding: EdgeInsets.fromLTRB(
                    _margin,
                    _mobile ? 18 : 12,
                    _margin,
                    18,
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      _pageHeader(palette),
                      if (!_mobile) ..._readWarnings(palette),
                      if (!_serviceStopped &&
                          _update['state'] == 'available' &&
                          isVersionNewer(
                            '${_update['manifest']?['version'] ?? ''}',
                            _appVersion,
                          ) &&
                          _update['manifest']?['version'] !=
                              _update['config']?['ignored_version'])
                        UpdateBanner(
                          version: '${_update['manifest']?['version']}',
                          onDetails: _showUpdateDetails,
                          onDownload: _downloadUpdate,
                          onIgnore: () => _updateAction(
                            () => _client.updateIgnore(
                              _update['manifest']?['version'] as String?,
                            ),
                          ),
                        ),
                      if (!_demo &&
                          (_systemUpdating || _retryServiceUpdate != null))
                        ValueListenableBuilder<String?>(
                          valueListenable: DesktopUpgrade.notice,
                          builder: (_, message, _) => Row(
                            children: [
                              Expanded(child: Text(message ?? '正在核验后台…')),
                              if (!_systemUpdating)
                                TextButton(
                                  key: const Key('retry-service-update'),
                                  onPressed: _busy
                                      ? null
                                      : () => _retryServiceUpdate
                                            ?.continueService(retry: true),
                                  child: const Text('重试后台更新'),
                                ),
                            ],
                          ),
                        ),
                      if (!_systemUpdating &&
                          _retryServiceUpdate == null &&
                          (_helperOutdated ||
                              _installingService ||
                              _servicePending ||
                              _serviceFault ||
                              _serviceFailure != null ||
                              widget.launcher?.maintenanceNeedsRecovery ==
                                  true ||
                              _serviceStopped ||
                              _serviceDisabled ||
                              widget.launcher?.serviceProblem != null) &&
                          !_demo &&
                          widget.onInstallService != null) ...[
                        const SizedBox(height: 12),
                        _helperUpgradeBanner(palette),
                      ],
                      SizedBox(
                        height:
                            _page == DesktopPage.mesh &&
                                MediaQuery.sizeOf(context).width <= 730
                            ? 8
                            : 16,
                      ),
                      switch (_page) {
                        DesktopPage.overview =>
                          _mobile ? _console(desktop) : _overviewPage(),
                        DesktopPage.outbounds => _outboundsPage(),
                        DesktopPage.scenes => _scenesPage(),
                        DesktopPage.mesh =>
                          _mobile ? _mobileNetwork() : _network(),
                        DesktopPage.monitor =>
                          _mobile
                              ? _connectionsListView(false, palette)
                              : _connections(desktop),
                        DesktopPage.diagnostics => _diagnosticsPage(),
                        DesktopPage.settings => _settings(),
                      },
                    ],
                  ),
                ),
              ),
            ),
          ),
  );

  double get _margin => _mobile
      ? 20
      : MediaQuery.sizeOf(context).width <= 730
      ? 12
      : MediaQuery.sizeOf(context).width <= 1100
      ? 20
      : 30;
  Widget _pageHeader(ZnetPalette palette) => _mobile
      ? Row(
          children: [
            Expanded(
              child: Text(
                _titles[_navIndex],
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
            if (_demo) ...[
              _pill('演示模式', palette.accent),
              const SizedBox(width: 8),
            ],
            _pill(_phaseShort, _phaseColor(palette)),
          ],
        )
      : _desktopHeader(palette);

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

  Color _phaseColor(ZnetPalette palette) =>
      !_statusFresh || _status['phase'] == 'restore-failed'
      ? Theme.of(context).colorScheme.error
      : _effectiveTakeoverPending != null
      ? (_effectiveTakeoverPending! ? palette.accent : palette.amber)
      : _waitingForNetwork || _verifyingNetwork
      ? palette.amber
      : switch (_status['phase']) {
          'running' => palette.accent,
          'paused' => palette.textMuted,
          _ => palette.amber,
        };

  // -------------------------------------------------------------- 桌面侧栏

  Widget _sidebar() {
    final palette = ZnetColors.of(context);
    final dark = Theme.of(context).brightness == Brightness.dark;
    final subtitle = _appVersion;
    final counts = <int, int>{
      (_mobile ? 1 : DesktopPage.mesh.index): _peerCount,
      (_mobile ? 2 : DesktopPage.monitor.index): _conns.length,
    };
    return Container(
      key: const Key('sidebar'),
      width: _mobile
          ? 212
          : MediaQuery.sizeOf(context).width <= 1100
          ? 166
          : 196,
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
          Expanded(
            child: SingleChildScrollView(
              child: Column(
                children: [
                  for (var index = 0; index < _labels.length; index++) ...[
                    _navItem(index, palette, counts[index]),
                    if (!_mobile &&
                        _page == DesktopPage.mesh &&
                        index == DesktopPage.mesh.index)
                      _meshNav(palette),
                  ],
                ],
              ),
            ),
          ),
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
    child: CustomPaint(painter: ZnetLogoMarkPainter(accent: palette.accent)),
  );

  Widget _navItem(int index, ZnetPalette palette, int? count) {
    final selected = _navIndex == index;
    return Semantics(
      selected: selected,
      child: Tooltip(
        message: _mobile ? _titles[index] : DesktopPage.values[index].title,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(10, 2, 10, 2),
          child: Material(
            color: Colors.transparent,
            borderRadius: BorderRadius.circular(10),
            child: InkWell(
              borderRadius: BorderRadius.circular(10),
              key: _mobile
                  ? null
                  : Key('nav-${DesktopPage.values[index].name}'),
              onTap: () => _selectPage(index),
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 160),
                curve: Curves.easeOutCubic,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: selected ? palette.accentSoft : Colors.transparent,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    color: selected ? palette.border : Colors.transparent,
                  ),
                ),
                child: Row(
                  children: [
                    Icon(
                      _icons[index],
                      size: 18,
                      color: selected ? palette.accent : palette.textSecondary,
                    ),
                    const SizedBox(width: 9),
                    Expanded(
                      child: Text(
                        _mobile
                            ? _titles[index]
                            : DesktopPage.values[index].title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: selected
                              ? FontWeight.w600
                              : FontWeight.w500,
                          color: selected
                              ? palette.textPrimary
                              : palette.textSecondary,
                        ),
                      ),
                    ),
                    if (count != null &&
                        count > 0 &&
                        (_mobile ||
                            MediaQuery.sizeOf(context).width >= 1120)) ...[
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
                            color: selected
                                ? palette.accentBorder
                                : palette.border,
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
        ),
      ),
    );
  }

  Widget _daemonCard(ZnetPalette palette) {
    final running =
        _statusFresh && _status['phase'] == 'running' && !_verifyingNetwork;
    final exit = _statusFresh && _status['exit'] != null
        ? _targetTitle(_status['exit'].toString())
        : '—';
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
          Text(
            _meshSummary,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 12, color: palette.textSecondary),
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
              _mobile ? '移动隧道离线' : '无法连接本机服务',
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

mixin _PanelStyle<T extends StatefulWidget> on State<T> {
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
                child: Align(alignment: Alignment.centerRight, child: action),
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

  Widget _pill(String text, Color color) => statusPill(text, color);

  Widget _microTag(String text, Color color, {Color? border, Color? fill}) =>
      microTag(ZnetColors.of(context), text, color, border: border, fill: fill);
}
