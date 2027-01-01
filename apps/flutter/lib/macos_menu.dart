part of 'app.dart';

const _macChannel = MethodChannel('znet/macos_menu');

extension _MacMenu on _DashboardState {
  bool get _menuAvailable =>
      _statusFresh &&
      _status.isNotEmpty &&
      !_demo &&
      _client is! RemoteDaemonClient;
  bool get _menuIdle =>
      _menuAvailable &&
      !_loading &&
      !_busy &&
      !_choosingExit &&
      !_systemUpdating &&
      !_installingUpdate &&
      widget.launcher?.updatingClient != true &&
      _effectiveTakeoverPending == null;
  bool get _canToggleMenu =>
      _menuIdle && _showTakeoverSwitch && _status['phase'] != 'restore-failed';

  Map<String, String> get _menuRoutes {
    final routes = <String, String>{};
    for (final row in _routeRows) {
      final name = row['name'];
      if (name is! String || name.isEmpty || name.startsWith('sub:')) continue;
      if (_failedReads.contains('线路') ||
          _lineUnavailable(name) ||
          row['enabled'] == false) {
        continue;
      }
      routes[name] = row['type'] == 'direct' && name != 'direct'
          ? '直连 · $name'
          : _exitTitle(name);
    }
    if (_failedReads.contains('订阅')) return routes;
    for (final sub in _subscriptions) {
      if (sub['enabled'] != true) continue;
      final id = 'sub:${sub['id']}';
      routes[id] = _targetTitle(id);
      for (final region in subscriptionRegions(sub)) {
        final scope = '$id:${region['code']}';
        routes[scope] = _targetTitle(scope);
      }
      for (final node in subscriptionNodes(sub)) {
        final name = node['outbound_name'];
        if (name is String && name.startsWith('$id/')) {
          routes[name] =
              '${sub['name'] ?? id} · ${subscriptionNodeName(name, node)}';
        }
      }
    }
    return routes;
  }

  void _publishMenu() {
    if (!mounted || !_hasMacMenu) return;
    final available = _menuAvailable;
    final routes = available ? _menuRoutes : const <String, String>{};
    final current = '${_status['exit'] ?? ''}';
    final state = <String, Object>{
      'status': _demo
          ? '演示模式'
          : available
          ? _phaseShort
          : _loading
          ? '正在连接后台…'
          : '后台不可用',
      'canQuitAll':
          !_demo &&
          !widget.launcher!.isCustomEndpoint &&
          !_busy &&
          !_systemUpdating &&
          !_installingUpdate &&
          !widget.launcher!.updatingClient,
      if (available) ...{
        'detail': _meshSummary,
        'enabled': _takeoverOn,
        'toggle': _waitingForNetwork
            ? '取消联网后自动接管'
            : _takeoverOn
            ? '暂停代理'
            : '开启代理',
        'canToggle': _canToggleMenu,
        'canSelect': _menuIdle && !_writesBlocked && routes.isNotEmpty,
        'exit': current,
        'current': routes[current] ?? _exitTitle(current),
        'routes': [
          for (final r in routes.entries) {'id': r.key, 'label': r.value},
        ],
      },
    };
    unawaited(_macChannel.invokeMethod<void>('state', state));
  }

  Future<bool> _menuCommand(MethodCall call) async {
    if (!mounted) return false;
    if (call.method == 'quit') return _quitMac(stopService: false);
    if (call.method == 'quitAll') {
      if (_demo || widget.launcher!.isCustomEndpoint) return false;
      return _quitMac(stopService: true);
    }
    if (!_menuIdle) return false;
    final value = call.arguments;
    switch (call.method) {
      case 'takeover':
        if (value is! bool || !_canToggleMenu) return false;
        if (value != _takeoverOn) {
          await _toggleTakeover(value, confirmedInMenu: true);
        }
        return mounted &&
            _menuAvailable &&
            _takeoverOn == value &&
            _takeoverStatusError() == null;
      case 'select':
        if (value is! String || !_menuRoutes.containsKey(value)) return false;
        return _guardExit(value, fromMenu: true);
      default:
        throw MissingPluginException();
    }
  }

  Future<bool> _quitMac({required bool stopService}) async {
    var approved = false;
    final launcher = widget.launcher!;
    if (_busy ||
        _systemUpdating ||
        _installingUpdate ||
        launcher.updatingClient) {
      _toast('正在应用更改，请稍后再退出');
      return false;
    }
    _updateState(() => _busy = true);
    _publishMenu();
    try {
      approved = await launcher.quitMac(stopService: stopService);
    } catch (error) {
      approved =
          await _macChannel.invokeMethod<bool>(
            'exitFailed',
            error.toString(),
          ) ??
          false;
    } finally {
      if (mounted && !approved) {
        _updateState(() => _busy = false);
        _publishMenu();
        unawaited(_refresh(silent: true));
      }
    }
    return approved;
  }
}
