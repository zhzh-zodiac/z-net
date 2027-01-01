part of '../app.dart';

extension _DesktopActions on _DashboardState {
  void _resetDesktopSession() {
    ++_metricsGeneration;
    ++_logRequest;
    _loadingLogs = false;
    _resetMetricsClient();
    _resetLatency();
    _invalidateMeshReads();
    _resetDiagnostics();
    _update = {};
    _snapshot = null;
    _inspectedSceneGroup = null;
    _deviceSearch.clear();
    _deviceDetails = null;
    _onlyIssues = false;
    _menuOnline = false;
    _receivedAt = null;
    _failedReads.clear();
    _readTimes.clear();
    _scenes = [];
    _lines = [];
    _routes = [];
    _conns = [];
    _logLines = [];
    _logPath = null;
    _devices.clear();
    _topology.dispose();
    _topology = MeshController();
    _meshSection = _MeshSection.topology;
  }

  Future<bool> _confirmChange(
    String title,
    String explanation,
    String verb, {
    Key? key,
  }) async {
    final client = _client, instance = _status['instance_id'];
    final confirmed =
        await showDialog<bool>(
          context: context,
          builder: (dialog) => AlertDialog(
            scrollable: true,
            title: Text(title),
            content: Text(explanation),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialog, false),
                child: const Text('取消'),
              ),
              FilledButton(
                key: key,
                onPressed: () => Navigator.pop(dialog, true),
                child: Text(verb),
              ),
            ],
          ),
        ) ??
        false;
    if (!confirmed || !mounted) return false;
    if (client != _client || instance != _status['instance_id']) {
      _toast('后台已切换，请重新核对后操作');
      return false;
    }
    return true;
  }

  Future<void> _retryRestore() async {
    if (!_supportsDesktop('retry-restore') || !_statusFresh) {
      _goTo(DesktopPage.diagnostics);
      return;
    }
    await _action(
      () async =>
          DaemonProtocol.object(await _client.desktopRequest('retry-restore')),
      (_) => '已请求重试还原，等待后台复核',
    );
  }

  // Returning false means no write was started. A completed write never
  // becomes a retryable form error merely because a subsequent read failed.
  Future<bool> _submitForm(
    Future<dynamic> Function() run,
    String success,
  ) async {
    if (_busy || _systemUpdating || _choosingExit) {
      throw const DaemonException('有操作正在进行，请稍后重试');
    }
    if (!_statusFresh) throw const DaemonException('后台状态已过期，请刷新后重试');
    final client = _client;
    _updateState(() => _busy = true);
    _publishMenu();
    try {
      try {
        await run();
      } on TimeoutException {
        if (mounted && identical(_client, client)) await _refresh(silent: true);
        throw const DaemonException('保存超时，结果未知。请先核对当前配置，避免重复新增。');
      }
      if (!mounted || client != _client) return false;
      await _refresh(silent: true);
      if (!mounted || client != _client) return false;
      _toast(
        _statusFresh && _failedReads.isEmpty ? success : '已保存，刷新失败。请重新读取。',
      );
      return true;
    } finally {
      if (mounted) {
        _updateState(() => _busy = false);
        _publishMenu();
      }
    }
  }

  Future<bool> _guardExit(String target, {bool fromMenu = false}) async {
    if (_writesBlocked ||
        _choosingExit ||
        _systemUpdating ||
        _client is RemoteDaemonClient) {
      return false;
    }
    final client = _client;
    bool current() =>
        mounted && identical(client, _client) && !_busy && !_systemUpdating;
    final row = _lines.where((l) => l['name'] == target).firstOrNull;
    final peerIp = row?['type'] == 'peer-exit' ? deviceIp(row?['peer']) : null;
    final selected = peerIp == null
        ? null
        : _devices.peers.where((p) => deviceIp(p['vip']) == peerIp).firstOrNull;
    final session = _devices.session;
    bool valid(Map<String, dynamic> fresh) {
      if (_writesBlocked ||
          !_menuRoutes.containsKey(target) ||
          const {
            'restore-failed',
            'starting',
            'restoring',
            'stopping',
          }.contains(fresh['phase']) ||
          (fresh['phase'] == 'running' && fresh['network_verified'] == false)) {
        return false;
      }
      if (peerIp == null) return true;
      final now = DeviceSnapshot()..update(fresh, DateTime.now());
      return selected != null && session == now.session && now.allows(selected);
    }

    _choosingExit = true;
    _publishMenu();
    try {
      if (!_mobile) {
        // Recheck even when the app window is hidden: the cached connection
        // list may not have been updated since the last foreground session.
        final before = await client.status();
        if (!current()) return false;
        if (before['exit'] == target) {
          await _refresh(silent: true);
          return true;
        }
        if (!valid(before) ||
            before['instance_id'] != _status['instance_id'] ||
            before['epoch'] != _status['epoch'] ||
            before['exit'] != _status['exit']) {
          await _refresh(silent: true);
          _toast('后台或默认出口已变更，请重新选择');
          return false;
        }
        if (before['connections'] != 0) {
          const message = '这会断开 z-net 管理的现有连接，包括命中场景的连接。场景规则会保留。';
          final title =
              '切换默认出口？  ${_targetTitle("${before['exit'] ?? ''}")} → ${_targetTitle(target)}';
          final yes = fromMenu
              ? await _macChannel.invokeMethod<bool>('confirmExit', {
                      'title': title,
                      'message': message,
                    }) ==
                    true
              : await _confirmChange(
                  title,
                  message,
                  '确认切换',
                  key: const Key('confirm-exit'),
                );
          if (!yes || !current()) return false;
          final now = await client.status();
          if (!current()) return false;
          if (!valid(now) ||
              now['exit'] != before['exit'] ||
              now['instance_id'] != before['instance_id'] ||
              now['epoch'] != before['epoch']) {
            _toast('配置已变化，请核对后重新选择');
            await _refresh(silent: true);
            return false;
          }
        }
      }
      if (!current()) return false;
      _updateState(() => _busy = true);
      try {
        await client.exitSet(target);
        if (!mounted || client != _client) return false;
        await _refresh(silent: true);
        if (!mounted || client != _client) return false;
        final confirmed = _statusFresh && _status['exit'] == target;
        _toast(confirmed ? '默认出口已切换为 ${_targetTitle(target)}' : '已提交切换，等待读回确认');
        return confirmed;
      } finally {
        if (mounted) _updateState(() => _busy = false);
      }
    } catch (e) {
      if (mounted && client == _client) {
        _toast('未能确认默认出口，请刷新后核对。$e');
        await _refresh(silent: true);
      }
      return false;
    } finally {
      _choosingExit = false;
      if (mounted) _publishMenu();
    }
  }

  String _clockLabel(DateTime? time) =>
      time == null ? '暂无成功记录' : time.toLocal().toString().substring(11, 19);

  List<Widget> _readWarnings(ZnetPalette p) {
    final visible = _failedReads.where(
      (key) => switch (key) {
        '速率' || '线路统计' =>
          _page == DesktopPage.overview ||
              _page == DesktopPage.monitor ||
              (_page == DesktopPage.settings && _settingsTab == 3),
        '已关闭连接' => _page == DesktopPage.monitor && _metricsTab == 'connections',
        '日志' => _page == DesktopPage.diagnostics,
        _ => true,
      },
    );
    if (_statusFresh && visible.isEmpty) return const [];
    final label = !_statusFresh
        ? '后台不可用 · 上次读取 ${_clockLabel(_receivedAt)}'
        : '读取失败，保留上次结果  ${visible.map((k) => "$k ${_clockLabel(_readTimes[k])}").join("、")}';
    return [
      Padding(
        padding: const EdgeInsets.only(top: 8),
        child: _card(
          Row(
            children: [
              Icon(Icons.warning_amber_rounded, color: p.amber),
              const SizedBox(width: 10),
              Expanded(child: Text(label)),
              TextButton(
                onPressed: _loading ? null : () => _refresh(),
                child: const Text('重新读取'),
              ),
            ],
          ),
          borderColor: p.amber.withValues(alpha: .45),
          color: p.amber.withValues(alpha: .08),
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
        ),
      ),
    ];
  }

  Widget _desktopHeader(ZnetPalette palette) {
    final mesh = _page == DesktopPage.mesh;
    final dark = palette.isDark;
    final alerts = _diagnostics?.activeCount;
    final bad = !_statusFresh || _status['phase'] == 'restore-failed';
    final label = bad
        ? _phaseShort
        : alerts == null
        ? '未检查'
        : alerts == 0
        ? '诊断正常'
        : '$alerts 项告警';
    final color = bad
        ? Theme.of(context).colorScheme.error
        : (alerts ?? 0) > 0
        ? palette.amber
        : palette.accent;
    return LayoutBuilder(
      builder: (context, box) {
        final narrow = MediaQuery.sizeOf(context).width <= 730;
        final compact = MediaQuery.sizeOf(context).width <= 980;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Flexible(
                  fit: mesh && !narrow ? FlexFit.loose : FlexFit.tight,
                  child: Text(
                    _page.title,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 23,
                      fontWeight: FontWeight.w700,
                      color: palette.textPrimary,
                    ),
                  ),
                ),
                if (mesh && !narrow) ...[
                  const SizedBox(width: 16),
                  Expanded(flex: 2, child: _meshContext(palette)),
                ],
                if (_demo && !narrow) _pill('演示模式', palette.accent),
                if (!narrow || !mesh)
                  TextButton.icon(
                    key: const Key('diagnostic-shortcut'),
                    onPressed: () => _goTo(DesktopPage.diagnostics),
                    icon: Icon(
                      bad
                          ? Icons.warning_amber_rounded
                          : Icons.health_and_safety_outlined,
                      size: 17,
                      color: color,
                    ),
                    label: Text(
                      label,
                      style: TextStyle(fontSize: 12, color: color),
                    ),
                  ),
                if (mesh)
                  _headerAction(
                    key: const Key('mesh-config-button'),
                    icon: Icons.tune_rounded,
                    label: '配置组网',
                    onPressed: _showMeshConfig,
                  ),
                IconButton(
                  tooltip: '刷新',
                  onPressed: _loading ? null : () => _refresh(),
                  icon: const Icon(Icons.refresh_rounded, size: 19),
                ),
                if (compact)
                  IconButton(
                    key: const Key('theme-toggle'),
                    tooltip: dark ? '切换到浅色' : '切换到深色',
                    onPressed: () => widget.onThemeChanged?.call(
                      dark ? ThemeMode.light : ThemeMode.dark,
                    ),
                    icon: Icon(
                      dark
                          ? Icons.light_mode_outlined
                          : Icons.dark_mode_outlined,
                      size: 18,
                    ),
                  ),
              ],
            ),
            if (mesh && narrow) _meshContext(palette),
            if (mesh && compact) _meshNav(palette, horizontal: true),
          ],
        );
      },
    );
  }
}
