part of '../app.dart';

extension _ConsolePageExt on _DashboardState {
  bool get _writesBlocked =>
      _busy ||
      (!_mobile &&
          (!_statusFresh ||
              _effectiveTakeoverPending != null ||
              _verifyingNetwork ||
              _status['phase'] == 'restore-failed'));

  bool _lineUnavailable(String target) {
    final line = _lines.where((l) => l['name'] == target).firstOrNull;
    return line?['binding_error'] != null ||
        (line?['type'] == 'peer-exit' &&
            (_status['overlay_enabled'] == false ||
                _status['overlay_running'] == false ||
                !_canUseVip('${line?['peer'] ?? ''}')));
  }

  Future<void> _chooseDefault() async {
    if (_writesBlocked) return;
    final client = _client;
    final instance = _status['instance_id'];
    final value = await _pickTarget('${_status['exit'] ?? ''}');
    if (!mounted ||
        !identical(client, _client) ||
        _status['instance_id'] != instance ||
        value == null ||
        _writesBlocked) {
      return;
    }
    if (_lineUnavailable(value)) {
      _toast('这条线路目前不可用，请检查组网或网卡状态');
      return;
    }
    await _guardExit(value);
  }

  List<DesktopSceneRow> _desktopSceneRows({bool compact = false}) {
    final rows = <DesktopSceneRow>[];
    String subtitle(String target, bool enabled, bool invalid) => [
      target,
      if (!_statusFresh)
        '上次配置'
      else if (invalid)
        '线路不可用'
      else if (enabled && _status['phase'] != 'running')
        '待接管',
    ].join(' · ');
    for (final scene in _scenes) {
      if (compact && rows.length >= 6) break;
      final target = '${scene['outbound']}';
      final id = '${scene['id']}';
      final enabled = scene['enabled'] == true;
      final label = _targetTitle(target);
      final invalid = _lineUnavailable(target);
      final rules = scene['rules'] as List? ?? const [];
      rows.add(
        DesktopSceneRow(
          key: ValueKey('scene-row-$id'),
          id: id,
          group: false,
          index: rows.length,
          enabled: enabled,
          compact: compact,
          name: '${scene['name'] ?? id}',
          ruleCount: rules.length,
          search: compact
              ? ''
              : '${scene['name']} $id $target $label ${rules.join(' ')}',
          subtitle: subtitle(label, enabled, invalid),
          warning: invalid,
          latency: compact || !_statusFresh || invalid
              ? null
              : _targetLatency(target),
          onOpen: () => _openEditor(scene),
          onToggle: _writesBlocked
              ? null
              : (value) => _action(
                  () => _client.sceneToggle(id, enabled: value),
                  (r) =>
                      '已${value ? '开启' : '关闭'}「${scene['name']}」，断开 ${r['connections_cancelled'] ?? 0} 条旧连接',
                ),
        ),
      );
    }
    for (final group in _sceneGroups) {
      if (compact && rows.length >= 6) break;
      final count = group.scenes.fold(0, (n, s) => n + s.ruleCount);
      final targets = group.scenes
          .map((s) => _targetTitle(s.outbound))
          .toSet()
          .join(' / ');
      final invalid = group.scenes.any(
        (s) => s.enabled && _lineUnavailable(s.outbound),
      );
      rows.add(
        DesktopSceneRow(
          key: ValueKey('group-row-${group.id}'),
          id: group.id,
          group: true,
          index: rows.length,
          enabled: group.enabled,
          compact: compact,
          name: group.name,
          ruleCount: count,
          warning: invalid,
          search: compact
              ? ''
              : '${group.name} $targets ${group.scenes.map((s) => s.name).join(' ')}',
          subtitle: subtitle(
            '${group.isSubscription ? '订阅场景组' : '场景组'} · $targets',
            group.enabled,
            invalid,
          ),
          onOpen: () => _openSceneGroupDrawer(group.id),
          onToggle: _writesBlocked
              ? null
              : (value) => _action(
                  () => _client.toggleSceneGroup(group.id, enabled: value),
                  (_) => '已${value ? '开启' : '关闭'}「${group.name}」',
                ),
        ),
      );
    }
    return rows;
  }

  List<Widget> _sceneToolbar({bool empty = false}) => [
    if (!empty)
      TextButton.icon(
        key: const Key('query-domain-scenes'),
        onPressed: _showDomainLookupDialog,
        icon: const Icon(Icons.manage_search_rounded, size: 18),
        label: const Text('查域名归属'),
      ),
    OutlinedButton.icon(
      key: const Key('capture-active-targets'),
      onPressed: _writesBlocked ? null : _showCaptureSheet,
      icon: const Icon(Icons.radar_rounded, size: 16),
      label: const Text('捕获分流'),
    ),
    FilledButton.icon(
      key: const Key('add-scene'),
      onPressed: _writesBlocked ? null : () => _openEditor(null),
      icon: const Icon(Icons.add_rounded, size: 16),
      label: const Text('新增场景'),
    ),
  ];

  Widget _desktopPanel(String title, Widget content, Widget action) {
    final p = ZnetColors.of(context);
    return Material(
      color: p.surface,
      clipBehavior: Clip.antiAlias,
      shape: RoundedRectangleBorder(
        side: BorderSide(color: p.border),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 10, 12, 10),
            child: Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                action,
              ],
            ),
          ),
          content,
        ],
      ),
    );
  }

  Widget _overviewPage() {
    final p = ZnetColors.of(context);
    final exit = '${_status['exit'] ?? ''}';
    final invalid = _lineUnavailable(exit);
    final total = _scenes.length + _sceneGroups.length;
    final enabled =
        _scenes.where((s) => s['enabled'] == true).length +
        _sceneGroups.where((g) => g.enabled).length;
    final rows = _desktopSceneRows(compact: true);
    final fault = _statusFresh && _status['phase'] == 'restore-failed';
    final running =
        _statusFresh &&
        _status['phase'] == 'running' &&
        !_verifyingNetwork &&
        _effectiveTakeoverPending == null;
    final busy = _effectiveTakeoverPending != null;
    final peers = _devices.peers;
    final firstPeers = peers.take(3);
    final available = _statusFresh && _devices.fresh;
    final detail = !_statusFresh
        ? '无法确认网络状态，请检查后台服务'
        : fault
        ? '路由或 DNS 可能仍受影响，请查看诊断'
        : busy
        ? (_effectiveTakeoverPending! ? '正在准备网络接口' : '正在恢复系统路由与 DNS')
        : _waitingForNetwork
        ? '联网后自动接管，可关闭开关取消恢复'
        : _verifyingNetwork
        ? '正在检查路由与 DNS'
        : running
        ? '已启用 $enabled 个场景 · ${invalid ? '默认线路不可用' : '未匹配流量走默认出口'}'
        : _status['phase'] == 'paused'
        ? '系统直连，已保存的场景和出口将在接管后生效'
        : '请在系统设置中检查后台与网络权限';
    final canRetry = _supportsDesktop('retry-restore');
    final hero = DesktopHero(
      title: _phase,
      pending: busy ? _phaseShort : null,
      description: detail,
      running: running,
      fault: fault,
      control: _showTakeoverSwitch && _statusFresh
          ? Semantics(
              label: '系统接管',
              child: ZnetSwitch(
                key: const Key('takeover-switch'),
                value: _effectiveTakeoverPending ?? _takeoverOn,
                width: 46,
                height: 26,
                activeColor: busy && _effectiveTakeoverPending == false
                    ? null
                    : const Color(0xff009d82),
                loading: busy,
                onChanged: _writesBlocked ? null : _toggleTakeover,
              ),
            )
          : const SizedBox.shrink(),
      action: Material(
        color: Colors.white.withValues(alpha: .12),
        clipBehavior: Clip.antiAlias,
        shape: RoundedRectangleBorder(
          side: BorderSide(color: Colors.white.withValues(alpha: .22)),
          borderRadius: BorderRadius.circular(12),
        ),
        child: InkWell(
          key: Key(
            fault
                ? 'retry-restore'
                : !_statusFresh
                ? 'retry-status'
                : 'overview-exit',
          ),
          onTap: !_statusFresh
              ? () => _refresh()
              : fault
              ? (_busy
                    ? null
                    : canRetry
                    ? _retryRestore
                    : () => _goTo(DesktopPage.diagnostics))
              : _writesBlocked
              ? null
              : _chooseDefault,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
            child: Row(
              children: [
                Icon(
                  fault || !_statusFresh ? Icons.refresh : Icons.route_outlined,
                  color: Colors.white,
                  size: 22,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      if (_statusFresh && !fault)
                        Text(
                          '${running ? '默认出口' : '已配置出口'}${invalid ? ' · 不可用' : ''}',
                          style: TextStyle(
                            color: invalid
                                ? const Color(0xffffcfab)
                                : const Color(0xffd2e8e3),
                            fontSize: 12,
                          ),
                        ),
                      Tooltip(
                        message: exit.isEmpty ? '未设置' : _exitTitle(exit),
                        child: Text(
                          !_statusFresh
                              ? '重新连接后台'
                              : fault
                              ? (canRetry ? '重试还原网络' : '查看诊断')
                              : exit.isEmpty
                              ? '选择线路'
                              : _exitTitle(exit),
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 6),
                const Icon(
                  Icons.swap_horiz_rounded,
                  color: Colors.white,
                  size: 18,
                ),
              ],
            ),
          ),
        ),
      ),
    );
    final shortcut = _desktopPanel(
      total > 6 ? '快捷场景 · 前 6 项' : '快捷场景',
      rows.isNotEmpty
          ? Column(children: rows)
          : Padding(
              padding: const EdgeInsets.all(16),
              child: Wrap(
                spacing: 6,
                runSpacing: 6,
                children: _sceneToolbar(empty: true),
              ),
            ),
      TextButton(
        onPressed: () => _goTo(DesktopPage.scenes),
        child: Text('全部场景 $total ›'),
      ),
    );
    final traffic = _card(
      OverviewTraffic(
        metrics: _statusFresh ? _metricsOverview : null,
        running: running,
      ),
    );
    final mesh = _desktopPanel(
      '组网设备',
      Padding(
        padding: const EdgeInsets.fromLTRB(18, 0, 18, 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (!available || peers.isEmpty || _meshIssueCount > 0)
              Text(
                _statusFresh ? _meshSummary : '设备状态未知',
                style: TextStyle(
                  color: _meshIssueCount > 0 ? p.amber : p.textSecondary,
                  fontSize: 12,
                ),
              ),
            if (available)
              for (final peer in firstPeers)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  child: Row(
                    children: [
                      Icon(
                        Icons.devices_other_outlined,
                        color: p.textMuted,
                        size: 16,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          '${peer['hostname'] ?? peer['peer_id_text'] ?? peer['peer_id'] ?? '未识别设备'}',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 13),
                        ),
                      ),
                      Text(
                        peer['offline'] == true
                            ? '离线'
                            : peer['path_pending'] == true
                            ? '待确认'
                            : switch (peer['route_kind'] ?? peer['cost']) {
                                'direct' || 'p2p' => '直连',
                                'relay' =>
                                  peer['route_next_hop_id'] == null
                                      ? '下一跳未知'
                                      : '经中继',
                                _ => '待确认',
                              },
                        style: TextStyle(fontSize: 12, color: p.textSecondary),
                      ),
                      SizedBox(
                        width: 78,
                        child: Text(
                          peer['latency_ms'] == null ||
                                  peer['offline'] == true ||
                                  peer['path_pending'] == true
                              ? '—'
                              : '${peer['latency_ms']} ms',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          textAlign: TextAlign.right,
                          style: monoStyle(fontSize: 12, color: p.textPrimary),
                        ),
                      ),
                    ],
                  ),
                ),
          ],
        ),
      ),
      TextButton.icon(
        onPressed: _openTopology,
        icon: const Icon(Icons.hub_outlined, size: 15),
        label: Text(available ? '查看拓扑' : '查看组网'),
      ),
    );
    final issueCount =
        _scenes
            .where(
              (s) =>
                  s['enabled'] == true && _lineUnavailable('${s['outbound']}'),
            )
            .length +
        _sceneGroups
            .where(
              (g) =>
                  g.enabled &&
                  g.scenes.any(
                    (s) => s.enabled && _lineUnavailable(s.outbound),
                  ),
            )
            .length;
    final dual = MediaQuery.sizeOf(context).width > 810;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        hero,
        if (_statusFresh && (invalid || issueCount > 0)) ...[
          const SizedBox(height: 12),
          _card(
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  '${[if (invalid) '默认出口', if (issueCount > 0) '$issueCount 个已启用场景'].join('和')}依赖的线路不可用',
                  style: TextStyle(color: p.amber),
                ),
                TextButton(
                  onPressed: () => _goTo(DesktopPage.outbounds),
                  child: const Text('检查线路'),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 18),
        if (dual)
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(flex: 55, child: shortcut),
              const SizedBox(width: 18),
              Expanded(
                flex: 45,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [traffic, const SizedBox(height: 18), mesh],
                ),
              ),
            ],
          )
        else ...[
          shortcut,
          const SizedBox(height: 18),
          traffic,
          const SizedBox(height: 18),
          mesh,
        ],
        if (dual &&
            MediaQuery.sizeOf(context).height > 900 &&
            running &&
            _conns.isNotEmpty) ...[
          const SizedBox(height: 18),
          _desktopPanel(
            '活跃连接',
            Column(
              children: [
                for (final c in _conns.take(3))
                  ListTile(
                    title: Text(
                      '${c['target'] ?? '—'}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    subtitle: Text(
                      '${c['process_name'] ?? '—'} · ${_sceneName(c['scene'])}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    trailing: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 220),
                      child: Text(
                        _targetTitle('${c['outbound'] ?? ''}'),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    onTap: () => _goTo(DesktopPage.monitor),
                  ),
              ],
            ),
            TextButton(
              onPressed: () => _goTo(DesktopPage.monitor),
              child: const Text('查看全部'),
            ),
          ),
        ],
      ],
    );
  }

  Widget _scenesPage() => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      if (_statusFresh && _status['phase'] == 'paused')
        const Padding(
          padding: EdgeInsets.only(bottom: 12),
          child: Text('当前仅显示保存的配置。接管后将应用已启用的场景。'),
        ),
      SceneList(rows: _desktopSceneRows(), toolbar: _sceneToolbar()),
    ],
  );

  Widget _outboundsPage() {
    final direct = _lines
        .where((l) => l['type'] == 'direct')
        .map((l) => l['name'] as String)
        .toList();
    final suggested = direct.contains('direct') ? 'direct' : direct.firstOrNull;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (suggested != null &&
            _sceneGroups.any((g) => g.isSubscription && g.enabled) &&
            !direct.contains(_status['exit']))
          _card(
            Wrap(
              key: const Key('scene-group-suggestion'),
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                const Text('已启用订阅分流规则，未匹配流量可改走直连。'),
                TextButton(
                  key: const Key('scene-group-direct-exit'),
                  onPressed: _writesBlocked
                      ? null
                      : () => _guardExit(suggested),
                  child: const Text('一键切换为直连'),
                ),
              ],
            ),
          ),
        const SizedBox(height: 12),
        Wrap(
          alignment: WrapAlignment.end,
          spacing: 8,
          runSpacing: 8,
          children: [
            TextButton.icon(
              onPressed: _writesBlocked ? null : _chooseDefault,
              icon: const Icon(Icons.swap_horiz_rounded),
              label: const Text('切换出口'),
            ),
            ListenableBuilder(
              listenable: _latency,
              builder: (context, _) => OutlinedButton.icon(
                key: const Key('urltest-button'),
                onPressed:
                    !_statusFresh ||
                        _busy ||
                        !_latency.canTest(const LatencyTarget.all())
                    ? null
                    : _runTest,
                icon: const Icon(Icons.bolt_rounded, size: 16),
                label: Text(
                  _latency.running(const LatencyTarget.all()) ? '测速中…' : '全部测速',
                ),
              ),
            ),
            FilledButton.icon(
              key: const Key('add-outbound'),
              onPressed: _writesBlocked ? null : () => _openOutboundDialog(),
              icon: const Icon(Icons.add_rounded, size: 16),
              label: const Text('新增线路'),
            ),
          ],
        ),
        const SizedBox(height: 14),
        _outboundPanel(),
      ],
    );
  }

  Widget _console(bool desktop) {
    final palette = ZnetColors.of(context);
    final directNames = _lines
        .where((line) => line['type'] == 'direct')
        .map((line) => line['name'] as String)
        .toList();
    final showExitSuggestion =
        _sceneGroups.any((group) => group.isSubscription && group.enabled) &&
        !directNames.contains(_status['exit']) &&
        _status['exit'] != 'direct';
    final direct = directNames.contains('direct') || directNames.isEmpty
        ? 'direct'
        : directNames.first;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ConsoleHeroCard(
          modeSelector: !_mobile
              ? null
              : DropdownButton<String>(
                  key: const Key('tunnel-mode'),
                  isExpanded: true,
                  hint: const Text('选择隧道模式'),
                  value: _tunnel == null
                      ? _demoMode
                      : tunnelModes.contains(_status['mode'])
                      ? _status['mode']
                      : null,
                  items: [
                    for (final mode in tunnelModes)
                      DropdownMenuItem(value: mode, child: Text(mode)),
                  ],
                  onChanged: _busy
                      ? null
                      : (mode) {
                          if (mode == null) return;
                          if (_tunnel == null) {
                            _updateState(() => _demoMode = mode);
                            return;
                          }
                          _action(() async {
                            await _tunnel!.setMode(mode);
                            return {};
                          }, (_) => '已切换到 $mode');
                        },
                ),
          status: _status,
          connectionCount: _mobile
              ? (_status['connections'] as int? ?? _conns.length)
              : _conns.length,
          targetTitle: _exitTitle,
          pending: _effectiveTakeoverPending,
          takeoverOn: _takeoverOn,
          waitingNetwork: _waitingForNetwork,
          verifyingNetwork: _verifyingNetwork,
          showTakeoverSwitch: _showTakeoverSwitch,
          onToggle: _busy ? null : _toggleTakeover,
          metricsOverview: _metricsOverview,
        ),
        if (_mobile &&
            hasProcessRule([_scenes, _status['scene_groups'], _subscriptions]))
          const Align(
            alignment: Alignment.centerLeft,
            child: Chip(label: Text('移动端不兼容进程规则')),
          ),
        if (_tunnel != null) ...[
          const SizedBox(height: 16),
          _section(
            '默认出口与线路',
            _card(
              Column(
                children: [
                  if (_lines.isEmpty) const Text('暂无可选线路'),
                  for (final line in _lines)
                    if (line['name'] case final String name)
                      TextButton.icon(
                        onPressed: _busy ? null : () => _guardExit(name),
                        icon: Icon(
                          _status['exit'] == name
                              ? Icons.check_circle
                              : Icons.circle_outlined,
                        ),
                        label: Text(name),
                      ),
                ],
              ),
            ),
          ),
          _section(
            '场景规则',
            Material(
              type: MaterialType.transparency,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final scene in [
                    ..._scenes,
                    ...DaemonProtocol.objects(_status['scene_groups'] ?? []),
                  ])
                    ExpansionTile(
                      title: Text('${scene['name'] ?? scene['id']}'),
                      children: [
                        for (final rule in [
                          ...(scene['rules'] as List? ?? []),
                          for (final nested in DaemonProtocol.objects(
                            scene['scenes'] ?? [],
                          ))
                            ...(nested['rules'] as List? ?? []),
                        ])
                          Column(
                            children: [
                              Text('$rule'),
                              if (hasProcessRule(rule))
                                const Chip(label: Text('移动端不兼容')),
                            ],
                          ),
                      ],
                    ),
                  TextButton.icon(
                    key: const Key('mobile-import'),
                    icon: const Icon(Icons.download),
                    label: const Text('导入订阅'),
                    onPressed: () => showSubscriptionImport(
                      context,
                      _client,
                      () => _refresh(),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ] else ...[
          if (_diagnostics case final diagnostics?) ...[
            const SizedBox(height: 8),
            DiagnosticsCard(diagnostics: diagnostics, onTap: _showDiagnostics),
          ],
          const SizedBox(height: 18),
          if (showExitSuggestion)
            Card(
              color: palette.accentSoft,
              child: ListTile(
                title: const Text('已启用订阅分流规则，建议将默认出口切换为直连，避免国内应用绕行。'),
                trailing: TextButton(
                  key: const Key('scene-group-direct-exit'),
                  onPressed: _busy ? null : () => _guardExit(direct),
                  child: const Text('一键切换为直连'),
                ),
              ),
            ),
          if (showExitSuggestion) const SizedBox(height: 12),
          _section(
            '快捷场景',
            LayoutBuilder(
              builder: (context, size) {
                final columns = size.maxWidth >= 470 ? 2 : 1;
                final gap = 10.0;
                return Wrap(
                  spacing: gap,
                  runSpacing: gap,
                  children: [
                    for (final scene in _scenes)
                      SizedBox(
                        width: (size.maxWidth - gap * (columns - 1)) / columns,
                        child: _sceneCard(scene),
                      ),
                    for (final group in _sceneGroups)
                      SizedBox(
                        width: (size.maxWidth - gap * (columns - 1)) / columns,
                        child: _sceneGroupCard(group),
                      ),
                  ],
                );
              },
            ),
            action: Wrap(
              spacing: 2,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                TextButton.icon(
                  key: const Key('query-domain-scenes'),
                  onPressed: _showDomainLookupDialog,
                  icon: const Icon(Icons.manage_search_rounded, size: 15),
                  label: const Text('查域名归属'),
                  style: TextButton.styleFrom(
                    foregroundColor: palette.textSecondary,
                  ),
                ),
                if (!_mobile)
                  TextButton.icon(
                    key: const Key('capture-active-targets'),
                    onPressed: _busy ? null : _showCaptureSheet,
                    icon: const Icon(Icons.radar_rounded, size: 15),
                    label: const Text('一键捕获分流'),
                    style: TextButton.styleFrom(
                      foregroundColor: palette.accent,
                    ),
                  ),
                TextButton.icon(
                  key: const Key('add-scene'),
                  onPressed: _busy ? null : () => _openEditor(null),
                  icon: const Icon(Icons.add_rounded, size: 15),
                  label: const Text('新增场景'),
                  style: TextButton.styleFrom(
                    foregroundColor: palette.textSecondary,
                  ),
                ),
              ],
            ),
          ),
          _section(
            '默认出口与线路',
            _outboundPanel(),
            action: Wrap(
              spacing: 2,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                ListenableBuilder(
                  listenable: _latency,
                  builder: (context, _) => TextButton.icon(
                    key: const Key('urltest-button'),
                    onPressed:
                        _busy || !_latency.canTest(const LatencyTarget.all())
                        ? null
                        : _runTest,
                    icon: _latency.running(const LatencyTarget.all())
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
                    style: TextButton.styleFrom(
                      foregroundColor: palette.accent,
                    ),
                  ),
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
      ],
    );
  }

  List<SceneGroupSummary> get _sceneGroups => DaemonProtocol.objects(
    _status['scene_groups'] ?? const [],
  ).map(SceneGroupSummary.fromJson).toList();

  Future<void> _showDiagnostics() {
    final session = _diagnosticsSession;
    return showDiagnosticsDialog(
      context,
      sessionChanges: _diagnosticsSessionChanges,
      isCurrentSession: () => session == _diagnosticsSession,
      fetch: () => fetchDiagnostics(limit: 256),
      addFakeIpFilter: addFakeIpFilter,
    );
  }

  Widget _sceneCard(Map<String, dynamic> scene) {
    final enabled = scene['enabled'] == true;
    return SceneCard(
      scene: scene,
      active: _activeFor(scene['id']),
      paused: _status['phase'] == 'paused',
      targetTitle: _targetTitle('${scene['outbound']}'),
      latency: _targetLatency('${scene['outbound']}'),
      onEdit: () => _openEditor(scene),
      onToggle: _busy
          ? null
          : () => _action(
              () => _client.sceneToggle('${scene['id']}', enabled: !enabled),
              (result) =>
                  '已${enabled ? '关闭' : '开启'}「${scene['name']}」，'
                  '断开 ${result['connections_cancelled'] ?? 0} 条旧连接',
            ),
    );
  }

  Widget _sceneGroupCard(SceneGroupSummary group) => SceneGroupCard(
    group: group,
    onDetails: () => _openSceneGroupDrawer(group.id),
    onToggle: _busy
        ? null
        : () => _action(
            () => _client.toggleSceneGroup(group.id, enabled: !group.enabled),
            (_) => '已${group.enabled ? '关闭' : '开启'}「${group.name}」',
          ),
  );

  Future<void> _showDomainLookupDialog() async {
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => DomainLookupDialog(
        scenes: _scenes,
        initialGroups: _sceneGroups,
        loadDetailedGroups: () => _client.listSceneGroups(includeRules: true),
        targetLabel: _targetTitle,
        defaultOutbound:
            '${_status['exit'] ?? _status['default_outbound'] ?? 'direct'}',
        onEditScene: (scene) {
          Navigator.pop(dialogContext);
          _openEditor(scene);
        },
      ),
    );
  }

  void _openSceneGroupDrawer(String id) {
    _updateState(() {
      _editing = null;
      _inspectedSceneGroup = id;
      _sceneGroupDetails = _loadSceneGroup(id)..ignore();
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _inspectedSceneGroup == id) {
        _scaffold.currentState?.openEndDrawer();
      }
    });
  }

  Future<SceneGroupSummary> _loadSceneGroup(
    String id, {
    bool includeRules = false,
  }) async {
    final groups = await _client.listSceneGroups(includeRules: includeRules);
    return groups.firstWhere(
      (group) => group.id == id,
      orElse: () => throw DaemonException('场景组已移除'),
    );
  }

  Future<void> _openSubSceneEditor(
    SceneGroupSummary group,
    SubSceneSummary scene,
  ) async {
    if (_writesBlocked) return;
    final origin = _client;
    final instance = _status['instance_id'];
    bool current() =>
        mounted &&
        identical(_client, origin) &&
        _status['instance_id'] == instance &&
        _inspectedSceneGroup == group.id;
    final editor = _loadSceneGroup(group.id, includeRules: true).then(
      (details) => SubSceneDraft(
        details.scenes.firstWhere(
          (item) => item.id == scene.id,
          orElse: () => throw const DaemonException('子场景已移除'),
        ),
      ),
    )..ignore();
    _scaffold.currentState?.closeEndDrawer();
    final back = await showGeneralDialog<bool>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '关闭子场景编辑器',
      pageBuilder: (_, _, _) => SubSceneEditor(
        editor: editor,
        group: group,
        targetField: _targetField,
        onSave: (draft) async {
          if (!current() || _writesBlocked) {
            throw const DaemonException('后台状态已变化，请重新打开场景组核对。');
          }
          final saved = await _submitForm(
            () => origin.updateSceneGroupSub(
              group.id,
              draft.scene.id,
              enabled: draft.enabled,
              outbound: draft.outbound,
              rules: List.of(draft.rules),
            ),
            '已保存「${draft.scene.name}」',
          );
          if (!saved || !current()) throw const DaemonException('保存未确认，请重新读取');
        },
      ),
    );
    if (back == true && current()) _openSceneGroupDrawer(group.id);
  }

  Widget _sceneGroupDrawer(String id, double availableWidth) =>
      SceneGroupDrawer(
        currentGroup: _sceneGroups.where((group) => group.id == id).firstOrNull,
        availableWidth: availableWidth,
        details: _sceneGroupDetails,
        targetTitle: _targetTitle,
        targetLatency: _targetLatency,
        busy: _writesBlocked,
        onClose: () => _scaffold.currentState?.closeEndDrawer(),
        onEdit: _openSubSceneEditor,
        onToggle: (group, scene, enabled) => _action(
          () =>
              _client.toggleSceneGroupSub(group.id, scene.id, enabled: enabled),
          (_) => '已${enabled ? '开启' : '关闭'}「${scene.name}」',
        ),
      );

  List<String> get _outbounds {
    final names = <String>{
      ..._lines.map((line) => '${line['name']}'),
      ..._scenes.map((scene) => '${scene['outbound']}'),
      if (_status['exit'] is String) _status['exit'] as String,
    };
    names.remove('null');
    return names.toList();
  }

  void _ruleFromConnection(Map<String, dynamic> conn) {
    final domain = '${conn['domain'] ?? ''}'.trim();
    final address = '${conn['dst_ip'] ?? ''}'.trim();
    final raw = '${conn['target'] ?? ''}'.trim();
    final host = domain.isNotEmpty
        ? domain
        : InternetAddress.tryParse(raw) != null
        ? raw
        : (Uri.tryParse('//$raw')?.host ?? '').isNotEmpty
        ? Uri.parse('//$raw').host
        : address;
    final ip = InternetAddress.tryParse(host);
    final process = '${conn['process_name'] ?? ''}'.trim();
    final rule = ip != null
        ? (ip.type == InternetAddressType.IPv4
              ? 'IP-CIDR,${ip.address}/32'
              : 'IP-CIDR6,${ip.address}/128')
        : host.isNotEmpty
        ? 'DOMAIN,$host'
        : process.isNotEmpty
        ? 'PROCESS-NAME,$process'
        : null;
    _openEditor(
      null,
      initialRule: rule,
      initialName: host.isNotEmpty ? host : process,
    );
  }

  Future<bool> _confirmRemoval(String object, String impact) async =>
      await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          title: Text('删除$object？'),
          content: Text(impact),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialog, true),
              child: const Text('确认删除'),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> _openEditor(
    Map<String, dynamic>? scene, {
    String? initialRule,
    String? initialName,
  }) async {
    if (_editing != null) return;
    final originalClient = _client;
    final originalInstance = _status['instance_id'];
    final editing = scene ?? <String, dynamic>{};
    _editing = editing;
    final draft = _sceneDraft
      ..load(scene, defaultOutbound: () => _outbounds.firstOrNull ?? '');
    _ruleInput.clear();
    if (initialRule != null) {
      draft.id = 'route-${DateTime.now().microsecondsSinceEpoch}';
      draft.name = initialName ?? '';
      draft.rules.add(initialRule);
    }
    try {
      await showGeneralDialog<void>(
        context: context,
        barrierDismissible: true,
        barrierLabel: '关闭场景编辑器',
        transitionDuration: const Duration(milliseconds: 180),
        transitionBuilder: (_, animation, _, child) => SlideTransition(
          position: Tween(begin: const Offset(1, 0), end: Offset.zero).animate(
            CurvedAnimation(parent: animation, curve: Curves.easeOutCubic),
          ),
          child: child,
        ),
        pageBuilder: (dialog, _, _) => Align(
          alignment: Alignment.centerRight,
          child: SizedBox(
            width: 430,
            child: SceneEditor(
              scene: editing,
              templateConflicts: scene == null && initialRule == null
                  ? {
                      for (final item in _scenes) ...[
                        '${item['id']}',
                        '${item['name']}',
                      ],
                    }
                  : null,
              draft: draft,
              ruleInput: _ruleInput,
              targetField: _targetField,
              onSave: () async {
                if (!mounted ||
                    _writesBlocked ||
                    _status['instance_id'] != originalInstance ||
                    !identical(_client, originalClient)) {
                  throw const DaemonException('后台状态已变化，请重新确认后保存');
                }
                final id = draft.id.trim();
                if (scene == null && _scenes.any((s) => s['id'] == id)) {
                  throw const DaemonException('场景 ID 已存在，请核对已保存的场景');
                }
                final json = <String, dynamic>{
                  'id': id,
                  'name': draft.name.trim(),
                  'enabled': draft.enabled,
                  'outbound': draft.outbound,
                  'rules': List.of(draft.rules),
                  'fake_ip_filter': List.of(draft.exceptions),
                };
                return _submitForm(
                  () => _client.upsertScene(json),
                  '已保存「${draft.name.trim()}」',
                );
              },
              onDelete: () async {
                if (scene == null ||
                    !await _confirmRemoval(
                      '场景「${scene['name']}」',
                      '该场景的规则将被移除，命中的连接可能断开。',
                    )) {
                  return false;
                }
                if (!mounted ||
                    _writesBlocked ||
                    _status['instance_id'] != originalInstance ||
                    !identical(_client, originalClient)) {
                  throw const DaemonException('后台状态已变化，请重新确认');
                }
                return _submitForm(
                  () => _client.deleteScene('${scene['id']}'),
                  '已删除场景「${scene['name']}」',
                );
              },
            ),
          ),
        ),
      );
    } finally {
      _editing = null;
    }
  }

  // 接管切换期间不沿用上一次的物理网口，也不从旧连接推断新出口。
  Map<String, dynamic>? get _directInterface {
    final info = _status['direct_interface'];
    if ((!_mobile && !_statusFresh) ||
        _status['phase'] != 'running' ||
        _status['takeover'] != true ||
        _status['network_verified'] != true ||
        _effectiveTakeoverPending != null ||
        info is! Map<String, dynamic> ||
        info['name'] is! String ||
        (info['name'] as String).trim().isEmpty) {
      return null;
    }
    return info;
  }

  String _exitTitle(String target) {
    final title = _targetTitle(target);
    final info = _directInterface;
    if (info == null ||
        !_lines.any(
          (line) => line['name'] == target && line['type'] == 'direct',
        )) {
      return title;
    }
    return '$title · ${info['name']}';
  }

  /// 一体化「默认出口与线路」的固定顺序行：配置里的 outbound 在前，
  /// 场景 / 默认出口引用的 URLTest 组补在末尾；永远不因选中而跳位。
  List<Map<String, dynamic>> get _routeRows {
    final rows = _lines
        .where((l) => l['type'] != 'subscription')
        .map(Map<String, dynamic>.from)
        .toList();
    final info = _directInterface;
    if (info != null) {
      for (final row in rows.where((row) => row['type'] == 'direct')) {
        row['direct_interface'] = info;
      }
    }
    final seen = rows.map((row) => '${row['name']}').toSet();
    final referenced = <String>{
      if (_status['urltest_groups'] is List)
        ...List<String>.from(_status['urltest_groups'])
      else
        ..._latency.groups,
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

  List<Map<String, dynamic>> get _targetLines => [
    for (final group in _sceneGroups)
      for (final scene in group.scenes)
        if (scene.outbound != 'direct')
          {'name': scene.outbound, 'type': 'urltest'},
    ..._routeRows,
  ];

  TargetLabel _targetLabel(String target) =>
      formatTarget(target, subscriptions: _subscriptions, lines: _lines);

  Future<String?> _pickTarget(String current, {String? subscriptionId}) =>
      showTargetPicker(
        context,
        latency: _latency,
        currentTarget: current,
        lines: _targetLines,
        initialSubscriptionId: subscriptionId,
      );

  Widget? _targetLatency(String target) {
    if (_tunnel != null || target.isEmpty || target == 'direct') return null;
    final id = targetSubscriptionId(target);
    final LatencyTarget? request;
    if (id != null) {
      final sub = _subscriptions.where((s) => s['id'] == id).firstOrNull;
      request = sub == null ? null : subscriptionLatencyTarget(sub, target);
    } else {
      final line = _lines.where((l) => l['name'] == target).firstOrNull;
      if (line?['type'] == 'direct') return null;
      request =
          line?['type'] == 'urltest' ||
              (_status['urltest_groups'] as List? ?? []).contains(target)
          ? LatencyTarget.group(target)
          : line == null
          ? null
          : LatencyTarget.node(target);
    }
    if (request == null) return null;
    return LatencyButton(
      key: ValueKey('probe-target-$target'),
      controller: _latency,
      target: request,
      enabled: !_busy,
    );
  }

  Widget _targetField(Key key, String target, ValueChanged<String> changed) {
    final label = formatTarget(
      target,
      subscriptions: _subscriptions,
      lines: _targetLines.reversed.toList(),
    );
    return Row(
      children: [
        Expanded(
          child: OutlinedButton(
            key: key,
            style: OutlinedButton.styleFrom(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
            ),
            onPressed: _busy
                ? null
                : () async {
                    final value = await _pickTarget(target);
                    if (mounted && value != null) changed(value);
                  },
            child: ListTile(
              contentPadding: EdgeInsets.zero,
              dense: true,
              title: Tooltip(
                message: label.title,
                child: Text(
                  label.title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              subtitle: Text(
                label.subtitle,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              trailing: const Icon(Icons.unfold_more),
            ),
          ),
        ),
        ?_targetLatency(target),
      ],
    );
  }

  String _targetTitle(String target) => _targetLabel(target).title;

  VoidCallback _subscriptionGuard() {
    final origin = _client;
    final instance = _status['instance_id'];
    final session = _latency;
    return () {
      if (!mounted ||
          !identical(_client, origin) ||
          !identical(session, _latency) ||
          instance != _status['instance_id'] ||
          _writesBlocked) {
        throw const DaemonException('后台状态已变化，请重新打开订阅核对。');
      }
    };
  }

  Widget _outboundPanel() => _card(
    OutboundPanel(
      paused: _status['phase'] == 'paused',
      latency: _latency,
      peerNames: {
        if (_mobile)
          for (final p in DaemonProtocol.objects(_status['peers'] ?? []))
            "${p['vip'] ?? p['virtualIp']}": "${p['hostname'] ?? ''}"
        else
          for (final p in _devices.peers)
            if (_canUsePeer(p))
              deviceIp(p['vip']): "${p['hostname'] ?? ''}"
            else if (p['vip_conflict'] == true)
              deviceIp(p['vip']): '地址冲突',
      },
      currentExit: _status['exit'] as String?,
      rows: _routeRows,
      subscriptions: _subscriptions,
      sharedExits: DaemonProtocol.objects(_status['shared_exits'] ?? const []),
      onOpenSharing: _mobile ? null : _openSharing,
      onOpenScene: (id) {
        final scene = _scenes.where((s) => s['id'] == id).firstOrNull;
        if (scene != null) _openEditor(scene);
      },
      onOpenGroup: _openSceneGroupDrawer,
      scenes: [
        ..._scenes,
        for (final group in _sceneGroups)
          for (final child in group.scenes)
            {
              'name': '${group.name} / ${child.name}',
              'groupId': group.id,
              'outbound': child.outbound,
              'enabled': group.enabled && child.enabled,
            },
      ],
      unavailable: _lineUnavailable,
      stale: !_mobile && !_statusFresh,
      outboundMetrics: _outboundMetrics,
      busy: _writesBlocked,
      targetTitle: _exitTitle,
      onSetDefault: _setDefaultTarget,
      onEditDirect: _supportsDesktop('direct-interface')
          ? (row) => _openOutboundDialog(editing: row)
          : null,
      onDelete: (name) async {
        final origin = _client;
        final instance = _status['instance_id'];
        if (await _confirmRemoval('线路「$name」', '移除这条线路将影响使用它的连接，删除后无法恢复。') &&
            mounted &&
            identical(_client, origin) &&
            _status['instance_id'] == instance &&
            !_writesBlocked) {
          await _action(() async {
            try {
              return await origin.deleteOutbound(name);
            } on DaemonException catch (e) {
              final why = e.message.split(' is referenced by ');
              if (why.length < 2) rethrow;
              final ref = why.last;
              if (ref.startsWith('urltest ')) {
                final group = ref
                    .substring('urltest '.length)
                    .replaceAll('"', '');
                throw DaemonException('自动选优组「$group」仍在使用这条线路，请先移除组内引用。');
              }
              if (ref.startsWith('scene ')) {
                throw const DaemonException('场景仍在使用这条线路，请先修改场景分流。');
              }
              if (ref == 'default_exit') {
                throw const DaemonException('这条线路是默认出口，请先切换线路。');
              }
              if (ref == 'a shared exit') {
                throw const DaemonException('这条线路仍被共享，请先修改组网设备中的共享出口。');
              }
              rethrow;
            }
          }, (_) => '已删除线路「$name」');
        }
      },
      onImport: () => showSubscriptionImport(context, _client, () {
        _refresh(silent: true);
      }, verifySession: _subscriptionGuard()),
      onRefresh: (id) => _action(
        () => _client.subscriptionRefresh(id: id),
        (result) => subscriptionRefreshWarning(result) ?? '订阅已刷新',
      ),
      onPickNode: (sub, currentExit) async {
        final origin = _client;
        final instance = _status['instance_id'];
        final picked = await showSubscriptionNodePicker(
          context,
          subscription: sub,
          latency: _latency,
          currentExit: currentExit,
          currentExitLabel: _targetLabel(currentExit).title,
        );
        if (mounted &&
            !_writesBlocked &&
            identical(_client, origin) &&
            _status['instance_id'] == instance &&
            picked != null) {
          final current = _subscriptions
              .where((s) => s['id'] == sub['id'] && s['enabled'] == true)
              .firstOrNull;
          if (current != null) await _selectSubscriptionNode(current, picked);
        }
      },
      onManage: (sub, currentExit) async {
        final sharedReferences = [
          for (final ref in DaemonProtocol.objects(
            _status['shared_exits'] ?? const [],
          ))
            if (targetSubscriptionId('${ref['outbound']}') == sub['id'])
              '${ref['name'] ?? ref['id']}',
        ];
        await showSubscriptionDetail(
          context,
          _client,
          sub,
          () {
            _refresh(silent: true);
          },
          latency: _latency,
          currentExit: currentExit,
          verifySession: _subscriptionGuard(),
          sharedReferences: sharedReferences,
          onOpenSharing: _mobile ? null : _openSharing,
          guardExit: _guardExit,
        );
      },
    ),
    padding: EdgeInsets.zero,
  );

  Future<void> _setDefaultTarget(String target) async {
    if (!_lineUnavailable(target)) await _guardExit(target);
  }

  Future<void> _selectSubscriptionNode(
    Map<String, dynamic> sub,
    SubscriptionNodeSelection picked,
  ) {
    final id = '${sub['id']}';
    final target = picked.region == null
        ? 'sub:$id'
        : 'sub:$id:${picked.region}';
    final origin = _client;
    final instance = _status['instance_id'];
    final currentExit = '${_status['exit'] ?? ''}';
    final isDefault = currentExit == target;
    final scope = picked.region == null
        ? '全部地区'
        : subscriptionRegionLabel(sub, picked.region);
    final node = subscriptionNodes(
      sub,
    ).where((n) => n['outbound_name'] == picked.node).firstOrNull;
    final selection = picked.node == null
        ? '自动选优'
        : subscriptionNodeName(picked.node!, node);
    final message = '已将「${sub['name']}（$scope）」切换为「$selection」';
    return _action(
      () => _client.subscriptionSelect(
        id: id,
        region: picked.region,
        mode: picked.node == null ? 'auto-urltest' : 'manual-select',
        node: picked.node,
      ),
      (_) => isDefault
          ? '$message（当前默认出口已生效）'
          : '$message，当前默认出口仍为「${_targetLabel(currentExit).title}」',
      action: isDefault
          ? null
          : SnackBarAction(
              label: '设为默认',
              onPressed: () {
                if (mounted &&
                    identical(origin, _client) &&
                    instance == _status['instance_id'] &&
                    !_writesBlocked) {
                  _setDefaultTarget(target);
                }
              },
            ),
    );
  }

  Future<void> _openOutboundDialog({
    Map<String, dynamic>? peer,
    Map<String, dynamic>? editing,
  }) {
    final origin = _client;
    final instance = _status['instance_id'];
    final session = _devices.session;
    final initialPeers = _mobile
        ? DaemonProtocol.objects(_status['peers'] ?? const [])
        : List.of(_devices.peers);
    // A manually provisioned VIP may precede a device appearing in the mesh.
    // Allow storing it only, never probing it or treating it as a known peer.
    bool manual(String vip) {
      final ip = InternetAddress.tryParse(vip);
      final local = deviceIp(_status['virtual_ipv4']);
      if (peer != null ||
          _mobile ||
          !mounted ||
          !identical(origin, _client) ||
          session != _devices.session ||
          !_statusFresh ||
          !_devices.fresh ||
          _status['vip_conflict'] == true ||
          local.isEmpty ||
          ip == null ||
          ip.type != InternetAddressType.IPv4 ||
          ip.isLoopback ||
          ip.isMulticast ||
          ip.address == local ||
          ip.address == '0.0.0.0' ||
          ip.address == '255.255.255.255') {
        return false;
      }
      bool matches(Map<String, dynamic> row) =>
          deviceIp(row['vip'] ?? row['virtualIp']) == ip.address;
      return !initialPeers.any(matches) && !_devices.peers.any(matches);
    }

    bool available(String vip) {
      final known = initialPeers.where(
        (p) => deviceIp(p['vip'] ?? p['virtualIp']) == deviceIp(vip),
      );
      return mounted &&
          origin == _client &&
          session == _devices.session &&
          _canUseVip(vip) &&
          known.every(_canUsePeer);
    }

    return showOutboundDialog(
      context,
      peer: peer,
      editing: editing,
      listInterfaces: _supportsDesktop('direct-interface') && peer == null
          ? () async => DaemonProtocol.objects(
              await _client.desktopRequest('list-interfaces'),
            )
          : null,
      peers: initialPeers.where(_canUsePeer).toList(),
      discoverPeerExits: (vip) async {
        if (!available(vip)) throw const DaemonException('对端地址无法唯一确认');
        return _client.discoverPeerExits(vip);
      },
      onError: (_) {},
      nameExists: (name) =>
          _routeRows.any((row) => '${row['name']}'.trim() == name),
      onSave: (outbound) async {
        if (!mounted ||
            _writesBlocked ||
            origin != _client ||
            instance != _status['instance_id']) {
          throw const DaemonException('请在后台可用后重试');
        }
        if (outbound['type'] == 'peer-exit' &&
            ((!available(outbound['peer']) && !manual(outbound['peer'])) ||
                (peer != null && !_canUsePeer(peer)))) {
          throw const DaemonException('对端不可用或地址有冲突，请先检查组网');
        }
        if (!await _submitForm(
          () => editing == null
              ? _client.createOutbound(outbound)
              : _client.upsertOutbound(outbound),
          editing == null
              ? '已新增线路「${outbound['name']}」'
              : '已更新线路「${outbound['name']}」',
        )) {
          throw const DaemonException('后台忙，请重试');
        }
      },
    );
  }
}
