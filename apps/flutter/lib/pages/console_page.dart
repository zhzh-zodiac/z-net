part of '../app.dart';

extension _ConsolePageExt on _DashboardState {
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
                        onPressed: _busy
                            ? null
                            : () => _action(
                                () => _client.exitSet(name),
                                (_) => '已选择 $name',
                              ),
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
                  onPressed: _busy
                      ? null
                      : () => _action(
                          () => _client.exitSet(direct),
                          (_) => '默认出口已切换为直连',
                        ),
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
        defaultOutbound: '${_status['default_outbound'] ?? 'direct'}',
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
      _subSceneEditor = null;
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

  void _openSubSceneEditor(SceneGroupSummary group, SubSceneSummary scene) {
    _updateState(() {
      _ruleInput.clear();
      _subSceneEditor = _loadSceneGroup(group.id, includeRules: true).then(
        (details) => SubSceneDraft(
          details.scenes.firstWhere(
            (item) => item.id == scene.id,
            orElse: () => throw DaemonException('子场景已移除'),
          ),
        ),
      )..ignore();
    });
  }

  Widget _sceneGroupDrawer(String id, double availableWidth) =>
      SceneGroupDrawer(
        currentGroup: _sceneGroups.where((group) => group.id == id).firstOrNull,
        availableWidth: availableWidth,
        details: _sceneGroupDetails,
        editor: _subSceneEditor,
        ruleInput: _ruleInput,
        targetField: _targetField,
        targetTitle: _targetTitle,
        targetLatency: _targetLatency,
        busy: _busy,
        update: _updateState,
        onClose: () => _scaffold.currentState?.closeEndDrawer(),
        onBack: () => _updateState(() => _subSceneEditor = null),
        onEdit: _openSubSceneEditor,
        onToggle: (group, scene, enabled) => _action(
          () =>
              _client.toggleSceneGroupSub(group.id, scene.id, enabled: enabled),
          (_) => '已${enabled ? '开启' : '关闭'}「${scene.name}」',
        ),
        onSave: (group, draft) => _action(
          () => _client.updateSceneGroupSub(
            group.id,
            draft.scene.id,
            enabled: draft.enabled,
            outbound: draft.outbound,
            rules: List.of(draft.rules),
          ),
          (_) => '已保存「${draft.scene.name}」',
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

  void _openEditor(Map<String, dynamic>? scene) {
    _updateState(() {
      _inspectedSceneGroup = null;
      _sceneGroupDetails = null;
      _subSceneEditor = null;
      _editing = scene ?? <String, dynamic>{};
      _sceneDraft.load(
        scene,
        defaultOutbound: () => _outbounds.firstOrNull ?? '',
      );
      _ruleInput.clear();
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _scaffold.currentState?.openEndDrawer();
    });
  }

  Widget _editDrawer() {
    final scene = _editing!;
    return SceneEditor(
      scene: scene,
      draft: _sceneDraft,
      ruleInput: _ruleInput,
      targetField: _targetField,
      busy: _busy,
      update: _updateState,
      onClose: () => Navigator.pop(context),
      onSave: _saveScene,
      onDelete: () async {
        final id = '${scene['id']}';
        Navigator.pop(context);
        _updateState(() => _editing = null);
        await _action(
          () => _client.deleteScene(id),
          (_) => '已删除场景「${scene['name']}」',
        );
      },
    );
  }

  Future<void> _saveScene() async {
    final editing = _editing;
    if (editing == null) return;
    final draft = _sceneDraft;
    if (draft.id.trim().isEmpty ||
        draft.name.trim().isEmpty ||
        draft.outbound.isEmpty) {
      _toast('请填写场景 ID、名称并选择目标线路');
      return;
    }
    final scene = <String, dynamic>{
      'id': draft.id.trim(),
      'name': draft.name.trim(),
      'enabled': draft.enabled,
      'outbound': draft.outbound,
      'rules': List<String>.from(draft.rules),
      'fake_ip_filter': List<String>.from(editing['fake_ip_filter'] ?? []),
    };
    Navigator.pop(context);
    _updateState(() => _editing = null);
    await _action(
      () => _client.upsertScene(scene),
      (_) => '「${scene['name']}」已保存并热生效',
    );
  }

  // 接管切换期间不沿用上一次的物理网口，也不从旧连接推断新出口。
  Map<String, dynamic>? get _directInterface {
    final info = _status['direct_interface'];
    if (_status['phase'] != 'running' ||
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

  Widget _outboundPanel() => _card(
    OutboundPanel(
      paused: _status['phase'] == 'paused',
      latency: _latency,
      peerNames: {
        for (final p in DaemonProtocol.objects(_status['peers'] ?? []))
          "${p['vip'] ?? p['virtualIp']}": "${p['hostname'] ?? ''}",
      },
      currentExit: _status['exit'] as String?,
      rows: _routeRows,
      subscriptions: _subscriptions,
      scenes: _scenes,
      outboundMetrics: _outboundMetrics,
      busy: _busy,
      targetTitle: _exitTitle,
      onSetDefault: _setDefaultTarget,
      onEditDirect: _supportsDesktop('direct-interface')
          ? (row) => _openOutboundDialog(editing: row)
          : null,
      onDelete: (name) =>
          _action(() => _client.deleteOutbound(name), (_) => '已删除线路「$name」'),
      onImport: () => showSubscriptionImport(context, _client, () {
        _refresh(silent: true);
      }),
      onRefresh: (id) => _action(
        () => _client.subscriptionRefresh(id: id),
        (result) => subscriptionRefreshWarning(result) ?? '订阅已刷新',
      ),
      onPickNode: (sub, currentExit) async {
        final picked = await showSubscriptionNodePicker(
          context,
          subscription: sub,
          latency: _latency,
          currentExit: currentExit,
          currentExitLabel: _targetLabel(currentExit).title,
        );
        if (mounted && picked != null) {
          final current = _subscriptions
              .where((s) => s['id'] == sub['id'] && s['enabled'] == true)
              .firstOrNull;
          if (current != null) await _selectSubscriptionNode(current, picked);
        }
      },
      onManage: (sub, currentExit) => showSubscriptionDetail(
        context,
        _client,
        sub,
        () {
          _refresh(silent: true);
        },
        latency: _latency,
        currentExit: currentExit,
      ),
    ),
    padding: EdgeInsets.zero,
  );

  Future<void> _setDefaultTarget(String target) => _action(
    () => _client.exitSet(target),
    (_) => '默认出口已切换为 ${_targetLabel(target).title}',
  );

  Future<void> _selectSubscriptionNode(
    Map<String, dynamic> sub,
    SubscriptionNodeSelection picked,
  ) {
    final id = '${sub['id']}';
    final target = picked.region == null
        ? 'sub:$id'
        : 'sub:$id:${picked.region}';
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
              onPressed: () => _setDefaultTarget(target),
            ),
    );
  }

  Future<void> _openOutboundDialog({
    Map<String, dynamic>? peer,
    Map<String, dynamic>? editing,
  }) => showOutboundDialog(
    context,
    peer: peer,
    editing: editing,
    listInterfaces: _supportsDesktop('direct-interface') && peer == null
        ? () async => DaemonProtocol.objects(
            await _client.desktopRequest('list-interfaces'),
          )
        : null,
    peers: DaemonProtocol.objects(_status['peers'] ?? const []),
    discoverPeerExits: (vip) => _client.discoverPeerExits(vip),
    onError: _toast,
    nameExists: (name) =>
        _routeRows.any((row) => '${row['name']}'.trim() == name),
    onSave: (outbound) => _action(
      () => editing == null
          ? _client.createOutbound(outbound)
          : _client.upsertOutbound(outbound),
      (_) => editing == null
          ? '已新增线路「${outbound['name']}」'
          : '已更新线路「${outbound['name']}」',
    ),
  );
}
