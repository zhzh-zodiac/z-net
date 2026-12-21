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
          status: _status,
          connectionCount: _conns.length,
          targetTitle: _targetTitle,
          pending: _effectiveTakeoverPending,
          takeoverOn: _takeoverOn,
          showTakeoverSwitch: _showTakeoverSwitch,
          onToggle: _busy ? null : _toggleTakeover,
          metricsOverview: _metricsOverview,
        ),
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
              TextButton.icon(
                key: const Key('capture-active-targets'),
                onPressed: _busy ? null : _showCaptureSheet,
                icon: const Icon(Icons.radar_rounded, size: 15),
                label: const Text('一键捕获分流'),
                style: TextButton.styleFrom(foregroundColor: palette.accent),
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

  /// 一体化「默认出口与线路」的固定顺序行：配置里的 outbound 在前，
  /// 场景 / 默认出口引用的 URLTest 组补在末尾；永远不因选中而跳位。
  List<Map<String, dynamic>> get _routeRows {
    final rows = _lines
        .where((l) => l['type'] != 'subscription')
        .map(Map<String, dynamic>.from)
        .toList();
    final seen = rows.map((row) => '${row['name']}').toSet();
    final referenced = <String>{
      if (_status['urltest_groups'] is List)
        ...List<String>.from(_status['urltest_groups'])
      else
        for (final g in _groups)
          if (g['name'] != 'outbounds') '${g['name']}',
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
        currentTarget: current,
        lines: _targetLines,
        subscriptions: _subscriptions,
        initialSubscriptionId: subscriptionId,
      );

  Widget _targetField(Key key, String target, ValueChanged<String> changed) {
    final label = formatTarget(
      target,
      subscriptions: _subscriptions,
      lines: _targetLines.reversed.toList(),
    );
    return OutlinedButton(
      key: key,
      onPressed: _busy
          ? null
          : () async {
              final value = await _pickTarget(target);
              if (mounted && value != null) changed(value);
            },
      child: ListTile(
        contentPadding: EdgeInsets.zero,
        dense: true,
        title: Text(label.title),
        subtitle: Text(label.subtitle),
        trailing: const Icon(Icons.unfold_more),
      ),
    );
  }

  String _targetTitle(String target) => _targetLabel(target).title;

  Widget _outboundPanel() => _card(
    OutboundPanel(
      paused: _status['phase'] == 'paused',
      onProbe: _runTest,
      peerNames: {
        for (final p in DaemonProtocol.objects(_status['peers'] ?? []))
          "${p['vip'] ?? p['virtualIp']}": "${p['hostname'] ?? ''}",
      },
      currentExit: _status['exit'] as String?,
      rows: _routeRows,
      groups: _groups,
      subscriptions: _subscriptions,
      scenes: _scenes,
      outboundMetrics: _outboundMetrics,
      busy: _busy,
      targetTitle: _targetTitle,
      onSetDefault: _setDefaultTarget,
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
          currentExit: currentExit,
          currentExitLabel: _targetLabel(currentExit).title,
        );
        if (mounted && picked != null) {
          await _selectSubscriptionNode(sub, picked);
        }
      },
      onManage: (sub, currentExit) =>
          showSubscriptionDetail(context, _client, sub, () {
            _refresh(silent: true);
          }, currentExit: currentExit),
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

  Future<void> _openOutboundDialog({Map<String, dynamic>? peer}) =>
      showOutboundDialog(
        context,
        peer: peer,
        peers: DaemonProtocol.objects(_status['peers'] ?? const []),
        discoverPeerExits: (vip) => _client.discoverPeerExits(vip),
        onError: _toast,
        onSave: (outbound) {
          final name = outbound['name'];
          return _action(
            () => _client.upsertOutbound(outbound),
            (_) => '已新增线路「$name」',
          );
        },
      );
}
