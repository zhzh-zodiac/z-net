part of '../app.dart';

class _SubSceneDraft {
  _SubSceneDraft(this.scene)
    : enabled = scene.enabled,
      outbound = scene.outbound,
      rules = List.of(scene.rules);

  final SubSceneSummary scene;
  bool enabled;
  String outbound;
  final List<String> rules;
  String query = '';
  String ruleType = 'DOMAIN-SUFFIX';
}

extension _ConsolePageExt on _DashboardState {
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

  Widget _diagnosticsCard(DiagnosticsSummary diagnostics, ZnetPalette palette) {
    final (label, color) = switch (diagnostics.health) {
      'healthy' => ('健康', palette.accent),
      'degraded' => ('有告警', palette.amber),
      'unhealthy' => ('异常', Theme.of(context).colorScheme.error),
      _ => ('未知', palette.textMuted),
    };
    return Card(
      child: ListTile(
        key: const Key('diagnostics-summary'),
        leading: Icon(Icons.monitor_heart_outlined, color: color),
        title: Text('诊断 · $label'),
        subtitle: diagnostics.activeCount == 0
            ? null
            : Text(
                [
                  '${diagnostics.activeCount} 条活动告警',
                  if (diagnostics.topAlerts.isNotEmpty)
                    diagnostics.topAlerts.first.summary,
                ].join(' · '),
              ),
        trailing: const Icon(Icons.chevron_right),
        onTap: _showDiagnostics,
      ),
    );
  }

  Future<void> _showDiagnostics() async {
    final session = _diagnosticsSession;
    var future = fetchDiagnostics(limit: 256);
    final applied = <String>{};
    String? applying;
    String? feedback;
    bool failed = false;
    Future<void> applyFilter(
      String pattern,
      BuildContext dialogContext,
      StateSetter update,
    ) async {
      if (!mounted ||
          !dialogContext.mounted ||
          session != _diagnosticsSession) {
        return;
      }
      update(() {
        applying = pattern;
        feedback = null;
      });
      try {
        await addFakeIpFilter(pattern);
        if (!mounted ||
            !dialogContext.mounted ||
            session != _diagnosticsSession) {
          return;
        }
        update(() {
          future = fetchDiagnostics(limit: 256);
          applied.add(pattern);
          failed = false;
          feedback = '已加入 Fake-IP 过滤：$pattern';
          applying = null;
        });
      } catch (error) {
        if (!mounted ||
            !dialogContext.mounted ||
            session != _diagnosticsSession) {
          return;
        }
        update(() {
          failed = true;
          feedback = '加入过滤失败：$error';
          applying = null;
        });
      }
    }

    await showDialog<void>(
      context: context,
      builder: (dialogContext) => ValueListenableBuilder<int>(
        valueListenable: _diagnosticsSessionChanges,
        builder: (context, _, _) => _diagnosticsSession != session
            ? AlertDialog(
                title: const Text('诊断详情'),
                content: const Text('诊断会话已更换，请重新打开详情'),
                actions: [
                  TextButton(
                    onPressed: () => Navigator.pop(dialogContext),
                    child: const Text('关闭'),
                  ),
                ],
              )
            : StatefulBuilder(
                builder: (dialogContext, update) => AlertDialog(
                  title: const Text('诊断详情'),
                  scrollable: true,
                  content: SizedBox(
                    width: 560,
                    child: FutureBuilder<DiagnosticsDetail>(
                      future: future,
                      builder: (context, snapshot) {
                        if (snapshot.connectionState ==
                            ConnectionState.waiting) {
                          return const Center(
                            child: CircularProgressIndicator(),
                          );
                        }
                        if (snapshot.hasError) {
                          return Text('读取诊断失败：${snapshot.error}');
                        }
                        final detail = snapshot.data;
                        if (detail == null) {
                          return const Center(
                            child: CircularProgressIndicator(),
                          );
                        }
                        final active = detail.alerts.where(
                          (alert) => alert.state == 'active',
                        );
                        final recovered =
                            detail.alerts
                                .where((alert) => alert.state == 'recovered')
                                .toList()
                              ..sort(
                                (a, b) => b.lastSeenMillis.compareTo(
                                  a.lastSeenMillis,
                                ),
                              );
                        final alertsById = {
                          for (final alert in detail.alerts) alert.id: alert,
                        };
                        return Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text('${detail.summary.activeCount} 条活动告警'),
                            for (final alert in active)
                              _diagnosticAlert(
                                alert,
                                alertsById,
                                action: (pattern) => OutlinedButton(
                                  onPressed:
                                      applying != null ||
                                          applied.contains(pattern)
                                      ? null
                                      : () => applyFilter(
                                          pattern,
                                          dialogContext,
                                          update,
                                        ),
                                  child: Text(
                                    applying == pattern
                                        ? '正在加入过滤…'
                                        : applied.contains(pattern)
                                        ? '已加入过滤'
                                        : '一键加入过滤',
                                  ),
                                ),
                              ),
                            const SizedBox(height: 12),
                            Text(
                              '近期恢复记录',
                              style: Theme.of(context).textTheme.titleSmall,
                            ),
                            if (recovered.isEmpty) const Text('暂无恢复记录'),
                            for (final alert in recovered)
                              _diagnosticAlert(alert, alertsById),
                            _diagnosticEvidence(detail),
                          ],
                        );
                      },
                    ),
                  ),
                  actions: [
                    if (feedback case final message?)
                      Text(
                        message,
                        style: TextStyle(
                          color: failed
                              ? Theme.of(dialogContext).colorScheme.error
                              : null,
                        ),
                      ),
                    TextButton(
                      onPressed: () => Navigator.pop(dialogContext),
                      child: const Text('关闭'),
                    ),
                  ],
                ),
              ),
      ),
    );
  }

  Widget _diagnosticAlert(
    AlertSummary alert,
    Map<String, AlertSummary> alertsById, {
    Widget Function(String pattern)? action,
  }) {
    final relatedId = alert.relatedAlertId;
    final confidence = switch (alert.confidence) {
      'confirmed' => '已确认',
      'suspected' => '疑似',
      _ => alert.confidence,
    };
    final pattern = alert.suggestedAction?.kind == 'add_fake_ip_filter'
        ? alert.suggestedAction?.pattern
        : null;
    return Padding(
      padding: const EdgeInsets.only(top: 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            alert.isUdpPortSpray ? 'UDP 端口扫描防护已触发' : alert.summary,
            style: Theme.of(context).textTheme.titleSmall,
          ),
          if (alert.isUdpPortSpray) ...[
            Text('同一目标的 UDP 目的端口过多，部分数据报已被限流。'),
            Text(alert.summary),
          ],
          Text(
            '范围 ${alert.scope} · ${alert.occurrences} ${alert.isUdpPortSpray ? '个数据报' : '次'}',
          ),
          Text('首次 ${_diagnosticTime(alert.firstSeenMillis)}'),
          Text('最近 ${_diagnosticTime(alert.lastSeenMillis)}'),
          Text('判定依据 · $confidence · ${alert.code}'),
          if (relatedId != null)
            Text(
              '${alert.isUdpPortSpray ? '同期检测到物理直连出口异常' : '关联告警'}'
              ' · ${alertsById[relatedId]?.summary ?? relatedId}',
            ),
          if (pattern != null && action != null) ...[
            Text('Fake-IP 过滤规则 · $pattern'),
            action(pattern),
          ],
        ],
      ),
    );
  }

  String _diagnosticTime(int millis) =>
      DateTime.fromMillisecondsSinceEpoch(millis).toString().split('.').first;

  Widget _diagnosticEvidence(DiagnosticsDetail detail) => ExpansionTile(
    title: const Text('诊断计数与出口观测'),
    tilePadding: EdgeInsets.zero,
    expandedCrossAxisAlignment: CrossAxisAlignment.start,
    children: [
      if (detail.udpPortSprayThrottled case final count?)
        Text('UDP 端口扫描限流 · 已拦截 $count 个数据报'),
      for (
        var i = 0;
        i < detail.counterNames.length && i < detail.counters.length;
        i++
      )
        if (detail.counterNames[i] != DiagnosticsDetail.udpPortSprayCounter)
          Text('${detail.counterNames[i]} · ${detail.counters[i]}'),
      Text('丢弃观测 · ${detail.droppedObservations}'),
      for (final exit in detail.directExits) ...[
        Text('${exit['interface']} · ${exit['last_line']}'),
        for (final (label, field) in const [
          ('最近窗口', 'latest_window'),
          ('近 2 分钟', 'last_two_minutes'),
          ('近 10 分钟', 'last_ten_minutes'),
        ])
          if (exit[field] case final Map counts)
            Text(
              '$label · 已连接 ${counts['connected']} · '
              '超时 ${counts['timeouts']} · 其他错误 ${counts['other_errors']}',
            ),
      ],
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
        : phase == 'restore-failed'
        ? '系统网络还原失败'
        : phase == 'degraded'
        ? '仅控制面（空跑）'
        : '未连接';
    final exit = _status['exit'];
    final summary =
        '虚拟 IP ${_status['virtual_ipv4'] ?? '未分配'} · '
        '活跃连接 ${_conns.length} · '
        '默认出口 ${exit is String ? _targetLabel(exit).title : '未设置'}';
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
                  _microTag(
                    '${_status['platform']}' == 'macos-utun'
                        ? '${_status['tun'] ?? 'utun'} · utun'
                        : 'znet0 · Wintun',
                    palette.textSecondary,
                  ),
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
                final top = !_showTakeoverSwitch
                    ? left
                    : size.maxWidth < 460
                    ? Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          left,
                          const SizedBox(height: 12),
                          Align(
                            alignment: Alignment.centerRight,
                            child: _takeoverControls(palette),
                          ),
                        ],
                      )
                    : Row(
                        children: [
                          Expanded(child: left),
                          const SizedBox(width: 14),
                          _takeoverControls(palette),
                        ],
                      );
                final overview = _metricsOverview;
                if (overview == null) return top;
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    top,
                    const SizedBox(height: 12),
                    Container(height: 1, color: palette.border),
                    const SizedBox(height: 10),
                    _heroMetricsStrip(overview, palette, size.maxWidth),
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

  Widget _heroMetricsStrip(
    Map<String, dynamic> overview,
    ZnetPalette palette,
    double maxWidth,
  ) {
    final proxy = overview['proxy_total'] is Map
        ? Map<String, dynamic>.from(overview['proxy_total'] as Map)
        : const <String, dynamic>{};
    final host = overview['host_physical'] is Map
        ? Map<String, dynamic>.from(overview['host_physical'] as Map)
        : const <String, dynamic>{};
    final rawProxySeries = overview['series_proxy'];
    final rawHostSeries = overview['series_host'];
    final series = rawProxySeries is List && rawProxySeries.isNotEmpty
        ? DaemonProtocol.objects(rawProxySeries)
        : rawHostSeries is List
        ? DaemonProtocol.objects(rawHostSeries)
        : const <Map<String, dynamic>>[];

    final readout = Wrap(
      spacing: 14,
      runSpacing: 6,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              '代理',
              style: TextStyle(fontSize: 10, color: palette.textMuted),
            ),
            Text(
              '↑ ${formatSpeed(proxy['up_bps'] as num?)}',
              style: monoStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w600,
                color: palette.amber,
              ),
            ),
            Text(
              '↓ ${formatSpeed(proxy['down_bps'] as num?)}',
              style: monoStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w600,
                color: palette.accent,
              ),
            ),
          ],
        ),
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              '整机',
              style: TextStyle(fontSize: 10, color: palette.textMuted),
            ),
            Text(
              '↑ ${formatSpeed(host['up_bps'] as num?)}',
              style: monoStyle(fontSize: 10.5, color: palette.textSecondary),
            ),
            Text(
              '↓ ${formatSpeed(host['down_bps'] as num?)}',
              style: monoStyle(fontSize: 10.5, color: palette.textSecondary),
            ),
          ],
        ),
      ],
    );

    final sparkline = SpeedSparkline(
      key: const Key('hero-sparkline'),
      series: series,
      height: 28,
      showGrid: false,
      strokeWidth: 1.5,
    );

    if (maxWidth < 500) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [readout, const SizedBox(height: 8), sparkline],
      );
    }
    return Row(
      children: [
        Expanded(child: readout),
        const SizedBox(width: 14),
        SizedBox(width: 150, child: sparkline),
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
        _hero(),
        if (_diagnostics case final diagnostics?) ...[
          const SizedBox(height: 8),
          _diagnosticsCard(diagnostics, palette),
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

  Widget _sceneGroupCard(SceneGroupSummary group) {
    final palette = ZnetColors.of(context);
    return Card(
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(
          color: group.enabled ? palette.accentBorder : palette.border,
        ),
      ),
      color: group.enabled ? palette.accentSoft : palette.surface,
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        key: Key('scene-group-${group.id}'),
        onTap: _busy
            ? null
            : () => _action(
                () =>
                    _client.toggleSceneGroup(group.id, enabled: !group.enabled),
                (_) => '已${group.enabled ? '关闭' : '开启'}「${group.name}」',
              ),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, 10, 10, 4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(group.name, overflow: TextOverflow.ellipsis),
                  ),
                  const SizedBox(width: 6),
                  Text(
                    group.enabled ? '已开启' : '未开启',
                    style: TextStyle(
                      fontSize: 11,
                      color: group.enabled ? palette.accent : palette.textMuted,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                group.scenes
                    .map((scene) {
                      final label = switch (scene.id) {
                        'direct' when group.isSubscription => '直连',
                        'proxy' when group.isSubscription => '代理',
                        _ => scene.name,
                      };
                      return '$label ${scene.ruleCount}';
                    })
                    .join(' · '),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(fontSize: 12, color: palette.textSecondary),
              ),
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  _sceneGroupBadge(group),
                  TextButton(
                    key: Key('scene-group-details-${group.id}'),
                    onPressed: () => _openSceneGroupDrawer(group.id),
                    child: const Text('详情 ↗'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _sceneGroupBadge(SceneGroupSummary group) {
    final palette = ZnetColors.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: palette.surfaceHover,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: palette.border),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        child: Text(
          group.isSubscription ? '场景组 · 订阅' : '场景组',
          style: TextStyle(fontSize: 11, color: palette.textSecondary),
        ),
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
        (details) => _SubSceneDraft(
          details.scenes.firstWhere(
            (item) => item.id == scene.id,
            orElse: () => throw DaemonException('子场景已移除'),
          ),
        ),
      )..ignore();
    });
  }

  Widget _sceneGroupCloseButton() => IconButton(
    tooltip: '关闭',
    onPressed: () => _scaffold.currentState?.closeEndDrawer(),
    icon: const Icon(Icons.close_rounded),
  );

  Widget _sceneGroupDrawer(String id, double availableWidth) {
    final group = _sceneGroups.where((group) => group.id == id).firstOrNull;
    final editor = _subSceneEditor;
    return Drawer(
      width: availableWidth.clamp(0.0, 420.0).toDouble(),
      backgroundColor: ZnetColors.of(context).surface,
      child: SafeArea(
        child: group == null
            ? ListTile(
                title: const Text('场景组已移除'),
                trailing: _sceneGroupCloseButton(),
              )
            : editor == null
            ? _sceneGroupOverview(group)
            : FutureBuilder<_SubSceneDraft>(
                key: ObjectKey(editor),
                future: editor,
                builder: (context, snapshot) =>
                    _subSceneEditorView(group, snapshot),
              ),
      ),
    );
  }

  Widget _sceneGroupOverview(SceneGroupSummary group) {
    final palette = ZnetColors.of(context);
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(group.name),
          subtitle: Align(
            alignment: Alignment.centerLeft,
            child: _sceneGroupBadge(group),
          ),
          trailing: _sceneGroupCloseButton(),
        ),
        const SizedBox(height: 12),
        for (final scene in group.scenes)
          Card(
            color: palette.surfaceHover,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(10),
              side: BorderSide(color: palette.border),
            ),
            margin: const EdgeInsets.only(bottom: 8),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 10, 8, 4),
              child: Column(
                children: [
                  Row(
                    children: [
                      Expanded(child: Text(scene.name)),
                      ZnetSwitch(
                        key: Key('scene-group-sub-${group.id}-${scene.id}'),
                        value: scene.enabled,
                        onChanged: _busy
                            ? null
                            : (enabled) => _action(
                                () => _client.toggleSceneGroupSub(
                                  group.id,
                                  scene.id,
                                  enabled: enabled,
                                ),
                                (_) =>
                                    '已${enabled ? '开启' : '关闭'}「${scene.name}」',
                              ),
                      ),
                    ],
                  ),
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          '→ ${_targetLabel(scene.outbound).title} · ${scene.ruleCount} 条规则',
                          style: monoStyle(
                            fontSize: 11,
                            color: palette.textSecondary,
                          ),
                        ),
                      ),
                      TextButton(
                        key: Key(
                          'scene-group-sub-edit-${group.id}-${scene.id}',
                        ),
                        onPressed: _busy
                            ? null
                            : () => _openSubSceneEditor(group, scene),
                        child: const Text('编辑 ›'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        if (group.skippedRuleCount > 0) ...[
          ListTile(title: Text('跳过规则 ${group.skippedRuleCount} 条')),
          FutureBuilder<SceneGroupSummary>(
            future: _sceneGroupDetails,
            builder: (context, snapshot) {
              if (snapshot.hasError) {
                return Text('读取跳过规则失败：${snapshot.error}');
              }
              final samples = snapshot.data?.skippedSamples;
              if (samples == null) return const LinearProgressIndicator();
              return Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final sample in samples)
                    Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 4,
                      ),
                      child: SelectableText(sample),
                    ),
                ],
              );
            },
          ),
        ],
      ],
    );
  }

  Widget _subSceneEditorView(
    SceneGroupSummary group,
    AsyncSnapshot<_SubSceneDraft> snapshot,
  ) {
    final draft = snapshot.data;
    final palette = ZnetColors.of(context);
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              TextButton(
                key: const Key('scene-group-sub-back'),
                onPressed: () => _updateState(() => _subSceneEditor = null),
                child: const Text('← 返回'),
              ),
              Expanded(
                child: Text(
                  draft == null ? '编辑子场景' : '编辑「${draft.scene.name}」',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  textAlign: TextAlign.center,
                ),
              ),
              _sceneGroupCloseButton(),
            ],
          ),
          Expanded(
            child: switch (draft) {
              final draft? => LayoutBuilder(
                builder: (context, size) => SingleChildScrollView(
                  child: SizedBox(
                    height: size.maxHeight
                        .clamp(480.0, double.infinity)
                        .toDouble(),
                    child: _subSceneEditorFields(group, draft, palette),
                  ),
                ),
              ),
              null when snapshot.hasError => Center(
                child: Text('读取子场景失败：${snapshot.error}'),
              ),
              null => const Center(child: CircularProgressIndicator()),
            },
          ),
        ],
      ),
    );
  }

  List<Map<String, dynamic>> get _targetLines => [
    for (final group in _groups) {'name': group['name'], 'type': 'urltest'},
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

  Widget _subSceneEditorFields(
    SceneGroupSummary group,
    _SubSceneDraft draft,
    ZnetPalette palette,
  ) {
    final query = draft.query.trim().toLowerCase();
    final matches = [
      for (var i = 0; i < draft.rules.length; i++)
        if (query.isEmpty || draft.rules[i].toLowerCase().contains(query)) i,
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            const Expanded(child: Text('启用此子场景')),
            ZnetSwitch(
              value: draft.enabled,
              onChanged: _busy
                  ? null
                  : (value) => _updateState(() => draft.enabled = value),
            ),
          ],
        ),
        const SizedBox(height: 10),
        const Text('目标线路'),
        _targetField(
          const Key('scene-group-sub-outbound'),
          draft.outbound,
          (value) => _updateState(() => draft.outbound = value),
        ),
        const SizedBox(height: 10),
        TextField(
          key: const Key('scene-group-sub-search'),
          decoration: const InputDecoration(
            labelText: '搜索规则',
            prefixIcon: Icon(Icons.search),
          ),
          onChanged: (value) => _updateState(() => draft.query = value),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Text(
            query.isEmpty
                ? '共 ${draft.rules.length} 条'
                : '命中 ${matches.length} / 共 ${draft.rules.length} 条',
            style: TextStyle(fontSize: 12, color: palette.textSecondary),
          ),
        ),
        Expanded(
          child: ListView.builder(
            key: ValueKey('scene-group-sub-rules:$query'),
            primary: false,
            itemCount: matches.length,
            itemBuilder: (context, index) {
              final ruleIndex = matches[index];
              return _ruleRow(
                palette,
                draft.rules[ruleIndex],
                _busy
                    ? null
                    : () => _updateState(() => draft.rules.removeAt(ruleIndex)),
              );
            },
          ),
        ),
        const SizedBox(height: 6),
        _ruleEntry(
          typeKey: const Key('scene-group-sub-rule-type'),
          inputKey: const Key('scene-group-sub-new-rule'),
          addKey: const Key('scene-group-sub-add-rule'),
          type: draft.ruleType,
          onTypeChanged: (value) => _updateState(() => draft.ruleType = value),
          onAdd: _busy ? null : () => _addRule(draft.rules, draft.ruleType),
        ),
        if (group.isSubscription)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Text(
              '订阅刷新时将覆盖手动修改，如需永久自定义请使用独立场景',
              style: TextStyle(fontSize: 11, color: palette.textSecondary),
            ),
          ),
        const SizedBox(height: 10),
        SizedBox(
          width: double.infinity,
          child: FilledButton(
            key: const Key('scene-group-sub-save'),
            onPressed: _busy
                ? null
                : () => _action(
                    () => _client.updateSceneGroupSub(
                      group.id,
                      draft.scene.id,
                      enabled: draft.enabled,
                      outbound: draft.outbound,
                      rules: List.of(draft.rules),
                    ),
                    (_) => '已保存「${draft.scene.name}」',
                  ),
            child: const Text('保存并热生效'),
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
                      child: _routePill(
                        '→ ${_targetLabel('${scene['outbound']}').title}',
                        palette,
                      ),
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

  Widget _defaultExitAction(
    String target,
    bool selected,
    ZnetPalette palette, {
    String? scope,
  }) {
    if (selected) {
      return _microTag(
        scope == null ? '当前默认' : '当前默认 · $scope',
        palette.accent,
        border: palette.accentBorder,
        fill: palette.accentSoft,
      );
    }
    return TextButton(
      key: Key('exit-$target'),
      onPressed: _busy ? null : () => _setDefaultTarget(target),
      child: const Text('设为默认'),
    );
  }

  Widget _subscriptionRow(Map<String, dynamic> sub) {
    final palette = ZnetColors.of(context);
    final id = '${sub['id']}';
    final group = 'sub:$id';
    final regions = subscriptionRegions(sub);
    final currentExit = '${_status['exit'] ?? ''}';
    final selected = targetSubscriptionId(currentExit) == id;
    final activeRegion = selected ? targetRegion(currentExit) : null;
    final activeGroup = activeRegion == null ? group : '$group:$activeRegion';
    final locked = currentExit.startsWith('$group/')
        ? currentExit
        : subscriptionLockedNode(sub, activeRegion);
    final nodes = subscriptionNodes(sub);
    final scopeNodes = nodes.where(
      (n) => activeRegion == null || n['region_code'] == activeRegion,
    );
    final active = locked ?? (_groupOf(activeGroup)?['fastest'] as String?);
    final current =
        scopeNodes.where((n) => n['outbound_name'] == active).firstOrNull ??
        (locked != null
            ? null
            : fastestSubscriptionNode(
                    scopeNodes,
                    (n) => n['latency_ms'] as num?,
                  ) ??
                  scopeNodes.firstOrNull);

    final subtitle = [
      if (activeRegion != null) subscriptionRegionLabel(sub, activeRegion),
      if (locked != null)
        '已锁定 · ${subscriptionNodeName(locked, current)}'
      else ...[
        '自动选优',
        if (current != null) '当前 ${current['raw_name']}',
      ],
    ].join(' · ');
    final sceneNames = [
      for (final scene in _scenes)
        if (scene['enabled'] == true &&
            targetSubscriptionId('${scene['outbound']}') == id)
          '${scene['name']}',
    ];
    final ms = current?['latency_ms'] as num?;
    final actions = Wrap(
      alignment: WrapAlignment.end,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        _defaultExitAction(
          group,
          selected,
          palette,
          scope: activeRegion == null
              ? '全部地区'
              : subscriptionRegionLabel(sub, activeRegion),
        ),
        if (regions.isNotEmpty)
          PopupMenuButton<String>(
            key: Key('exit-region-menu-$id'),
            tooltip: '选择默认出口地区范围',
            icon: const Icon(Icons.arrow_drop_down, size: 18),
            enabled: !_busy,
            initialValue: selected ? activeGroup : null,
            onSelected: _setDefaultTarget,
            itemBuilder: (context) => [
              PopupMenuItem(value: group, child: const Text('全部地区')),
              for (final region in regions)
                PopupMenuItem(
                  value: '$group:${region['code']}',
                  child: Text('${region['label']}'),
                ),
            ],
          ),
        TextButton(
          key: Key('pick-subscription-${sub['id']}'),
          onPressed: _busy
              ? null
              : () async {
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
          child: const Text('选节点'),
        ),
        IconButton(
          tooltip: '刷新 ${sub['name']}',
          onPressed: _busy
              ? null
              : () => _action(
                  () => _client.subscriptionRefresh(id: '${sub['id']}'),
                  (result) => subscriptionRefreshWarning(result) ?? '订阅已刷新',
                ),
          icon: const Icon(Icons.refresh, size: 16),
        ),
        IconButton(
          key: Key('manage-subscription-${sub['id']}'),
          tooltip: '管理订阅',
          onPressed: () => showSubscriptionDetail(context, _client, sub, () {
            _refresh(silent: true);
          }, currentExit: currentExit),
          icon: const Icon(Icons.tune, size: 16),
        ),
      ],
    );
    return Container(
      key: Key('exit-row-$group'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      decoration: BoxDecoration(
        color: selected ? palette.accentSoft : null,
        border: Border(top: BorderSide(color: palette.border)),
      ),
      child: LayoutBuilder(
        builder: (context, constraints) {
          final wide = constraints.maxWidth >= 480;
          return Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              Row(
                children: [
                  _radioCircle(selected, palette),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${sub['name']}  ·  SUB · ${sub['node_count']} 节点',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        Text(
                          subtitle,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: monoStyle(
                            fontSize: 10,
                            color: palette.textMuted,
                          ),
                        ),
                        if (sceneNames.isNotEmpty)
                          Text(
                            '被 ${sceneNames.first}${sceneNames.length > 1 ? ' 等' : ''}使用',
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
                  Text(
                    ms == null ? '—' : '$ms ms',
                    style: monoStyle(
                      fontSize: 11,
                      color: latencyColor(context, ms),
                    ),
                  ),
                  if (wide) actions,
                ],
              ),
              if (!wide) actions,
            ],
          );
        },
      ),
    );
  }

  Widget _outboundPanel() {
    final palette = ZnetColors.of(context);
    final currentExit = _status['exit'] as String?;
    final defaultLabel = currentExit == null
        ? '未设置'
        : _targetLabel(currentExit).title;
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
          Padding(
            padding: const EdgeInsets.only(left: 14),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    '当前默认：$defaultLabel',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12,
                      color: palette.textSecondary,
                    ),
                  ),
                ),
                TextButton.icon(
                  key: const Key('import-subscription'),
                  onPressed: () => showSubscriptionImport(context, _client, () {
                    _refresh(silent: true);
                  }),
                  icon: const Icon(Icons.playlist_add, size: 16),
                  label: const Text('导入订阅'),
                ),
              ],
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
            final obMetric = _outboundMetrics[name];
            final obTotal = (obMetric?['total_bytes'] as num?) ?? 0;
            final obSpeed =
                ((obMetric?['up_bps'] as num?) ?? 0) +
                ((obMetric?['down_bps'] as num?) ?? 0);
            final hasObTraffic =
                obMetric != null && (obTotal > 0 || obSpeed > 0);
            final obHint = !hasObTraffic
                ? null
                : obSpeed > 0
                ? '${formatSpeed(obSpeed)} · ${formatBytes(obTotal)}'
                : formatBytes(obTotal);
            return Container(
              key: Key('exit-row-$name'),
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
              child: Padding(
                padding: const EdgeInsets.fromLTRB(14, 10, 8, 10),
                child: LayoutBuilder(
                  builder: (context, rowConstraints) {
                    final wideRow = rowConstraints.maxWidth >= 460;
                    final addrText = !wideRow && obHint != null
                        ? '${_lineAddress(line)} · $obHint'
                        : _lineAddress(line);
                    final compactRow = rowConstraints.maxWidth < 350;
                    final actions = Wrap(
                      alignment: WrapAlignment.end,
                      spacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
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
                        _defaultExitAction(name, selected, palette),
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
                    );
                    return Column(
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: [
                        Row(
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
                                    ],
                                  ),
                                  const SizedBox(height: 3),
                                  Text(
                                    addrText,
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
                            if (wideRow && obHint != null) ...[
                              Text(
                                obHint,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                textAlign: TextAlign.right,
                                style: monoStyle(
                                  fontSize: 10,
                                  color: palette.textMuted,
                                ),
                              ),
                              const SizedBox(width: 8),
                            ],
                            if (!compactRow) actions,
                          ],
                        ),
                        if (compactRow) actions,
                      ],
                    );
                  },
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

  Future<void> _openOutboundDialog({Map<String, dynamic>? peer}) async {
    final palette = ZnetColors.of(context);
    var type = peer == null ? 'socks5' : 'peer-exit';
    final nameController = TextEditingController(
      text: peer == null ? '' : '${peer['hostname'] ?? ''}'.toLowerCase(),
    );
    final hostController = TextEditingController(
      text: peer == null ? '' : '${peer['vip'] ?? peer['virtualIp'] ?? ''}',
    );
    String? autoFilledName;
    var host = hostController.text;
    final portController = TextEditingController();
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
        controllers: [nameController, hostController, portController],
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
                                  portController.clear();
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
                                  [
                                    '${exit['name']} (${exit['port']})',
                                    if (exit['udp'] == true) 'UDP',
                                    if (exit['auth_required'] == true) '需认证',
                                  ].join(' · '),
                                ),
                                onPressed: () => update(() {
                                  portController.text = '${exit['port']}';
                                  if (exit['auth_required'] == true) {
                                    peerExitAdvanced = true;
                                  }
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
                        controller: portController,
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
                  final port = portController.text.trim();
                  final parsedPort = type == 'peer-exit' && port.isEmpty
                      ? _DashboardState._defaultPeerExitPort
                      : int.tryParse(port);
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
    _updateState(() {
      _inspectedSceneGroup = null;
      _sceneGroupDetails = null;
      _subSceneEditor = null;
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

  Widget _ruleRow(ZnetPalette palette, String rule, VoidCallback? onDelete) =>
      Container(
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
                rule,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(fontSize: 11, color: palette.textPrimary),
              ),
            ),
            IconButton(
              tooltip: '删除规则',
              padding: EdgeInsets.zero,
              constraints: const BoxConstraints(minWidth: 26, minHeight: 26),
              iconSize: 14,
              onPressed: onDelete,
              icon: const Icon(Icons.close_rounded),
            ),
          ],
        ),
      );

  Widget _ruleEntry({
    required Key typeKey,
    required Key inputKey,
    required Key addKey,
    required String type,
    required ValueChanged<String> onTypeChanged,
    required VoidCallback? onAdd,
  }) => Row(
    children: [
      Flexible(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 138),
          child: DropdownButtonFormField<String>(
            key: typeKey,
            isExpanded: true,
            initialValue: type,
            items: [
              for (final option in const [
                'DOMAIN-SUFFIX',
                'DOMAIN',
                'IP-CIDR',
                'PROCESS-PATH',
                'PROCESS-NAME',
                'GEOIP',
              ])
                DropdownMenuItem(
                  value: option,
                  child: Text(
                    option,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 11),
                  ),
                ),
            ],
            onChanged: onAdd == null
                ? null
                : (value) {
                    if (value != null) onTypeChanged(value);
                  },
          ),
        ),
      ),
      const SizedBox(width: 8),
      Expanded(
        flex: 2,
        child: TextField(
          key: inputKey,
          controller: _ruleInput,
          enabled: onAdd != null,
          decoration: const InputDecoration(hintText: 'example.com'),
          onSubmitted: (_) => onAdd?.call(),
        ),
      ),
      const SizedBox(width: 4),
      IconButton(
        key: addKey,
        tooltip: '添加规则',
        onPressed: onAdd,
        icon: const Icon(Icons.add_rounded, size: 18),
      ),
    ],
  );

  void _addRule(List<String> rules, String type) {
    final value = _ruleInput.text.trim();
    if (value.isEmpty) return;
    _updateState(() {
      rules.add(value.contains(',') ? value : '$type,$value');
      _ruleInput.clear();
    });
  }

  Widget _editDrawer() {
    final palette = ZnetColors.of(context);
    final scene = _editing!;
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
                    onChanged: (value) =>
                        _updateState(() => _draftEnabled = value),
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
              _targetField(
                const Key('edit-outbound'),
                _draftOutbound,
                (value) => _updateState(() => _draftOutbound = value),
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
                  children: [
                    for (final entry in _draftRules.asMap().entries)
                      _ruleRow(
                        palette,
                        entry.value,
                        () =>
                            _updateState(() => _draftRules.removeAt(entry.key)),
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 6),
              _ruleEntry(
                typeKey: const Key('rule-type'),
                inputKey: const Key('new-rule'),
                addKey: const Key('add-rule'),
                type: _draftRuleType,
                onTypeChanged: (value) =>
                    _updateState(() => _draftRuleType = value),
                onAdd: () => _addRule(_draftRules, _draftRuleType),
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
                            _updateState(() => _editing = null);
                            await _action(
                              () => _client.deleteScene(id),
                              (_) => '已删除场景「${scene['name']}」',
                            );
                          },
                    icon: const Icon(Icons.delete_outline_rounded, size: 16),
                    label: const Text('删除场景'),
                    style: TextButton.styleFrom(
                      foregroundColor: Theme.of(context).colorScheme.error,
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
    _updateState(() => _editing = null);
    await _action(
      () => _client.upsertScene(scene),
      (_) => '「${scene['name']}」已保存并热生效',
    );
  }

  Future<void> _showDomainLookupDialog() async {
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => _DomainLookupDialog(
        scenes: _scenes,
        initialGroups: _sceneGroups,
        loadDetailedGroups: () => _client.listSceneGroups(includeRules: true),
        targetLabel: (outbound) => _targetLabel(outbound).title,
        defaultOutbound: '${_status['default_outbound'] ?? 'direct'}',
        onEditScene: (scene) {
          Navigator.pop(dialogContext);
          _openEditor(scene);
        },
        pillBuilder: _pill,
        routePillBuilder: _routePill,
      ),
    );
  }
}

class _DomainLookupDialog extends StatefulWidget {
  const _DomainLookupDialog({
    required this.scenes,
    required this.initialGroups,
    required this.loadDetailedGroups,
    required this.targetLabel,
    required this.defaultOutbound,
    required this.onEditScene,
    required this.pillBuilder,
    required this.routePillBuilder,
  });

  final List<Map<String, dynamic>> scenes;
  final List<SceneGroupSummary> initialGroups;
  final Future<List<SceneGroupSummary>> Function() loadDetailedGroups;
  final String Function(String outbound) targetLabel;
  final String defaultOutbound;
  final void Function(Map<String, dynamic> scene) onEditScene;
  final Widget Function(String label, Color color) pillBuilder;
  final Widget Function(String label, ZnetPalette palette) routePillBuilder;

  @override
  State<_DomainLookupDialog> createState() => _DomainLookupDialogState();
}

class _DomainLookupDialogState extends State<_DomainLookupDialog> {
  final _controller = TextEditingController();
  late List<SceneGroupSummary> _detailedGroups = widget.initialGroups;
  bool _loadingGroups = true;

  @override
  void initState() {
    super.initState();
    unawaited(
      widget
          .loadDetailedGroups()
          .then((groups) {
            if (!mounted) return;
            setState(() {
              _detailedGroups = groups;
              _loadingGroups = false;
            });
          })
          .catchError((_) {
            if (!mounted) return;
            setState(() => _loadingGroups = false);
          }),
    );
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final rawQuery = _controller.text;
    final normalized = normalizeDomainQuery(rawQuery);
    final hits = lookupDomainInScenes(
      query: rawQuery,
      scenes: widget.scenes,
      sceneGroups: _detailedGroups,
    );
    final routingHitCount = hits
        .where((hit) => hit.primaryKind.isRoutingMatch)
        .length;
    final defaultExit = widget.targetLabel(widget.defaultOutbound);

    return AlertDialog(
      backgroundColor: palette.surface,
      title: Row(
        children: [
          Icon(Icons.manage_search_rounded, size: 20, color: palette.accent),
          const SizedBox(width: 8),
          const Expanded(child: Text('查询域名所属场景')),
          if (_loadingGroups)
            SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: palette.accent,
              ),
            ),
        ],
      ),
      content: SizedBox(
        width: 560,
        height: 420,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              key: const Key('domain-lookup-input'),
              controller: _controller,
              autofocus: true,
              style: const TextStyle(fontSize: 13),
              decoration: InputDecoration(
                hintText: '输入域名、URL 或关键字，如 api.openai.com',
                prefixIcon: const Icon(Icons.search_rounded, size: 18),
                suffixIcon: rawQuery.isEmpty
                    ? null
                    : IconButton(
                        key: const Key('domain-lookup-clear'),
                        tooltip: '清空',
                        icon: const Icon(Icons.close_rounded, size: 16),
                        onPressed: () {
                          _controller.clear();
                          setState(() {});
                        },
                      ),
              ),
              onChanged: (_) => setState(() {}),
            ),
            const SizedBox(height: 10),
            if (normalized.isEmpty)
              Text(
                '已扫描 ${widget.scenes.length} 个独立场景与 ${_detailedGroups.length} 个场景组。'
                '输入域名后可反查它在哪些已开启或未开启的场景中出现，避免重复添加规则。',
                style: TextStyle(fontSize: 12, color: palette.textMuted),
              )
            else
              Row(
                children: [
                  Expanded(
                    child: Text(
                      hits.isEmpty
                          ? '未在任何场景中找到「$normalized」的匹配规则（将走默认出口：$defaultExit）'
                          : '「$normalized」共命中 ${hits.length} 个场景',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: hits.isEmpty
                            ? palette.textSecondary
                            : palette.textPrimary,
                      ),
                    ),
                  ),
                  if (routingHitCount > 1)
                    widget.pillBuilder(
                      '存在 $routingHitCount 处重复/重叠规则',
                      palette.amber,
                    ),
                ],
              ),
            const SizedBox(height: 10),
            Expanded(
              child: normalized.isEmpty
                  ? Center(
                      child: Text(
                        '支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD 及 Fake-IP 过滤规则反查',
                        style: TextStyle(
                          fontSize: 12,
                          color: palette.textMuted,
                        ),
                      ),
                    )
                  : hits.isEmpty
                  ? Center(
                      child: Text(
                        '没有匹配到任何场景规则，可放心新增规则',
                        style: TextStyle(
                          fontSize: 12.5,
                          color: palette.textMuted,
                        ),
                      ),
                    )
                  : ListView.separated(
                      itemCount: hits.length,
                      separatorBuilder: (_, _) => const SizedBox(height: 8),
                      itemBuilder: (context, index) {
                        final hit = hits[index];
                        final statusLabel = hit.isWinner
                            ? '当前生效'
                            : hit.enabled && hit.primaryKind.isRoutingMatch
                            ? '已开启 · 被前序覆盖'
                            : hit.enabled
                            ? '已开启'
                            : '未开启';
                        final statusColor = hit.isWinner
                            ? palette.accent
                            : hit.enabled && hit.primaryKind.isRoutingMatch
                            ? palette.amber
                            : palette.textMuted;
                        final standaloneScene = hit.isSubScene
                            ? null
                            : widget.scenes
                                  .where((s) => '${s['id']}' == hit.sceneId)
                                  .firstOrNull;
                        return Container(
                          key: Key(
                            'domain-hit-${hit.groupId ?? 'scene'}-${hit.sceneId}',
                          ),
                          padding: const EdgeInsets.all(11),
                          decoration: BoxDecoration(
                            color: hit.isWinner
                                ? palette.accentSoft
                                : palette.surfaceHover,
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: hit.isWinner
                                  ? palette.accentBorder
                                  : palette.border,
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      hit.isSubScene
                                          ? '${hit.groupName} · ${hit.sceneName}'
                                          : hit.sceneName,
                                      style: TextStyle(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w600,
                                        color: palette.textPrimary,
                                      ),
                                    ),
                                  ),
                                  widget.pillBuilder(statusLabel, statusColor),
                                  if (standaloneScene != null) ...[
                                    const SizedBox(width: 6),
                                    TextButton(
                                      key: Key(
                                        'domain-hit-edit-${hit.sceneId}',
                                      ),
                                      style: TextButton.styleFrom(
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 8,
                                          vertical: 2,
                                        ),
                                        minimumSize: Size.zero,
                                        tapTargetSize:
                                            MaterialTapTargetSize.shrinkWrap,
                                      ),
                                      onPressed: () =>
                                          widget.onEditScene(standaloneScene),
                                      child: const Text('编辑'),
                                    ),
                                  ],
                                ],
                              ),
                              const SizedBox(height: 6),
                              widget.routePillBuilder(
                                '→ ${widget.targetLabel(hit.outbound)}',
                                palette,
                              ),
                              const SizedBox(height: 6),
                              for (final item in hit.matches)
                                Padding(
                                  padding: const EdgeInsets.only(top: 3),
                                  child: Row(
                                    children: [
                                      widget.pillBuilder(
                                        item.kind.label,
                                        item.kind.isRoutingMatch
                                            ? palette.accent
                                            : palette.textMuted,
                                      ),
                                      const SizedBox(width: 6),
                                      Expanded(
                                        child: Text(
                                          item.rule,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: monoStyle(
                                            fontSize: 11,
                                            color: palette.textSecondary,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                            ],
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('关闭'),
        ),
      ],
    );
  }
}
