part of '../app.dart';

class _CapturedApp {
  _CapturedApp({
    required this.name,
    required this.rule,
    this.executable,
    this.activeConns = 0,
    this.recentConns = 0,
    this.currentOutbound,
    required this.sources,
    required this.isSystem,
  });

  final String name;
  final String rule;
  final String? executable;
  final int activeConns;
  final int recentConns;
  final String? currentOutbound;
  final List<String> sources;
  final bool isSystem;
}

class _CapturedDomain {
  _CapturedDomain({
    required this.domain,
    required this.rule,
    required this.subdomains,
    this.activeConns = 0,
    this.recentConns = 0,
    this.currentOutbound,
    required this.sources,
  });

  final String domain;
  final String rule;
  final List<String> subdomains;
  final int activeConns;
  final int recentConns;
  final String? currentOutbound;
  final List<String> sources;
}

extension _CaptureSheetExt on _DashboardState {
  String _defaultCaptureOutbound() {
    final currentExit = '${_status['exit'] ?? ''}'.trim();
    if (currentExit.isNotEmpty && currentExit != 'direct') {
      return currentExit;
    }
    for (final line in _lines) {
      final name = '${line['name'] ?? ''}'.trim();
      if (name.isNotEmpty && line['type'] != 'direct') return name;
    }
    if (_subscriptions.isNotEmpty) {
      return 'sub:${_subscriptions.first['id']}';
    }
    if (currentExit.isNotEmpty) return currentExit;
    return _lines.isNotEmpty ? '${_lines.first['name'] ?? 'direct'}' : 'direct';
  }

  String _defaultCaptureSceneName(String outbound) {
    final title = _targetLabel(outbound).title;
    return '捕获分流 · $title';
  }

  Future<({List<_CapturedApp> apps, List<_CapturedDomain> domains})>
  _scanActiveTargets() async {
    final results = await Future.wait<Object>([
      _client.discoverActive(),
      BrowserTabScanner.scan(),
    ]);
    final daemonData = results[0] as Map<String, dynamic>;
    final browserTabs = results[1] as List<BrowserTabDomain>;

    final rawApps = DaemonProtocol.objects(daemonData['apps'] ?? const []);
    final apps = rawApps
        .map(
          (item) => _CapturedApp(
            name: '${item['name'] ?? ''}'.trim(),
            rule: '${item['rule'] ?? ''}'.trim(),
            executable: item['executable'] as String?,
            activeConns: (item['active_conns'] as num?)?.toInt() ?? 0,
            recentConns: (item['recent_conns'] as num?)?.toInt() ?? 0,
            currentOutbound: (item['current_outbound'] as String?)?.trim(),
            sources: _stringList(item['sources']),
            isSystem: item['is_system'] == true,
          ),
        )
        .where((a) => a.name.isNotEmpty && a.rule.isNotEmpty)
        .toList();

    final domainMap = <String, _CapturedDomain>{};
    final rawDomains = DaemonProtocol.objects(
      daemonData['domains'] ?? const [],
    );
    for (final item in rawDomains) {
      final domain = '${item['domain'] ?? ''}'.trim().toLowerCase();
      final rule = '${item['rule'] ?? ''}'.trim();
      if (domain.isEmpty || rule.isEmpty) continue;
      domainMap[rule.toLowerCase()] = _CapturedDomain(
        domain: domain,
        rule: rule,
        subdomains: _stringList(item['subdomains']),
        activeConns: (item['active_conns'] as num?)?.toInt() ?? 0,
        recentConns: (item['recent_conns'] as num?)?.toInt() ?? 0,
        currentOutbound: (item['current_outbound'] as String?)?.trim(),
        sources: _stringList(item['sources']),
      );
    }

    for (final tab in browserTabs) {
      final key = tab.rule.toLowerCase();
      final existing = domainMap[key];
      if (existing == null) {
        domainMap[key] = _CapturedDomain(
          domain: tab.rootDomain.toLowerCase(),
          rule: tab.rule,
          subdomains: tab.subdomains,
          sources: const ['browser_tab'],
        );
      } else {
        final mergedSubs = <String>{
          ...existing.subdomains,
          ...tab.subdomains,
        }.take(5).toList();
        final mergedSources = <String>{
          ...existing.sources,
          'browser_tab',
        }.toList();
        domainMap[key] = _CapturedDomain(
          domain: existing.domain,
          rule: existing.rule,
          subdomains: mergedSubs,
          activeConns: existing.activeConns,
          recentConns: existing.recentConns,
          currentOutbound: existing.currentOutbound,
          sources: mergedSources,
        );
      }
    }

    final domains = domainMap.values.toList()
      ..sort((a, b) {
        final activeCmp = b.activeConns.compareTo(a.activeConns);
        if (activeCmp != 0) return activeCmp;
        final tabA = a.sources.contains('browser_tab') ? 1 : 0;
        final tabB = b.sources.contains('browser_tab') ? 1 : 0;
        if (tabA != tabB) return tabB.compareTo(tabA);
        final recentCmp = b.recentConns.compareTo(a.recentConns);
        if (recentCmp != 0) return recentCmp;
        return a.domain.compareTo(b.domain);
      });

    return (apps: apps, domains: domains);
  }

  String _sourceLabel(String src) => switch (src) {
    'active_conn' => '活跃连接',
    'recent' => '近期访问',
    'system' => '系统联网',
    'browser_tab' => '浏览器标签',
    _ => src,
  };

  Future<void> _showCaptureSheet() async {
    final palette = ZnetColors.of(context);
    var outbound = _defaultCaptureOutbound();
    var newSceneOutbound = outbound;
    var appendOutboundExplicitlyChanged = false;
    var mode = 'new'; // 'new' | 'append'
    String? appendSceneId = _scenes.isNotEmpty
        ? '${_scenes.first['id']}'
        : null;
    var enableImmediately = true;
    var showSystem = false;
    var filterTab = 'all'; // 'all' | 'apps' | 'domains'
    var query = '';
    var loading = true;
    String? scanError;
    var apps = <_CapturedApp>[];
    var domains = <_CapturedDomain>[];
    final selectedAppRules = <String>{};
    final selectedDomainRules = <String>{};

    final nameController = TextEditingController(
      text: _defaultCaptureSceneName(outbound),
    );
    final searchController = TextEditingController();
    var nameTouched = false;
    var initialized = false;
    final origin = _client;
    final originalInstance = _status['instance_id'];
    var saving = false;
    var closing = false;
    String? submitError;
    String? newSceneId;

    await showGeneralDialog<void>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '一键捕获分流',
      barrierColor: Colors.black.withValues(alpha: 0.45),
      transitionDuration: const Duration(milliseconds: 200),
      pageBuilder: (dialogContext, _, _) => DisposeOnUnmount(
        controllers: [nameController, searchController],
        child: StatefulBuilder(
          builder: (dialogContext, setDialogState) {
            Future<void> runScan({bool preserveSelection = false}) async {
              setDialogState(() {
                loading = true;
                scanError = null;
              });
              try {
                final snap = await _scanActiveTargets();
                if (!dialogContext.mounted) return;
                setDialogState(() {
                  apps = snap.apps;
                  domains = snap.domains;
                  loading = false;
                  if (!preserveSelection) {
                    selectedAppRules.clear();
                    selectedDomainRules.clear();
                  }
                });
              } catch (err) {
                if (!dialogContext.mounted) return;
                setDialogState(() {
                  loading = false;
                  scanError = '$err';
                });
              }
            }

            if (!initialized) {
              initialized = true;
              unawaited(runScan());
            }

            final q = query.trim().toLowerCase();
            final visibleApps = apps.where((a) {
              if (!showSystem && a.isSystem) return false;
              if (q.isEmpty) return true;
              return a.name.toLowerCase().contains(q) ||
                  (a.executable?.toLowerCase().contains(q) ?? false);
            }).toList();

            final visibleDomains = domains.where((d) {
              if (q.isEmpty) return true;
              return d.domain.contains(q) ||
                  d.subdomains.any((s) => s.toLowerCase().contains(q));
            }).toList();

            final showApps = filterTab == 'all' || filterTab == 'apps';
            final showDomains = filterTab == 'all' || filterTab == 'domains';
            final systemCount = apps.where((a) => a.isSystem).length;

            void selectAllVisible() {
              setDialogState(() {
                if (showApps) {
                  for (final a in visibleApps) {
                    selectedAppRules.add(a.rule);
                  }
                }
                if (showDomains) {
                  for (final d in visibleDomains) {
                    selectedDomainRules.add(d.rule);
                  }
                }
              });
            }

            void clearSelection() {
              setDialogState(() {
                selectedAppRules.clear();
                selectedDomainRules.clear();
              });
            }

            void syncAppendOutbound() {
              final existing = _scenes
                  .where((s) => '${s['id']}' == appendSceneId)
                  .firstOrNull;
              outbound = (existing?['outbound'] as String?) ?? 'direct';
              appendOutboundExplicitlyChanged = false;
            }

            Future<void> close() async {
              if (saving || closing) return;
              closing = true;
              final dirty =
                  selectedAppRules.isNotEmpty ||
                  selectedDomainRules.isNotEmpty ||
                  nameTouched ||
                  appendOutboundExplicitlyChanged;
              final discard =
                  !dirty || await confirmDiscardChanges(dialogContext);
              if (discard && dialogContext.mounted) {
                Navigator.pop(dialogContext);
              }
              closing = false;
            }

            Future<void> apply() async {
              if (saving || closing || loading) return;
              setDialogState(() {
                saving = true;
                submitError = null;
              });
              try {
                if (!mounted ||
                    origin != _client ||
                    _status['instance_id'] != originalInstance ||
                    _writesBlocked) {
                  throw const DaemonException('后台不可用或已切换，请重新核对');
                }
                final rulesToAdd = <String>[
                  ...selectedAppRules,
                  ...selectedDomainRules,
                ];
                if (rulesToAdd.isEmpty) return;

                Map<String, dynamic> scene;
                if (mode == 'append' && appendSceneId != null) {
                  final existing = _scenes
                      .where((s) => '${s['id']}' == appendSceneId)
                      .firstOrNull;
                  if (existing == null) {
                    throw const DaemonException('目标场景已移除，请重新选择');
                  }
                  final merged = <String>[..._stringList(existing['rules'])];
                  final existingLower = merged
                      .map((r) => r.toLowerCase())
                      .toSet();
                  for (final rule in rulesToAdd) {
                    if (existingLower.add(rule.toLowerCase())) {
                      merged.add(rule);
                    }
                  }
                  scene = <String, dynamic>{
                    'id': '${existing['id']}',
                    'name': '${existing['name']}',
                    'enabled': enableImmediately
                        ? true
                        : (existing['enabled'] == true),
                    'outbound': appendOutboundExplicitlyChanged
                        ? outbound
                        : existing['outbound'],
                    'rules': merged,
                    'fake_ip_filter': _stringList(existing['fake_ip_filter']),
                  };
                } else {
                  final sceneName = nameController.text.trim().isEmpty
                      ? _defaultCaptureSceneName(outbound)
                      : nameController.text.trim();
                  final baseId =
                      'capture-${DateTime.now().microsecondsSinceEpoch}';
                  final existingIds = _scenes.map((s) => '${s['id']}').toSet();
                  var id = baseId;
                  for (var suffix = 1; existingIds.contains(id); suffix++) {
                    id = '$baseId-$suffix';
                  }
                  scene = <String, dynamic>{
                    'id': newSceneId ??= id,
                    'name': sceneName,
                    'enabled': enableImmediately,
                    'outbound': outbound,
                    'rules': rulesToAdd,
                    'fake_ip_filter': const <String>[],
                  };
                }

                final saved = await _submitForm(
                  () => origin.upsertScene(scene),
                  '已将 ${rulesToAdd.length} 条规则写入「${scene['name']}」'
                  '${scene['enabled'] == true ? '并热生效' : ''}',
                );
                if (!saved) throw const DaemonException('后台忙，请重试');
                if (dialogContext.mounted) Navigator.pop(dialogContext);
              } catch (error) {
                if (dialogContext.mounted) {
                  setDialogState(() => submitError = '保存失败 · $error');
                }
              } finally {
                if (dialogContext.mounted) setDialogState(() => saving = false);
              }
            }

            final width = MediaQuery.sizeOf(dialogContext).width;
            final panelWidth = width >= 600 ? 520.0 : width;
            final totalSelected =
                selectedAppRules.length + selectedDomainRules.length;

            return PopScope<void>(
              canPop: false,
              onPopInvokedWithResult: (popped, _) {
                if (!popped) close();
              },
              child: AbsorbPointer(
                absorbing: saving,
                child: Align(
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
                        child: LayoutBuilder(
                          builder: (context, bounds) {
                            final scale =
                                MediaQuery.textScalerOf(context).scale(14) / 14;
                            final minHeight =
                                (width < 430 ? 750.0 : 685.0) *
                                scale.clamp(1.0, 3.0);
                            return SingleChildScrollView(
                              child: SizedBox(
                                height: bounds.maxHeight < minHeight
                                    ? minHeight
                                    : bounds.maxHeight,
                                child: Column(
                                  crossAxisAlignment:
                                      CrossAxisAlignment.stretch,
                                  children: [
                                    // Header
                                    Padding(
                                      padding: const EdgeInsets.fromLTRB(
                                        18,
                                        14,
                                        10,
                                        12,
                                      ),
                                      child: Row(
                                        children: [
                                          Container(
                                            width: 32,
                                            height: 32,
                                            decoration: BoxDecoration(
                                              color: palette.accentSoft,
                                              borderRadius:
                                                  BorderRadius.circular(9),
                                              border: Border.all(
                                                color: palette.accentBorder,
                                              ),
                                            ),
                                            child: Icon(
                                              Icons.radar_rounded,
                                              size: 16,
                                              color: palette.accent,
                                            ),
                                          ),
                                          const SizedBox(width: 10),
                                          Expanded(
                                            child: Column(
                                              crossAxisAlignment:
                                                  CrossAxisAlignment.start,
                                              mainAxisSize: MainAxisSize.min,
                                              children: [
                                                Text(
                                                  '一键捕获当前应用与网站',
                                                  style: TextStyle(
                                                    fontSize: 14.5,
                                                    fontWeight: FontWeight.w600,
                                                    color: palette.textPrimary,
                                                  ),
                                                ),
                                                const SizedBox(height: 2),
                                                Text(
                                                  '聚合活跃连接、近期流量、联网进程与浏览器标签页',
                                                  style: TextStyle(
                                                    fontSize: 10.5,
                                                    color: palette.textMuted,
                                                  ),
                                                ),
                                              ],
                                            ),
                                          ),
                                          IconButton(
                                            key: const Key('capture-rescan'),
                                            tooltip: '重新扫描',
                                            onPressed: loading
                                                ? null
                                                : () => runScan(
                                                    preserveSelection: true,
                                                  ),
                                            icon: const Icon(
                                              Icons.refresh_rounded,
                                              size: 18,
                                            ),
                                            color: palette.textSecondary,
                                            visualDensity:
                                                VisualDensity.compact,
                                          ),
                                          IconButton(
                                            tooltip: '关闭',
                                            onPressed: saving ? null : close,
                                            icon: const Icon(
                                              Icons.close_rounded,
                                              size: 18,
                                            ),
                                            color: palette.textSecondary,
                                            visualDensity:
                                                VisualDensity.compact,
                                          ),
                                        ],
                                      ),
                                    ),
                                    Divider(height: 1, color: palette.border),

                                    // Target outbound & destination scene config
                                    Padding(
                                      padding: const EdgeInsets.fromLTRB(
                                        16,
                                        12,
                                        16,
                                        10,
                                      ),
                                      child: Container(
                                        padding: const EdgeInsets.all(12),
                                        decoration: BoxDecoration(
                                          color: palette.surface,
                                          borderRadius: BorderRadius.circular(
                                            12,
                                          ),
                                          border: Border.all(
                                            color: palette.border,
                                          ),
                                        ),
                                        child: Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.stretch,
                                          children: [
                                            Text(
                                              '指定出口线路',
                                              style: TextStyle(
                                                fontSize: 11,
                                                fontWeight: FontWeight.w600,
                                                color: palette.textSecondary,
                                              ),
                                            ),
                                            const SizedBox(height: 6),
                                            _targetField(
                                              const Key(
                                                'capture-outbound-picker',
                                              ),
                                              outbound,
                                              (picked) {
                                                if (picked == outbound ||
                                                    !dialogContext.mounted) {
                                                  return;
                                                }
                                                setDialogState(() {
                                                  outbound = picked;
                                                  if (mode == 'append') {
                                                    appendOutboundExplicitlyChanged =
                                                        true;
                                                    return;
                                                  }
                                                  newSceneOutbound = picked;
                                                  if (!nameTouched) {
                                                    nameController.text =
                                                        _defaultCaptureSceneName(
                                                          picked,
                                                        );
                                                  }
                                                });
                                              },
                                            ),
                                            const SizedBox(height: 10),
                                            Row(
                                              children: [
                                                _metricsSegmentPill(
                                                  key: const Key(
                                                    'capture-mode-new',
                                                  ),
                                                  label: '新建快捷场景',
                                                  selected: mode == 'new',
                                                  compact: true,
                                                  palette: palette,
                                                  onTap: () =>
                                                      setDialogState(() {
                                                        mode = 'new';
                                                        outbound =
                                                            newSceneOutbound;
                                                      }),
                                                ),
                                                if (_scenes.isNotEmpty)
                                                  _metricsSegmentPill(
                                                    key: const Key(
                                                      'capture-mode-append',
                                                    ),
                                                    label: '追加到已有场景',
                                                    selected: mode == 'append',
                                                    compact: true,
                                                    palette: palette,
                                                    onTap: () => setDialogState(
                                                      () {
                                                        if (mode == 'append') {
                                                          return;
                                                        }
                                                        mode = 'append';
                                                        appendSceneId ??=
                                                            '${_scenes.first['id']}';
                                                        syncAppendOutbound();
                                                      },
                                                    ),
                                                  ),
                                                const Spacer(),
                                                Row(
                                                  mainAxisSize:
                                                      MainAxisSize.min,
                                                  children: [
                                                    Text(
                                                      '立即开启',
                                                      style: TextStyle(
                                                        fontSize: 11,
                                                        color: palette
                                                            .textSecondary,
                                                      ),
                                                    ),
                                                    const SizedBox(width: 6),
                                                    ZnetSwitch(
                                                      key: const Key(
                                                        'capture-enable-immediately',
                                                      ),
                                                      value: enableImmediately,
                                                      width: 34,
                                                      height: 20,
                                                      onChanged: (v) =>
                                                          setDialogState(
                                                            () =>
                                                                enableImmediately =
                                                                    v,
                                                          ),
                                                    ),
                                                  ],
                                                ),
                                              ],
                                            ),
                                            const SizedBox(height: 8),
                                            if (mode == 'new')
                                              TextField(
                                                key: const Key(
                                                  'capture-scene-name',
                                                ),
                                                controller: nameController,
                                                onChanged: (_) =>
                                                    nameTouched = true,
                                                style: TextStyle(
                                                  fontSize: 12,
                                                  color: palette.textPrimary,
                                                ),
                                                decoration:
                                                    const InputDecoration(
                                                      hintText: '输入场景名称',
                                                      isDense: true,
                                                    ),
                                              )
                                            else
                                              DropdownButtonFormField<String>(
                                                key: const Key(
                                                  'capture-append-scene',
                                                ),
                                                initialValue: appendSceneId,
                                                isDense: true,
                                                items: [
                                                  for (final s in _scenes)
                                                    DropdownMenuItem<String>(
                                                      value: '${s['id']}',
                                                      child: Text(
                                                        '${s['name']}（${(s['rules'] as List?)?.length ?? 0} 条规则）',
                                                        overflow: TextOverflow
                                                            .ellipsis,
                                                        style: const TextStyle(
                                                          fontSize: 12,
                                                        ),
                                                      ),
                                                    ),
                                                ],
                                                onChanged: (value) {
                                                  if (value != null) {
                                                    setDialogState(() {
                                                      appendSceneId = value;
                                                      syncAppendOutbound();
                                                    });
                                                  }
                                                },
                                              ),
                                          ],
                                        ),
                                      ),
                                    ),

                                    // Filter & bulk actions
                                    Padding(
                                      padding: const EdgeInsets.fromLTRB(
                                        16,
                                        0,
                                        16,
                                        8,
                                      ),
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.stretch,
                                        children: [
                                          Row(
                                            children: [
                                              _metricsSegmentPill(
                                                key: const Key(
                                                  'capture-tab-all',
                                                ),
                                                label:
                                                    '全部 (${visibleApps.length + visibleDomains.length})',
                                                selected: filterTab == 'all',
                                                compact: true,
                                                palette: palette,
                                                onTap: () => setDialogState(
                                                  () => filterTab = 'all',
                                                ),
                                              ),
                                              _metricsSegmentPill(
                                                key: const Key(
                                                  'capture-tab-apps',
                                                ),
                                                label:
                                                    '应用 (${visibleApps.length})',
                                                selected: filterTab == 'apps',
                                                compact: true,
                                                palette: palette,
                                                onTap: () => setDialogState(
                                                  () => filterTab = 'apps',
                                                ),
                                              ),
                                              _metricsSegmentPill(
                                                key: const Key(
                                                  'capture-tab-domains',
                                                ),
                                                label:
                                                    '网站 (${visibleDomains.length})',
                                                selected:
                                                    filterTab == 'domains',
                                                compact: true,
                                                palette: palette,
                                                onTap: () => setDialogState(
                                                  () => filterTab = 'domains',
                                                ),
                                              ),
                                              const Spacer(),
                                              TextButton(
                                                key: const Key(
                                                  'capture-select-all',
                                                ),
                                                onPressed: loading
                                                    ? null
                                                    : selectAllVisible,
                                                style: TextButton.styleFrom(
                                                  visualDensity:
                                                      VisualDensity.compact,
                                                  padding:
                                                      const EdgeInsets.symmetric(
                                                        horizontal: 8,
                                                      ),
                                                ),
                                                child: const Text(
                                                  '全选',
                                                  style: TextStyle(
                                                    fontSize: 11.5,
                                                  ),
                                                ),
                                              ),
                                              TextButton(
                                                key: const Key(
                                                  'capture-clear-all',
                                                ),
                                                onPressed: totalSelected == 0
                                                    ? null
                                                    : clearSelection,
                                                style: TextButton.styleFrom(
                                                  visualDensity:
                                                      VisualDensity.compact,
                                                  padding:
                                                      const EdgeInsets.symmetric(
                                                        horizontal: 8,
                                                      ),
                                                ),
                                                child: const Text(
                                                  '清空',
                                                  style: TextStyle(
                                                    fontSize: 11.5,
                                                  ),
                                                ),
                                              ),
                                            ],
                                          ),
                                          const SizedBox(height: 6),
                                          Row(
                                            children: [
                                              Expanded(
                                                child: TextField(
                                                  key: const Key(
                                                    'capture-search',
                                                  ),
                                                  controller: searchController,
                                                  onChanged: (v) =>
                                                      setDialogState(
                                                        () => query = v,
                                                      ),
                                                  style: TextStyle(
                                                    fontSize: 12,
                                                    color: palette.textPrimary,
                                                  ),
                                                  decoration:
                                                      const InputDecoration(
                                                        hintText:
                                                            '搜索应用名、网站域名或子域名...',
                                                        prefixIcon: Icon(
                                                          Icons.search_rounded,
                                                          size: 16,
                                                        ),
                                                        isDense: true,
                                                      ),
                                                ),
                                              ),
                                              if (systemCount > 0) ...[
                                                const SizedBox(width: 8),
                                                InkWell(
                                                  key: const Key(
                                                    'capture-toggle-system',
                                                  ),
                                                  borderRadius:
                                                      BorderRadius.circular(8),
                                                  onTap: () => setDialogState(
                                                    () => showSystem =
                                                        !showSystem,
                                                  ),
                                                  child: Padding(
                                                    padding:
                                                        const EdgeInsets.symmetric(
                                                          horizontal: 4,
                                                          vertical: 4,
                                                        ),
                                                    child: Row(
                                                      mainAxisSize:
                                                          MainAxisSize.min,
                                                      children: [
                                                        SizedBox(
                                                          width: 18,
                                                          height: 18,
                                                          child: Checkbox(
                                                            value: showSystem,
                                                            onChanged: (v) =>
                                                                setDialogState(
                                                                  () =>
                                                                      showSystem =
                                                                          v ==
                                                                          true,
                                                                ),
                                                            visualDensity:
                                                                VisualDensity
                                                                    .compact,
                                                          ),
                                                        ),
                                                        const SizedBox(
                                                          width: 4,
                                                        ),
                                                        Text(
                                                          '系统进程 ($systemCount)',
                                                          style: TextStyle(
                                                            fontSize: 11,
                                                            color: palette
                                                                .textSecondary,
                                                          ),
                                                        ),
                                                      ],
                                                    ),
                                                  ),
                                                ),
                                              ],
                                            ],
                                          ),
                                        ],
                                      ),
                                    ),
                                    Divider(height: 1, color: palette.border),

                                    // Candidates list
                                    Expanded(
                                      child: loading
                                          ? const Center(
                                              child: Column(
                                                mainAxisSize: MainAxisSize.min,
                                                children: [
                                                  CircularProgressIndicator(
                                                    strokeWidth: 2,
                                                  ),
                                                  SizedBox(height: 10),
                                                  Text(
                                                    '正在扫描活跃应用、连接与浏览器标签页...',
                                                    style: TextStyle(
                                                      fontSize: 12,
                                                    ),
                                                  ),
                                                ],
                                              ),
                                            )
                                          : scanError != null
                                          ? Center(
                                              child: Padding(
                                                padding: const EdgeInsets.all(
                                                  24,
                                                ),
                                                child: Text(
                                                  '扫描失败：$scanError',
                                                  style: TextStyle(
                                                    fontSize: 12,
                                                    color: palette.amber,
                                                  ),
                                                ),
                                              ),
                                            )
                                          : (visibleApps.isEmpty &&
                                                visibleDomains.isEmpty)
                                          ? Center(
                                              child: Padding(
                                                padding: const EdgeInsets.all(
                                                  24,
                                                ),
                                                child: Text(
                                                  '暂未发现匹配的应用或网站。\n可以先打开想分流的网页/应用，再点击右上角重新扫描。',
                                                  textAlign: TextAlign.center,
                                                  style: TextStyle(
                                                    fontSize: 12,
                                                    color: palette.textMuted,
                                                  ),
                                                ),
                                              ),
                                            )
                                          : ListView(
                                              padding:
                                                  const EdgeInsets.fromLTRB(
                                                    16,
                                                    10,
                                                    16,
                                                    14,
                                                  ),
                                              children: [
                                                if (showApps &&
                                                    visibleApps.isNotEmpty) ...[
                                                  _captureSectionHeader(
                                                    '正在使用的应用 (${visibleApps.length})',
                                                    '按进程名整应用分流，自动覆盖该 App 的全部关联域名与 IP',
                                                    palette,
                                                  ),
                                                  const SizedBox(height: 6),
                                                  for (final app in visibleApps)
                                                    _captureAppRow(
                                                      app: app,
                                                      selected: selectedAppRules
                                                          .contains(app.rule),
                                                      palette: palette,
                                                      onToggle: () =>
                                                          setDialogState(() {
                                                            if (!selectedAppRules
                                                                .add(
                                                                  app.rule,
                                                                )) {
                                                              selectedAppRules
                                                                  .remove(
                                                                    app.rule,
                                                                  );
                                                            }
                                                          }),
                                                    ),
                                                  const SizedBox(height: 12),
                                                ],
                                                if (showDomains &&
                                                    visibleDomains
                                                        .isNotEmpty) ...[
                                                  _captureSectionHeader(
                                                    '正在使用的网站 (${visibleDomains.length})',
                                                    '普通网站按根域名归并，共享托管网站按租户归并，平台域名精确匹配',
                                                    palette,
                                                  ),
                                                  const SizedBox(height: 6),
                                                  for (final domain
                                                      in visibleDomains)
                                                    _captureDomainRow(
                                                      domain: domain,
                                                      selected:
                                                          selectedDomainRules
                                                              .contains(
                                                                domain.rule,
                                                              ),
                                                      palette: palette,
                                                      onToggle: () =>
                                                          setDialogState(() {
                                                            if (!selectedDomainRules
                                                                .add(
                                                                  domain.rule,
                                                                )) {
                                                              selectedDomainRules
                                                                  .remove(
                                                                    domain.rule,
                                                                  );
                                                            }
                                                          }),
                                                    ),
                                                ],
                                              ],
                                            ),
                                    ),

                                    // Footer bar
                                    if (submitError != null)
                                      Padding(
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 16,
                                          vertical: 4,
                                        ),
                                        child: Text(
                                          submitError!,
                                          key: const Key('capture-save-error'),
                                          maxLines: 2,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            color: Theme.of(
                                              dialogContext,
                                            ).colorScheme.error,
                                            fontSize: 12,
                                          ),
                                        ),
                                      ),
                                    Divider(height: 1, color: palette.border),
                                    Padding(
                                      padding: const EdgeInsets.fromLTRB(
                                        16,
                                        12,
                                        16,
                                        14,
                                      ),
                                      child: Row(
                                        children: [
                                          Expanded(
                                            child: Text(
                                              '已选 ${selectedAppRules.length} 个应用 · ${selectedDomainRules.length} 个网站',
                                              style: monoStyle(
                                                fontSize: 11,
                                                color: palette.textSecondary,
                                              ),
                                            ),
                                          ),
                                          FilledButton.icon(
                                            key: const Key(
                                              'capture-apply-button',
                                            ),
                                            onPressed:
                                                saving ||
                                                    loading ||
                                                    totalSelected == 0
                                                ? null
                                                : apply,
                                            icon: const Icon(
                                              Icons.check_rounded,
                                              size: 16,
                                            ),
                                            label: Text(
                                              enableImmediately
                                                  ? '一键应用并生效 ($totalSelected)'
                                                  : '保存为场景 ($totalSelected)',
                                            ),
                                          ),
                                        ],
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            );
                          },
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            );
          },
        ),
      ),
    );
  }

  Widget _captureSectionHeader(
    String title,
    String subtitle,
    ZnetPalette palette,
  ) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        title,
        style: TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w600,
          color: palette.textPrimary,
        ),
      ),
      const SizedBox(height: 2),
      Text(
        subtitle,
        style: TextStyle(fontSize: 10.5, color: palette.textMuted),
      ),
    ],
  );

  Widget _captureAppRow({
    required _CapturedApp app,
    required bool selected,
    required ZnetPalette palette,
    required VoidCallback onToggle,
  }) => Padding(
    padding: const EdgeInsets.only(bottom: 6),
    child: Material(
      color: selected ? palette.accentSoft : palette.surface,
      borderRadius: BorderRadius.circular(10),
      child: InkWell(
        key: Key('capture-app-${app.name}'),
        borderRadius: BorderRadius.circular(10),
        onTap: onToggle,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: selected ? palette.accentBorder : palette.border,
            ),
          ),
          child: Row(
            children: [
              SizedBox(
                width: 20,
                height: 20,
                child: Checkbox(
                  value: selected,
                  onChanged: (_) => onToggle(),
                  visualDensity: VisualDensity.compact,
                ),
              ),
              const SizedBox(width: 8),
              Icon(
                Icons.apps_rounded,
                size: 16,
                color: selected ? palette.accent : palette.textSecondary,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Flexible(
                          child: Text(
                            app.name,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: palette.textPrimary,
                            ),
                          ),
                        ),
                        if (app.activeConns > 0) ...[
                          const SizedBox(width: 6),
                          _microTag('${app.activeConns} 活跃', palette.accent),
                        ],
                        if (app.currentOutbound != null &&
                            app.currentOutbound!.isNotEmpty) ...[
                          const SizedBox(width: 4),
                          _microTag(
                            '→ ${app.currentOutbound}',
                            palette.textSecondary,
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 3),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            app.rule,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 10,
                              color: palette.textMuted,
                            ),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Text(
                          app.sources.map(_sourceLabel).join(' · '),
                          style: TextStyle(
                            fontSize: 9.5,
                            color: palette.textMuted,
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    ),
  );

  Widget _captureDomainRow({
    required _CapturedDomain domain,
    required bool selected,
    required ZnetPalette palette,
    required VoidCallback onToggle,
  }) => Padding(
    padding: const EdgeInsets.only(bottom: 6),
    child: Material(
      color: selected ? palette.accentSoft : palette.surface,
      borderRadius: BorderRadius.circular(10),
      child: InkWell(
        key: Key('capture-domain-${domain.domain}'),
        borderRadius: BorderRadius.circular(10),
        onTap: onToggle,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: selected ? palette.accentBorder : palette.border,
            ),
          ),
          child: Row(
            children: [
              SizedBox(
                width: 20,
                height: 20,
                child: Checkbox(
                  value: selected,
                  onChanged: (_) => onToggle(),
                  visualDensity: VisualDensity.compact,
                ),
              ),
              const SizedBox(width: 8),
              Icon(
                Icons.public_rounded,
                size: 16,
                color: selected ? palette.accent : palette.textSecondary,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Flexible(
                          child: Text(
                            domain.domain,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: palette.textPrimary,
                            ),
                          ),
                        ),
                        if (domain.activeConns > 0) ...[
                          const SizedBox(width: 6),
                          _microTag('${domain.activeConns} 活跃', palette.accent),
                        ],
                        if (domain.currentOutbound != null &&
                            domain.currentOutbound!.isNotEmpty) ...[
                          const SizedBox(width: 4),
                          _microTag(
                            '→ ${domain.currentOutbound}',
                            palette.textSecondary,
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 3),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            domain.subdomains.isEmpty
                                ? domain.rule
                                : '${domain.rule} · 含 ${domain.subdomains.take(2).join(', ')}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 10,
                              color: palette.textMuted,
                            ),
                          ),
                        ),
                        const SizedBox(width: 6),
                        Text(
                          domain.sources.map(_sourceLabel).join(' · '),
                          style: TextStyle(
                            fontSize: 9.5,
                            color: palette.textMuted,
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    ),
  );
}
