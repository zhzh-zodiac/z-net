import 'package:flutter/material.dart';

import 'daemon_client.dart';
import 'latency.dart';
import 'services/platform_capabilities.dart';
import 'target_picker.dart';
import 'theme.dart';

String? subscriptionRefreshWarning(Map<String, dynamic> result) {
  final failures = DaemonProtocol.objects(result['failures'] ?? const []);
  if (failures.isEmpty) return null;
  final details = failures.map((failure) => failure['error']).join('；');
  return '部分订阅刷新失败：$details';
}

String subscriptionSummary(Map<String, dynamic> sub) =>
    '已导入 ${sub['node_count']} 节点 · ${DaemonProtocol.objects(sub['regions'] ?? []).length} 地区 · 跳过 ${sub['skipped_count']}'
    '${sub['import_rules'] == false ? '' : ' · 规则: 直连 ${sub['direct_rule_count'] ?? 0} / 代理 ${sub['proxy_rule_count'] ?? 0}'}';

Future<void> showSubscriptionImport(
  BuildContext context,
  DaemonClient client,
  VoidCallback changed, {
  bool remoteMode = false,
  VoidCallback? verifySession,
}) async {
  final messenger = ScaffoldMessenger.maybeOf(context);
  var offline = false;
  var showAdvanced = false;
  var id = '';
  var name = '';
  var content = '';
  var policy = 'auto';
  var proxy = '';
  var include = '';
  var exclude = '';
  var regions = true;
  var importRules = !remoteMode;
  var busy = false;
  var saved = false;
  String? error;
  final autoId = 'import-${DateTime.now().microsecondsSinceEpoch}';

  InputDecoration fieldDecoration(
    BuildContext context, {
    required String label,
    String? hint,
  }) {
    final c = ZnetColors.of(context);
    return InputDecoration(
      labelText: label,
      hintText: hint,
      isDense: true,
      filled: true,
      fillColor: c.bg.withValues(alpha: 0.65),
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
      floatingLabelBehavior: FloatingLabelBehavior.always,
      labelStyle: TextStyle(fontSize: 12, color: c.textSecondary),
      hintStyle: TextStyle(fontSize: 12.5, color: c.textMuted),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: c.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: c.accent, width: 1.2),
      ),
    );
  }

  await showDialog<void>(
    context: context,
    barrierDismissible: true,
    builder: (dialogContext) => StatefulBuilder(
      builder: (dialogContext, update) {
        final c = ZnetColors.of(dialogContext);
        return PopScope(
          canPop: !busy,
          child: Dialog(
            key: const Key('subscription-import-dialog'),
            backgroundColor: c.surface,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(16),
              side: BorderSide(color: c.border),
            ),
            insetPadding: const EdgeInsets.symmetric(
              horizontal: 24,
              vertical: 24,
            ),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 500),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(22, 18, 22, 18),
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  '导入订阅',
                                  style: TextStyle(
                                    fontSize: 16,
                                    fontWeight: FontWeight.w600,
                                    color: c.textPrimary,
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  '支持 Clash YAML、Base64 订阅链接或单节点 URI',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: c.textMuted,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          IconButton(
                            tooltip: '关闭',
                            visualDensity: VisualDensity.compact,
                            onPressed: busy
                                ? null
                                : () => Navigator.of(dialogContext).pop(),
                            icon: Icon(
                              Icons.close,
                              size: 18,
                              color: c.textMuted,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 16),
                      Container(
                        padding: const EdgeInsets.all(3),
                        decoration: BoxDecoration(
                          color: c.bg,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: c.border),
                        ),
                        child: Row(
                          children: [
                            for (final item in [
                              (false, '订阅链接'),
                              (true, '离线文本 / 单节点'),
                            ])
                              Expanded(
                                child: InkWell(
                                  borderRadius: BorderRadius.circular(7),
                                  onTap: busy
                                      ? null
                                      : () => update(() {
                                          if (offline != item.$1) {
                                            offline = item.$1;
                                            content = '';
                                            error = null;
                                          }
                                        }),
                                  child: AnimatedContainer(
                                    duration: const Duration(milliseconds: 140),
                                    padding: const EdgeInsets.symmetric(
                                      vertical: 7,
                                    ),
                                    decoration: BoxDecoration(
                                      color: offline == item.$1
                                          ? c.accentSoft
                                          : Colors.transparent,
                                      borderRadius: BorderRadius.circular(7),
                                      border: Border.all(
                                        color: offline == item.$1
                                            ? c.accentBorder
                                            : Colors.transparent,
                                      ),
                                    ),
                                    child: Text(
                                      item.$2,
                                      textAlign: TextAlign.center,
                                      style: TextStyle(
                                        fontSize: 12.5,
                                        fontWeight: offline == item.$1
                                            ? FontWeight.w600
                                            : FontWeight.w500,
                                        color: offline == item.$1
                                            ? c.accent
                                            : c.textSecondary,
                                      ),
                                    ),
                                  ),
                                ),
                              ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 18),
                      TextFormField(
                        key: ValueKey('subscription-content-$offline'),
                        minLines: offline ? 5 : 1,
                        maxLines: offline ? 8 : 1,
                        style: monoStyle(fontSize: 12.5, color: c.textPrimary),
                        decoration: fieldDecoration(
                          dialogContext,
                          label: offline ? '订阅内容 / 节点链接' : '订阅 URL',
                          hint: offline
                              ? '粘贴 Base64 / Clash YAML / anytls:// / ss:// / trojan:// / vless://'
                              : 'https://example.com/sub/...',
                        ),
                        onChanged: (v) => update(() => content = v),
                      ),
                      const SizedBox(height: 14),
                      if (PlatformScope.mobile(dialogContext) &&
                          hasProcessRule(content))
                        const Chip(label: Text('移动端不兼容进程规则')),
                      Row(
                        children: [
                          Expanded(
                            child: TextFormField(
                              key: const Key('subscription-name'),
                              style: TextStyle(
                                fontSize: 13,
                                color: c.textPrimary,
                              ),
                              decoration: fieldDecoration(
                                dialogContext,
                                label: '名称（可选）',
                                hint: '如 一帆云',
                              ),
                              onChanged: (v) => name = v,
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: TextFormField(
                              key: const Key('subscription-id'),
                              style: monoStyle(
                                fontSize: 12.5,
                                color: c.textPrimary,
                              ),
                              decoration: fieldDecoration(
                                dialogContext,
                                label: 'ID（可选）',
                                hint: '字母/数字/-/_',
                              ),
                              onChanged: (v) => id = v,
                            ),
                          ),
                        ],
                      ),
                      if (!offline) ...[
                        const SizedBox(height: 14),
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 10,
                          ),
                          decoration: BoxDecoration(
                            color: c.bg.withValues(alpha: 0.55),
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: c.border),
                          ),
                          child: Row(
                            children: [
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      '按地区自动分组',
                                      style: TextStyle(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w500,
                                        color: c.textPrimary,
                                      ),
                                    ),
                                    const SizedBox(height: 2),
                                    Text(
                                      '自动拆分香港 / 新加坡 / 台湾等地区子组供场景绑定',
                                      style: TextStyle(
                                        fontSize: 11.5,
                                        color: c.textMuted,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 12),
                              ZnetSwitch(
                                value: regions,
                                onChanged: busy
                                    ? null
                                    : (v) => update(() => regions = v),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(height: 10),
                        InkWell(
                          borderRadius: BorderRadius.circular(8),
                          onTap: busy
                              ? null
                              : () =>
                                    update(() => showAdvanced = !showAdvanced),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 4,
                              vertical: 6,
                            ),
                            child: Row(
                              children: [
                                Icon(
                                  showAdvanced
                                      ? Icons.expand_more
                                      : Icons.chevron_right,
                                  size: 16,
                                  color: c.textSecondary,
                                ),
                                const SizedBox(width: 4),
                                Text(
                                  '高级选项（拉取策略 · 正则过滤）',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: c.textSecondary,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                        if (showAdvanced) ...[
                          const SizedBox(height: 10),
                          DropdownButtonFormField<String>(
                            initialValue: policy,
                            style: TextStyle(
                              fontSize: 13,
                              color: c.textPrimary,
                            ),
                            dropdownColor: c.surface,
                            decoration: fieldDecoration(
                              dialogContext,
                              label: '拉取策略',
                            ),
                            items: const [
                              DropdownMenuItem(
                                value: 'auto',
                                child: Text('auto（直连优先，失败回退代理）'),
                              ),
                              DropdownMenuItem(
                                value: 'direct',
                                child: Text('direct（仅物理网卡直连）'),
                              ),
                              DropdownMenuItem(
                                value: 'proxy',
                                child: Text('proxy（指定前置代理线路）'),
                              ),
                            ],
                            onChanged: busy
                                ? null
                                : (v) => update(() => policy = v!),
                          ),
                          if (policy == 'proxy') ...[
                            const SizedBox(height: 12),
                            TextFormField(
                              style: monoStyle(
                                fontSize: 12.5,
                                color: c.textPrimary,
                              ),
                              decoration: fieldDecoration(
                                dialogContext,
                                label: '代理线路名',
                                hint: '如 openclash',
                              ),
                              onChanged: (v) => proxy = v,
                            ),
                          ],
                          const SizedBox(height: 12),
                          Row(
                            children: [
                              Expanded(
                                child: TextFormField(
                                  style: monoStyle(
                                    fontSize: 12,
                                    color: c.textPrimary,
                                  ),
                                  decoration: fieldDecoration(
                                    dialogContext,
                                    label: '包含正则（可选）',
                                    hint: '如 香港|新加坡',
                                  ),
                                  onChanged: (v) => include = v,
                                ),
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: TextFormField(
                                  style: monoStyle(
                                    fontSize: 12,
                                    color: c.textPrimary,
                                  ),
                                  decoration: fieldDecoration(
                                    dialogContext,
                                    label: '排除正则（可选）',
                                    hint: '默认过滤流量/到期',
                                  ),
                                  onChanged: (v) => exclude = v,
                                ),
                              ),
                            ],
                          ),
                        ],
                      ],
                      if (!remoteMode)
                        SwitchListTile(
                          key: const Key('subscription-import-rules'),
                          contentPadding: EdgeInsets.zero,
                          title: const Text('导入订阅分流规则'),
                          value: importRules,
                          onChanged: busy
                              ? null
                              : (value) => update(() => importRules = value),
                        ),
                      if (error != null) ...[
                        const SizedBox(height: 12),
                        Builder(
                          builder: (context) {
                            final errColor = Theme.of(
                              context,
                            ).colorScheme.error;
                            return Container(
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: errColor.withValues(alpha: 0.10),
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(
                                  color: errColor.withValues(alpha: 0.35),
                                ),
                              ),
                              child: SelectableText(
                                error!,
                                style: monoStyle(fontSize: 12, color: errColor),
                              ),
                            );
                          },
                        ),
                      ],
                      const SizedBox(height: 18),
                      Row(
                        mainAxisAlignment: MainAxisAlignment.end,
                        children: [
                          TextButton(
                            onPressed: busy
                                ? null
                                : () => Navigator.of(dialogContext).pop(),
                            child: const Text('取消'),
                          ),
                          const SizedBox(width: 8),
                          FilledButton(
                            key: const Key('subscription-import-submit'),
                            onPressed: busy || saved
                                ? null
                                : () async {
                                    if (busy || saved) return;
                                    update(() {
                                      busy = true;
                                      error = null;
                                    });
                                    try {
                                      verifySession?.call();
                                      final key = id.trim().isEmpty
                                          ? autoId
                                          : id.trim();
                                      if (offline) {
                                        await client.subscriptionImportText(
                                          id: key,
                                          name: name.trim().isEmpty
                                              ? null
                                              : name.trim(),
                                          content: content,
                                          importRules: importRules,
                                        );
                                      } else {
                                        await client.subscriptionUpsert({
                                          'id': key,
                                          'name': name.trim().isEmpty
                                              ? key
                                              : name.trim(),
                                          'url': content.trim(),
                                          'fetch_policy': policy == 'proxy'
                                              ? 'proxy:${proxy.trim()}'
                                              : policy,
                                          'region_groups': regions,
                                          'import_rules': importRules,
                                          if (include.isNotEmpty)
                                            'include_regex': include,
                                          if (exclude.isNotEmpty)
                                            'exclude_regex': exclude,
                                        });
                                      }
                                      saved = true;
                                      verifySession?.call();
                                      final sub =
                                          (await client.subscriptionList())
                                              .firstWhere(
                                                (s) => s['id'] == key,
                                              );
                                      verifySession?.call();
                                      changed();
                                      final skipped = DaemonProtocol.objects(
                                        sub['skipped'] ?? [],
                                      );
                                      final detail = skipped.isEmpty
                                          ? subscriptionSummary(sub)
                                          : '${subscriptionSummary(sub)}（${skipped.map((s) => '${s['protocol']}: ${s['reason']}').join('；')}）';
                                      if (dialogContext.mounted) {
                                        Navigator.of(dialogContext).pop();
                                      }
                                      messenger?.showSnackBar(
                                        SnackBar(
                                          content: Text(detail),
                                          behavior: SnackBarBehavior.floating,
                                        ),
                                      );
                                    } catch (e) {
                                      if (dialogContext.mounted) {
                                        update(() {
                                          error = saved
                                              ? '已保存，请关闭并重新读取订阅。$e'
                                              : '$e';
                                          busy = false;
                                        });
                                      }
                                    }
                                  },
                            child: Text(
                              busy
                                  ? '导入中…'
                                  : saved
                                  ? '已保存'
                                  : '导入',
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
      },
    ),
  );
}

Future<void> showSubscriptionDetail(
  BuildContext context,
  DaemonClient client,
  Map<String, dynamic> initial,
  VoidCallback changed, {
  required LatencyController latency,
  bool remoteMode = false,
  String? currentExit,
  Future<bool> Function(String)? guardExit,
  VoidCallback? verifySession,
  List<String> sharedReferences = const [],
  VoidCallback? onOpenSharing,
}) async {
  await showDialog<void>(
    context: context,
    builder: (dialogContext) =>
        liveSubscriptionDialog(latency, initial['id'] as String, (sub) {
          final c = ZnetColors.of(dialogContext);
          final screen = MediaQuery.sizeOf(dialogContext);
          return Dialog(
            backgroundColor: c.surface,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(16),
              side: BorderSide(color: c.border),
            ),
            insetPadding: const EdgeInsets.symmetric(
              horizontal: 24,
              vertical: 24,
            ),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: 680,
                maxHeight: (screen.height * 0.84).clamp(420.0, 780.0),
              ),
              child: SubscriptionDetail(
                latency: latency,
                client: client,
                subscription: sub,
                changed: changed,
                remoteMode: remoteMode,
                currentExit: currentExit,
                guardExit: guardExit,
                verifySession: verifySession,
                sharedReferences: sharedReferences,
                onOpenSharing: onOpenSharing,
              ),
            ),
          );
        }),
  );
}

class SubscriptionDetail extends StatefulWidget {
  const SubscriptionDetail({
    required this.latency,
    super.key,
    required this.client,
    required this.subscription,
    required this.changed,
    this.remoteMode = false,
    this.currentExit,
    this.guardExit,
    this.verifySession,
    this.sharedReferences = const [],
    this.onOpenSharing,
  });
  final bool remoteMode;
  final DaemonClient client;
  final LatencyController latency;
  final Map<String, dynamic> subscription;
  final VoidCallback changed;
  final String? currentExit;
  final Future<bool> Function(String)? guardExit;
  final VoidCallback? verifySession;
  final List<String> sharedReferences;
  final VoidCallback? onOpenSharing;
  @override
  State<SubscriptionDetail> createState() => _SubscriptionDetailState();
}

class _SubscriptionDetailState extends State<SubscriptionDetail> {
  final ScrollController _scrollController = ScrollController();
  Map<String, dynamic> get sub => widget.subscription;
  late String? region = targetSubscriptionId(currentExit ?? '') == sub['id']
      ? targetRegion(currentExit!)
      : null;
  late String? currentExit = widget.currentExit;
  String? feedback;
  String query = '';
  String? error;
  bool busy = false;

  @override
  void didUpdateWidget(SubscriptionDetail oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (region != null &&
        !subscriptionRegions(sub).any((r) => r['code'] == region)) {
      region = null;
    }
  }

  @override
  void dispose() {
    _scrollController.dispose();
    super.dispose();
  }

  String get group => 'sub:${sub['id']}${region == null ? '' : ':$region'}';
  bool get manual => region == null
      ? sub['select_mode'] == 'manual-select'
      : (sub['region_selections'] as Map? ?? {}).containsKey(region);
  String? get selected => subscriptionLockedNode(sub, region);

  Future<void> selectNode([Map<String, dynamic>? node]) => act(
    () async {
      await widget.client.subscriptionSelect(
        id: '${sub['id']}',
        region: region,
        mode: node == null ? 'auto-urltest' : 'manual-select',
        node: node?['outbound_name'] as String?,
      );
    },
    message: [
      node == null ? '已切回自动选优' : '已锁定为「${node['raw_name']}」',
      region == null ? '订阅全局' : '区域 $region',
      if (widget.currentExit != null)
        currentExit == group ? '当前默认出口使用此范围' : '默认出口未选择此范围',
    ].join(' · '),
  );

  num? nodeLatency(Map<String, dynamic> node) =>
      widget.latency[node['outbound_name'] as String]?.ms;

  Future<void> act(Future<void> Function() run, {String? message}) async {
    if (busy) return;
    setState(() {
      busy = true;
      error = null;
      feedback = null;
    });
    try {
      widget.verifySession?.call();
      await run();
      if (!mounted) return;
      widget.verifySession?.call();
      List<Map<String, dynamic>> subs;
      try {
        subs = await widget.client.subscriptionList();
      } catch (e) {
        if (mounted) {
          widget.verifySession?.call();
          widget.changed();
          setState(() => error = '已保存，刷新失败：$e');
        }
        return;
      }
      if (!mounted) return;
      widget.verifySession?.call();
      widget.changed();
      widget.latency.syncSubscriptions(subs);
      setState(() => feedback = message);
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  String date(dynamic millis) => millis is num
      ? DateTime.fromMillisecondsSinceEpoch(
          millis.toInt(),
        ).toLocal().toString().split('.').first
      : '—';
  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.latency,
    builder: (context, _) => _detail(context),
  );

  Widget _detail(BuildContext context) {
    final palette = ZnetColors.of(context);
    final info = sub['userinfo'] as Map? ?? {};
    final used =
        ((info['upload'] as num?) ?? 0) + ((info['download'] as num?) ?? 0);
    final total = info['total'] as num?;
    final allNodes = subscriptionNodes(sub);
    final scopeNodes = allNodes.where(
      (n) => region == null || n['region_code'] == region,
    );
    final matches = targetMatcher(query);
    final nodes = scopeNodes
        .where((n) => matches(nodeSearchFields(n)))
        .toList();
    final locked = selected;
    final effectiveNode = manual
        ? scopeNodes
              .where((node) => node['outbound_name'] == locked)
              .firstOrNull
        : fastestSubscriptionNode(scopeNodes, nodeLatency);
    final ms = effectiveNode == null ? null : nodeLatency(effectiveNode);
    final effectiveName = manual && locked != null
        ? subscriptionNodeName(locked, effectiveNode)
        : effectiveNode?['raw_name'];
    final value = [
      if (effectiveName != null) '$effectiveName',
      if (ms != null) '$ms ms',
    ].join(' · ');
    final scope = subscriptionRegionLabel(sub, region);
    final summary =
        subscriptionGroupSummary(widget.latency[group], scopeNodes) ??
        (value.isEmpty ? '暂无测速结果' : '已测最低 · $value');
    final defaultTarget = locked ?? group;
    final isDefault = currentExit == defaultTarget || currentExit == group;
    final header = SliverToBoxAdapter(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '${sub['name']}',
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w600,
                        color: palette.textPrimary,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '${sub['url_masked']}',
                      style: monoStyle(fontSize: 11, color: palette.textMuted),
                    ),
                  ],
                ),
              ),
              IconButton(
                tooltip: '关闭详情',
                visualDensity: VisualDensity.compact,
                onPressed: () => Navigator.pop(context),
                icon: Icon(Icons.close, size: 18, color: palette.textMuted),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (total != null && total > 0) ...[
            LinearProgressIndicator(
              value: (used / total).clamp(0, 1),
              minHeight: 3,
            ),
            const SizedBox(height: 6),
          ],
          Text(
            '${(used / 1073741824).toStringAsFixed(1)} / ${total == null ? '—' : (total / 1073741824).toStringAsFixed(1)} GiB · 到期 ${date(info['expire'] is num ? (info['expire'] as num) * 1000 : null)}',
            style: monoStyle(fontSize: 11),
          ),
          Text(
            '更新 ${date(sub['fetched_at_millis'])}',
            style: monoStyle(fontSize: 11, color: palette.textMuted),
          ),
          if (widget.sharedReferences.isNotEmpty)
            ListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              title: Text(
                '以下共享出口仍在使用此订阅，暂不能删除 · ${widget.sharedReferences.join('、')}',
              ),
              trailing: widget.onOpenSharing == null
                  ? null
                  : const Icon(Icons.chevron_right),
              onTap: busy || widget.onOpenSharing == null
                  ? null
                  : () {
                      Navigator.pop(context);
                      widget.onOpenSharing!();
                    },
            ),
          if (!widget.remoteMode)
            SwitchListTile(
              key: const Key('subscription-edit-import-rules'),
              contentPadding: EdgeInsets.zero,
              title: const Text('导入订阅分流规则'),
              value: sub['import_rules'] != false,
              onChanged: busy
                  ? null
                  : (enabled) => act(() async {
                      await widget.client.subscriptionSetImportRules(
                        '${sub['id']}',
                        enabled,
                      );
                    }),
            ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            children: [
              TextButton.icon(
                onPressed: busy
                    ? null
                    : () => act(() async {
                        final result = await widget.client.subscriptionRefresh(
                          id: '${sub['id']}',
                        );
                        if (mounted) {
                          setState(
                            () => error = subscriptionRefreshWarning(result),
                          );
                        }
                      }),
                icon: const Icon(Icons.refresh, size: 16),
                label: const Text('刷新订阅'),
              ),
              if (!widget.remoteMode)
                TextButton(
                  onPressed: busy || isDefault || widget.guardExit == null
                      ? null
                      : () async {
                          if (busy) return;
                          setState(() {
                            busy = true;
                            error = null;
                            feedback = null;
                          });
                          try {
                            widget.verifySession?.call();
                            final saved = await widget.guardExit!(
                              defaultTarget,
                            );
                            if (mounted && saved) {
                              setState(() {
                                currentExit = defaultTarget;
                                feedback = '已设为默认出口';
                              });
                            }
                          } catch (e) {
                            if (mounted) setState(() => error = '$e');
                          } finally {
                            if (mounted) setState(() => busy = false);
                          }
                        },
                  child: Text(isDefault ? '✓ 当前默认出口' : '设为默认出口'),
                ),
              TextButton(
                style: TextButton.styleFrom(
                  foregroundColor: Theme.of(context).colorScheme.error,
                ),
                onPressed: busy || widget.sharedReferences.isNotEmpty
                    ? null
                    : () async {
                        if (busy) return;
                        setState(() {
                          busy = true;
                          error = null;
                        });
                        try {
                          widget.verifySession?.call();
                          final confirmed = await showDialog<bool>(
                            context: context,
                            builder: (dialog) => AlertDialog(
                              title: Text('删除订阅「${sub['name']}」？'),
                              content: const Text('此订阅的节点与订阅场景组将被移除。'),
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
                          );
                          if (!mounted) return;
                          if (confirmed != true) {
                            setState(() => busy = false);
                            return;
                          }
                          widget.verifySession?.call();
                          await widget.client.subscriptionDelete(
                            '${sub['id']}',
                          );
                          if (!mounted) return;
                          widget.verifySession?.call();
                          widget.changed();
                          if (context.mounted) Navigator.pop(context);
                        } catch (e) {
                          if (mounted) {
                            setState(() {
                              error = '$e';
                              busy = false;
                            });
                          }
                        }
                      },
                child: const Text('删除订阅'),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Container(
            key: const Key('subscription-effective-status'),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
            decoration: BoxDecoration(
              color: palette.accentSoft,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: palette.accentBorder),
            ),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    manual
                        ? '$scope · 📌 已锁定节点：${value.isEmpty ? '未知节点' : value}'
                        : '$scope · ⚡ 自动选优（$summary）',
                  ),
                ),
                if (manual)
                  TextButton(
                    onPressed: busy ? null : () => selectNode(),
                    child: const Text('恢复自动'),
                  ),
              ],
            ),
          ),
          if (feedback != null)
            Semantics(
              liveRegion: true,
              child: Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(feedback!, style: TextStyle(color: palette.accent)),
              ),
            ),
          Wrap(
            spacing: 6,
            runSpacing: 4,
            children: [
              for (final r in [
                {'code': null, 'label': '全部'},
                if (sub['region_groups'] == true)
                  ...DaemonProtocol.objects(sub['regions'] ?? []),
              ])
                TextButton(
                  key: Key('subscription-region-${r['code'] ?? 'all'}'),
                  style: TextButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    backgroundColor: region == r['code']
                        ? palette.accentSoft
                        : null,
                    foregroundColor: region == r['code']
                        ? palette.accent
                        : palette.textSecondary,
                  ),
                  onPressed: busy
                      ? null
                      : () => setState(() => region = r['code'] as String?),
                  child: Text('${r['label']}'),
                ),
            ],
          ),
          const SizedBox(height: 8),
          TextField(
            key: const Key('subscription-search'),
            decoration: InputDecoration(
              hintText: '搜索节点',
              isDense: true,
              filled: true,
              fillColor: palette.bg.withValues(alpha: 0.65),
              prefixIcon: const Icon(Icons.search, size: 16),
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 10,
              ),
              enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(8),
                borderSide: BorderSide(color: palette.border),
              ),
              focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(8),
                borderSide: BorderSide(color: palette.accent, width: 1.2),
              ),
            ),
            onChanged: (v) => setState(() => query = v),
          ),
          const SizedBox(height: 6),
          if (error != null) ...[
            const SizedBox(height: 6),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: palette.amber.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(
                  color: palette.amber.withValues(alpha: 0.35),
                ),
              ),
              child: SelectableText(
                error!,
                style: monoStyle(fontSize: 11.5, color: palette.amber),
              ),
            ),
          ],
          const SizedBox(height: 8),
        ],
      ),
    );
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Expanded(
            child: Scrollbar(
              controller: _scrollController,
              thumbVisibility: true,
              child: CustomScrollView(
                controller: _scrollController,
                slivers: [
                  header,
                  DecoratedSliver(
                    decoration: BoxDecoration(
                      color: palette.bg.withValues(alpha: 0.6),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: palette.border),
                    ),
                    sliver: SliverPadding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 4,
                        vertical: 2,
                      ),
                      sliver: SliverList.builder(
                        itemCount: nodes.length + 1,
                        itemBuilder: (context, index) {
                          if (index == 0) {
                            return TargetChoice(
                              key: const Key('subscription-node-auto'),
                              title: '⚡ 自动选优（按测速最快）',
                              selected: !manual,
                              onTap: busy ? null : () => selectNode(),
                            );
                          }
                          final node = nodes[index - 1];
                          final name = node['outbound_name'];
                          return TargetChoice(
                            key: Key('subscription-node-$name'),
                            title: '${node['raw_name']}',
                            subtitle: nodeDetails(node),
                            trailing: nodeLatencyButton(
                              widget.latency,
                              name,
                              enabled: !busy && sub['enabled'] == true,
                            ),
                            selected: manual && locked == name,
                            onTap: busy ? null : () => selectNode(node),
                          );
                        },
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: Text(
                  '${nodes.length} / ${allNodes.length} 节点',
                  style: monoStyle(fontSize: 11.5, color: palette.textMuted),
                ),
              ),
              subscriptionBatchButton(
                latency: widget.latency,
                sub: sub,
                region: region,
                query: query,
                nodes: nodes,
                enabled: !busy,
              ),
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('关闭'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
