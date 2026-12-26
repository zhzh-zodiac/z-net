import 'package:flutter/material.dart';

import 'daemon_client.dart';
import 'latency.dart';
import 'theme.dart';

typedef TargetLabel = ({String title, String subtitle});

String? targetSubscriptionId(String target) {
  if (!target.startsWith('sub:')) return null;
  return target.substring(4).split(RegExp('[:/]')).first;
}

String? targetRegion(String target) {
  final id = targetSubscriptionId(target);
  final prefix = 'sub:$id:';
  return target.startsWith(prefix) ? target.substring(prefix.length) : null;
}

List<Map<String, dynamic>> subscriptionNodes(Map<String, dynamic> sub) =>
    DaemonProtocol.objects(sub['nodes'] ?? []);

List<Map<String, dynamic>> subscriptionRegions(Map<String, dynamic> sub) =>
    sub['region_groups'] == true
    ? DaemonProtocol.objects(sub['regions'] ?? [])
    : [];

String subscriptionRegionLabel(Map<String, dynamic> sub, String? region) =>
    region == null
    ? '全部'
    : '${subscriptionRegions(sub).where((r) => r['code'] == region).firstOrNull?['label'] ?? region}';

String? subscriptionLockedNode(Map<String, dynamic> sub, String? region) {
  final selected = region == null
      ? sub['selected_node']
      : (sub['region_selections'] as Map?)?[region];
  if (region == null
      ? sub['select_mode'] != 'manual-select'
      : selected == null) {
    return null;
  }
  // Like the daemon's manual selector, fall back within this group only.
  String? first;
  for (final node in subscriptionNodes(sub)) {
    if (region != null && node['region_code'] != region) continue;
    final name = node['outbound_name'] as String;
    first ??= name;
    if (name == selected) return name;
  }
  return first;
}

String subscriptionNodeName(String target, Map<String, dynamic>? node) =>
    '${node?['raw_name'] ?? target.substring(target.indexOf('/') + 1)}';

/// Only group probes produce a group decision. A lower individual result
/// should still be visible without changing the last group result.
String? subscriptionGroupSummary(
  LatencySample? result,
  Iterable<Map<String, dynamic>> nodes,
) {
  if (result == null) return null;
  final winner = result.fastest;
  if (winner == null) return '上次组测无可用节点';
  final node = nodes.where((n) => n['outbound_name'] == winner).firstOrNull;
  if (node == null) return null;
  return '上次组测最快 · ${subscriptionNodeName(winner, node)} · ${result.ms} ms';
}

bool Function(Iterable<Object?>) targetMatcher(String query) {
  final terms = query.trim().toLowerCase().split(RegExp(r'\s+'));
  return (fields) {
    if (terms.first.isEmpty) return true;
    final text = fields.whereType<Object>().join(' ').toLowerCase();
    return terms.every(text.contains);
  };
}

Iterable<Object?> nodeSearchFields(Map<String, dynamic> node) => [
  node['raw_name'],
  node['outbound_name'],
  node['region_label'],
  node['region_code'],
  node['protocol'],
];

Map<String, dynamic>? fastestSubscriptionNode(
  Iterable<Map<String, dynamic>> nodes,
  num? Function(Map<String, dynamic>) latencyOf,
) {
  Map<String, dynamic>? fastest;
  num? bestLatency;
  for (final node in nodes) {
    final latency = latencyOf(node);
    if (latency != null && (bestLatency == null || latency < bestLatency)) {
      fastest = node;
      bestLatency = latency;
    }
  }
  return fastest;
}

String nodeDetails(Map<String, dynamic> node) => [
  node['region_label'],
  (node['protocol'] as String?)?.toUpperCase(),
].whereType<Object>().join(' · ');

/// A scene can reference a concrete node, follow a manual selection, or use
/// the actual URLTest group. Only the last case should retest the whole group.
LatencyTarget? subscriptionLatencyTarget(
  Map<String, dynamic> sub,
  String target,
) {
  if (sub['enabled'] != true) return null;
  final region = targetRegion(target);
  if (region != null &&
      !subscriptionRegions(sub).any((r) => r['code'] == region)) {
    return null;
  }
  final fixed = target.startsWith('sub:${sub['id']}/');
  final locked = fixed ? target : subscriptionLockedNode(sub, region);
  final nodes = subscriptionNodes(
    sub,
  ).where((n) => region == null || n['region_code'] == region);
  if (locked != null) {
    return nodes.any((n) => n['outbound_name'] == locked)
        ? LatencyTarget.node(locked)
        : null;
  }
  return nodes.isEmpty ? null : LatencyTarget.group(target);
}

Widget subscriptionBatchButton({
  required LatencyController latency,
  required Map<String, dynamic> sub,
  required String? region,
  required String query,
  required List<Map<String, dynamic>> nodes,
  bool enabled = true,
}) {
  final filtered = query.trim().isNotEmpty;
  final group = 'sub:${sub['id']}${region == null ? '' : ':$region'}';
  final scope = filtered ? '筛选结果' : subscriptionRegionLabel(sub, region);
  return LatencyButton(
    key: ValueKey('probe-batch-$group'),
    controller: latency,
    target: filtered
        ? LatencyTarget.nodes([
            for (final n in nodes) n['outbound_name'] as String,
          ])
        : LatencyTarget.group(group),
    label: '测$scope (${nodes.length})',
    enabled: enabled && sub['enabled'] == true && nodes.isNotEmpty,
  );
}

Widget nodeLatencyButton(
  LatencyController latency,
  String name, {
  bool enabled = true,
}) => LatencyButton(
  key: ValueKey('probe-node-$name'),
  controller: latency,
  target: LatencyTarget.node(name),
  enabled: enabled,
);

TargetLabel formatTarget(
  String target, {
  required List<Map<String, dynamic>> subscriptions,
  List<Map<String, dynamic>> lines = const [],
}) {
  final id = targetSubscriptionId(target);
  if (id != null) {
    final sub = subscriptions.where((s) => s['id'] == id).firstOrNull ?? {};
    final name = sub['name'] ?? id;
    if (target.startsWith('sub:$id/')) {
      final node = subscriptionNodes(
        sub,
      ).where((n) => n['outbound_name'] == target).firstOrNull;
      return (
        title: '$name · ${subscriptionNodeName(target, node)}',
        subtitle: '固定节点',
      );
    }
    final region = targetRegion(target);
    final scope = region == null
        ? ''
        : ' · ${subscriptionRegionLabel(sub, region)}';
    final locked = subscriptionLockedNode(sub, region);
    final node = subscriptionNodes(
      sub,
    ).where((n) => n['outbound_name'] == locked).firstOrNull;
    return (
      title: '$name$scope · ${locked == null ? '自动选优' : '已锁定'}',
      subtitle: locked == null ? '订阅线路' : subscriptionNodeName(locked, node),
    );
  }
  final line = lines.where((l) => l['name'] == target).firstOrNull;
  if (target == 'direct' || line?['type'] == 'direct') {
    return (title: '直连', subtitle: 'DIRECT');
  }
  return (
    title: target.isEmpty ? '选择目标线路' : target,
    subtitle: switch (line?['type']) {
      'urltest' => 'URLTest · 自动选优',
      'peer-exit' => 'Peer 出口',
      final String protocol => protocol.toUpperCase(),
      _ => '线路',
    },
  );
}

class TargetChoice extends StatelessWidget {
  const TargetChoice({
    super.key,
    required this.title,
    this.subtitle,
    this.trailing,
    required this.selected,
    required this.onTap,
  });

  final String title;
  final String? subtitle;
  final Widget? trailing;
  final bool selected;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    return Card(
      elevation: 0,
      margin: const EdgeInsets.symmetric(vertical: 2),
      color: selected ? palette.accentSoft : Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(8),
        side: BorderSide(color: selected ? palette.accent : palette.border),
      ),
      clipBehavior: Clip.antiAlias,
      child: ListTile(
        dense: true,
        selected: selected,
        leading: Icon(
          selected ? Icons.check : Icons.radio_button_unchecked,
          color: selected ? palette.accent : palette.textMuted,
          size: 18,
        ),
        minLeadingWidth: 18,
        horizontalTitleGap: 10,
        contentPadding: const EdgeInsets.symmetric(horizontal: 10),
        title: Tooltip(
          message: title,
          child: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
        ),
        subtitle: subtitle == null || subtitle!.isEmpty
            ? null
            : Tooltip(
                message: subtitle!,
                child: Text(
                  subtitle!,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
        trailing: trailing == null
            ? null
            : SizedBox(width: 88, child: trailing),
        onTap: onTap,
      ),
    );
  }
}

typedef SubscriptionNodeSelection = ({String? region, String? node});

Widget liveSubscriptionDialog(
  LatencyController latency,
  String id,
  Widget Function(Map<String, dynamic>) builder, {
  bool requireEnabled = false,
}) => ValueListenableBuilder(
  valueListenable: latency.subscriptions,
  builder: (context, subscriptions, _) {
    final sub = subscriptions.where((s) => s['id'] == id).firstOrNull;
    if (sub != null && (!requireEnabled || sub['enabled'] == true)) {
      return builder(sub);
    }
    return AlertDialog(
      content: Text(sub == null ? '订阅已移除' : '订阅已停用'),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('关闭'),
        ),
      ],
    );
  },
);

Future<SubscriptionNodeSelection?> showSubscriptionNodePicker(
  BuildContext context, {
  required LatencyController latency,
  required Map<String, dynamic> subscription,
  required String currentExit,
  required String currentExitLabel,
}) => showDialog<SubscriptionNodeSelection>(
  context: context,
  builder: (context) => liveSubscriptionDialog(
    latency,
    subscription['id'] as String,
    (sub) => _SubscriptionNodePicker(
      latency: latency,
      subscription: sub,
      currentExit: currentExit,
      currentExitLabel: currentExitLabel,
    ),
    requireEnabled: true,
  ),
);

class _SubscriptionNodePicker extends StatefulWidget {
  const _SubscriptionNodePicker({
    required this.latency,
    required this.subscription,
    required this.currentExit,
    required this.currentExitLabel,
  });

  final LatencyController latency;
  final Map<String, dynamic> subscription;
  final String currentExit;
  final String currentExitLabel;

  @override
  State<_SubscriptionNodePicker> createState() =>
      _SubscriptionNodePickerState();
}

class _SubscriptionNodePickerState extends State<_SubscriptionNodePicker> {
  String query = '';
  String? selectedRegion;
  bool regionTouched = false;

  @override
  Widget build(BuildContext context) {
    final matches = targetMatcher(query);
    final palette = ZnetColors.of(context);
    final sub = widget.subscription;
    final id = '${sub['id']}';
    final name = '${sub['name'] ?? id}';
    final group = 'sub:$id';
    final scopes = subscriptionRegions(sub);
    final nodes = subscriptionNodes(sub);
    final current = widget.currentExit;
    final currentIsThisSub = targetSubscriptionId(current) == id;
    final initialRegion = currentIsThisSub ? targetRegion(current) : null;
    final requested = regionTouched ? selectedRegion : initialRegion;
    final region = scopes.any((r) => r['code'] == requested) ? requested : null;
    final target = region == null ? group : '$group:$region';
    final scope = subscriptionRegionLabel(sub, region);
    final locked =
        current.startsWith('$group/') &&
            region == null &&
            nodes.any((n) => n['outbound_name'] == current)
        ? current
        : subscriptionLockedNode(sub, region);
    final visibleNodes = nodes
        .where((n) => region == null || n['region_code'] == region)
        .where((n) => matches(nodeSearchFields(n)))
        .toList();
    final autoMatches = matches([target, scope, '自动选优', 'auto']);

    final usesScope = current == target;

    return AlertDialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 16),
      contentPadding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
      title: Row(
        children: [
          Expanded(
            child: Text(
              '$name · 选择节点',
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
          ),
          subscriptionBatchButton(
            latency: widget.latency,
            sub: sub,
            region: region,
            query: query,
            nodes: visibleNodes,
          ),
        ],
      ),
      content: SizedBox(
        width: 560,
        height: MediaQuery.sizeOf(context).height * 0.6,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(
                color: usesScope ? palette.accentSoft : palette.surfaceHover,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                usesScope
                    ? '当前默认出口正在使用此范围，切换节点将立即生效'
                    : '当前默认出口为「${widget.currentExitLabel}」，此处仅调整本订阅节点，不会改变默认出口',
                style: TextStyle(
                  fontSize: 12,
                  color: usesScope ? palette.accent : palette.textSecondary,
                ),
              ),
            ),
            const SizedBox(height: 8),
            TextField(
              key: const Key('target-search'),
              decoration: const InputDecoration(
                hintText: '搜索节点名称、地区或协议',
                prefixIcon: Icon(Icons.search),
              ),
              onChanged: (value) => setState(() {
                query = value.trim().toLowerCase();
              }),
            ),
            const SizedBox(height: 8),
            Expanded(
              child: CustomScrollView(
                slivers: [
                  if (scopes.isNotEmpty)
                    SliverToBoxAdapter(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const SizedBox(height: 10),
                          const Text('策略范围', style: TextStyle(fontSize: 12)),
                          Wrap(
                            spacing: 8,
                            runSpacing: 6,
                            children: [
                              for (final code in <String?>[
                                null,
                                ...scopes.map((r) => r['code'] as String),
                              ])
                                ChoiceChip(
                                  label: Text(
                                    subscriptionRegionLabel(sub, code),
                                  ),
                                  selected: region == code,
                                  onSelected: (_) => setState(() {
                                    regionTouched = true;
                                    selectedRegion = code;
                                  }),
                                ),
                            ],
                          ),
                          const SizedBox(height: 8),
                        ],
                      ),
                    ),
                  if (autoMatches)
                    SliverToBoxAdapter(
                      child: ListenableBuilder(
                        listenable: widget.latency,
                        builder: (context, _) => TargetChoice(
                          key: ValueKey('target-option-$target'),
                          title: '⚡ 自动选优（$scope）',
                          subtitle: locked == null
                              ? subscriptionGroupSummary(
                                      widget.latency[target],
                                      nodes,
                                    ) ??
                                    '按测速自动选择最快节点'
                              : '点击取消锁定，恢复按测速自动选优',
                          selected: locked == null,
                          onTap: () => Navigator.pop<SubscriptionNodeSelection>(
                            context,
                            (region: region, node: null),
                          ),
                        ),
                      ),
                    ),
                  SliverList.builder(
                    itemCount: visibleNodes.length,
                    itemBuilder: (context, index) {
                      final node = visibleNodes[index];
                      final outbound = '${node['outbound_name']}';
                      return TargetChoice(
                        key: ValueKey('target-option-$outbound'),
                        title: '${node['raw_name']}',
                        subtitle: nodeDetails(node),
                        trailing: nodeLatencyButton(widget.latency, outbound),
                        selected: locked == outbound,
                        onTap: () => Navigator.pop<SubscriptionNodeSelection>(
                          context,
                          (region: region, node: outbound),
                        ),
                      );
                    },
                  ),
                  if (!autoMatches && visibleNodes.isEmpty)
                    const SliverToBoxAdapter(
                      child: Padding(
                        padding: EdgeInsets.symmetric(vertical: 24),
                        child: Center(child: Text('没有匹配的节点')),
                      ),
                    ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Text(
              '共 ${visibleNodes.length} / ${nodes.length} 个节点',
              style: monoStyle(fontSize: 11, color: palette.textMuted),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('取消'),
        ),
      ],
    );
  }
}

Future<String?> showTargetPicker(
  BuildContext context, {
  required LatencyController latency,
  required String currentTarget,
  required List<Map<String, dynamic>> lines,
  String? initialSubscriptionId,
}) => showDialog<String>(
  context: context,
  builder: (context) => ValueListenableBuilder(
    valueListenable: latency.subscriptions,
    builder: (_, subscriptions, _) => _TargetPicker(
      latency: latency,
      currentTarget: currentTarget,
      lines: lines,
      subscriptions: subscriptions.where((s) => s['enabled'] == true).toList(),
      initialSubscriptionId: initialSubscriptionId,
    ),
  ),
);

class _TargetPicker extends StatefulWidget {
  const _TargetPicker({
    required this.latency,
    required this.currentTarget,
    required this.lines,
    required this.subscriptions,
    required this.initialSubscriptionId,
  });

  final LatencyController latency;
  final String currentTarget;
  final List<Map<String, dynamic>> lines;
  final List<Map<String, dynamic>> subscriptions;
  final String? initialSubscriptionId;

  @override
  State<_TargetPicker> createState() => _TargetPickerState();
}

class _TargetPickerState extends State<_TargetPicker> {
  String query = '';
  String? sourceFilter;
  final Map<String, String?> regions = {};

  @override
  Widget build(BuildContext context) {
    final matches = targetMatcher(query);
    final focused = widget.initialSubscriptionId;
    final current = widget.currentTarget;
    final currentId = targetSubscriptionId(current);
    final subscriptions = [
      ...widget.subscriptions.where((s) => s['id'] == focused),
      ...widget.subscriptions.where((s) => s['id'] != focused),
    ];
    final lines = <String, Map<String, dynamic>>{
      if (!widget.lines.any((line) => line['type'] == 'direct'))
        'direct': {'name': 'direct', 'type': 'direct'},
      for (final line in widget.lines)
        if (line['name'] is String &&
            targetSubscriptionId(line['name']) == null)
          line['name'] as String: line,
    };
    final requestedSource = query.isNotEmpty
        ? 'all'
        : sourceFilter ??
              (focused != null
                  ? 'sub:$focused'
                  : subscriptions.length >= 2
                  ? (currentId != null ? 'sub:$currentId' : 'base')
                  : 'all');
    final effectiveSource =
        requestedSource.startsWith('sub:') &&
            !subscriptions.any((s) => 'sub:${s['id']}' == requestedSource)
        ? 'all'
        : requestedSource;
    final showBase = effectiveSource == 'all' || effectiveSource == 'base';
    final visibleSubscriptions = effectiveSource == 'all'
        ? subscriptions
        : effectiveSource.startsWith('sub:')
        ? subscriptions
              .where((s) => 'sub:${s['id']}' == effectiveSource)
              .toList()
        : const <Map<String, dynamic>>[];

    Widget choice(
      String target,
      String title,
      String subtitle, {
      Widget? trailing,
    }) => TargetChoice(
      trailing: trailing,
      key: ValueKey('target-option-$target'),
      title: title,
      subtitle: subtitle,
      selected: current == target,
      onTap: () => Navigator.pop(context, target),
    );

    final base = <Widget>[
      if (showBase)
        for (final entry in lines.entries)
          if (matches([
            entry.key,
            if (entry.value['type'] == 'direct') '直连',
            entry.value['type'],
          ]))
            Builder(
              builder: (context) {
                final label = formatTarget(
                  entry.key,
                  subscriptions: subscriptions,
                  lines: [entry.value],
                );
                return choice(entry.key, label.title, label.subtitle);
              },
            ),
    ];
    Widget heading(String title) => Padding(
      padding: const EdgeInsets.only(top: 12, bottom: 4),
      child: Text(title, style: Theme.of(context).textTheme.titleSmall),
    );
    final subscriptionSlivers = <Widget>[];
    for (final sub in visibleSubscriptions) {
      final id = '${sub['id']}';
      final group = 'sub:$id';
      final scopes = subscriptionRegions(sub);
      final nodes = subscriptionNodes(sub);
      final currentNode = nodes
          .where((n) => n['outbound_name'] == current)
          .firstOrNull;
      final initialRegion = currentId == id
          ? targetRegion(current) ?? (currentNode?['region_code'] as String?)
          : null;
      final searchedRegion = query.isEmpty
          ? null
          : scopes
                    .where(
                      (r) =>
                          query == '$group:${r['code']}'.toLowerCase() ||
                          query == '${r['label']}'.toLowerCase(),
                    )
                    .firstOrNull?['code']
                as String?;
      final requestedRegion = regions.containsKey(id)
          ? regions[id]
          : searchedRegion ?? (query.isEmpty ? initialRegion : null);
      final region = scopes.any((r) => r['code'] == requestedRegion)
          ? requestedRegion
          : null;
      final target = region == null ? group : '$group:$region';
      final scope = subscriptionRegionLabel(sub, region);
      final matchesInSubscription = nodes
          .where((n) => matches([sub['name'], ...nodeSearchFields(n)]))
          .toList();
      final visibleNodes = matchesInSubscription
          .where((n) => region == null || n['region_code'] == region)
          .toList();
      if (matchesInSubscription.isEmpty &&
          !matches([sub['name'], target, scope, '自动选优', '跟随订阅锁定']) &&
          searchedRegion == null) {
        continue;
      }
      final locked = subscriptionLockedNode(sub, region);
      final lockedNode = nodes
          .where((n) => n['outbound_name'] == locked)
          .firstOrNull;
      subscriptionSlivers.add(
        SliverToBoxAdapter(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      '${sub['name']}',
                      style: Theme.of(context).textTheme.titleSmall,
                    ),
                  ),
                  subscriptionBatchButton(
                    latency: widget.latency,
                    sub: sub,
                    region: region,
                    query: query,
                    nodes: visibleNodes,
                  ),
                ],
              ),
              if (scopes.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 6, bottom: 4),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      for (final code in <String?>[
                        null,
                        ...scopes.map((r) => r['code'] as String),
                      ])
                        ChoiceChip(
                          label: Text(subscriptionRegionLabel(sub, code)),
                          selected: region == code,
                          onSelected: (_) => setState(() => regions[id] = code),
                        ),
                    ],
                  ),
                ),
              ListenableBuilder(
                listenable: widget.latency,
                builder: (context, _) => choice(
                  target,
                  locked == null ? '⚡ 自动选优（$scope）' : '📌 跟随订阅锁定（$scope）',
                  locked == null
                      ? subscriptionGroupSummary(
                              widget.latency[target],
                              nodes,
                            ) ??
                            '按测速自动选择最快节点'
                      : '当前锁定 · ${subscriptionNodeName(locked, lockedNode)}',
                ),
              ),
            ],
          ),
        ),
      );
      subscriptionSlivers.add(
        SliverList.builder(
          itemCount: visibleNodes.length,
          itemBuilder: (context, index) {
            final node = visibleNodes[index];
            return choice(
              '${node['outbound_name']}',
              '${node['raw_name']}',
              nodeDetails(node),
              trailing: nodeLatencyButton(
                widget.latency,
                '${node['outbound_name']}',
              ),
            );
          },
        ),
      );
    }

    return AlertDialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 16),
      contentPadding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
      title: const Text('选择目标线路'),
      content: SizedBox(
        width: 560,
        height: MediaQuery.sizeOf(context).height * 0.6,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              key: const Key('target-search'),
              decoration: const InputDecoration(
                hintText: '搜索名称、地区、协议或目标',
                prefixIcon: Icon(Icons.search),
              ),
              onChanged: (value) => setState(() {
                query = value.trim().toLowerCase();
              }),
            ),
            Expanded(
              child: CustomScrollView(
                slivers: [
                  SliverToBoxAdapter(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        if (subscriptions.isNotEmpty && query.isEmpty) ...[
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 8,
                            runSpacing: 6,
                            children: [
                              ChoiceChip(
                                key: const Key('target-source-all'),
                                label: const Text('全部'),
                                selected: effectiveSource == 'all',
                                onSelected: (_) =>
                                    setState(() => sourceFilter = 'all'),
                              ),
                              ChoiceChip(
                                key: const Key('target-source-base'),
                                label: const Text('基础线路'),
                                selected: effectiveSource == 'base',
                                onSelected: (_) =>
                                    setState(() => sourceFilter = 'base'),
                              ),
                              for (final sub in subscriptions)
                                ChoiceChip(
                                  key: Key('target-source-sub:${sub['id']}'),
                                  label: Text('${sub['name']}'),
                                  selected:
                                      effectiveSource == 'sub:${sub['id']}',
                                  onSelected: (_) => setState(
                                    () => sourceFilter = 'sub:${sub['id']}',
                                  ),
                                ),
                            ],
                          ),
                        ],
                        const SizedBox(height: 8),
                      ],
                    ),
                  ),
                  if (base.isNotEmpty && focused == null)
                    SliverList.list(
                      children: [
                        if (effectiveSource == 'all') heading('基础线路'),
                        ...base,
                      ],
                    ),
                  if (subscriptionSlivers.isNotEmpty &&
                      effectiveSource == 'all')
                    SliverToBoxAdapter(child: heading('订阅')),
                  ...subscriptionSlivers,
                  if (base.isNotEmpty && focused != null)
                    SliverList.list(
                      children: [
                        if (effectiveSource == 'all') heading('基础线路'),
                        ...base,
                      ],
                    ),
                  if (base.isEmpty && subscriptionSlivers.isEmpty)
                    const SliverToBoxAdapter(
                      child: Padding(
                        padding: EdgeInsets.symmetric(vertical: 24),
                        child: Center(child: Text('没有匹配的线路')),
                      ),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('取消'),
        ),
      ],
    );
  }
}
