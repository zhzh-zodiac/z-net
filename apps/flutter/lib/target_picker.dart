import 'package:flutter/material.dart';

import 'daemon_client.dart';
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

String? subscriptionLockedNode(Map<String, dynamic> sub, String? region) =>
    region == null
    ? sub['select_mode'] == 'manual-select'
          ? sub['selected_node'] as String?
          : null
    : (sub['region_selections'] as Map?)?[region] as String?;

String subscriptionNodeName(String target, Map<String, dynamic>? node) =>
    '${node?['raw_name'] ?? target.substring(target.indexOf('/') + 1)}';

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

String nodeDetails(Map<String, dynamic> node, num? latency) => [
  node['region_label'],
  (node['protocol'] as String?)?.toUpperCase(),
  if (latency != null)
    '$latency ms'
  else if (node['tested_at_millis'] != null && node['available'] == false)
    '不可用'
  else
    '暂无延迟',
].whereType<Object>().join(' · ');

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
      final latency = node?['latency_ms'];
      return (
        title: '$name · ${subscriptionNodeName(target, node)}',
        subtitle: latency == null ? '固定节点' : '固定节点 · $latency ms',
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
    required this.selected,
    required this.onTap,
  });

  final String title;
  final String? subtitle;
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
          selected ? Icons.radio_button_checked : Icons.radio_button_unchecked,
          color: selected ? palette.accent : palette.textMuted,
          size: 18,
        ),
        title: Text(title),
        subtitle: subtitle == null || subtitle!.isEmpty
            ? null
            : Text(subtitle!),
        trailing: selected ? Icon(Icons.check, color: palette.accent) : null,
        onTap: onTap,
      ),
    );
  }
}

Future<String?> showTargetPicker(
  BuildContext context, {
  required String currentTarget,
  required List<Map<String, dynamic>> lines,
  required List<Map<String, dynamic>> subscriptions,
  String? initialSubscriptionId,
}) => showDialog<String>(
  context: context,
  builder: (context) => _TargetPicker(
    currentTarget: currentTarget,
    lines: lines,
    subscriptions: subscriptions.where((s) => s['enabled'] == true).toList(),
    initialSubscriptionId: initialSubscriptionId,
  ),
);

class _TargetPicker extends StatefulWidget {
  const _TargetPicker({
    required this.currentTarget,
    required this.lines,
    required this.subscriptions,
    required this.initialSubscriptionId,
  });

  final String currentTarget;
  final List<Map<String, dynamic>> lines;
  final List<Map<String, dynamic>> subscriptions;
  final String? initialSubscriptionId;

  @override
  State<_TargetPicker> createState() => _TargetPickerState();
}

class _TargetPickerState extends State<_TargetPicker> {
  String query = '';
  final Map<String, String?> regions = {};

  bool matches(Iterable<Object?> fields) {
    final haystack = fields.whereType<Object>().join(' ').toLowerCase();
    return query.split(RegExp(r'\s+')).every(haystack.contains);
  }

  @override
  Widget build(BuildContext context) {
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
    Widget choice(String target, String title, String subtitle) => TargetChoice(
      key: ValueKey('target-option-$target'),
      title: title,
      subtitle: subtitle,
      selected: current == target,
      onTap: () => Navigator.pop(context, target),
    );

    final base = <Widget>[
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
    for (final sub in subscriptions) {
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
      final region = regions.containsKey(id)
          ? regions[id]
          : searchedRegion ??
                (query.isEmpty && scopes.any((r) => r['code'] == initialRegion)
                    ? initialRegion
                    : null);
      final target = region == null ? group : '$group:$region';
      final scope = subscriptionRegionLabel(sub, region);
      final matchesInSubscription = nodes
          .where(
            (n) => matches([
              sub['name'],
              n['raw_name'],
              n['outbound_name'],
              n['region_label'],
              n['region_code'],
              n['protocol'],
            ]),
          )
          .toList();
      final visibleNodes = matchesInSubscription
          .where((n) => region == null || n['region_code'] == region)
          .toList();
      if (matchesInSubscription.isEmpty &&
          !matches([sub['name'], target, scope, '自动选优']) &&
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
              heading('${sub['name']}'),
              if (scopes.isNotEmpty)
                Wrap(
                  spacing: 8,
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
              choice(
                target,
                '⚡ 自动选优（$scope）',
                locked == null
                    ? ''
                    : '组内已锁定 · ${subscriptionNodeName(locked, lockedNode)}',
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
              nodeDetails(node, node['latency_ms'] as num?),
            );
          },
        ),
      );
    }

    return AlertDialog(
      title: const Text('选择目标线路'),
      content: SizedBox(
        width: 560,
        height: MediaQuery.sizeOf(context).height * 0.6,
        child: Column(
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
            const SizedBox(height: 8),
            Expanded(
              child: CustomScrollView(
                slivers: [
                  if (base.isNotEmpty && focused == null)
                    SliverList.list(children: [heading('基础线路'), ...base]),
                  if (subscriptionSlivers.isNotEmpty)
                    SliverToBoxAdapter(child: heading('订阅')),
                  ...subscriptionSlivers,
                  if (base.isNotEmpty && focused != null)
                    SliverList.list(children: [heading('基础线路'), ...base]),
                  if (base.isEmpty && subscriptionSlivers.isEmpty)
                    const SliverToBoxAdapter(
                      child: Center(child: Text('没有匹配的线路')),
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
