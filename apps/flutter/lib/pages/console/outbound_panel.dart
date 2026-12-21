import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../metrics_widgets.dart';
import '../../target_picker.dart';
import '../../theme.dart';
import '../../widgets/badges.dart';

class OutboundPanel extends StatelessWidget {
  const OutboundPanel({
    super.key,
    this.readOnly = false,
    required this.currentExit,
    required this.rows,
    required this.groups,
    required this.subscriptions,
    required this.scenes,
    required this.outboundMetrics,
    required this.busy,
    required this.targetTitle,
    required this.onSetDefault,
    required this.onDelete,
    required this.onImport,
    required this.onRefresh,
    required this.onPickNode,
    required this.onManage,
  });

  final bool readOnly;
  final String? currentExit;
  final List<Map<String, dynamic>> rows;
  final List<Map<String, dynamic>> groups;
  final List<Map<String, dynamic>> subscriptions;
  final List<Map<String, dynamic>> scenes;
  final Map<String, Map<String, dynamic>> outboundMetrics;
  final bool busy;
  final String Function(String) targetTitle;
  final ValueChanged<String> onSetDefault;
  final ValueChanged<String> onDelete;
  final VoidCallback onImport;
  final ValueChanged<String> onRefresh;
  final void Function(Map<String, dynamic>, String) onPickNode;
  final void Function(Map<String, dynamic>, String) onManage;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final currentExit = this.currentExit;
    final defaultLabel = currentExit == null ? '未设置' : targetTitle(currentExit);
    final latency = _nodeLatency;
    final nodes = groups
        .where((group) => !'${group['name'] ?? ''}'.startsWith('sub:'))
        .expand((group) => DaemonProtocol.objects(group['nodes'] ?? []))
        .toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (!readOnly)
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
                  onPressed: onImport,
                  icon: const Icon(Icons.playlist_add, size: 16),
                  label: const Text('导入订阅'),
                ),
              ],
            ),
          ),
        if (!readOnly)
          for (final sub in subscriptions.where((s) => s['enabled'] == true))
            _subscriptionRow(context, sub),
        if (rows.isEmpty)
          Padding(
            padding: const EdgeInsets.all(16),
            child: Text(
              readOnly ? '暂无可用线路' : '暂无可用线路，点击右上角新增',
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
            ),
          ),
        for (final entry in rows.asMap().entries)
          _lineRow(context, entry, latency),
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
    );
  }

  Widget _lineRow(
    BuildContext context,
    MapEntry<int, Map<String, dynamic>> entry,
    Map<String, num?> latency,
  ) {
    final palette = ZnetColors.of(context);
    final line = entry.value;
    final name = '${line['name']}';
    final selected = currentExit == name;
    final deletable =
        !readOnly && !_isBuiltinLine(line) && line['type'] != 'urltest';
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
    final obMetric = outboundMetrics[name];
    final obTotal = (obMetric?['total_bytes'] as num?) ?? 0;
    final obSpeed =
        ((obMetric?['up_bps'] as num?) ?? 0) +
        ((obMetric?['down_bps'] as num?) ?? 0);
    final hasObTraffic = obMetric != null && (obTotal > 0 || obSpeed > 0);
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
                if (!readOnly) _defaultExitAction(name, selected, palette),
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
                          onPressed: busy ? null : () => onDelete(name),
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
                              microTag(
                                palette,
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
  }

  Widget _subscriptionRow(BuildContext context, Map<String, dynamic> sub) {
    final palette = ZnetColors.of(context);
    final id = '${sub['id']}';
    final group = 'sub:$id';
    final regions = subscriptionRegions(sub);
    final currentExit = this.currentExit ?? '';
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
      for (final scene in scenes)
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
            enabled: !busy,
            initialValue: selected ? activeGroup : null,
            onSelected: onSetDefault,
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
          onPressed: busy ? null : () => onPickNode(sub, currentExit),
          child: const Text('选节点'),
        ),
        IconButton(
          tooltip: '刷新 ${sub['name']}',
          onPressed: busy ? null : () => onRefresh(id),
          icon: const Icon(Icons.refresh, size: 16),
        ),
        IconButton(
          key: Key('manage-subscription-${sub['id']}'),
          tooltip: '管理订阅',
          onPressed: () => onManage(sub, currentExit),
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

  Widget _defaultExitAction(
    String target,
    bool selected,
    ZnetPalette palette, {
    String? scope,
  }) {
    if (selected) {
      return microTag(
        palette,
        scope == null ? '当前默认' : '当前默认 · $scope',
        palette.accent,
        border: palette.accentBorder,
        fill: palette.accentSoft,
      );
    }
    return TextButton(
      key: Key('exit-$target'),
      onPressed: busy ? null : () => onSetDefault(target),
      child: const Text('设为默认'),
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

  bool _isBuiltinLine(Map<String, dynamic> line) => line['type'] == 'direct';

  String _protocolTag(Map<String, dynamic> line) => switch ('${line['type']}') {
    'direct' => 'DIRECT',
    'socks5' => 'SOCKS5',
    'http' => 'HTTP',
    'anytls' => 'ANYTLS',
    'peer-exit' => 'PEER',
    'urltest' => 'URLTEST',
    final other => other.toUpperCase(),
  };

  /// 线路第二行的地址 / 描述。
  String _lineAddress(Map<String, dynamic> line) {
    if (line['type'] == 'urltest') {
      final group = _groupOf('${line['name']}');
      final fastest = group?['fastest'];
      return fastest == null ? '自动选择最快节点' : '自动选择 · 最快 $fastest';
    }
    if (line['type'] == 'direct') return '直连 · 不经过任何代理';
    if (line['type'] == 'peer-exit') {
      return '${line['peer'] ?? ''}:${line['port'] ?? ''}';
    }
    return '${line['server'] ?? ''}';
  }

  Map<String, dynamic>? _groupOf(String name) {
    for (final group in groups) {
      if ('${group['name']}' == name) return group;
    }
    return null;
  }

  /// URLTest 结果按节点名索引：有数值表示测得的延迟，`null` 表示已探测但
  /// 不可用（失败 / 超时），键不存在表示尚未测速。
  Map<String, num?> get _nodeLatency {
    final map = <String, num?>{};
    for (final group in groups) {
      for (final node in DaemonProtocol.objects(group['nodes'] ?? [])) {
        final name = '${node['name']}';
        final ms = node['latency_ms'];
        map[name] = node['available'] != false && ms is num ? ms : null;
      }
    }
    return map;
  }
}
