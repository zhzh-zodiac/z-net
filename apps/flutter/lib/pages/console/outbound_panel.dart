import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../metrics_widgets.dart';
import '../../target_picker.dart';
import '../../theme.dart';
import '../../widgets/badges.dart';

class OutboundPanel extends StatefulWidget {
  const OutboundPanel({
    super.key,
    this.paused = false,
    this.onProbe,
    this.peerNames = const {},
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

  final bool paused;
  final Map<String, String> peerNames;
  final void Function({String? group, List<String>? nodes})? onProbe;
  @override
  State<OutboundPanel> createState() => _OutboundPanelState();
}

typedef _Data = Map<String, dynamic>;

/// A node can occur in multiple groups. Update every copy without changing
/// policy membership, order or the daemon's choice of fastest node.
List<Map<String, dynamic>> mergeProbeResults(
  List<Map<String, dynamic>> previous,
  List<Map<String, dynamic>> fresh,
) {
  final updates = {
    for (final g in fresh)
      for (final n in DaemonProtocol.objects(g['nodes'] ?? [])) n['name']: n,
  };
  final groups = {for (final g in previous) g['name']: g};
  for (final g in fresh) {
    if (g['name'] == 'outbounds') {
      final nodes = {
        for (final n in DaemonProtocol.objects(
          groups['outbounds']?['nodes'] ?? [],
        ))
          n['name']: n,
        for (final n in DaemonProtocol.objects(g['nodes'])) n['name']: n,
      };
      groups['outbounds'] = {
        'name': 'outbounds',
        'nodes': nodes.values.toList(),
      };
    } else {
      groups[g['name']] = g;
    }
  }
  return [
    for (final g in groups.values)
      {
        ...g,
        'nodes': [
          for (final n in DaemonProtocol.objects(g['nodes'] ?? []))
            updates[n['name']] ?? n,
        ],
      },
  ];
}

class _Route {
  _Route(this.data, {this.sub, this.scope, this.subtitle, this.node});
  final _Data data;
  final _Data? sub;
  final String? scope, subtitle;
  final _Data? node;
  String get name => data['name'];
  String get title => sub?['name'] ?? name;
  String get type => data['type'];
  String get peer => '${data['peer'] ?? ''}';
  String get source => switch (type) {
    'peer-exit' => '组网出口',
    'urltest' => '自动选优',
    'subscription' => '订阅',
    _ => '本地与直连',
  };
  String get tag => switch (type) {
    'peer-exit' => 'PEER',
    'subscription' => 'SUB · ${sub?['node_count'] ?? 0} 节点',
    _ => type.toUpperCase(),
  };
  String get endpoint => switch (type) {
    'peer-exit' => '$peer:${data['port']}',
    'direct' => '直连 · 不经过代理',
    _ => '${data['server'] ?? ''}',
  };
}

class _OutboundPanelState extends State<OutboundPanel> {
  final _search = TextEditingController();
  final _anchor = GlobalKey();
  final _normalFolds = <String>{'auto'};
  final _filteredFolds = <String>{};
  Set<String> get _collapsed =>
      _search.text.isNotEmpty || _activeOnly ? _filteredFolds : _normalFolds;
  final _held = <String, Timer>{};
  String _source = '全部来源';
  bool _activeOnly = false;
  Timer? _highlight;
  ZnetPalette get p => ZnetColors.of(context);
  bool get disabled => widget.readOnly || widget.busy;
  String get current => widget.currentExit ?? '';
  bool selected(_Route r) => r.sub == null
      ? current == r.name
      : targetSubscriptionId(current) == r.sub!['id'];
  _Data? group(String name) =>
      widget.groups.where((g) => g['name'] == name).firstOrNull;
  Map<String, num?> _latencies = {};
  num? latency(_Route r) {
    String? key = r.name;
    if (r.sub != null) {
      key = r.node?['outbound_name'];
    } else if (r.type == 'urltest') {
      key = group(r.name)?['fastest'];
    }
    return _latencies.containsKey(key)
        ? _latencies[key]
        : r.node?['latency_ms'] as num?;
  }

  _Route subscription(_Data sub) {
    final name = 'sub:${sub['id']}';
    final region = targetSubscriptionId(current) == sub['id']
        ? targetRegion(current)
        : null;
    final scope = region == null ? name : '$name:$region';
    final locked = current.startsWith('$name/')
        ? current
        : subscriptionLockedNode(sub, region);
    final nodes = subscriptionNodes(
      sub,
    ).where((n) => region == null || n['region_code'] == region);
    final active = locked ?? group(scope)?['fastest'];
    final node =
        nodes.where((n) => n['outbound_name'] == active).firstOrNull ??
        (locked != null
            ? null
            : fastestSubscriptionNode(nodes, (n) => n['latency_ms'] as num?) ??
                  nodes.firstOrNull);
    final subtitle = [
      if (region != null) subscriptionRegionLabel(sub, region),
      if (locked != null)
        '已锁定 · ${subscriptionNodeName(locked, node)}'
      else ...[
        '自动选优',
        if (node != null) '当前 ${node['raw_name']}',
      ],
    ].join(' · ');
    return _Route(
      {'name': name, 'type': 'subscription'},
      sub: sub,
      scope: scope,
      subtitle: subtitle,
      node: node,
    );
  }

  num speed(_Data? m) =>
      ((m?['up_bps'] as num?) ?? 0) + ((m?['down_bps'] as num?) ?? 0);
  _Data? metric(_Route r) =>
      widget.outboundMetrics[selected(r) ? current : r.name] ??
      widget.outboundMetrics[r.name] ??
      widget.outboundMetrics[r.node?['outbound_name']];
  bool active(_Route r) => speed(metric(r)) > 0 || _held.containsKey(r.name);
  @override
  void didUpdateWidget(OutboundPanel old) {
    super.didUpdateWidget(old);
    for (final entry in old.outboundMetrics.entries) {
      final key = entry.key;
      if (speed(entry.value) > 0 && speed(widget.outboundMetrics[key]) == 0) {
        final id = targetSubscriptionId(key);
        final name = id == null ? key : 'sub:$id';
        _held.remove(name)?.cancel();
        _held[name] = Timer(
          const Duration(seconds: 2),
          () => setState(() {
            _held.remove(name);
          }),
        );
      }
    }
    if ((_search.text.isNotEmpty || _source != '全部来源' || _activeOnly) &&
        routes.length <= 8) {
      clearFilters();
    }
  }

  @override
  void dispose() {
    _search.dispose();
    _highlight?.cancel();
    for (final t in _held.values) {
      t.cancel();
    }
    super.dispose();
  }

  void clearFilters() {
    _source = '全部来源';
    _activeOnly = false;
    _filteredFolds.clear();
    if (_search.text.isNotEmpty) _search.clear();
  }

  void locate(_Route r) {
    _highlight?.cancel();
    setState(() {
      clearFilters();
      _collapsed.remove(r.peer);
      if (r.type == 'urltest') _collapsed.remove('auto');
      _highlight = Timer(
        const Duration(milliseconds: 1600),
        () => setState(() {
          _highlight = null;
        }),
      );
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = _anchor.currentContext;
      if (target != null) {
        Scrollable.ensureVisible(
          target,
          alignment: .45,
          duration: const Duration(milliseconds: 240),
        );
      }
    });
  }

  List<_Route> get routes => [
    for (final row in widget.rows)
      if (row['type'] == 'direct') _Route(row),
    for (final row in widget.rows)
      if (row['type'] != 'direct' && row['type'] != 'subscription') _Route(row),
    if (!widget.readOnly)
      for (final sub in widget.subscriptions)
        if (sub['enabled'] == true) subscription(sub),
  ];
  String device(_Route r) =>
      widget.peerNames[r.peer] ?? r.data['peer_label'] ?? '';
  bool matches(_Route r) {
    if ((_source != '全部来源' && r.source != _source) ||
        (_activeOnly && !active(r))) {
      return false;
    }
    final text =
        '${r.name} ${r.title} ${r.endpoint} ${r.tag} ${r.type} ${device(r)} ${r.subtitle ?? ''} ${r.data['port'] ?? ''}'
            .toLowerCase();
    return _search.text
        .trim()
        .toLowerCase()
        .split(RegExp(r'\s+'))
        .every(text.contains);
  }

  void probe(_Route r, {bool dock = false}) {
    if (disabled) return;
    if (dock && current.startsWith('${r.name}/')) {
      widget.onProbe?.call(nodes: [current]);
    } else if (r.sub != null || r.type == 'urltest') {
      widget.onProbe?.call(group: r.scope ?? r.name);
    } else {
      widget.onProbe?.call(nodes: [r.name]);
    }
  }

  Widget label(
    String text, {
    Color? color,
    bool mono = false,
    bool strong = false,
  }) => Text(
    text,
    maxLines: 1,
    overflow: TextOverflow.ellipsis,
    style: mono
        ? monoStyle(fontSize: 11, color: color ?? p.textSecondary)
        : TextStyle(
            fontSize: strong ? 12.5 : 11.5,
            color: color ?? p.textPrimary,
            fontWeight: strong ? FontWeight.w600 : FontWeight.w500,
          ),
  );
  Widget action(
    String key,
    String hint,
    Widget child,
    VoidCallback? tap, {
    double width = 28,
  }) => Tooltip(
    message: hint,
    child: InkWell(
      key: Key(key),
      onTap: tap,
      borderRadius: BorderRadius.circular(7),
      child: SizedBox(
        width: width,
        height: 28,
        child: Center(child: child),
      ),
    ),
  );
  Widget bolt(String key, VoidCallback tap) => action(
    key,
    '单独测速',
    Icon(
      Icons.bolt_rounded,
      size: 16,
      color: widget.busy ? p.textMuted : p.textSecondary,
    ),
    disabled ? null : tap,
  );
  Widget rate(_Route r, {bool dock = false}) {
    final m = metric(r);
    final bps = speed(m);
    return Tooltip(
      message: '累计 ${formatBytes((m?['total_bytes'] as num?) ?? 0)}',
      child: SizedBox(
        width: 102,
        child: Align(
          alignment: Alignment.centerRight,
          child: label(
            bps > 0
                ? '⇅ ${formatSpeed(bps)}'
                : dock
                ? '空闲'
                : '—',
            mono: true,
            color: bps > 0 ? p.accent : p.textMuted,
          ),
        ),
      ),
    );
  }

  Widget delay(_Route r, {bool dock = false}) {
    final ms = latency(r);
    final failed =
        ms == null &&
        (_latencies.containsKey(r.name) ||
            _latencies.containsKey(r.node?['outbound_name']) ||
            r.node?['available'] == false);
    final value = label(
      ms != null
          ? '$ms ms'
          : failed
          ? '不可用'
          : '—',
      mono: true,
      color: failed ? p.amber : latencyColor(context, ms),
    );
    return SizedBox(
      width: 62,
      height: 28,
      child: InkWell(
        key: Key('${dock ? 'dock-' : ''}latency-${r.name}'),
        onTap: disabled ? null : () => probe(r, dock: dock),
        child: Align(alignment: Alignment.centerRight, child: value),
      ),
    );
  }

  Widget dock(_Route? r, double w) => Container(
    height: 46,
    color: widget.paused ? p.surfaceHover : p.accentSoft,
    padding: const EdgeInsets.symmetric(horizontal: 10),
    child: Row(
      children: [
        Icon(
          Icons.circle,
          size: 8,
          color: widget.paused ? p.textMuted : p.accent,
        ),
        const SizedBox(width: 7),
        Expanded(
          child: label(
            '${widget.paused ? '已配置默认' : '当前默认'}：${current.isEmpty ? '未设置' : widget.targetTitle(current)}',
            strong: true,
          ),
        ),
        if (r != null) ...[
          if (w >= 480)
            microTag(p, r.sub == null ? r.tag : 'SUB', p.textSecondary),
          if (widget.paused) ...[
            if (w >= 320)
              label(w >= 520 ? '系统接管已暂停（直连）' : '已暂停', color: p.amber),
          ] else ...[
            if (w >= 445) rate(r, dock: true),
            if (w >= 315) delay(r, dock: true),
          ],
          if (w >= 170)
            action(
              'probe-current',
              '测速当前默认出口',
              label(w >= 360 ? '⚡ 测速' : '⚡'),
              disabled ? null : () => probe(r, dock: true),
              width: w >= 360 ? 64 : 28,
            ),
          action(
            'locate-current',
            '定位当前默认出口',
            label(w >= 360 ? '定位 ↘' : '↘', color: p.accent),
            () => locate(r),
            width: w >= 360 ? 58 : 28,
          ),
        ],
      ],
    ),
  );
  static const sources = ['本地与直连', '订阅', '组网出口', '自动选优'];
  Widget filters(int count, double w) => Padding(
    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
    child: Row(
      children: [
        Expanded(
          child: SizedBox(
            height: 30,
            child: TextField(
              key: const Key('route-search'),
              controller: _search,
              onChanged: (_) => setState(_filteredFolds.clear),
              style: TextStyle(fontSize: 12, color: p.textPrimary),
              decoration: InputDecoration(
                isDense: true,
                contentPadding: const EdgeInsets.symmetric(
                  horizontal: 8,
                  vertical: 7,
                ),
                hintText: '搜索名称、设备、IP、端口、协议',
                suffixIcon: _search.text.isEmpty
                    ? null
                    : GestureDetector(
                        onTap: () => setState(_search.clear),
                        child: const Icon(Icons.close, size: 14),
                      ),
              ),
            ),
          ),
        ),
        PopupMenuButton<String>(
          key: const Key('route-source'),
          initialValue: _source,
          onSelected: (v) => setState(() => _source = v),
          itemBuilder: (_) => [
            for (final v in ['全部来源', ...sources])
              PopupMenuItem(value: v, child: label(v)),
          ],
          child: Padding(
            padding: const EdgeInsets.all(6),
            child: w >= 340
                ? label('$_source ▾')
                : Icon(Icons.filter_list, size: 16, color: p.textSecondary),
          ),
        ),
        action(
          'route-active',
          '仅显示传输中',
          label(
            '⇅ ${w >= 260 ? '传输中 ' : ''}$count',
            color: _activeOnly ? p.accent : p.textSecondary,
          ),
          () => setState(() => _activeOnly = !_activeOnly),
          width: w >= 260 ? 96 : 42,
        ),
      ],
    ),
  );

  Widget menu(_Route r) {
    final sub = r.sub;
    final id = sub?['id'];
    return SizedBox(
      width: 28,
      height: 28,
      child: PopupMenuButton<String>(
        key: Key('more-${r.name}'),
        enabled: !disabled,
        tooltip: '更多',
        onSelected: (value) {
          switch (value) {
            case 'copy':
              Clipboard.setData(
                ClipboardData(
                  text: r.type == 'direct' || r.type == 'urltest'
                      ? r.name
                      : r.endpoint,
                ),
              );
            case 'delete':
              widget.onDelete(r.name);
            case 'refresh':
              widget.onRefresh(id);
            case 'manage':
              widget.onManage(sub!, current);
          }
        },
        itemBuilder: (_) => [
          if (sub != null) ...[
            PopupMenuItem(value: 'refresh', child: label('刷新订阅')),
            PopupMenuItem(
              key: Key('manage-subscription-$id'),
              value: 'manage',
              child: label('管理订阅'),
            ),
          ] else ...[
            PopupMenuItem(
              value: 'copy',
              child: label(
                r.type == 'direct' || r.type == 'urltest' ? '复制名称' : '复制端点',
              ),
            ),
            if (r.type != 'direct' &&
                r.type != 'urltest' &&
                r.data['builtin'] != true)
              PopupMenuItem(
                key: Key('delete-outbound-${r.name}'),
                value: 'delete',
                child: label('删除线路'),
              ),
          ],
        ],
        child: Icon(Icons.more_horiz, size: 16, color: p.textSecondary),
      ),
    );
  }

  Widget regionMenu(_Route r) {
    final sub = r.sub!;
    final regions = subscriptionRegions(sub);
    final region = selected(r) ? targetRegion(current) : null;
    final scope = region == null
        ? '全部地区'
        : subscriptionRegionLabel(sub, region);
    return PopupMenuButton<String>(
      key: Key("exit-region-menu-${sub['id']}"),
      enabled: !disabled && regions.isNotEmpty,
      tooltip: '选择默认出口地区范围',
      initialValue: r.scope,
      onSelected: widget.onSetDefault,
      itemBuilder: (_) => [
        PopupMenuItem(value: r.name, child: label('全部地区')),
        for (final region in regions)
          PopupMenuItem(
            value: "${r.name}:${region['code']}",
            child: label(region['label']),
          ),
      ],
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Flexible(
            child: label(
              selected(r) ? '当前默认 · $scope' : scope,
              color: selected(r) ? p.accent : p.textSecondary,
            ),
          ),
          if (regions.isNotEmpty)
            Icon(Icons.arrow_drop_down, size: 16, color: p.textSecondary),
        ],
      ),
    );
  }

  Widget line(_Route r, double w, {bool nested = false}) {
    final sub = r.sub;
    final chosen = selected(r);
    final name = r.name;
    final fastest = group(name)?['fastest'];
    final endpoint = r.type == 'urltest'
        ? '自动选择 · ${fastest ?? '尚未测速'}'
        : r.endpoint;
    final scenes = sub == null
        ? <String>[]
        : [
            for (final s in widget.scenes)
              if (s['enabled'] == true &&
                  targetSubscriptionId('${s['outbound']}') == sub['id'])
                '${s['name']}',
          ];
    final indent = nested && w >= 360 ? 32.0 : 10.0;
    return Container(
      key: Key('exit-row-$name'),
      decoration: BoxDecoration(
        color: chosen ? p.accentSoft : null,
        border: chosen && _highlight != null
            ? Border.all(color: p.accent)
            : Border(top: BorderSide(color: p.border)),
      ),
      child: InkWell(
        key: chosen ? _anchor : Key('exit-$name'),
        onTap: disabled || chosen ? null : () => widget.onSetDefault(name),
        child: Padding(
          padding: EdgeInsets.only(left: indent, right: 6),
          child: Column(
            children: [
              SizedBox(
                height: 36,
                child: Row(
                  children: [
                    if (w >= 240) ...[
                      _radioCircle(chosen, p),
                      const SizedBox(width: 8),
                    ],
                    Expanded(
                      child: Tooltip(
                        message: '${r.title}  $endpoint',
                        child: Row(
                          children: [
                            Flexible(
                              child: label(
                                r.title,
                                strong: true,
                                color: chosen ? p.accent : p.textPrimary,
                              ),
                            ),
                            if (w >= (sub == null ? 355 : 435)) ...[
                              const SizedBox(width: 6),
                              microTag(
                                p,
                                r.tag,
                                chosen ? p.accent : p.textSecondary,
                              ),
                            ],
                          ],
                        ),
                      ),
                    ),
                    if (sub == null && w >= 565)
                      Expanded(child: label(endpoint, mono: true)),
                    if (w >= (sub == null ? 455 : 525)) rate(r),
                    if (w >= (sub == null ? 270 : 360) || widget.readOnly)
                      delay(r),
                    if (!widget.readOnly) ...[
                      if (w >= 170) bolt('probe-$name', () => probe(r)),
                      if (sub != null)
                        action(
                          "pick-subscription-${sub['id']}",
                          '选节点',
                          label(w >= 245 ? '选节点' : '选', color: p.accent),
                          disabled
                              ? null
                              : () => widget.onPickNode(sub, current),
                          width: w >= 245 ? 54 : 26,
                        ),
                      menu(r),
                    ],
                  ],
                ),
              ),
              if (sub != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    children: [
                      ConstrainedBox(
                        constraints: BoxConstraints(maxWidth: w * .38),
                        child: regionMenu(r),
                      ),
                      const SizedBox(width: 6),
                      Expanded(child: label(r.subtitle!, mono: true)),
                      if (scenes.isNotEmpty && w >= 480)
                        Flexible(
                          child: label(
                            '被 ${scenes.first}${scenes.length > 1 ? ' 等' : ''}使用',
                            color: p.textMuted,
                          ),
                        ),
                    ],
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }

  String policySummary(_Route r) {
    final fastest = group(r.name)?['fastest'];
    final ms = latency(r);
    return [
      if (selected(r)) '●',
      r.name,
      if (fastest != null) '→ $fastest',
      if (ms != null) '$ms ms',
    ].join(' ');
  }

  Widget header(String title, {String? fold, Widget? trailing}) {
    final closed = _collapsed.contains(fold);
    return ColoredBox(
      color: p.surfaceHover,
      child: InkWell(
        key: fold == null ? null : Key('fold-$fold'),
        onTap: fold == null
            ? null
            : () => setState(() {
                if (closed) {
                  _collapsed.remove(fold);
                } else {
                  _collapsed.add(fold);
                }
              }),
        child: Container(
          height: 32,
          decoration: BoxDecoration(
            border: Border(top: BorderSide(color: p.border)),
          ),
          padding: const EdgeInsets.symmetric(horizontal: 10),
          child: Row(
            children: [
              if (fold != null)
                Icon(
                  closed ? Icons.chevron_right : Icons.expand_more,
                  size: 16,
                  color: p.textSecondary,
                ),
              Expanded(
                child: Tooltip(
                  message: title,
                  child: label(
                    title,
                    strong: true,
                    mono: fold != null,
                    color: p.textSecondary,
                  ),
                ),
              ),
              ?trailing,
            ],
          ),
        ),
      ),
    );
  }

  List<Widget> peerRows(List<_Route> peers, double w) {
    final devices = <String, List<_Route>>{};
    for (final r in peers) {
      (devices[r.peer] ??= []).add(r);
    }
    final children = <Widget>[];
    for (final entry in devices.entries) {
      final all = entry.value;
      final visible = all.where(matches);
      if (visible.isEmpty) continue;
      final ip = entry.key;
      if (all.length == 1 || ip.isEmpty) {
        children.addAll(visible.map((r) => line(r, w)));
        continue;
      }
      final chosen = all.where(selected).firstOrNull;
      final live = all.where(active).length;
      final ok = all.where((r) => latency(r) != null).length;
      final unknown = all.where((r) => !_latencies.containsKey(r.name)).length;
      final dev = device(all.first).trim();
      final summary = [
        if (dev.isNotEmpty) '$dev · $ip' else ip,
        '$ok/${all.length} 可用',
        if (unknown > 0) '$unknown 未测',
        if (chosen != null) '● ${chosen.name}',
        if (live > 0) '⇅ $live 条传输中',
      ].join('   ');
      children.add(
        header(
          summary,
          fold: ip,
          trailing: widget.readOnly
              ? null
              : bolt(
                  'probe-peer-$ip',
                  () => widget.onProbe?.call(
                    nodes: [for (final r in all) r.name],
                  ),
                ),
        ),
      );
      if (!_collapsed.contains(ip)) {
        children.addAll(visible.map((r) => line(r, w, nested: true)));
      }
    }
    return children;
  }

  @override
  Widget build(BuildContext context) {
    _latencies = _nodeLatency;
    final all = routes;
    final target = all.where(selected).firstOrNull;
    final visible = all.where(matches).toList();
    return LayoutBuilder(
      builder: (_, constraints) {
        final w = constraints.maxWidth;
        final children = <Widget>[
          if (!widget.readOnly) dock(target, w),
          if (all.length > 8) filters(all.where(active).length, w),
        ];
        for (final source in sources) {
          final rows = visible.where((r) => r.source == source).toList();
          final showImport =
              source == '订阅' &&
              !widget.readOnly &&
              (_source == '全部来源' || _source == source) &&
              _search.text.isEmpty &&
              !_activeOnly;
          if (rows.isEmpty && !showImport) continue;
          final auto = source == '自动选优';
          final summary = auto
              ? '   ${rows.map(policySummary).join(' · ')}'
              : '';
          children.add(
            header(
              '$source  ${rows.length}$summary',
              fold: auto ? 'auto' : null,
              trailing: showImport
                  ? action(
                      'import-subscription',
                      '导入订阅',
                      label('＋ 导入订阅', color: p.accent),
                      disabled ? null : widget.onImport,
                      width: 82,
                    )
                  : null,
            ),
          );
          if (source == '组网出口') {
            children.addAll(
              peerRows(all.where((r) => r.source == source).toList(), w),
            );
          } else if (!auto || !_collapsed.contains('auto')) {
            children.addAll(rows.map((r) => line(r, w)));
          }
        }
        if (visible.isEmpty) {
          children.add(
            Padding(
              padding: const EdgeInsets.all(14),
              child: label(
                all.isEmpty ? '暂无可用线路' : '没有匹配的线路',
                color: p.textMuted,
              ),
            ),
          );
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: children,
        );
      },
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

  /// URLTest 结果按节点名索引：有数值表示测得的延迟，`null` 表示已探测但
  /// 不可用（失败 / 超时），键不存在表示尚未测速。
  Map<String, num?> get _nodeLatency {
    final map = <String, num?>{};
    for (final group in widget.groups) {
      for (final node in DaemonProtocol.objects(group['nodes'] ?? [])) {
        final name = '${node['name']}';
        final ms = node['latency_ms'];
        map[name] = node['available'] != false && ms is num ? ms : null;
      }
    }
    return map;
  }
}
