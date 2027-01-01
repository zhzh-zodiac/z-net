import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter/material.dart';

import '../../latency.dart';
import '../../metrics_widgets.dart';
import '../../target_picker.dart';
import '../../theme.dart';
import '../../widgets/badges.dart';

class OutboundPanel extends StatefulWidget {
  const OutboundPanel({
    super.key,
    this.paused = false,
    this.peerNames = const {},
    this.readOnly = false,
    this.unavailable,
    this.stale = false,
    required this.currentExit,
    required this.rows,
    required this.latency,
    required this.subscriptions,
    required this.scenes,
    this.sharedExits = const [],
    this.onOpenSharing,
    this.onOpenScene,
    this.onOpenGroup,
    required this.outboundMetrics,
    required this.busy,
    required this.targetTitle,
    required this.onSetDefault,
    required this.onDelete,
    this.onEditDirect,
    required this.onImport,
    required this.onRefresh,
    required this.onPickNode,
    required this.onManage,
  });

  final bool readOnly;
  final bool Function(String)? unavailable;
  final bool stale;
  final String? currentExit;
  final List<Map<String, dynamic>> rows;
  final LatencyController latency;
  final List<Map<String, dynamic>> subscriptions;
  final List<Map<String, dynamic>> scenes;
  final List<Map<String, dynamic>> sharedExits;
  final VoidCallback? onOpenSharing;
  final ValueChanged<String>? onOpenScene, onOpenGroup;
  final Map<String, Map<String, dynamic>> outboundMetrics;
  final bool busy;
  final String Function(String) targetTitle;
  final ValueChanged<String> onSetDefault;
  final ValueChanged<String> onDelete;
  final ValueChanged<Map<String, dynamic>>? onEditDirect;
  final VoidCallback onImport;
  final ValueChanged<String> onRefresh;
  final void Function(Map<String, dynamic>, String) onPickNode;
  final void Function(Map<String, dynamic>, String) onManage;

  final bool paused;
  final Map<String, String> peerNames;
  @override
  State<OutboundPanel> createState() => _OutboundPanelState();
}

typedef _Data = Map<String, dynamic>;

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
    'direct-interface' => '指定网卡',
    'peer-exit' => 'PEER',
    'subscription' => 'SUB · ${sub?['node_count'] ?? 0} 节点',
    _ => type.toUpperCase(),
  };
  String get directEndpoint {
    final info = data['direct_interface'];
    final legacy = data['legacy_interface'] != null;
    if (info == null) {
      return legacy ? '自动直连 · 旧网卡设置未启用，请重新选择' : '自动直连 · 不经过代理';
    }
    return [
      info['name'],
      if (info['address'] != null) info['address'],
      if (info['service'] != null) info['service'],
      if (legacy) '旧网卡设置未启用，请重新选择',
    ].join(' · ');
  }

  String get endpoint => switch (type) {
    'peer-exit' => '$peer:${data['port']}',
    'direct' => directEndpoint,
    'direct-interface' =>
      data['binding_error'] ??
          '${data['interface']?['label'] ?? '指定网卡'} · DNS ${(data['interface']?['dns'] as List?)?.join('、') ?? '待检测'}',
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
  num? latency(_Route r) => widget.latency[r.name]?.ms;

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
    final only = nodes.length == 1 ? nodes.first : null;
    final active =
        locked ?? only?['outbound_name'] ?? widget.latency[scope]?.fastest;
    final node = nodes.where((n) => n['outbound_name'] == active).firstOrNull;
    final subtitle = [
      if (region != null) subscriptionRegionLabel(sub, region),
      if (locked != null)
        '已锁定 · ${subscriptionNodeName(locked, node)}'
      else ...[
        '自动选优',
        if (only != null)
          '当前 ${only['raw_name']}'
        else if (node != null)
          '上次组测最快 ${node['raw_name']}',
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
  Widget _transferLabel(String value, Color color, {bool mono = false}) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(Icons.swap_vert, size: 14, color: color),
      const SizedBox(width: 3),
      Flexible(
        child: label(value, color: color, mono: mono),
      ),
    ],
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
          child: bps > 0
              ? _transferLabel(formatSpeed(bps), p.accent, mono: true)
              : label(dock ? '空闲' : '—', mono: true, color: p.textMuted),
        ),
      ),
    );
  }

  Widget delay(_Route r, double width, {bool dock = false}) {
    if (widget.stale) return label('—');
    if (widget.unavailable?.call(r.name) == true) {
      return Tooltip(
        message: r.endpoint,
        child: label('不可用', color: p.amber),
      );
    }
    if (r.type == 'direct-interface' || r.data['legacy_interface'] != null) {
      final error =
          r.data['binding_error'] != null || r.data['legacy_interface'] != null;
      return Tooltip(
        message: r.endpoint,
        child: label(error ? '待检查' : '已绑定', color: error ? p.amber : p.accent),
      );
    }
    if (widget.readOnly) {
      final ms = latency(r);
      return label(
        ms != null
            ? '$ms ms'
            : widget.latency[r.name] == null
            ? '—'
            : '不可用',
        mono: true,
        color: latencyColor(context, ms),
      );
    }
    final target = r.sub != null
        ? subscriptionLatencyTarget(
            r.sub!,
            current.startsWith('${r.name}/') ? current : r.scope!,
          )
        : r.type == 'urltest'
        ? LatencyTarget.group(r.name)
        : LatencyTarget.node(r.name);
    if (target == null) return const SizedBox.shrink();
    return SizedBox(
      key: Key('${dock ? 'dock-' : ''}latency-${r.name}'),
      child: LatencyButton(
        key: Key(dock ? 'probe-current' : 'probe-${r.name}'),
        controller: widget.latency,
        target: target,
        enabled: !disabled,
        iconOnly: width < (r.sub != null && !dock ? 265 : 220),
      ),
    );
  }

  Widget dock(_Route? r, double w) => Container(
    constraints: const BoxConstraints(minHeight: 54),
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
          child: Tooltip(
            message: r?.data['direct_interface'] == null
                ? ''
                : r!.directEndpoint,
            child: label(
              '${widget.stale
                  ? '上次配置'
                  : widget.paused
                  ? '已配置默认'
                  : '当前默认'}：${current.isEmpty ? '未设置' : widget.targetTitle(current)}',
              strong: true,
            ),
          ),
        ),
        if (r != null) ...[
          if (w >= 480)
            microTag(p, r.sub == null ? r.tag : 'SUB', p.textSecondary),
          if (widget.paused || widget.stale) ...[
            if (w >= 320)
              label(
                widget.stale
                    ? '状态未知'
                    : w >= 520
                    ? '系统接管已暂停（直连）'
                    : '已暂停',
                color: p.amber,
              ),
          ] else ...[
            if (w >= 445) rate(r, dock: true),
          ],
          if (w >= 170) delay(r, w, dock: true),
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
          _transferLabel(
            '${w >= 260 ? '传输中 ' : ''}$count',
            _activeOnly ? p.accent : p.textSecondary,
          ),
          () => setState(() => _activeOnly = !_activeOnly),
          width: w >= 260 ? 96 : 42,
        ),
      ],
    ),
  );

  List<({String title, VoidCallback? open})> references(_Route r) {
    bool uses(_Data row) =>
        row['outbound'] == r.name ||
        (r.sub != null &&
            targetSubscriptionId('${row['outbound']}') == r.sub!['id']);
    return [
      if (selected(r)) (title: '默认出口', open: null),
      for (final s in widget.scenes.where(uses))
        (
          title: '${s['name']}',
          open: s['groupId'] != null && widget.onOpenGroup != null
              ? () => widget.onOpenGroup!('${s['groupId']}')
              : s['id'] != null && widget.onOpenScene != null
              ? () => widget.onOpenScene!('${s['id']}')
              : null,
        ),
      // Disabled entries are still references according to daemon validation.
      for (final exit in widget.sharedExits.where(uses))
        (
          title: '共享出口「${exit['name'] ?? exit['id']}」',
          open: widget.onOpenSharing,
        ),
    ];
  }

  void details(_Route r) {
    if (r.sub != null && !disabled) {
      widget.onManage(r.sub!, current);
      return;
    }
    final used = references(r);
    showGeneralDialog<void>(
      context: context,
      barrierDismissible: true,
      barrierLabel: '关闭线路详情',
      pageBuilder: (dialog, _, _) => Align(
        alignment: Alignment.centerRight,
        child: Material(
          color: Theme.of(dialog).colorScheme.surface,
          child: SizedBox(
            width: 430,
            child: SafeArea(
              child: ListView(
                padding: const EdgeInsets.all(22),
                children: [
                  Row(
                    children: [
                      const Expanded(
                        child: Text(
                          '线路详情',
                          style: TextStyle(
                            fontWeight: FontWeight.w600,
                            fontSize: 18,
                          ),
                        ),
                      ),
                      IconButton(
                        onPressed: () => Navigator.pop(dialog),
                        icon: const Icon(Icons.close),
                        tooltip: '关闭详情',
                      ),
                    ],
                  ),
                  const SizedBox(height: 18),
                  SelectableText(
                    r.title,
                    style: const TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Text('${r.source} · ${r.tag}'),
                  const SizedBox(height: 12),
                  SelectableText(
                    r.subtitle ?? (r.endpoint.isEmpty ? '—' : r.endpoint),
                  ),
                  const SizedBox(height: 20),
                  if (used.isNotEmpty) ...[
                    const Text(
                      '使用位置',
                      style: TextStyle(fontWeight: FontWeight.w600),
                    ),
                    for (final ref in used)
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        dense: true,
                        title: Text(ref.title),
                        trailing: ref.open == null
                            ? null
                            : const Icon(Icons.chevron_right_rounded),
                        onTap: ref.open == null
                            ? null
                            : () {
                                Navigator.pop(dialog);
                                if (mounted) ref.open!();
                              },
                      ),
                  ],
                  if (r.type == 'urltest')
                    Text(
                      '上次组测最快 · ${widget.latency[r.name]?.fastest ?? '尚未测速'}',
                    ),
                  if (widget.unavailable?.call(r.name) == true)
                    const Text('线路不可用，请检查组网或绑定网卡。'),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget menu(_Route r) {
    final sub = r.sub;
    final id = sub?['id'];
    final used = references(r);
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
            case 'binding':
              widget.onEditDirect?.call(r.data);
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
            if (widget.onEditDirect != null &&
                r.name != 'direct' &&
                (r.type == 'direct' || r.type == 'direct-interface'))
              PopupMenuItem(value: 'binding', child: label('调整线路与网卡')),
            if ((r.type != 'direct' || r.name != 'direct') &&
                r.type != 'urltest' &&
                r.data['builtin'] != true)
              PopupMenuItem(
                key: Key('delete-outbound-${r.name}'),
                value: 'delete',
                enabled: used.isEmpty,
                child: used.isEmpty
                    ? label('删除线路')
                    : Text(
                        '被 ${used.first.title} 使用，无法删除',
                        style: const TextStyle(fontSize: 12),
                      ),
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
    final invalid = widget.unavailable?.call(r.name) == true;
    final name = r.name;
    final fastest = widget.latency[name]?.fastest;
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
        onTap: widget.readOnly ? null : () => details(r),
        child: Padding(
          padding: EdgeInsets.only(left: indent, right: 6),
          child: Column(
            children: [
              ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 55),
                child: Row(
                  children: [
                    if (w >= 360) ...[
                      Container(
                        height: 32,
                        width: 32,
                        alignment: Alignment.center,
                        decoration: BoxDecoration(
                          color: p.accentSoft,
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Icon(
                          switch (r.type) {
                            'peer-exit' => Icons.hub_outlined,
                            'urltest' => Icons.bolt_outlined,
                            'subscription' => Icons.layers_outlined,
                            'direct-interface' => Icons.settings_ethernet,
                            'direct' => Icons.public,
                            _ => Icons.route_outlined,
                          },
                          size: 17,
                          color: p.accent,
                        ),
                      ),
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
                            if (w >= (sub == null ? 600 : 650)) ...[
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
                    if (sub == null && w >= 695)
                      Expanded(
                        child: Tooltip(
                          message: endpoint,
                          child: label(endpoint, mono: true),
                        ),
                      ),
                    if (!widget.stale && w >= (sub == null ? 610 : 680))
                      rate(r),
                    if (w >= 375 || widget.readOnly) delay(r, w),
                    if (!widget.readOnly) ...[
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
                      if (w >= 270)
                        action(
                          'set-default-$name',
                          '${r.title} · 设为默认出口',
                          label(
                            chosen
                                ? (widget.stale
                                      ? '上次配置'
                                      : invalid
                                      ? '默认不可用'
                                      : widget.paused
                                      ? '已配置'
                                      : '✓ 默认出口')
                                : invalid
                                ? '不可用'
                                : '设为默认',
                            color: invalid
                                ? p.amber
                                : disabled
                                ? p.textMuted
                                : p.accent,
                            strong: true,
                          ),
                          disabled || chosen || invalid
                              ? null
                              : () => widget.onSetDefault(name),
                          width: 88,
                        )
                      else
                        IconButton(
                          key: Key('set-default-$name'),
                          tooltip: '设为默认出口',
                          onPressed: disabled || chosen || invalid
                              ? null
                              : () => widget.onSetDefault(name),
                          icon: Icon(
                            chosen ? Icons.check_circle : Icons.swap_horiz,
                            size: 16,
                          ),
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
    final fastest = widget.latency[r.name]?.fastest;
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
      final unknown = all.where((r) => widget.latency[r.name] == null).length;
      final dev = device(all.first).trim();
      final summary = [
        if (dev.isNotEmpty) '$dev · $ip' else ip,
        '$ok/${all.length} 可用',
        if (unknown > 0) '$unknown 未测',
        if (chosen != null) '● ${chosen.name}',
        if (live > 0) '$live 条传输中',
      ].join('   ');
      children.add(
        header(
          summary,
          fold: ip,
          trailing: widget.readOnly
              ? null
              : LatencyButton(
                  key: Key('probe-peer-$ip'),
                  controller: widget.latency,
                  target: LatencyTarget.nodes([
                    for (final r in all)
                      if (r.type != 'direct-interface') r.name,
                  ]),
                  iconOnly: true,
                  label: '测试该设备的全部线路',
                  enabled:
                      !disabled &&
                      !all.any((r) => widget.unavailable?.call(r.name) == true),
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
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.latency,
    builder: (context, _) => _panel(context),
  );

  Widget _panel(BuildContext context) {
    final all = routes;
    final target = all.where(selected).firstOrNull;
    final visible = all.where(matches).toList();
    return LayoutBuilder(
      builder: (_, constraints) {
        final w = constraints.maxWidth;
        final children = <Widget>[
          if (!widget.readOnly) dock(target, w),
          if (!widget.readOnly || all.length > 8)
            filters(all.where(active).length, w),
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
}
