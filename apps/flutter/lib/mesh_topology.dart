import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'mesh/latency_matrix.dart';
import 'mesh/mesh_snapshot.dart';
import 'mesh/mesh_controller.dart';
import 'mesh/topology_view.dart';
import 'theme.dart';

export 'mesh/mesh_controller.dart';
export 'mesh/mesh_snapshot.dart';

class MeshTopologyCard extends StatefulWidget {
  const MeshTopologyCard({
    super.key,
    required this.peers,
    required this.overlayEnabled,
    required this.instanceName,
    required this.virtualIpv4,
    required this.tunAvailable,
    required this.onCopyVip,
    this.onSetExit,
    this.onDevice,
    this.status,
    this.controller,
    this.loadCenter,
    this.active = true,
  });
  final List<MeshRow> peers;
  final bool overlayEnabled, tunAvailable, active;
  final String instanceName, virtualIpv4;
  final ValueChanged<String> onCopyVip;
  final ValueChanged<MeshRow>? onSetExit, onDevice;
  final MeshRow? status;
  final MeshController? controller;
  final ReadCenter? loadCenter;
  @override
  State<MeshTopologyCard> createState() => _MeshTopologyCardState();
}

class _MeshTopologyCardState extends State<MeshTopologyCard>
    with WidgetsBindingObserver {
  late MeshController ctrl;
  final _full = OverlayPortalController();
  final _canvas = GlobalKey<TopologyViewState>();
  final _matrix = GlobalKey<LatencyMatrixState>();
  final _details = GlobalKey();
  final _search = TextEditingController();
  final _focus = FocusNode();
  bool _foreground = true;
  MeshSnapshot get g => ctrl.snapshot;
  bool get local => ctrl.view == MeshView.local;
  bool get matrix => ctrl.view == MeshView.matrix;
  bool get comparing => ctrl.dual && g.hasDual && !local && !matrix;
  ZnetPalette get palette => ZnetColors.of(context);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _focus.addListener(_focusChanged);
    _foreground =
        WidgetsBinding.instance.lifecycleState != AppLifecycleState.hidden;
    ctrl = widget.controller ?? MeshController();
    _bind();
  }

  void _focusChanged() {
    if (mounted) setState(() {});
  }

  @override
  void didUpdateWidget(MeshTopologyCard old) {
    super.didUpdateWidget(old);
    if (widget.controller != old.controller) {
      ctrl.detach();
      if (old.controller == null) ctrl.dispose();
      ctrl = widget.controller ?? MeshController();
    }
    _bind(
      sync:
          widget.controller != old.controller ||
          !identical(widget.peers, old.peers) ||
          !identical(widget.status, old.status) ||
          widget.instanceName != old.instanceName ||
          widget.virtualIpv4 != old.virtualIpv4 ||
          widget.overlayEnabled != old.overlayEnabled,
    );
  }

  void _bind({bool sync = true}) {
    if (sync) {
      ctrl.syncLocal({
        ...?widget.status,
        'instance_name': widget.instanceName,
        'virtual_ipv4': widget.virtualIpv4,
        'overlay_enabled': widget.overlayEnabled,
      }, peers: widget.peers);
    }
    ctrl.attach(widget.loadCenter, widget.active && _foreground);
    if (ctrl.search != _search.text) _search.text = ctrl.search;
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _foreground = state == AppLifecycleState.resumed;
    ctrl.attach(widget.loadCenter, widget.active && _foreground);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _focus.removeListener(_focusChanged);
    ctrl.detach();
    if (widget.controller == null) ctrl.dispose();
    _focus.dispose();
    _search.dispose();
    super.dispose();
  }

  void _reset() {
    _search.clear();
    ctrl.reset();
    _locate();
  }

  void _toggleFull() {
    if (_full.isShowing) {
      _full.hide();
    } else {
      _full.show();
    }
    setState(() {});
  }

  void _escape() {
    if (_full.isShowing) {
      _toggleFull();
      return;
    }
    if (_search.text.isNotEmpty) {
      _search.clear();
      setState(() => ctrl.search = '');
    } else {
      _reset();
    }
  }

  void _locate({bool focus = false, bool details = false}) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final id = local
          ? ctrl.selected ?? g.local
          : ctrl.terminal ?? ctrl.target ?? ctrl.focusId;
      _canvas.currentState?.reveal(id, focus: focus);
      _matrix.currentState?.reveal((
        ctrl.focusId,
        ctrl.target ?? ctrl.focusId,
      ), focus: focus);
      if (details && !focus) {
        final panel = _details.currentContext;
        if (panel != null) {
          Scrollable.ensureVisible(
            panel,
            alignmentPolicy: ScrollPositionAlignmentPolicy.keepVisibleAtEnd,
          );
        }
      }
    });
  }

  void _switch(MeshView view, {bool focus = false}) {
    ctrl.changeView(view);
    _locate(focus: focus);
  }

  void _pick(String id) {
    if (local) {
      ctrl.chooseLocal(id == g.local ? null : id);
    } else if (comparing && !g.nodes[id]!.relay) {
      setState(() {
        ctrl.terminal = id;
        ctrl.details = true;
      });
    } else {
      ctrl.select(id);
    }
    _locate(details: true);
  }

  void _pickObserver(String id) {
    ctrl.select(id);
    _locate(details: true);
  }

  void _pair(String a, String b) {
    ctrl.select(a, b);
    _locate(details: true);
  }

  void _jump(String a, String b) {
    ctrl.select(a, b);
    _switch(matrix ? MeshView.global : MeshView.matrix, focus: true);
  }

  Iterable<String> get matches =>
      (local ? ctrl.localSeats : g.sorted).where((id) {
        final node = g.nodes[id]!;
        return (!local || ctrl.accepts(node)) && node.matches(ctrl.search);
      });
  void _submit() {
    if (matches.isEmpty) return;
    final query = ctrl.search.trim().toLowerCase();
    final id = matches.firstWhere(
      (id) =>
          id == query ||
          g.nodes[id]!.ip == query ||
          g.nodes[id]!.name.toLowerCase() == query,
      orElse: () => matches.first,
    );
    if (matrix) {
      ctrl.select(ctrl.focusId, id);
      _locate(focus: true);
    } else {
      _pick(id);
    }
  }

  Widget _button(
    String title,
    VoidCallback? callback, {
    bool on = false,
    Key? key,
  }) => TextButton(
    key: key,
    style: TextButton.styleFrom(
      backgroundColor: on ? palette.accentSoft : null,
      foregroundColor: on ? palette.accent : palette.textSecondary,
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 7),
      minimumSize: const Size(0, 30),
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      textStyle: Theme.of(context).textTheme.bodyMedium!.copyWith(
        inherit: true,
        fontSize: 12,
        fontWeight: on ? FontWeight.w700 : FontWeight.w500,
      ),
    ),
    onPressed: callback,
    child: Text(title),
  );
  Widget _line(String title, {bool bold = false, Color? color}) => Text(
    title,
    style: TextStyle(
      fontSize: bold ? 13 : 12,
      height: 1.45,
      fontWeight: bold ? FontWeight.w600 : FontWeight.w400,
      color: color ?? (bold ? palette.textPrimary : palette.textSecondary),
    ),
  );
  String _clock(DateTime? d) {
    if (d == null) return '—';
    String pad(int n) => n.toString().padLeft(2, '0');
    return '${pad(d.hour)}:${pad(d.minute)}:${pad(d.second)}';
  }

  Widget _toolbar(double width) {
    final hasPublic = g.relays.any(
      (id) => g.nodes[id]!.row['public_relay'] == true && g.via(id).isEmpty,
    );
    return Padding(
      padding: const EdgeInsets.all(8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Wrap(
            spacing: 5,
            runSpacing: 5,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              DecoratedBox(
                decoration: BoxDecoration(
                  color: palette.bg,
                  borderRadius: BorderRadius.circular(9),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(3),
                  child: Wrap(
                    children: [
                      for (final v in MeshView.values)
                        _button(
                          ['本机路径', '全网直连', '延迟矩阵'][v.index],
                          () => _switch(v),
                          on: v == ctrl.view,
                          key: ValueKey('mesh-view-${v.name}'),
                        ),
                    ],
                  ),
                ),
              ),
              SizedBox(
                width: width < 430 ? 180 : math.min(225.0, width * .29),
                height: 34,
                child: TextField(
                  controller: _search,
                  focusNode: _focus,
                  style: const TextStyle(fontSize: 12),
                  decoration: const InputDecoration(
                    hintText: '搜索设备 / IP / ID',
                    isDense: true,
                    prefixIcon: Icon(Icons.search, size: 17),
                    contentPadding: EdgeInsets.symmetric(vertical: 8),
                  ),
                  onChanged: (q) => setState(() => ctrl.search = q),
                  onSubmitted: (_) => _submit(),
                ),
              ),
              if (ctrl.search.trim().isNotEmpty)
                _line(matches.isEmpty ? '无匹配设备' : '${matches.length} 台'),
              _button(local ? '清除选择' : '回到本机', _reset),
              IconButton(
                tooltip: _full.isShowing ? '退出全屏' : '全屏',
                icon: Icon(
                  _full.isShowing ? Icons.fullscreen_exit : Icons.fullscreen,
                  size: 19,
                ),
                onPressed: _toggleFull,
              ),
            ],
          ),
          const SizedBox(height: 5),
          Wrap(
            spacing: 7,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              if (local) ...[
                _line(
                  '${ctrl.localSeats.length - g.relays.length} 台设备 · ${g.relays.length} 个中继',
                  bold: true,
                ),
                for (final l in MeshLayout.values)
                  _button(
                    ['环形', '分支', '列表'][l.index],
                    () => setState(() => ctrl.layout = l),
                    on: ctrl.layout == l,
                  ),
                PopupMenuButton<String>(
                  tooltip: '筛选路径',
                  onSelected: (v) => setState(() => ctrl.filter = v),
                  itemBuilder: (_) => [
                    for (final f in ['全部', '异常', '可用出口', '子网'])
                      PopupMenuItem(value: f, child: Text(f)),
                  ],
                  child: Padding(
                    padding: const EdgeInsets.all(6),
                    child: _line('${ctrl.filter} ▾'),
                  ),
                ),
                if (hasPublic)
                  _button(
                    ctrl.showPublic ? '隐藏公共中继' : '显示公共中继',
                    () => setState(() => ctrl.showPublic = !ctrl.showPublic),
                    key: const Key('mesh-public-relay-toggle'),
                  ),
                if (ctrl.stale && ctrl.localAt != null)
                  _line(
                    '本机快照过期 · 上次 ${_clock(ctrl.localAt)}',
                    color: palette.amber,
                  ),
              ] else ...[
                if (ctrl.hasCenter && ctrl.supported && !ctrl.emptyCenter) ...[
                  _line(
                    '${g.nodes.length} 节点 · ${g.bilateral} 对双向直连 · ${g.single} 对单侧上报',
                    bold: true,
                  ),
                  if (g.reports.length < g.nodes.length)
                    _line(
                      '已上报 ${g.reports.length}/${g.nodes.length}',
                      color: palette.amber,
                    ),
                  if (!matrix) ...[
                    _button(
                      ctrl.all ? '聚焦节点' : '全部连线',
                      () => setState(() => ctrl.all = !ctrl.all),
                      on: ctrl.all,
                    ),
                    if (g.hasDual)
                      _button(
                        '双中继',
                        () => setState(() {
                          ctrl.dual = !ctrl.dual;
                          ctrl.target = ctrl.terminal = null;
                          ctrl.details = false;
                        }),
                        on: ctrl.dual,
                      ),
                  ],
                  if (!comparing)
                    PopupMenuButton<String>(
                      tooltip: '选择观察节点',
                      onSelected: (id) {
                        ctrl.select(id);
                        _locate();
                      },
                      itemBuilder: (_) => [
                        for (final id in g.sorted)
                          PopupMenuItem(
                            value: id,
                            child: Text(g.nodes[id]!.label),
                          ),
                      ],
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 180),
                        child: Text(
                          '观察 ${g.nodes[ctrl.focusId]!.label} ▾',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 12, color: palette.accent),
                        ),
                      ),
                    ),
                  if (width <= (g.nodes.length > 20 ? 1100 : 830))
                    _button(
                      ctrl.details ? '收起详情' : '设备清单',
                      () => setState(() => ctrl.details = !ctrl.details),
                      on: ctrl.details,
                    ),
                ],
                if (ctrl.readAt != null)
                  _line(
                    '${ctrl.expired ? '数据过期 · ' : ''}上次读取 ${_clock(ctrl.readAt)}',
                    color: ctrl.expired ? palette.amber : null,
                  ),
                if (ctrl.stale && ctrl.localAt != null)
                  _line('本机路径已过期', color: palette.amber),
                if (ctrl.supported && !ctrl.canRead)
                  _line('已暂停读取', color: palette.amber),
                if (ctrl.supported)
                  _button(
                    ctrl.busy
                        ? '读取中…'
                        : ctrl.failed
                        ? '重试'
                        : '刷新',
                    ctrl.busy || !ctrl.canRead ? null : ctrl.refresh,
                  ),
              ],
            ],
          ),
        ],
      ),
    );
  }

  Widget _localFooter() {
    final n = g.nodes[ctrl.selected];
    final subnets = g.nodes.values.expand((p) => p.subnets).toSet();
    final stamp = n?.row['last_read_at'];
    final at = stamp is int
        ? DateTime.fromMillisecondsSinceEpoch(stamp)
        : ctrl.localAt;
    if (n == null) {
      final nodes = g.nodes.values.where(
        (v) => v.fromRoute && !v.local && !v.relay,
      );
      final direct = nodes
          .where((v) => !v.pending && v.route == RouteEvidence.direct)
          .length;
      final via = nodes.where((v) => !v.pending && v.hop != null).length;
      final high = nodes.where((v) => v.highLoss).firstOrNull;
      final unknown =
          nodes
              .where(
                (v) =>
                    !v.pending &&
                    v.route == RouteEvidence.relay &&
                    v.hop == null,
              )
              .firstOrNull ??
          nodes
              .where((v) => v.route == RouteEvidence.unknown || v.pending)
              .firstOrNull;
      void locate(MeshNode n) {
        ctrl.filter = '全部';
        ctrl.search = '';
        _search.clear();
        _pick(n.id);
      }

      return Wrap(
        spacing: 10,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          _line(
            '直连 ━ $direct   经中继 ┅ $via   待确认 ··· ${nodes.length - direct - via}',
          ),
          if (subnets.isNotEmpty) _line('子网 ${subnets.join('、')}'),
          _line('选择设备查看路径和服务'),
          if (MediaQuery.sizeOf(context).width < 850 &&
              ctrl.layout != MeshLayout.list)
            _line('滚动画布查看其余设备'),
          if (high != null) _button('定位高丢包', () => locate(high)),
          if (unknown != null) _button('定位未知路径', () => locate(unknown)),
        ],
      );
    }
    final hop = g.nodes[n.hop];
    final route = n.pending
        ? '本机 → ${hop?.offline == true ? "${hop!.label} 已离线 · " : ""}路径待确认 → ${n.label}'
        : !n.fromRoute
        ? '${n.label} · 无本机路径记录'
        : '本机 ──▶ ${hop != null
              ? '${hop.label} ──▶ '
              : n.route != RouteEvidence.direct
              ? '${g.path(n.id)} ──▶ '
              : ''}${n.label}';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        _line(route, bold: true),
        _line(
          [
            n.info,
            if (n.pending) '上次 ${_clock(at)}',
            '${n.pending ? "上次 " : ""}RTT ${n.latency}',
            '${n.pending ? "上次" : ""}丢包 ${n.loss}',
            if (n.highLoss) '高丢包',
            if (n.exit) '可用出口',
            ...n.subnets,
          ].join(' · '),
        ),
        if (n.relay)
          _line(
            '本机下一跳对应 ${g.via(n.id).length} 台 · ${g.via(n.id).map((e) => e.name).join('、')}',
          ),
        Wrap(
          spacing: 7,
          children: [
            if (widget.onDevice != null && n.fromRoute && !n.local)
              n.unidentified || n.row['identity_unknown'] == true
                  ? _button('身份待确认', null)
                  : _button('设备详情', () => widget.onDevice!(n.row)),
            if (n.ip.isNotEmpty)
              _button('复制 VIP', () => widget.onCopyVip(n.ip)),
            if (widget.onSetExit != null && n.fromRoute && n.ip.isNotEmpty)
              _button(
                '设为代理出口',
                n.actionable &&
                        widget.tunAvailable &&
                        widget.active &&
                        widget.status?['vip_conflict'] != true
                    ? () => widget.onSetExit!(n.row)
                    : null,
              ),
            _button('查看全网直连', () => _switch(MeshView.global, focus: true)),
          ],
        ),
      ],
    );
  }

  Widget _reading(String a, String b) {
    final v = g.read(a, b);
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.symmetric(vertical: 3),
      padding: const EdgeInsets.all(9),
      decoration: BoxDecoration(
        color: palette.bg,
        borderRadius: BorderRadius.circular(9),
      ),
      child: Wrap(
        alignment: WrapAlignment.spaceBetween,
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 8,
        children: [
          _line('${g.nodes[a]!.label} → ${g.nodes[b]!.label}'),
          _line(
            v.text,
            bold: true,
            color: (v.ms ?? 0) >= 100 ? palette.amber : palette.accent,
          ),
        ],
      ),
    );
  }

  Widget _compactDetails(String a, String id) {
    final target = g.nodes[id]!;
    final pair = g.nodes[a]!;
    final hubs = g.relays;
    final colors = palette;
    Widget reading(String from, String to) {
      final r = g.read(from, to);
      return _line(
        r.text,
        bold: true,
        color: (r.ms ?? 0) >= 100 ? colors.amber : colors.accent,
      );
    }

    Widget relay(String h) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 3),
      child: TextButton(
        style: TextButton.styleFrom(
          alignment: Alignment.centerLeft,
          backgroundColor: colors.surfaceHover,
          side: BorderSide(color: colors.borderStrong),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        ),
        onPressed: () => _jump(h, id),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _line('${g.nodes[h]!.label} · 对照矩阵 ↗', bold: true),
            Wrap(
              spacing: 4,
              children: [
                _line('中继'),
                reading(h, id),
                _line('设备'),
                reading(id, h),
              ],
            ),
          ],
        ),
      ),
    );
    return SingleChildScrollView(
      primary: false,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: _line(
                  comparing
                      ? '${target.label} · ${g.group(id)}'
                      : '${pair.label} ↔ ${target.label} · ${g.relation(a, id)}',
                  bold: true,
                ),
              ),
              _button(
                '返回清单',
                () =>
                    comparing ? setState(() => ctrl.terminal = null) : _pick(a),
              ),
            ],
          ),
          _line(target.info),
          if (comparing) _button('以此终端为观察点', () => _pickObserver(id)),
          if (comparing)
            Row(children: [for (final h in hubs) Expanded(child: relay(h))])
          else ...[
            Wrap(
              spacing: 8,
              children: [
                _line('${pair.label} 上报'),
                reading(a, id),
                _line('${target.label} 上报'),
                reading(id, a),
              ],
            ),
            Wrap(
              children: [
                _button(matrix ? '在拓扑中定位' : '在矩阵中对照', () => _jump(a, id)),
                _button('交换观察方向', () => _pair(id, a)),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Widget _detailsPanel({bool compact = false}) {
    final a = ctrl.focusId, b = ctrl.target, t = ctrl.terminal;
    final hubs = g.relays;
    final node = g.nodes[a]!;
    final chosen = comparing ? t : b;
    if (compact && chosen != null) return _compactDetails(a, chosen);
    final ids = matches
        .where((id) => comparing ? !hubs.contains(id) : id != a)
        .toList();
    if (!comparing) {
      ids.sort((i, j) {
        final order = g.links(a, j).compareTo(g.links(a, i));
        return order == 0 ? i.compareTo(j) : order;
      });
    }
    final counts = <String, int>{};
    if (comparing) {
      for (final id in g.nodes.keys.where((i) => !hubs.contains(i))) {
        final group = g.group(id);
        counts[group] = (counts[group] ?? 0) + 1;
      }
    }
    return ListView(
      primary: false,
      padding: const EdgeInsets.all(10),
      children: [
        if (comparing) ...[
          Wrap(
            spacing: 6,
            children: [
              for (final h in hubs)
                _button(
                  '${g.nodes[h]!.label} · ${g.count(h, 2)} 台',
                  () => _pick(h),
                ),
            ],
          ),
          _line(counts.entries.map((e) => '${e.key} ${e.value}').join(' · ')),
          if (t != null) ...[
            _line('${g.nodes[t]!.label} · ${g.group(t)}', bold: true),
            _line(g.nodes[t]!.info),
            _button('以此终端为观察点', () => _pickObserver(t)),
            for (final h in hubs) ...[
              _reading(h, t),
              _reading(t, h),
              _button('对照 ${g.nodes[h]!.label} 的矩阵', () => _jump(h, t)),
            ],
            _button('返回清单', () => setState(() => ctrl.terminal = null)),
          ] else
            _line('两个中继分别上报 · ms'),
        ] else ...[
          _line(node.label, bold: true),
          _line(node.info),
          _line(
            '双向直连 ${g.count(a, 2)} 台 · 单侧 ${g.count(a, 1)} 台',
            color: palette.accent,
          ),
          if (node.relay) _line('本机下一跳对应 ${g.via(a).length} 台。直连不代表业务转发。'),
          if (b != null) ...[
            const Divider(),
            _line('${g.nodes[b]!.label} · ${g.relation(a, b)}', bold: true),
            _line(g.nodes[b]!.info),
            _reading(a, b),
            _reading(b, a),
            if (g.nodes[b]!.hop == a && !g.nodes[b]!.pending) _line('本机路径经此中继'),
            _button(matrix ? '在拓扑中定位' : '在矩阵中对照', () => _jump(a, b)),
            _button('交换观察方向', () => _pair(b, a)),
            _button('返回清单', () => _pick(a)),
          ] else
            _line('观察节点上报 · RTT'),
        ],
        if (comparing ? t == null : b == null)
          for (final id in ids)
            TextButton(
              style: TextButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 6),
                foregroundColor: palette.textPrimary,
              ),
              onPressed: () => comparing ? _pick(id) : _pair(a, id),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          g.nodes[id]!.label,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        _line(
                          comparing
                              ? g.group(id)
                              : [
                                  g.relation(a, id),
                                  if (g.nodes[id]!.hop == a &&
                                      !g.nodes[id]!.pending)
                                    '本机经此中继',
                                ].join(' · '),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 6),
                  for (final h in comparing ? hubs : [a])
                    Padding(
                      padding: const EdgeInsets.only(left: 5),
                      child: _line(
                        '${g.read(h, id).mark}${g.links(h, id) == 1 && g.read(h, id).listed ? '＊' : ''}',
                        bold: true,
                        color: (g.read(h, id).ms ?? 0) >= 100
                            ? palette.amber
                            : palette.accent,
                      ),
                    ),
                ],
              ),
            ),
      ],
    );
  }

  Widget _body(double width) {
    if (!widget.overlayEnabled) return Center(child: _line('组网已关闭，拓扑不可用'));
    if (!local) {
      String? message;
      // The daemon advertises peer-center only during a mesh session.
      if (widget.status?['overlay_running'] == false) {
        message = '组网未联通，连接后可查看全网报告';
      } else if (!ctrl.available) {
        message = '当前后台不支持全网报告，请更新后台';
      } else if (!ctrl.supported) {
        message = '本机组网身份尚未确认';
      } else if (!ctrl.hasCenter) {
        message = !ctrl.canRead
            ? '等待组网连接和后台恢复'
            : ctrl.failed
            ? ctrl.timeout
                  ? '查询超时，请重试'
                  : '查询失败，请重试'
            : '正在读取全网直连…';
      } else if (ctrl.emptyCenter) {
        message = '暂无全网上报';
      }
      if (message != null) {
        return Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              _line(message),
              _button('查看本机路径', () => _switch(MeshView.local)),
            ],
          ),
        );
      }
    }
    if (local && ctrl.localSeats.isEmpty) {
      return Center(child: _line(ctrl.stale ? '本机路径待确认' : '拓扑中暂无对端'));
    }
    final panel = _panelAt(width);
    final list = matches.toList();
    final view = local && ctrl.layout == MeshLayout.list
        ? ListView.builder(
            primary: false,
            itemCount: list.length,
            itemBuilder: (context, i) {
              final n = g.nodes[list[i]]!;
              return ListTile(
                title: Text(n.label),
                subtitle: Text('${g.path(n.id)} · ${n.info}'),
                trailing: _line(n.latency),
                selected: n.id == ctrl.selected,
                onTap: () => _pick(n.id),
              );
            },
          )
        : matrix
        ? LatencyMatrix(
            key: _matrix,
            controller: ctrl,
            onCommit: () => _locate(details: true),
          )
        : TopologyView(
            key: _canvas,
            controller: ctrl,
            compactDetails: !panel && ctrl.details,
            pick: _pick,
            pair: _pair,
          );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Expanded(
          child: Row(
            children: [
              Expanded(child: view),
              if (!local && panel)
                SizedBox(
                  width: (width * .27).clamp(257.0, 318.0),
                  child: _detailsPanel(),
                ),
            ],
          ),
        ),
        if (!local)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            child: matrix
                ? _matrixLegend()
                : _line(
                    '实线 互报   虚线 单侧上报   ${comparing ? '青 / 蓝 区分中继' : '琥珀色 ≥100 ms'}',
                  ),
          ),
        if (local)
          ConstrainedBox(
            key: _details,
            constraints: const BoxConstraints(maxHeight: 138),
            child: SingleChildScrollView(
              primary: false,
              padding: const EdgeInsets.all(9),
              child: _localFooter(),
            ),
          )
        else if (!panel && ctrl.details)
          SizedBox(
            key: _details,
            height: matrix ? 118 : (comparing ? 184 : 165),
            child: _detailsPanel(compact: true),
          ),
      ],
    );
  }

  bool _panelAt(double width) => width > (g.nodes.length > 20 ? 1100 : 830);

  Widget _matrixLegend() {
    Widget mark(String label, Color color) => Padding(
      padding: const EdgeInsets.only(right: 9),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 9,
            height: 9,
            margin: const EdgeInsets.only(right: 4),
            decoration: BoxDecoration(
              color: color.withValues(alpha: .18),
              border: Border.all(color: color, width: 1.4),
            ),
          ),
          _line(label),
        ],
      ),
    );
    final low = palette.isDark
        ? const Color(0xff74e5c8)
        : const Color(0xff006654);
    final mid = palette.isDark
        ? const Color(0xff9ecaff)
        : const Color(0xff235691);
    final high = palette.isDark
        ? const Color(0xffffc07a)
        : const Color(0xff914300);
    return Wrap(
      spacing: 2,
      runSpacing: 2,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        mark('· 自身', palette.textSecondary),
        mark('— 未列出', palette.textMuted),
        mark('··· 缺报', palette.textMuted),
        mark('＊ 单侧', palette.accent),
        _line('缺值 无 RTT', color: palette.textMuted),
        const SizedBox(width: 7),
        mark('<15 ms', low),
        mark('15–99 ms', mid),
        mark('≥100 ms', high),
      ],
    );
  }

  Widget _content(BoxConstraints box) {
    final width = box.maxWidth;
    final minHeight = matrix && !_panelAt(width)
        ? 470.0
        : (width < 600 ? 590.0 : 480.0);
    final height = box.hasBoundedHeight
        ? box.maxHeight
        : math.max(540.0, MediaQuery.sizeOf(context).height * .72);
    final useHeight = math.max(minHeight, height);
    final content = SizedBox(
      height: useHeight,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ConstrainedBox(
            constraints: BoxConstraints(maxHeight: useHeight * .35),
            child: SingleChildScrollView(
              primary: false,
              child: _toolbar(width),
            ),
          ),
          Expanded(child: _body(width)),
        ],
      ),
    );
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.escape): _escape,
        if (!_focus.hasFocus)
          const SingleActivator(LogicalKeyboardKey.slash): _focus.requestFocus,
      },
      child: Focus(
        autofocus: _full.isShowing,
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: palette.surface,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: palette.border),
          ),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(14),
            child: height < useHeight
                ? SingleChildScrollView(primary: false, child: content)
                : content,
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: ctrl,
    builder: (context, _) => OverlayPortal(
      overlayChildBuilder: (_) => SizedBox.expand(
        child: Material(
          color: palette.surface,
          child: SafeArea(
            child: LayoutBuilder(builder: (_, box) => _content(box)),
          ),
        ),
      ),
      controller: _full,
      child: _full.isShowing
          ? const SizedBox.shrink()
          : LayoutBuilder(builder: (_, box) => _content(box)),
    ),
  );
}
