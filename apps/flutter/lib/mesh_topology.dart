import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'theme.dart';

String _vip(Map<String, dynamic> peer) {
  final value = '${peer['vip'] ?? peer['virtualIp'] ?? ''}'.trim();
  return value == '-' ? '' : value;
}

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
  });

  final List<Map<String, dynamic>> peers;
  final bool overlayEnabled;
  final String instanceName;
  final String virtualIpv4;
  final bool tunAvailable;
  final ValueChanged<String> onCopyVip;
  final ValueChanged<Map<String, dynamic>>? onSetExit;

  @override
  State<MeshTopologyCard> createState() => _MeshTopologyCardState();
}

class _MeshTopologyCardState extends State<MeshTopologyCard> {
  bool showPublic = true;
  String? selected;

  String id(Map<String, dynamic> p) => '${p['peer_id'] ?? p['hostname']}';
  bool publicRelay(Map<String, dynamic> p) =>
      _vip(p).isEmpty && '${p['hostname']}'.toLowerCase().contains('public');
  bool refers(Map<String, dynamic> p, Map<String, dynamic> hop) =>
      (p['next_hop_peer_id'] != null &&
          p['next_hop_peer_id'] == hop['peer_id']) ||
      ('${p['next_hop_hostname'] ?? ''}'.isNotEmpty &&
          '${p['next_hop_hostname']}'.toLowerCase() ==
              '${hop['hostname']}'.toLowerCase());

  @override
  Widget build(BuildContext context) {
    final c = ZnetColors.of(context);
    final devices = widget.peers.where((p) => _vip(p).isNotEmpty).toList()
      ..sort(
        (a, b) => (a['cost'] == 'relay' ? 1 : 0).compareTo(
          b['cost'] == 'relay' ? 1 : 0,
        ),
      );
    final allRelays = widget.peers
        .where(
          (p) =>
              _vip(p).isEmpty ||
              widget.peers.any(
                (other) => !identical(other, p) && refers(other, p),
              ),
        )
        .toList();
    final hideable = allRelays
        .where((p) => publicRelay(p) && !devices.any((d) => refers(d, p)))
        .toList();
    final relays = allRelays
        .where((p) => showPublic || !hideable.contains(p))
        .toList();
    Map<String, dynamic>? hopFor(Map<String, dynamic> p) {
      for (final relay in relays) {
        if (refers(p, relay) && id(relay) != id(p)) return relay;
      }
      for (final relay in relays) {
        if (id(relay) != id(p)) return relay;
      }
      return null;
    }

    final empty = !widget.overlayEnabled || widget.peers.isEmpty;
    final hasCaps = devices.any(
      (p) =>
          p['is_exit_node'] == true ||
          (p['subnet_routes'] is List &&
              (p['subnet_routes'] as List).isNotEmpty),
    );
    const nodeW = 160.0;
    const nodeH = 64.0;
    const localX = 12.0;
    const relayX = 244.0;
    final hasRelays = relays.isNotEmpty;
    final deviceX = hasRelays ? 476.0 : 256.0;
    final capX = deviceX + 208.0;
    final p2pCount = devices.where((d) => d['cost'] != 'relay').length;
    final relayStartY = p2pCount > 0 ? 10.0 + p2pCount * 84.0 : 10.0;
    final deviceBottom = devices.length * 84.0 + 20.0;
    final relayBottom = hasRelays
        ? relayStartY + relays.length * 84.0 + 10.0
        : 0.0;
    final height = math.max(115.0, math.max(deviceBottom, relayBottom));
    final local = Offset(localX, (height - nodeH) / 2);
    final positions = <String, Offset>{};
    for (var i = 0; i < relays.length; i++) {
      positions['r:${id(relays[i])}'] = Offset(relayX, relayStartY + i * 84.0);
    }
    for (var i = 0; i < devices.length; i++) {
      positions['d:${id(devices[i])}'] = Offset(deviceX, 10 + i * 84.0);
    }
    final edges = <_Edge>[];
    for (final relay in relays) {
      edges.add(
        _Edge(
          local + const Offset(nodeW, nodeH / 2),
          positions['r:${id(relay)}']! + const Offset(0, nodeH / 2),
          true,
          'r:${id(relay)}',
          null,
        ),
      );
    }
    for (final device in devices) {
      final relayed = device['cost'] == 'relay';
      final hop = relayed ? hopFor(device) : null;
      final start = hop == null
          ? local + const Offset(nodeW, nodeH / 2)
          : positions['r:${id(hop)}']! + const Offset(nodeW, nodeH / 2);
      edges.add(
        _Edge(
          start,
          positions['d:${id(device)}']! + const Offset(0, nodeH / 2),
          relayed,
          'd:${id(device)}',
          device['latency_ms'],
        ),
      );
      if (device['is_exit_node'] == true ||
          (device['subnet_routes'] is List &&
              (device['subnet_routes'] as List).isNotEmpty)) {
        edges.add(
          _Edge(
            positions['d:${id(device)}']! + const Offset(nodeW, nodeH / 2),
            positions['d:${id(device)}']! +
                Offset(capX - deviceX, nodeH / 2),
            false,
            'd:${id(device)}',
            null,
          ),
        );
      }
    }
    Map<String, dynamic>? selectedPeer;
    for (final p in widget.peers) {
      if (selected == 'd:${id(p)}' || selected == 'r:${id(p)}') {
        selectedPeer = p;
        break;
      }
    }
    final selectedHop =
        selectedPeer != null &&
            selected!.startsWith('d:') &&
            selectedPeer['cost'] == 'relay'
        ? hopFor(selectedPeer)
        : null;
    final highlightedRelay = selectedHop == null
        ? null
        : 'r:${id(selectedHop)}';
    Widget node(
      String key,
      Offset pos,
      String name,
      String subtitle, {
      bool relay = false,
      bool localNode = false,
    }) => Positioned(
      left: pos.dx,
      top: pos.dy,
      width: nodeW,
      height: nodeH,
      child: InkWell(
        key: Key('mesh-node-$key'),
        onTap: () => setState(() => selected = key),
        borderRadius: BorderRadius.circular(9),
        child: CustomPaint(
          foregroundPainter: relay
              ? _DashedBorderPainter(
                  selected == key || highlightedRelay == key
                      ? c.accent
                      : c.amber,
                )
              : null,
          child: Container(
            padding: const EdgeInsets.all(9),
            decoration: BoxDecoration(
              color: c.surface,
              borderRadius: BorderRadius.circular(9),
              border: relay
                  ? null
                  : Border.all(
                      color: selected == key || highlightedRelay == key
                          ? c.accent
                          : c.borderStrong,
                    ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Row(
                  children: [
                    if (localNode) ...[
                      Container(
                        width: 7,
                        height: 7,
                        decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: widget.tunAvailable ? c.accent : c.textMuted,
                        ),
                      ),
                      const SizedBox(width: 5),
                    ],
                    Expanded(
                      child: Text(
                        name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          color: c.textPrimary,
                          fontWeight: FontWeight.w600,
                          fontSize: 12,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  subtitle,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: monoStyle(
                    color: relay ? c.amber : c.textSecondary,
                    fontSize: 10,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
    return Container(
      key: const Key('mesh-topology-card'),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: c.surface,
        border: Border.all(color: c.border),
        borderRadius: BorderRadius.circular(16),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 14,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                '网络拓扑',
                style: TextStyle(
                  color: c.textPrimary,
                  fontWeight: FontWeight.w700,
                  fontSize: 14,
                ),
              ),
              Text(
                '${devices.length} 台设备 · ${allRelays.length} 个中继',
                style: TextStyle(color: c.textSecondary, fontSize: 11),
              ),
              Text('━ P2P 直连', style: TextStyle(color: c.accent, fontSize: 11)),
              Text('┄ 经中继', style: TextStyle(color: c.amber, fontSize: 11)),
              if (hideable.isNotEmpty)
                TextButton(
                  key: const Key('mesh-public-relay-toggle'),
                  onPressed: () => setState(() => showPublic = !showPublic),
                  child: Text(showPublic ? '隐藏公共中继' : '显示公共中继'),
                ),
            ],
          ),
          if (empty)
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Text(
                widget.overlayEnabled ? '拓扑中暂无对端' : '组网已关闭，拓扑不可用',
                style: TextStyle(color: c.textMuted, fontSize: 12),
              ),
            )
          else
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: SizedBox(
                width: hasCaps ? capX + 166.0 : deviceX + nodeW + 14.0,
                height: height,
                child: Stack(
                  children: [
                    Positioned.fill(
                      child: CustomPaint(
                        painter: _TopologyPainter(
                          edges,
                          c,
                          selected,
                          highlightedRelay,
                        ),
                      ),
                    ),
                    node(
                      'local',
                      local,
                      widget.instanceName.isEmpty
                          ? '本机节点'
                          : widget.instanceName,
                      widget.virtualIpv4.isEmpty ? '未分配' : widget.virtualIpv4,
                      localNode: true,
                    ),
                    for (final p in relays)
                      node(
                        'r:${id(p)}',
                        positions['r:${id(p)}']!,
                        '中继 · ${p['hostname'] ?? '中继'}',
                        '${publicRelay(p) ? '公共中继' : '自建中继'}${p['latency_ms'] == null ? '' : ' · ${p['latency_ms']} ms'}',
                        relay: true,
                      ),
                    for (final p in devices)
                      node(
                        'd:${id(p)}',
                        positions['d:${id(p)}']!,
                        '设备 · ${p['hostname'] ?? '设备'}',
                        _vip(p),
                      ),
                    for (final p in devices)
                      if (p['is_exit_node'] == true ||
                          (p['subnet_routes'] is List &&
                              (p['subnet_routes'] as List).isNotEmpty))
                        Positioned(
                          left: capX,
                          top: positions['d:${id(p)}']!.dy,
                          width: 154,
                          child: Container(
                            padding: const EdgeInsets.all(8),
                            decoration: BoxDecoration(
                              color: c.bg,
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(color: c.border),
                            ),
                            child: Text(
                              [
                                if (p['is_exit_node'] == true) '出口节点',
                                if (p['subnet_routes'] is List)
                                  ...(p['subnet_routes'] as List).map(
                                    (e) => '$e',
                                  ),
                              ].join(' · '),
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                              style: monoStyle(
                                fontSize: 10,
                                color: c.textSecondary,
                              ),
                            ),
                          ),
                        ),
                  ],
                ),
              ),
            ),
          if (!empty &&
              selected != null &&
              (selected == 'local' || selectedPeer != null)) ...[
            const SizedBox(height: 10),
            Container(
              key: const Key('mesh-topology-inspector'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: c.bg,
                borderRadius: BorderRadius.circular(9),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    selected == 'local'
                        ? (widget.instanceName.isEmpty
                              ? '本机节点'
                              : widget.instanceName)
                        : '${selectedPeer!['hostname']}',
                    style: TextStyle(
                      color: c.textPrimary,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    selected == 'local'
                        ? 'VIP：${widget.virtualIpv4.isEmpty ? '未分配' : widget.virtualIpv4}'
                        : 'VIP：${_vip(selectedPeer!).isEmpty ? '无（纯中继）' : _vip(selectedPeer)}',
                    style: monoStyle(fontSize: 11, color: c.textSecondary),
                  ),
                  if (selectedPeer != null)
                    Text(
                      selected!.startsWith('r:')
                          ? '本机 ──▶ ${selectedPeer['hostname']}'
                          : selectedPeer['cost'] == 'relay'
                          ? '本机 ──▶ ${selectedHop == null ? (selectedPeer['next_hop_hostname'] ?? '中继') : selectedHop['hostname']} ──▶ ${selectedPeer['hostname']}'
                          : '本机 ── P2P ──▶ ${selectedPeer['hostname']}',
                      style: TextStyle(color: c.textSecondary, fontSize: 11),
                    ),
                  if (selectedPeer != null)
                    Text(
                      [
                        '延迟 ${selectedPeer['latency_ms'] == null ? '—' : '${selectedPeer['latency_ms']} ms'}',
                        if (selectedPeer['loss_rate'] is num)
                          '丢包率 ${((selectedPeer['loss_rate'] as num) * 100).toStringAsFixed(1)}%',
                        if (selectedPeer['version'] != null)
                          '版本 ${selectedPeer['version']}',
                      ].join(' · '),
                      style: monoStyle(color: c.textMuted, fontSize: 10),
                    ),
                  Wrap(
                    spacing: 8,
                    children: [
                      if (selected == 'local' && widget.virtualIpv4.isNotEmpty)
                        TextButton(
                          onPressed: () => widget.onCopyVip(widget.virtualIpv4),
                          child: const Text('复制 VIP'),
                        ),
                      if (selectedPeer != null && _vip(selectedPeer).isNotEmpty)
                        TextButton(
                          onPressed: () =>
                              widget.onCopyVip(_vip(selectedPeer!)),
                          child: const Text('复制 VIP'),
                        ),
                      if (selected != null &&
                          selected!.startsWith('d:') &&
                          selectedPeer != null &&
                          widget.onSetExit != null)
                        TextButton(
                          onPressed: () => widget.onSetExit!(selectedPeer!),
                          child: const Text('设为代理出口'),
                        ),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _Edge {
  _Edge(this.start, this.end, this.relay, this.key, this.latency);
  final Offset start, end;
  final bool relay;
  final String key;
  final Object? latency;
}

class _TopologyPainter extends CustomPainter {
  _TopologyPainter(
    this.edges,
    this.colors,
    this.selected,
    this.highlightedRelay,
  );
  final List<_Edge> edges;
  final ZnetPalette colors;
  final String? selected, highlightedRelay;
  @override
  void paint(Canvas canvas, Size size) {
    for (final e in edges) {
      final active =
          selected == null ||
          selected == 'local' ||
          selected == e.key ||
          highlightedRelay == e.key;
      final color = (e.relay ? colors.amber : colors.accent).withValues(
        alpha: active ? 0.9 : 0.18,
      );
      final paint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.7;
      final dx = (e.end.dx - e.start.dx) * 0.5;
      final path = Path()
        ..moveTo(e.start.dx, e.start.dy)
        ..cubicTo(
          e.start.dx + dx,
          e.start.dy,
          e.end.dx - dx,
          e.end.dy,
          e.end.dx,
          e.end.dy,
        );
      if (e.relay) {
        for (final metric in path.computeMetrics()) {
          for (double d = 0; d < metric.length; d += 9) {
            canvas.drawPath(
              metric.extractPath(d, math.min(d + 5, metric.length)),
              paint,
            );
          }
        }
      } else {
        canvas.drawPath(path, paint);
      }
      if (e.latency != null) {
        final text = TextPainter(
          text: TextSpan(
            text: '${e.latency} ms',
            style: monoStyle(fontSize: 9, color: color),
          ),
          textDirection: TextDirection.ltr,
        )..layout();
        final point = Offset(
          (e.start.dx + e.end.dx - text.width) / 2,
          (e.start.dy + e.end.dy) / 2 - 9,
        );
        canvas.drawRRect(
          RRect.fromRectAndRadius(
            Rect.fromLTWH(
              point.dx - 3,
              point.dy - 1,
              text.width + 6,
              text.height + 2,
            ),
            const Radius.circular(5),
          ),
          Paint()..color = colors.bg,
        );
        text.paint(canvas, point);
      }
    }
  }

  @override
  bool shouldRepaint(covariant _TopologyPainter oldDelegate) => true;
}

class _DashedBorderPainter extends CustomPainter {
  _DashedBorderPainter(this.color);
  final Color color;
  @override
  void paint(Canvas canvas, Size size) {
    final path = Path()
      ..addRRect(
        RRect.fromRectAndRadius(Offset.zero & size, const Radius.circular(9)),
      );
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1;
    for (final metric in path.computeMetrics()) {
      for (double offset = 0; offset < metric.length; offset += 9) {
        canvas.drawPath(
          metric.extractPath(offset, math.min(offset + 5, metric.length)),
          paint,
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant _DashedBorderPainter oldDelegate) =>
      oldDelegate.color != color;
}
