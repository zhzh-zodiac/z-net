import 'dart:math' as math;
import 'package:flutter/material.dart';

import '../theme.dart';
import 'mesh_controller.dart';
import 'mesh_layout.dart';
import 'mesh_snapshot.dart';

class TopologyView extends StatefulWidget {
  const TopologyView({
    super.key,
    required this.controller,
    required this.pick,
    required this.pair,
    this.compactDetails = false,
  });
  final MeshController controller;
  final bool compactDetails;
  final ValueChanged<String> pick;
  final void Function(String, String) pair;
  @override
  State<TopologyView> createState() => TopologyViewState();
}

class TopologyViewState extends State<TopologyView> {
  final _x = ScrollController(), _y = ScrollController();
  final _keys = <String, GlobalKey>{};
  String? _hover;
  bool _initial = true;
  void reveal(String id, {bool focus = false}) {
    final ctx = _keys[id]?.currentContext;
    if (ctx == null) return;
    Scrollable.ensureVisible(ctx, alignment: .5);
    if (focus) Focus.maybeOf(ctx)?.requestFocus();
  }

  @override
  void dispose() {
    _x.dispose();
    _y.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final c = ZnetColors.of(context);
    final ctrl = widget.controller, g = ctrl.snapshot;
    final local = ctrl.view == MeshView.local;
    final dual = !local && ctrl.dual && g.hasDual;
    final observer = ctrl.focusId;
    final selected = local
        ? ctrl.selected
        : dual
        ? ctrl.terminal
        : ctrl.target;
    final highlighted = selected ?? _hover;
    final hubs = g.relays;
    final hit = highlighted == null ? null : g.nodes[highlighted];
    bool dim(String id) {
      final n = g.nodes[id]!;
      if (dual && hubs.contains(id)) return false;
      if (!n.matches(ctrl.search)) return true;
      if (local) {
        if (!ctrl.accepts(n) && !n.relay && !n.local) return true;
        return hit != null &&
            !n.local &&
            id != hit.id &&
            id != hit.hop &&
            n.hop != hit.id;
      }
      if (dual) return hit != null && id != hit.id && !hubs.contains(id);
      return id != observer &&
          hit != null &&
          hit.id != observer &&
          id != hit.id;
    }

    return LayoutBuilder(
      builder: (context, bounds) {
        final geometry = local
            ? MeshGeometry.local(
                g,
                ctrl.localSeats,
                bounds.biggest,
                branch: ctrl.layout == MeshLayout.branch,
                showPublic: ctrl.showPublic,
              )
            : MeshGeometry.global(
                g,
                ctrl.globalSeats,
                bounds.biggest,
                dual: dual,
                compactDetails: widget.compactDetails,
              );
        final seats = geometry.seats;
        _keys.removeWhere((id, _) => !seats.containsKey(id));
        final edges = <_Edge>[];
        final backdrop = <_Edge>[];
        final wire = c.isDark
            ? const Color(0xff47ceae)
            : const Color(0xff006654);
        final blue = c.isDark
            ? const Color(0xff84b9ff)
            : const Color(0xff235691);
        final amber = c.isDark
            ? const Color(0xfff7b965)
            : const Color(0xffaa6016);
        final fan = !local && g.count(observer, 1) + g.count(observer, 2) > 20;
        Color channel(String a, String b) => dual
            ? (a == hubs.first ? wire : blue)
            : g.links(a, b) == 1
            ? blue
            : (g.read(a, b).ms ?? 0) >= 100
            ? amber
            : wire;
        void connect(
          String a,
          String b,
          Color color, {
          bool dash = false,
          bool background = false,
          bool muted = false,
          bool pair = false,
        }) {
          final from = seats[a], to = seats[b];
          if (from == null || to == null) return;
          var start = from.port;
          var end = to.port;
          if ((end - start).distance < 1) return;
          final dir = (end - start) / (end - start).distance;
          if (from.side == Side.center) {
            start +=
                dir *
                (fan && a == observer && !background
                    ? 64
                    : math.min(46.0, from.box.shortestSide * .54));
          }
          if (to.side == Side.center) {
            end -= dir * math.min(46.0, to.box.shortestSide * .54);
          }
          final shield = geometry.shield;
          if (shield != null && !background && from.hub && !to.hub) {
            // Relay spokes start on the protection ellipse rim and stay offset
            // so the two reporters never share a trunk through the hub labels.
            final p = end - shield.center;
            if (p.distance > 0) {
              final k = hubs.contains(a) ? hubs.indexOf(a) : 0;
              final rxk = shield.width / 2 - k * 10;
              final ryk = shield.height / 2 - k * 9;
              final fit =
                  1 /
                  math.sqrt(
                    (p.dx / rxk) * (p.dx / rxk) + (p.dy / ryk) * (p.dy / ryk),
                  );
              final z = k == 0 ? -2.25 : 2.25;
              final offset = Offset(
                -z * p.dy / p.distance,
                z * p.dx / p.distance,
              );
              start = shield.center + p * fit + offset;
              end = end + offset;
            }
          }
          final points = local && ctrl.layout != MeshLayout.branch
              ? localWire(
                  from.hub ? from.port : start,
                  to.hub ? to.port : end,
                  [
                    for (final seat in seats.values)
                      if (seat.hub && seat != from && seat != to) seat.box,
                  ],
                )
              : [start, end];
          for (var i = 1; i < points.length; i++) {
            final edge = _Edge(
              a,
              b,
              points[i - 1],
              points[i],
              color.withValues(
                alpha: background
                    ? .13
                    : muted
                    ? .18
                    : pair
                    ? 1
                    : .67,
              ),
              dash,
              pair
                  ? 2.3
                  : background
                  ? .75
                  : 1.2,
            );
            (background ? backdrop : edges).add(edge);
          }
        }

        if (local) {
          for (final id in ctrl.localSeats) {
            final n = g.nodes[id]!;
            if (n.pending) continue;
            final via = n.hop;
            final known = n.route == RouteEvidence.direct || via != null;
            if (!known && geometry.dense) continue;
            connect(
              via ?? g.local,
              id,
              !known
                  ? c.textMuted
                  : via == null
                  ? wire
                  : amber,
              dash: via != null || !known,
              muted: dim(id),
              pair: hit != null && !dim(id),
            );
          }
        } else {
          for (final (left, right) in g.edges) {
            final sources = dual ? hubs : [observer];
            final active = sources.contains(left) || sources.contains(right);
            if (!active && !ctrl.all) continue;
            final a = sources.contains(right) ? right : left;
            final b = a == left ? right : left;
            final one = g.links(a, b) == 1;
            connect(
              a,
              b,
              channel(a, b),
              background: !active,
              muted: dim(b),
              dash: one,
              pair: active && b == highlighted,
            );
          }
        }
        if (_initial) {
          _initial = false;
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (!mounted) return;
            reveal(
              selected ??
                  (local
                      ? g.local
                      : dual
                      ? hubs.first
                      : observer),
            );
          });
        }
        final size = geometry.size;
        final mapColor = c.isDark
            ? const Color(0xff091d2a)
            : const Color(0xfff6fafc);
        final painter = _MapPainter(
          backdrop,
          edges,
          c.isDark,
          dual ? [wire, blue] : [],
          geometry.shield,
          mapColor,
          hubMasks: geometry.shield == null
              ? [
                  for (final seat in seats.values)
                    if (seat.hub) seat.box,
                ]
              : const [],
        );
        return ColoredBox(
          color: mapColor,
          child: Scrollbar(
            controller: _x,
            notificationPredicate: (n) => n.metrics.axis == Axis.horizontal,
            child: SingleChildScrollView(
              controller: _x,
              scrollDirection: Axis.horizontal,
              child: SingleChildScrollView(
                controller: _y,
                child: SizedBox.fromSize(
                  size: size,
                  child: Stack(
                    children: [
                      Positioned.fill(
                        child: GestureDetector(
                          behavior: HitTestBehavior.opaque,
                          onTapUp: local
                              ? null
                              : (e) {
                                  final edge = painter.nearest(e.localPosition);
                                  if (edge != null) widget.pair(edge.a, edge.b);
                                },
                          child: RepaintBoundary(
                            child: CustomPaint(painter: painter),
                          ),
                        ),
                      ),
                      for (final entry in seats.entries)
                        Positioned.fromRect(
                          key: ValueKey(entry.key),
                          rect: entry.value.box,
                          child: Builder(
                            builder: (context) {
                              final id = entry.key,
                                  n = g.nodes[id]!,
                                  seat = entry.value;
                              final selected =
                                  id == highlighted ||
                                  !local &&
                                      (dual
                                          ? hubs.contains(id)
                                          : observer == id);
                              final active = seat.hub || selected;
                              final color =
                                  n.offline || n.conflict || local && n.highLoss
                                  ? Theme.of(context).colorScheme.error
                                  : local && n.pending
                                  ? c.textMuted
                                  : dual && hubs.contains(id)
                                  ? channel(id, observer)
                                  : !local && !dual && g.links(observer, id) > 0
                                  ? channel(observer, id)
                                  : local && n.relay
                                  ? amber
                                  : active
                                  ? wire
                                  : c.textPrimary;
                              final note = local
                                  ? (n.local
                                        ? '本机'
                                        : n.pending
                                        ? '待确认'
                                        : n.relay
                                        ? '下一跳 · ${g.via(id).length} 台'
                                        : n.latency)
                                  : id == observer && !dual
                                  ? '观察节点'
                                  : dual
                                  ? n.relay
                                        ? '${g.count(id, 2)} 台互报'
                                        : ''
                                  : g.nodes[observer]!.offline
                                  ? '观察点离线'
                                  : !g.read(observer, id).listed &&
                                        g.links(observer, id) == 1
                                  ? '仅对端上报'
                                  : g.read(observer, id).text;
                              final key = _keys.putIfAbsent(
                                id,
                                () => GlobalKey(),
                              );
                              final tip = [
                                n.label,
                                n.info,
                                if (local && !n.local) g.path(id),
                                if (note.isNotEmpty) note,
                              ].join(' · ');
                              final small =
                                  seat.row || seat.side != Side.center;
                              final name = n.duplicate && geometry.dense
                                  ? '#${n.id}'
                                  : n.label;
                              final uncertain =
                                  local &&
                                  geometry.dense &&
                                  !n.local &&
                                  (n.pending ||
                                      (n.hop == null &&
                                          n.route != RouteEvidence.direct));
                              final details = Text(
                                uncertain ? '?  $name' : name,
                                overflow: TextOverflow.ellipsis,
                                maxLines: 1,
                                textAlign: TextAlign.center,
                                style: TextStyle(
                                  fontWeight: FontWeight.w600,
                                  color: color,
                                  fontSize: geometry.dense ? 11 : 12,
                                  height: 1.15,
                                ),
                              );
                              final label = Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  details,
                                  if ((!geometry.dense ||
                                          ((dual || local && n.relay) &&
                                              seat.hub)) &&
                                      note.isNotEmpty)
                                    Text(
                                      note,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        color: c.textSecondary,
                                        fontSize: 11,
                                        height: 1.2,
                                      ),
                                    ),
                                ],
                              );
                              final icon = Image.asset(
                                'assets/mesh/${n.kind}${c.isDark ? '_dark' : ''}.png',
                                height: small
                                    ? seat.row
                                          ? seat.box.height
                                          : 24
                                    : seat.hub
                                    ? 50
                                    : 48,
                                fit: BoxFit.contain,
                                excludeFromSemantics: true,
                              );
                              void hover(bool on) {
                                if (mounted && (on || _hover == id)) {
                                  setState(() => _hover = on ? id : null);
                                }
                              }

                              return Tooltip(
                                message: tip,
                                child: Semantics(
                                  label: tip,
                                  button: true,
                                  selected: selected,
                                  child: Material(
                                    color: Colors.transparent,
                                    child: InkWell(
                                      key: Key('mesh-node-d:$id'),
                                      onTap: () => widget.pick(id),
                                      onHover: hover,
                                      onFocusChange: hover,
                                      borderRadius: BorderRadius.circular(9),
                                      child: Opacity(
                                        key: key,
                                        opacity: dim(id) ? .48 : 1,
                                        child: DecoratedBox(
                                          decoration: BoxDecoration(
                                            color: selected
                                                ? color.withValues(alpha: .10)
                                                : null,
                                            border: selected
                                                ? Border.all(
                                                    color: color.withValues(
                                                      alpha: .65,
                                                    ),
                                                  )
                                                : null,
                                            borderRadius: BorderRadius.circular(
                                              9,
                                            ),
                                          ),
                                          child:
                                              MediaQuery.withClampedTextScaling(
                                                maxScaleFactor: 1.13,
                                                child: seat.row
                                                    ? Row(
                                                        children: [
                                                          if (seat.side ==
                                                              Side.right)
                                                            icon,
                                                          Expanded(
                                                            child: label,
                                                          ),
                                                          if (seat.side ==
                                                              Side.left)
                                                            icon,
                                                        ],
                                                      )
                                                    : Column(
                                                        mainAxisAlignment:
                                                            MainAxisAlignment
                                                                .center,
                                                        children: [
                                                          if (seat.side ==
                                                              Side.top)
                                                            label,
                                                          Flexible(child: icon),
                                                          if (seat.side !=
                                                              Side.top)
                                                            label,
                                                        ],
                                                      ),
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
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _Edge {
  const _Edge(
    this.a,
    this.b,
    this.start,
    this.end,
    this.color,
    this.dashed,
    this.width,
  );
  final String a, b;
  final Offset start, end;
  final Color color;
  final bool dashed;
  final double width;
}

class _MapPainter extends CustomPainter {
  const _MapPainter(
    this.back,
    this.front,
    this.dark,
    this.rings,
    this.shield,
    this.mapColor, {
    required this.hubMasks,
  });
  final List<Rect> hubMasks;
  final List<_Edge> back, front;
  final bool dark;
  final List<Color> rings;
  final Rect? shield;
  final Color mapColor;
  _Edge? nearest(Offset position) {
    if (hubMasks.any((box) => box.contains(position))) return null;
    var best = 5.0;
    _Edge? nearest;
    for (final edge in front.followedBy(back)) {
      final d = edge.end - edge.start;
      if (d.distanceSquared < 1) continue;
      final r = position - edge.start;
      final projection = ((r.dx * d.dx + r.dy * d.dy) / d.distanceSquared)
          .clamp(0.0, 1.0);
      final dist = (r - d * projection).distance;
      if (dist < best) {
        best = dist;
        nearest = edge;
      }
    }
    return nearest;
  }

  @override
  void paint(Canvas canvas, Size size) {
    final color = dark ? const Color(0xff74b9d7) : const Color(0xff618ba0);
    final paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = .5
      ..color = color.withValues(alpha: .12);
    for (
      double i = -size.width / 2;
      i <= size.height + size.width / 2;
      i += 24
    ) {
      canvas.drawLine(
        Offset(0, i),
        Offset(size.width, i + size.width / 2),
        paint,
      );
      canvas.drawLine(
        Offset(0, i),
        Offset(size.width, i - size.width / 2),
        paint,
      );
    }
    void drawEdge(_Edge edge) {
      paint
        ..color = edge.color
        ..strokeWidth = edge.width
        ..strokeCap = StrokeCap.round;
      if (!edge.dashed) {
        canvas.drawLine(edge.start, edge.end, paint);
        return;
      }
      final d = edge.end - edge.start;
      final len = d.distance;
      for (double i = 0; i < len; i += 8) {
        canvas.drawLine(
          edge.start + d * (i / len),
          edge.start + d * math.min(1.0, (i + 4) / len),
          paint,
        );
      }
    }

    back.forEach(drawEdge);
    final shield = this.shield;
    if (shield != null) {
      canvas.drawOval(shield, Paint()..color = mapColor);
      for (final (k, tint) in rings.indexed) {
        final oval = Rect.fromCenter(
          center: shield.center,
          width: shield.width - k * 20,
          height: shield.height - k * 18,
        );
        canvas.drawOval(
          oval,
          paint
            ..color = tint.withValues(alpha: k == 0 ? .53 : .34)
            ..strokeWidth = 1.3,
        );
      }
    }
    front.forEach(drawEdge);
    for (final rect in hubMasks) {
      canvas.drawRRect(
        RRect.fromRectAndRadius(rect, const Radius.circular(9)),
        Paint()..color = mapColor,
      );
    }
  }

  @override
  bool shouldRepaint(_MapPainter old) =>
      old.front != front ||
      old.back != back ||
      old.dark != dark ||
      old.shield != shield ||
      old.mapColor != mapColor ||
      old.hubMasks != hubMasks ||
      old.rings != rings;
}
