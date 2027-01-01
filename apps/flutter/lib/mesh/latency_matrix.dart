import 'dart:math' as math;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../theme.dart';
import 'mesh_controller.dart';
import 'mesh_snapshot.dart';

class LatencyMatrix extends StatefulWidget {
  const LatencyMatrix({super.key, required this.controller, this.onCommit});
  final VoidCallback? onCommit;
  final MeshController controller;
  @override
  State<LatencyMatrix> createState() => LatencyMatrixState();
}

class LatencyMatrixState extends State<LatencyMatrix> {
  final _x = ScrollController(), _y = ScrollController();
  final _focus = FocusNode(debugLabel: 'RTT matrix');
  MeshPair? _pointer;
  double _cell = 68, _row = 38;
  MeshController get c => widget.controller;
  MeshPair get pair => (c.focusId, c.target ?? c.focusId);
  @override
  void initState() {
    super.initState();
    _pointer = pair;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) reveal(pair);
    });
  }

  @override
  void dispose() {
    _x.dispose();
    _y.dispose();
    _focus.dispose();
    super.dispose();
  }

  @override
  void didUpdateWidget(LatencyMatrix oldWidget) {
    super.didUpdateWidget(oldWidget);
    final nodes = c.snapshot.nodes;
    if (!nodes.containsKey(_pointer?.$1) || !nodes.containsKey(_pointer?.$2)) {
      _pointer = pair;
    }
  }

  void reveal(MeshPair p, {bool focus = false, bool both = true}) {
    if (focus) _focus.requestFocus();
    final ids = c.snapshot.sorted;
    final i = ids.indexOf(p.$1), j = ids.indexOf(p.$2);
    if (i < 0 || j < 0) return;
    if (p != _pointer) setState(() => _pointer = p);
    void show(ScrollController axis, int primary, int other, double unit) {
      if (!axis.hasClients || !axis.position.hasContentDimensions) return;
      final viewport = axis.position.viewportDimension;
      final span = (primary - other).abs() + 1;
      final midpoint = both && span * unit <= viewport
          ? (primary + other) * unit * .5
          : primary * unit;
      final offset = (midpoint + unit / 2 - viewport / 2).clamp(
        0.0,
        axis.position.maxScrollExtent,
      );
      final target = axis == _x
          ? ((offset / unit).round() * unit).clamp(
              0.0,
              axis.position.maxScrollExtent,
            )
          : offset;
      if (axis.offset != target) axis.jumpTo(target);
    }

    show(_x, j, i, _cell);
    show(_y, i, j, _row);
  }

  void commit(String a, String b) {
    c.select(a, b);
    widget.onCommit?.call();
    final p = pair;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) reveal(p, focus: true);
    });
  }

  KeyEventResult key(FocusNode node, KeyEvent e) {
    if (e is KeyUpEvent) return KeyEventResult.ignored;
    final ids = c.snapshot.sorted;
    var i = ids.indexOf(_pointer?.$1 ?? pair.$1),
        j = ids.indexOf(_pointer?.$2 ?? pair.$2);
    switch (e.logicalKey) {
      case LogicalKeyboardKey.arrowDown:
        i++;
      case LogicalKeyboardKey.arrowUp:
        i--;
      case LogicalKeyboardKey.arrowRight:
        j++;
      case LogicalKeyboardKey.arrowLeft:
        j--;
      case LogicalKeyboardKey.enter:
      case LogicalKeyboardKey.space:
        if (i >= 0 && j >= 0) commit(ids[i], ids[j]);
        return KeyEventResult.handled;
      default:
        return KeyEventResult.ignored;
    }
    reveal((
      ids[i.clamp(0, ids.length - 1)],
      ids[j.clamp(0, ids.length - 1)],
    ), both: false);
    return KeyEventResult.handled;
  }

  @override
  Widget build(BuildContext context) =>
      LayoutBuilder(builder: (context, box) => _matrix(context, box.maxWidth));

  // A cropped 181 can look like 1. Fit an integer number of columns and
  // return to the closest boundary once a horizontal drag/fling settles.
  void _alignColumns() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_x.hasClients || _x.position.isScrollingNotifier.value) {
        return;
      }
      final target = ((_x.offset / _cell).round() * _cell).clamp(
        0.0,
        _x.position.maxScrollExtent,
      );
      if ((_x.offset - target).abs() > .01) _x.jumpTo(target);
    });
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  Widget _matrix(BuildContext context, double viewport) {
    final palette = ZnetColors.of(context), g = c.snapshot;
    final ids = g.sorted;
    final selected = pair;
    final pointed = _pointer ?? pair;
    final scale = MediaQuery.textScalerOf(context).scale(12) / 12;
    final oldCell = _cell;
    _cell = math.max(68.0, scale * 60);
    _row = math.max(35.0, scale * 29);
    final height = math.max(48.0, _row);
    final heading = MediaQuery.sizeOf(context).width < 740 ? 88.0 : 124.0;
    final available = viewport - heading;
    if (available.isFinite && available >= _cell) {
      _cell = available / (available / _cell).floor();
    }
    if (oldCell != _cell) _alignColumns();
    final width = ids.length * _cell;
    final amber = palette.isDark
        ? const Color(0xffffc07a)
        : const Color(0xff914300);
    final blue = palette.isDark
        ? const Color(0xff9ecaff)
        : const Color(0xff235691);
    final green = palette.isDark
        ? const Color(0xff74e5c8)
        : const Color(0xff006654);
    Widget header(String id, bool column) {
      final n = g.nodes[id]!;
      final on = id == (column ? selected.$2 : selected.$1);
      return Tooltip(
        message: '以 ${n.label} 为观察点 · ${n.info}',
        child: Semantics(
          button: true,
          label: '观察 ${n.label}',
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: () => commit(id, id),
            child: Container(
              width: column ? _cell : heading,
              height: column ? height : _row,
              alignment: column ? Alignment.center : Alignment.centerLeft,
              padding: EdgeInsets.symmetric(horizontal: column ? 2 : 7),
              color: on ? palette.accentSoft : palette.surfaceHover,
              child: Text(
                n.duplicate ? '#${n.id}' : n.name,
                style: TextStyle(
                  fontSize: 11.5,
                  color: on ? palette.accent : palette.textPrimary,
                  fontWeight: FontWeight.w600,
                ),
                textAlign: column ? TextAlign.center : TextAlign.left,
                maxLines: column ? 2 : 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ),
        ),
      );
    }

    Widget cell(String a, String b) {
      final reading = g.read(a, b);
      final single = reading.listed && g.links(a, b) == 1;
      final ms = reading.ms;
      final color = ms == null
          ? palette.textMuted
          : ms >= 100
          ? amber
          : ms >= 15
          ? blue
          : green;
      final current = (a, b) == selected, mirror = (b, a) == selected;
      final cursor = _focus.hasFocus && pointed == (a, b);
      final text = '${reading.mark}${single ? '＊' : ''}';
      final help =
          '${g.nodes[a]!.label} → ${g.nodes[b]!.label} · ${reading.text} · ${g.relation(a, b)}';
      return Tooltip(
        message: help,
        child: Semantics(
          label: help,
          button: true,
          selected: current,
          child: GestureDetector(
            key: ValueKey('mesh-cell-$a-$b'),
            behavior: HitTestBehavior.opaque,
            onTap: () => commit(a, b),
            child: CustomPaint(
              foregroundPainter: mirror && !current
                  ? _Dashes(palette.accent)
                  : null,
              child: Container(
                width: _cell - 3,
                height: _row - 3,
                alignment: Alignment.center,
                margin: const EdgeInsets.all(1.5),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(5),
                  color: color.withValues(alpha: reading.listed ? .14 : .055),
                  border: cursor || current
                      ? Border.all(
                          color: cursor ? blue : palette.accent,
                          width: 2,
                        )
                      : null,
                ),
                child: Text(
                  text,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    color: color,
                    fontFeatures: const [FontFeature.tabularFigures()],
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    }

    Widget floating(
      ScrollController axis,
      Widget child, {
      required bool horizontal,
    }) => ClipRect(
      child: AnimatedBuilder(
        animation: axis,
        child: child,
        builder: (context, child) => Stack(
          children: [
            Positioned(
              top: horizontal || !axis.hasClients ? 0 : -axis.offset,
              left: !horizontal || !axis.hasClients ? 0 : -axis.offset,
              child: child!,
            ),
          ],
        ),
      ),
    );
    final cursorText = pointed.$1 == pointed.$2
        ? '自身'
        : g.read(pointed.$1, pointed.$2).text;
    return NotificationListener<ScrollEndNotification>(
      onNotification: (event) {
        if (event.metrics.axis == Axis.horizontal) _alignColumns();
        return false;
      },
      child: Column(
        children: [
          SizedBox(
            height: height,
            child: Row(
              children: [
                SizedBox(
                  width: heading,
                  child: const Center(
                    child: Text('上报 ↓  ms', style: TextStyle(fontSize: 11)),
                  ),
                ),
                Expanded(
                  child: floating(
                    _x,
                    Row(children: [for (final id in ids) header(id, true)]),
                    horizontal: true,
                  ),
                ),
              ],
            ),
          ),
          Expanded(
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SizedBox(
                  width: heading,
                  child: floating(
                    _y,
                    Column(children: [for (final id in ids) header(id, false)]),
                    horizontal: false,
                  ),
                ),
                Expanded(
                  child: Focus(
                    focusNode: _focus,
                    onFocusChange: (_) {
                      if (mounted) setState(() {});
                    },
                    onKeyEvent: key,
                    child: Semantics(
                      liveRegion: _focus.hasFocus,
                      label:
                          '延迟矩阵。方向键移动，回车选择。${g.nodes[pointed.$1]?.label} → ${g.nodes[pointed.$2]?.label} $cursorText',
                      child: Scrollbar(
                        controller: _x,
                        notificationPredicate: (n) =>
                            n.metrics.axis == Axis.horizontal,
                        child: SingleChildScrollView(
                          controller: _x,
                          scrollDirection: Axis.horizontal,
                          child: SizedBox(
                            width: width,
                            child: ListView.builder(
                              controller: _y,
                              itemExtent: _row,
                              itemCount: ids.length,
                              itemBuilder: (context, i) => Row(
                                children: [
                                  for (final b in ids) cell(ids[i], b),
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _Dashes extends CustomPainter {
  const _Dashes(this.color);
  final Color color;
  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = color
      ..strokeWidth = 1.5;
    final path = Path()
      ..addRRect(
        RRect.fromRectAndRadius(
          (Offset.zero & size).deflate(2),
          const Radius.circular(5),
        ),
      );
    final metric = path.computeMetrics().first;
    for (double i = 0; i < metric.length; i += 7) {
      canvas.drawPath(metric.extractPath(i, i + 4), paint);
    }
  }

  @override
  bool shouldRepaint(_Dashes old) => old.color != color;
}
