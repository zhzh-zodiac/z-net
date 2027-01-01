import 'dart:math' as math;
import 'dart:ui';

import 'mesh_snapshot.dart';

enum Side { top, right, bottom, left, center }

class Seat {
  const Seat(this.box, this.side, {this.hub = false});
  final Rect box;
  final Side side;
  final bool hub;
  bool get row => side == Side.left || side == Side.right;
  Offset get port => switch (side) {
    Side.left => box.centerRight,
    Side.right => box.centerLeft,
    Side.top => box.bottomCenter,
    Side.bottom => box.topCenter,
    Side.center => box.center,
  };
}

/// All positioning, hit testing and painting share these logical-pixel bounds.
class MeshGeometry {
  MeshGeometry._(this.size, this.seats, this.dense, [this.shield]);
  final Size size;
  final Map<String, Seat> seats;
  final bool dense;

  /// Protection ellipse around a pair of relay hubs; edges start on its rim.
  final Rect? shield;

  factory MeshGeometry.local(
    MeshSnapshot graph,
    List<String> order,
    Size bounds, {
    bool branch = false,
    bool showPublic = true,
  }) {
    final referenced = graph.nodes.values
        .map((n) => n.hop)
        .whereType<String>()
        .toSet();
    final hubs = graph.relays
        .where(
          (id) =>
              showPublic ||
              graph.nodes[id]!.row['public_relay'] != true ||
              referenced.contains(id),
        )
        .toList();
    final endpoints = order.where((id) => !graph.nodes[id]!.relay).toList();
    final outer =
        endpoints.isNotEmpty &&
        endpoints.every((id) => graph.nodes[id]!.hop != null);
    if (branch || hubs.length > 3) {
      return MeshGeometry._branch(graph, order, hubs, bounds);
    }
    final perimeter = [...endpoints];
    if (outer) perimeter.insert(0, graph.local);
    return MeshGeometry._orbit(
      perimeter,
      hubs,
      outer ? null : graph.local,
      bounds,
      local: true,
      outer: outer,
    );
  }
  factory MeshGeometry.global(
    MeshSnapshot graph,
    List<String> order,
    Size bounds, {
    bool dual = false,
    bool compactDetails = false,
  }) {
    final hubs = graph.relays;
    // Keep terminal positions fixed when focusing one of a pair of relays.
    if (graph.hasDual && (dual || hubs.contains(order.first))) {
      return MeshGeometry._orbit(
        graph.sorted.where((id) => !hubs.contains(id)).toList(),
        hubs,
        null,
        bounds,
        local: false,
        outer: false,
        compactDetails: compactDetails,
      );
    }
    return MeshGeometry._orbit(
      order.skip(1).toList(),
      [],
      order.first,
      bounds,
      local: false,
      outer: false,
      compactDetails: compactDetails,
    );
  }
  factory MeshGeometry._branch(
    MeshSnapshot graph,
    List<String> order,
    List<String> hubs,
    Size bounds,
  ) {
    final seats = <String, Seat>{};
    final groups = <String?, List<String>>{
      null: [],
      for (final h in hubs) h: [],
    };
    for (final id in order) {
      final n = graph.nodes[id]!;
      if (!n.relay) groups[n.hop]!.add(id);
    }
    var top = 8.0;
    final width = math.max(528.0, bounds.width);
    groups.forEach((key, items) {
      final h = math.max(88.0, items.length * 58.0);
      if (key != null) {
        seats[key] = Seat(
          Rect.fromCenter(
            center: Offset(width * .47, top + h / 2),
            width: 120,
            height: 84,
          ),
          Side.center,
          hub: true,
        );
      }
      for (final (i, id) in items.indexed) {
        seats[id] = Seat(
          Rect.fromLTWH(width - 200, top + 58 * i, 188, 54),
          Side.right,
        );
      }
      if (items.isNotEmpty || key != null) top += h + 10;
    });
    final height = math.max(top + 28, bounds.height);
    seats[graph.local] = Seat(
      Rect.fromCenter(center: Offset(72, height / 2), width: 124, height: 88),
      Side.center,
      hub: true,
    );
    return MeshGeometry._(Size(width, height), seats, false);
  }
  factory MeshGeometry._orbit(
    List<String> perimeter,
    List<String> hubs,
    String? core,
    Size bounds, {
    required bool local,
    required bool outer,
    bool compactDetails = false,
  }) {
    final n = perimeter.length;
    final dense = n + hubs.length + (core == null ? 0 : 1) > (local ? 21 : 20);
    final small = n <= 8;
    final seats = <String, Seat>{};
    final across = dense ? (n * .30).round() : 0;
    final down = ((n - across) / 2).ceil();
    final width = math.max(
      bounds.width,
      dense
          ? math.max(local ? 788.0 : 564.0, 260 + ((across + 1) ~/ 2) * 36.0)
          : small
          ? (hubs.isNotEmpty ? 776.0 : 632.0)
          : 706.0,
    );
    final height = math.max(
      bounds.height,
      dense
          ? compactDetails
                ? math.max(390.0, 102 + down * 16.0)
                : math.max(local ? 448.0 : 486.0, 108 + down * 21.0)
          : small
          ? (hubs.isNotEmpty ? 524.0 : 428.0)
          : math.max(440.0, down * 49.0 + 28),
    );
    final center = Offset(width / 2, height / 2);
    void place(
      String id,
      Offset point,
      Side side,
      double w,
      double h, {
      bool hub = false,
    }) {
      seats[id] = Seat(
        Rect.fromCenter(center: point, width: w, height: h),
        side,
        hub: hub,
      );
    }

    if (local && n == 1 && hubs.length == 1 && core != null) {
      // Keep a three-node network centred around its two known local paths.
      place(
        core,
        Offset(width * .31, center.dy),
        Side.center,
        122,
        88,
        hub: true,
      );
      place(
        hubs.single,
        Offset(width * .66, height * .29),
        Side.center,
        114,
        82,
        hub: true,
      );
      place(
        perimeter.single,
        Offset(width * .66, height * .71),
        Side.center,
        116,
        78,
      );
      return MeshGeometry._(Size(width, height), seats, false);
    }
    if (dense) {
      final top = across ~/ 2;
      final bottom = across - top;
      // First logical seat is at six o'clock, near the other direct endpoints.
      final offset = top + down + bottom ~/ 2;
      var i = 0;
      for (final (side, total) in [
        (Side.top, top),
        (Side.right, down),
        (Side.bottom, bottom),
        (Side.left, n - across - down),
      ]) {
        final sideRow = side == Side.left || side == Side.right;
        final inset = compactDetails ? 51 : 54;
        final pitch = (sideRow ? height - 2 * inset : width - 260) / total;
        for (var k = 0; k < total; k++) {
          final t = (k + .5) / total * 2 - 1;
          final sign = side == Side.left || side == Side.top ? -1 : 1;
          final x = sideRow
              ? center.dx + sign * (center.dx - 63 - 9 * t * t)
              : center.dx - sign * t * (center.dx - 130);
          final y = sideRow
              ? center.dy + sign * t * (center.dy - inset)
              : center.dy + sign * (center.dy - 26 - 7 * t * t);
          final id = perimeter[(i++ - offset) % n];
          place(
            id,
            Offset(x, y),
            side,
            sideRow ? 110 : math.min(100.0, pitch - 1),
            sideRow ? math.min(34.0, pitch - 1) : 45,
          );
        }
      }
    } else if (small) {
      for (final (i, id) in perimeter.indexed) {
        if (n == 2 && !outer && hubs.isEmpty) {
          place(
            id,
            Offset(width * (i == 0 ? .23 : .77), height * .24),
            Side.center,
            115,
            76,
          );
          continue;
        }
        // Leave a gap above the local host for its link to a central relay.
        final stagger = !outer && core != null && hubs.isNotEmpty && n.isEven;
        final angle = math.pi / 2 + 2 * math.pi * (i + (stagger ? .5 : 0)) / n;
        final dx = math.cos(angle) * (width / 2 - 68);
        final dy = math.sin(angle) * (height / 2 - 48);
        place(id, center + Offset(dx, dy), Side.center, 116, 78);
      }
    } else {
      final endpoints = outer ? perimeter.skip(1).toList() : perimeter;
      final left = (endpoints.length / 2).ceil();
      for (final (i, id) in endpoints.indexed) {
        final l = i < left;
        final total = l ? left : endpoints.length - left;
        final t = ((l ? left - i - .5 : i - left + .5) / total) * 2 - 1;
        final x = 88 + 55 * t * t;
        place(
          id,
          Offset(l ? x : width - x, center.dy + t * (center.dy - 12)),
          l ? Side.left : Side.right,
          154,
          45,
        );
      }
      if (outer) {
        place(
          perimeter.first,
          Offset(center.dx, height - 51),
          Side.center,
          120,
          86,
          hub: true,
        );
      }
    }
    final gap = math.min(
      small ? 112.0 : 136.0,
      math.max(
        90.0,
        (width -
                (small
                    ? 290
                    : dense
                    ? 276
                    : 380)) /
            3,
      ),
    );
    final dualHubs = !local && core == null && hubs.length == 2;
    final rx = math.max(138.0, math.min(158.0, width * .18));
    final ry = math.min(111.0, height * .19);
    for (final (i, id) in hubs.indexed) {
      if (dualHubs) {
        place(
          id,
          Offset(center.dx + (i == 0 ? -1 : 1) * rx * .38, center.dy),
          Side.center,
          math.min(114.0, rx * .38 * 2 - 4),
          82,
          hub: true,
        );
        continue;
      }
      final x = center.dx + (i - (hubs.length - 1) / 2) * gap;
      final shift = hubs.length == 3 && i != 1 ? 32.0 : 0.0;
      final y =
          center.dy +
          (core == null ? (hubs.length == 3 ? shift - 16 : 0) : -64 + shift);
      place(
        id,
        Offset(x, y),
        Side.center,
        math.min(114.0, gap - 4),
        82,
        hub: true,
      );
    }
    if (core != null) {
      final y = hubs.isEmpty ? 0.0 : 55.0;
      place(core, center + Offset(0, y), Side.center, 122, 88, hub: true);
    }
    return MeshGeometry._(
      Size(width, height),
      seats,
      dense,
      dualHubs
          ? Rect.fromCenter(center: center, width: rx * 2, height: ry * 2)
          : null,
    );
  }
}

/// Keep a wire outside unrelated centre labels. Only the local orbit uses
/// this, with at most three relays and the local seat. Unblocked links stay
/// straight. Drawing and pointer hit testing use the same line segments.
List<Offset> localWire(Offset from, Offset to, Iterable<Rect> obstacles) {
  final boxes = [for (final rect in obstacles) rect.inflate(5)];
  bool clear(Offset a, Offset b) {
    for (final box in boxes) {
      if (math.max(a.dx, b.dx) <= box.left ||
          math.min(a.dx, b.dx) >= box.right ||
          math.max(a.dy, b.dy) <= box.top ||
          math.min(a.dy, b.dy) >= box.bottom) {
        continue;
      }
      // A separating line through a and b also excludes the rectangle.
      final d = b - a;
      final c = box.center - a;
      if ((c.dx * d.dy - c.dy * d.dx).abs() * 2 <
          box.width * d.dy.abs() + box.height * d.dx.abs() - .001) {
        return false;
      }
    }
    return true;
  }

  if (clear(from, to)) return [from, to];
  final points = [
    from,
    to,
    for (final b in boxes) ...[
      b.topLeft,
      b.topRight,
      b.bottomLeft,
      b.bottomRight,
    ],
  ];
  final cost = List.filled(points.length, double.infinity)..[0] = 0;
  final previous = List.filled(points.length, -1);
  final visited = <int>{};
  while (true) {
    var best = -1;
    for (var i = 0; i < points.length; i++) {
      if (!visited.contains(i) &&
          cost[i].isFinite &&
          (best < 0 || cost[i] < cost[best])) {
        best = i;
      }
    }
    if (best < 0) return [from, to];
    if (best == 1) break;
    visited.add(best);
    for (var j = 1; j < points.length; j++) {
      if (visited.contains(j)) continue;
      final next = cost[best] + (points[j] - points[best]).distance;
      if (next < cost[j] && clear(points[best], points[j])) {
        previous[j] = best;
        cost[j] = next;
      }
    }
  }
  return [for (var i = 1; i >= 0; i = previous[i]) points[i]].reversed.toList();
}
