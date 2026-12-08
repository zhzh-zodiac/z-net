import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'theme.dart';

/// 零依赖字节数格式化：`0 B`、`12.3 KB`、`1.25 MB`、`2.40 GB`、`1.02 TB`。
String formatBytes(num? bytes) {
  final value = (bytes ?? 0).toDouble();
  if (!value.isFinite || value <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  var scaled = value;
  var unitIndex = 0;
  while (scaled >= 1024 && unitIndex < units.length - 1) {
    scaled /= 1024;
    unitIndex++;
  }
  if (unitIndex == 0) return '${scaled.round()} B';
  final digits = scaled >= 100
      ? 0
      : scaled >= 10
      ? 1
      : 2;
  return '${scaled.toStringAsFixed(digits)} ${units[unitIndex]}';
}

/// 零依赖速率格式化（输入为 bytes/sec）：`0 B/s`、`84.5 KB/s`、`1.20 MB/s`。
String formatSpeed(num? bps) {
  final value = (bps ?? 0).toDouble();
  if (!value.isFinite || value <= 0) return '0 B/s';
  return '${formatBytes(value)}/s';
}

/// 紧凑计数格式化：`0`、`842`、`1.4K`、`2.3M`。
String formatCompactCount(num? n) {
  final value = (n ?? 0).toDouble();
  if (!value.isFinite || value <= 0) return '0';
  if (value < 1000) return value.round().toString();
  if (value < 1000000) {
    final k = value / 1000;
    return '${k.toStringAsFixed(k >= 100 ? 0 : 1)}K';
  }
  final m = value / 1000000;
  return '${m.toStringAsFixed(m >= 100 ? 0 : 1)}M';
}

/// 精密仪器风格双线实时速率曲线（下载：翡翠绿 `accent`，上传：琥珀 `amber`）。
class SpeedSparkline extends StatelessWidget {
  const SpeedSparkline({
    super.key,
    required this.series,
    this.height = 96,
    this.showGrid = true,
    this.strokeWidth = 1.8,
    this.downColor,
    this.upColor,
  });

  final List<Map<String, dynamic>> series;
  final double height;
  final bool showGrid;
  final double strokeWidth;
  final Color? downColor;
  final Color? upColor;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final downValues = <double>[];
    final upValues = <double>[];
    for (final point in series) {
      final d = point['down_bps'];
      final u = point['up_bps'];
      downValues.add(d is num ? math.max(0, d.toDouble()) : 0);
      upValues.add(u is num ? math.max(0, u.toDouble()) : 0);
    }
    return SizedBox(
      height: height,
      width: double.infinity,
      child: CustomPaint(
        painter: _SpeedSparklinePainter(
          down: downValues,
          up: upValues,
          downColor: downColor ?? palette.accent,
          upColor: upColor ?? palette.amber,
          gridColor: palette.border,
          showGrid: showGrid,
          strokeWidth: strokeWidth,
        ),
      ),
    );
  }
}

class _SpeedSparklinePainter extends CustomPainter {
  const _SpeedSparklinePainter({
    required this.down,
    required this.up,
    required this.downColor,
    required this.upColor,
    required this.gridColor,
    required this.showGrid,
    required this.strokeWidth,
  });

  final List<double> down;
  final List<double> up;
  final Color downColor;
  final Color upColor;
  final Color gridColor;
  final bool showGrid;
  final double strokeWidth;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 1 || size.height <= 1) return;
    final topPad = 4.0;
    final bottomPad = 2.0;
    final usableHeight = math.max(1.0, size.height - topPad - bottomPad);

    if (showGrid) {
      final gridPaint = Paint()
        ..color = gridColor
        ..strokeWidth = 1;
      for (final ratio in [0.0, 0.5, 1.0]) {
        final y = topPad + usableHeight * ratio;
        canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
      }
    }

    final count = math.max(down.length, up.length);
    if (count < 2) {
      final baseY = topPad + usableHeight;
      final idlePaint = Paint()
        ..color = downColor.withValues(alpha: 0.35)
        ..strokeWidth = strokeWidth;
      canvas.drawLine(Offset(0, baseY), Offset(size.width, baseY), idlePaint);
      return;
    }

    var peak = 0.0;
    for (final v in down) {
      if (v > peak) peak = v;
    }
    for (final v in up) {
      if (v > peak) peak = v;
    }
    final maxY = peak <= 0 ? 1.0 : peak * 1.12;

    void drawSeries(List<double> values, Color color, double fillAlpha) {
      if (values.length < 2) return;
      final points = <Offset>[];
      final stepX = size.width / (values.length - 1);
      for (var i = 0; i < values.length; i++) {
        final x = i * stepX;
        final normalized = (values[i] / maxY).clamp(0.0, 1.0);
        final y = topPad + usableHeight * (1.0 - normalized);
        points.add(Offset(x, y));
      }

      final linePath = Path()..moveTo(points.first.dx, points.first.dy);
      for (var i = 0; i < points.length - 1; i++) {
        final p0 = points[i];
        final p1 = points[i + 1];
        final midX = (p0.dx + p1.dx) / 2;
        linePath.cubicTo(midX, p0.dy, midX, p1.dy, p1.dx, p1.dy);
      }

      final fillPath = Path.from(linePath)
        ..lineTo(points.last.dx, topPad + usableHeight)
        ..lineTo(points.first.dx, topPad + usableHeight)
        ..close();

      final fillPaint = Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [
            color.withValues(alpha: fillAlpha),
            color.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromLTWH(0, topPad, size.width, usableHeight))
        ..style = PaintingStyle.fill;
      canvas.drawPath(fillPath, fillPaint);

      final strokePaint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = strokeWidth
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round
        ..isAntiAlias = true;
      canvas.drawPath(linePath, strokePaint);
    }

    drawSeries(down, downColor, 0.20);
    drawSeries(up, upColor, 0.14);
  }

  @override
  bool shouldRepaint(covariant _SpeedSparklinePainter oldDelegate) =>
      oldDelegate.down != down ||
      oldDelegate.up != up ||
      oldDelegate.downColor != downColor ||
      oldDelegate.upColor != upColor ||
      oldDelegate.gridColor != gridColor ||
      oldDelegate.showGrid != showGrid ||
      oldDelegate.strokeWidth != strokeWidth;
}
