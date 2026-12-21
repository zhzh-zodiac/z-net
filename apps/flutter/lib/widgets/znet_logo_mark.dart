import 'package:flutter/material.dart';

/// Precision geometric "Z" routing node mark matching the z-net app icon.
class ZnetLogoMarkPainter extends CustomPainter {
  const ZnetLogoMarkPainter({required this.accent});

  final Color accent;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;

    final railPaint = Paint()
      ..color = const Color(0xFFF1F5F9)
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;

    final beamPaint = Paint()
      ..color = accent
      ..style = PaintingStyle.stroke
      ..strokeWidth = w * 0.115
      ..strokeCap = StrokeCap.round
      ..isAntiAlias = true;

    final nodeRingPaint = Paint()
      ..color = accent
      ..style = PaintingStyle.stroke
      ..strokeWidth = w * 0.08
      ..isAntiAlias = true;

    final nodeCorePaint = Paint()
      ..color = const Color(0xFF0E131D)
      ..style = PaintingStyle.fill
      ..isAntiAlias = true;

    // Top horizontal rail (left-chamfered)
    final topRail = RRect.fromLTRBR(
      w * 0.22,
      h * 0.24,
      w * 0.56,
      h * 0.37,
      Radius.circular(w * 0.03),
    );
    canvas.drawRRect(topRail, railPaint);

    // Bottom horizontal rail (180-degree symmetric)
    final bottomRail = RRect.fromLTRBR(
      w * 0.44,
      h * 0.63,
      w * 0.78,
      h * 0.76,
      Radius.circular(w * 0.03),
    );
    canvas.drawRRect(bottomRail, railPaint);

    // Emerald diagonal routing beam
    final topNode = Offset(w * 0.70, h * 0.305);
    final bottomNode = Offset(w * 0.30, h * 0.695);
    canvas.drawLine(bottomNode, topNode, beamPaint);

    // Dual hollow circular node terminals
    final nodeRadius = w * 0.095;
    for (final center in [topNode, bottomNode]) {
      canvas.drawCircle(center, nodeRadius, nodeCorePaint);
      canvas.drawCircle(center, nodeRadius, nodeRingPaint);
    }
  }

  @override
  bool shouldRepaint(covariant ZnetLogoMarkPainter oldDelegate) =>
      oldDelegate.accent != accent;
}
