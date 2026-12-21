import 'package:flutter/material.dart';

import '../theme.dart';

Widget statusPill(String text, Color color) => Container(
  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
  decoration: BoxDecoration(
    color: color.withValues(alpha: 0.13),
    borderRadius: BorderRadius.circular(20),
    border: Border.all(color: color.withValues(alpha: 0.28)),
  ),
  child: Text(
    text,
    style: TextStyle(
      color: color,
      fontSize: 10,
      fontWeight: FontWeight.w600,
      letterSpacing: 0.1,
    ),
  ),
);

Widget microTag(
  ZnetPalette palette,
  String text,
  Color color, {
  Color? border,
  Color? fill,
}) {
  return Container(
    padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
    decoration: BoxDecoration(
      color: fill ?? palette.surfaceHover,
      borderRadius: BorderRadius.circular(5),
      border: Border.all(color: border ?? palette.border),
    ),
    child: Text(
      text,
      style: monoStyle(
        fontSize: 9,
        fontWeight: FontWeight.w600,
        letterSpacing: 0.3,
        color: color,
      ),
    ),
  );
}

Widget routePill(String text, ZnetPalette palette) => Container(
  padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
  decoration: BoxDecoration(
    color: palette.surfaceHover,
    borderRadius: BorderRadius.circular(5),
    border: Border.all(color: palette.border),
  ),
  child: Text(
    text,
    maxLines: 1,
    overflow: TextOverflow.ellipsis,
    style: monoStyle(fontSize: 10, color: palette.textSecondary),
  ),
);
