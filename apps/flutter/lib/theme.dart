import 'package:flutter/material.dart';

const lightCanvas = Color(0xFFF6F7F9);
const darkCanvas = Color(0xFF0F141A);
const lightSurface = Color(0xFFFFFFFF);
const darkSurface = Color(0xFF161D26);
const lightAccent = Color(0xFF0F766E);
const darkAccent = Color(0xFF2DD4BF);

ThemeData znetTheme(Brightness brightness) {
  final dark = brightness == Brightness.dark;
  final accent = dark ? darkAccent : lightAccent;
  final surface = dark ? darkSurface : lightSurface;
  final border = dark ? const Color(0xFF24303F) : const Color(0xFFE5E9EF);
  final scheme = ColorScheme.fromSeed(
    seedColor: accent,
    brightness: brightness,
    surface: surface,
    primary: accent,
  );
  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: scheme,
    scaffoldBackgroundColor: dark ? darkCanvas : lightCanvas,
    cardTheme: CardThemeData(
      color: surface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: border),
      ),
    ),
    dividerColor: border,
    inputDecorationTheme: InputDecorationTheme(
      border: OutlineInputBorder(borderRadius: BorderRadius.circular(8)),
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
    ),
    textTheme: const TextTheme().apply(
      bodyColor: dark ? const Color(0xFFE8EDF2) : const Color(0xFF17232F),
      displayColor: dark ? const Color(0xFFE8EDF2) : const Color(0xFF17232F),
    ),
  );
}

const tabular = TextStyle(fontFeatures: [FontFeature.tabularFigures()]);

Color latencyColor(BuildContext context, Object? latency) {
  final dark = Theme.of(context).brightness == Brightness.dark;
  if (latency is! num) {
    return dark ? const Color(0xFF8996A6) : const Color(0xFF7A8795);
  }
  if (latency < 100) return dark ? darkAccent : lightAccent;
  if (latency <= 250) {
    return dark ? const Color(0xFFFBBF24) : const Color(0xFFD97706);
  }
  return dark ? const Color(0xFFF87171) : const Color(0xFFDC2626);
}
