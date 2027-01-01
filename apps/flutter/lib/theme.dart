import 'package:flutter/material.dart';

/// 主内容区窗口底色（浅色 / 深色）。
const lightCanvas = Color(0xFFF5F7F9);
const darkCanvas = Color(0xFF10171C);

/// 设计规范 v3.9的完整调色板。
///
/// 所有视图只从这里取色，避免散落的 Material 默认色造成「塑料感」。
@immutable
class ZnetPalette extends ThemeExtension<ZnetPalette> {
  const ZnetPalette({
    required this.bg,
    required this.sidebar,
    required this.surface,
    required this.surfaceHover,
    required this.border,
    required this.borderStrong,
    required this.accent,
    required this.accentSoft,
    required this.accentBorder,
    required this.amber,
    required this.textPrimary,
    required this.textSecondary,
    required this.textMuted,
    required this.switchOff,
  });

  final Color bg;
  final Color sidebar;
  final Color surface;
  final Color surfaceHover;
  final Color border;
  final Color borderStrong;
  final Color accent;
  final Color accentSoft;
  final Color accentBorder;
  final Color amber;
  final Color textPrimary;
  final Color textSecondary;
  final Color textMuted;
  final Color switchOff;

  static const dark = ZnetPalette(
    bg: Color(0xFF10171C),
    sidebar: Color(0xFF141D23),
    surface: Color(0xFF19242B),
    surfaceHover: Color(0xFF213039),
    border: Color(0xFF2C3B44),
    borderStrong: Color(0x24FFFFFF),
    accent: Color(0xFF51E0BF),
    accentSoft: Color(0x1F51E0BF),
    accentBorder: Color(0x5251E0BF),
    amber: Color(0xFFFFC48A),
    textPrimary: Color(0xFFEFF7F8),
    textSecondary: Color(0xFFB5C5CE),
    textMuted: Color(0xFF98ACB8),
    switchOff: Color(0xFF273042),
  );

  static const light = ZnetPalette(
    bg: Color(0xFFF5F7F9),
    sidebar: Color(0xFFFCFDFD),
    surface: Color(0xFFFFFFFF),
    surfaceHover: Color(0xFFF6F9FA),
    border: Color(0xFFE2E8EB),
    borderStrong: Color(0x2917252E),
    accent: Color(0xFF007967),
    accentSoft: Color(0x1A007967),
    accentBorder: Color(0x52007967),
    amber: Color(0xFFA55718),
    textPrimary: Color(0xFF17252E),
    textSecondary: Color(0xFF516370),
    textMuted: Color(0xFF637480),
    switchOff: Color(0xFFCBD5E1),
  );

  bool get isDark => bg == dark.bg;

  @override
  ZnetPalette copyWith({
    Color? bg,
    Color? sidebar,
    Color? surface,
    Color? surfaceHover,
    Color? border,
    Color? borderStrong,
    Color? accent,
    Color? accentSoft,
    Color? accentBorder,
    Color? amber,
    Color? textPrimary,
    Color? textSecondary,
    Color? textMuted,
    Color? switchOff,
  }) => ZnetPalette(
    bg: bg ?? this.bg,
    sidebar: sidebar ?? this.sidebar,
    surface: surface ?? this.surface,
    surfaceHover: surfaceHover ?? this.surfaceHover,
    border: border ?? this.border,
    borderStrong: borderStrong ?? this.borderStrong,
    accent: accent ?? this.accent,
    accentSoft: accentSoft ?? this.accentSoft,
    accentBorder: accentBorder ?? this.accentBorder,
    amber: amber ?? this.amber,
    textPrimary: textPrimary ?? this.textPrimary,
    textSecondary: textSecondary ?? this.textSecondary,
    textMuted: textMuted ?? this.textMuted,
    switchOff: switchOff ?? this.switchOff,
  );

  @override
  ZnetPalette lerp(ThemeExtension<ZnetPalette>? other, double t) {
    if (other is! ZnetPalette) return this;
    Color mix(Color a, Color b) => Color.lerp(a, b, t)!;
    return ZnetPalette(
      bg: mix(bg, other.bg),
      sidebar: mix(sidebar, other.sidebar),
      surface: mix(surface, other.surface),
      surfaceHover: mix(surfaceHover, other.surfaceHover),
      border: mix(border, other.border),
      borderStrong: mix(borderStrong, other.borderStrong),
      accent: mix(accent, other.accent),
      accentSoft: mix(accentSoft, other.accentSoft),
      accentBorder: mix(accentBorder, other.accentBorder),
      amber: mix(amber, other.amber),
      textPrimary: mix(textPrimary, other.textPrimary),
      textSecondary: mix(textSecondary, other.textSecondary),
      textMuted: mix(textMuted, other.textMuted),
      switchOff: mix(switchOff, other.switchOff),
    );
  }
}

/// 便捷取色入口：`ZnetColors.of(context).accent`。
abstract final class ZnetColors {
  static ZnetPalette of(BuildContext context) =>
      Theme.of(context).extension<ZnetPalette>() ??
      (Theme.of(context).brightness == Brightness.dark
          ? ZnetPalette.dark
          : ZnetPalette.light);
}

ThemeData znetTheme(Brightness brightness) {
  final dark = brightness == Brightness.dark;
  final palette = dark ? ZnetPalette.dark : ZnetPalette.light;
  final scheme =
      ColorScheme.fromSeed(
        seedColor: palette.accent,
        brightness: brightness,
      ).copyWith(
        primary: palette.accent,
        onPrimary: dark ? palette.bg : Colors.white,
        surface: palette.surface,
        onSurface: palette.textPrimary,
        onSurfaceVariant: palette.textSecondary,
        outline: palette.borderStrong,
        outlineVariant: palette.border,
        error: dark ? const Color(0xFFFF9799) : const Color(0xFFBD393E),
        onError: Colors.white,
        inverseSurface: dark
            ? const Color(0xFFEFF7F8)
            : const Color(0xFF1E293B),
        onInverseSurface: dark
            ? const Color(0xFF17252E)
            : const Color(0xFFF6F9FA),
      );
  final snackBg = dark ? palette.surfaceHover : const Color(0xFF1E293B);
  final snackFg = dark ? palette.textPrimary : const Color(0xFFF6F9FA);
  final baseTypography = Typography.material2021(
    platform: TargetPlatform.macOS,
    colorScheme: scheme,
  );
  // Standalone Material controls replace DefaultTextStyle. Keep the same
  // typeface as the rest of the desktop even when only overriding size.
  final typography = dark ? baseTypography.white : baseTypography.black;
  final fallbacks = [
    ...?typography.bodyMedium?.fontFamilyFallback,
    'Segoe UI Symbol',
    'Apple Symbols',
  ];
  final control = TextStyle(
    fontFamily: typography.bodyMedium?.fontFamily,
    fontFamilyFallback: fallbacks,
  );
  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: scheme,
    scaffoldBackgroundColor: palette.bg,
    canvasColor: palette.bg,
    dividerColor: palette.border,
    splashFactory: InkSparkle.splashFactory,
    extensions: [palette],
    cardTheme: CardThemeData(
      color: palette.surface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: palette.border),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: palette.surface,
      elevation: 0,
      titleTextStyle: control.copyWith(
        color: palette.textPrimary,
        fontSize: 17,
        fontWeight: FontWeight.w600,
      ),
      contentTextStyle: control.copyWith(
        color: palette.textSecondary,
        fontSize: 13,
      ),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: palette.borderStrong),
      ),
    ),
    drawerTheme: DrawerThemeData(
      backgroundColor: palette.surface,
      scrimColor: Colors.black.withValues(alpha: dark ? 0.55 : 0.25),
    ),
    snackBarTheme: SnackBarThemeData(
      backgroundColor: snackBg,
      contentTextStyle: control.copyWith(color: snackFg, fontSize: 13),
      actionTextColor: dark ? palette.accent : const Color(0xFF5EEAD4),
      closeIconColor: dark ? palette.textSecondary : const Color(0xFFCBD5E1),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: dark ? BorderSide(color: palette.borderStrong) : BorderSide.none,
      ),
      behavior: SnackBarBehavior.floating,
    ),
    tooltipTheme: TooltipThemeData(
      decoration: BoxDecoration(
        color: const Color(0xFF1E293B),
        borderRadius: BorderRadius.circular(6),
        border: dark ? Border.all(color: palette.borderStrong) : null,
      ),
      textStyle: control.copyWith(color: const Color(0xFFF6F9FA), fontSize: 12),
    ),
    chipTheme: ChipThemeData(
      backgroundColor: palette.surfaceHover,
      selectedColor: palette.accentSoft,
      checkmarkColor: palette.accent,
      side: BorderSide(color: palette.border),
      labelStyle: control.copyWith(color: palette.textPrimary, fontSize: 12.5),
      secondaryLabelStyle: control.copyWith(
        color: palette.accent,
        fontSize: 12.5,
        fontWeight: FontWeight.w600,
      ),
    ),
    listTileTheme: ListTileThemeData(
      textColor: palette.textPrimary,
      iconColor: palette.textSecondary,
      subtitleTextStyle: control.copyWith(
        color: palette.textSecondary,
        fontSize: 12,
      ),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: palette.surface,
      textStyle: control.copyWith(color: palette.textPrimary, fontSize: 13),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: palette.borderStrong),
      ),
    ),
    dividerTheme: DividerThemeData(color: palette.border, thickness: 1),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: dark ? palette.surfaceHover : palette.surface,
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
      hintStyle: control.copyWith(color: palette.textMuted, fontSize: 13),
      labelStyle: control.copyWith(color: palette.textSecondary, fontSize: 13),
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: palette.border),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: palette.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(8),
        borderSide: BorderSide(color: palette.accent),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: palette.accent,
        foregroundColor: scheme.onPrimary,
        overlayColor: dark ? scheme.onPrimary : Colors.black,
        elevation: 0,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: control.copyWith(fontSize: 13, fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: palette.textPrimary,
        side: BorderSide(color: palette.borderStrong),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: control.copyWith(fontSize: 13, fontWeight: FontWeight.w600),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: palette.accent,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: control.copyWith(
          fontSize: 12.5,
          fontWeight: FontWeight.w600,
        ),
      ),
    ),
    iconButtonTheme: IconButtonThemeData(
      style: IconButton.styleFrom(
        foregroundColor: palette.textSecondary,
        hoverColor: palette.surfaceHover,
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: palette.sidebar,
      indicatorColor: palette.accentSoft,
      height: 60,
      elevation: 0,
      iconTheme: WidgetStateProperty.resolveWith(
        (states) => IconThemeData(
          color: states.contains(WidgetState.selected)
              ? palette.accent
              : palette.textSecondary,
        ),
      ),
      labelTextStyle: WidgetStateProperty.resolveWith(
        (states) => control.copyWith(
          fontSize: 11.5,
          fontWeight: FontWeight.w600,
          color: states.contains(WidgetState.selected)
              ? palette.accent
              : palette.textSecondary,
        ),
      ),
    ),
    textTheme: typography.apply(
      fontFamilyFallback: fallbacks,
      bodyColor: palette.textPrimary,
      displayColor: palette.textPrimary,
    ),
  );
}

const tabular = TextStyle(fontFeatures: [FontFeature.tabularFigures()]);

/// 等宽数字样式：IP / 端口 / 延迟 / 连接数。
TextStyle monoStyle({
  double? fontSize,
  FontWeight? fontWeight,
  Color? color,
  double? letterSpacing,
  double? height,
}) => TextStyle(
  fontFamily: 'Consolas',
  fontFamilyFallback: const ['SF Mono', 'Menlo', 'monospace'],
  fontFeatures: const [FontFeature.tabularFigures()],
  fontSize: fontSize,
  fontWeight: fontWeight,
  color: color,
  letterSpacing: letterSpacing,
  height: height,
);

Color latencyColor(BuildContext context, Object? latency) {
  final palette = ZnetColors.of(context);
  if (latency is! num) return palette.textMuted;
  if (latency < 100) return palette.accent;
  if (latency <= 250) return palette.amber;
  return Theme.of(context).colorScheme.error;
}

/// 无边框、纯白圆形滑块的精简开关（替代 Material 3 大号 Switch）。
class ZnetSwitch extends StatelessWidget {
  const ZnetSwitch({
    super.key,
    required this.value,
    this.onChanged,
    this.width = 34,
    this.height = 20,
    this.activeColor,
    this.loading = false,
  });

  final bool value;
  final ValueChanged<bool>? onChanged;
  final double width;
  final double height;
  final Color? activeColor;
  final bool loading;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final enabled = onChanged != null;
    final thumb = height - 4;
    final onColor = activeColor ?? palette.accent;
    return Semantics(
      toggled: value,
      button: true,
      enabled: enabled,
      child: Material(
        type: MaterialType.transparency,
        child: InkWell(
          borderRadius: BorderRadius.circular(height),
          focusColor: palette.accent.withValues(alpha: .30),
          canRequestFocus: enabled,
          onTap: enabled ? () => onChanged!(!value) : null,
          child: Padding(
            padding: EdgeInsets.symmetric(
              vertical: height < 32 ? (32 - height) / 2 : 0,
              horizontal: 3,
            ),
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 180),
              curve: Curves.easeOutCubic,
              width: width,
              height: height,
              padding: const EdgeInsets.all(2),
              decoration: BoxDecoration(
                color: value ? onColor : palette.switchOff,
                borderRadius: BorderRadius.circular(height / 2),
              ),
              child: AnimatedAlign(
                duration: const Duration(milliseconds: 180),
                curve: Curves.easeOutCubic,
                alignment: value ? Alignment.centerRight : Alignment.centerLeft,
                child: Container(
                  width: thumb,
                  height: thumb,
                  alignment: Alignment.center,
                  decoration: const BoxDecoration(
                    color: Colors.white,
                    shape: BoxShape.circle,
                    boxShadow: [
                      BoxShadow(
                        color: Color(0x33000000),
                        blurRadius: 3,
                        offset: Offset(0, 1),
                      ),
                    ],
                  ),
                  child: loading
                      ? SizedBox(
                          width: 10,
                          height: 10,
                          child: CircularProgressIndicator(
                            strokeWidth: 1.6,
                            color: value
                                ? onColor
                                : activeColor ?? palette.amber,
                          ),
                        )
                      : null,
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
