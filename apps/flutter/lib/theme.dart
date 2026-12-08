import 'package:flutter/material.dart';

/// 主内容区窗口底色（浅色 / 深色）。
const lightCanvas = Color(0xFFF4F6F9);
const darkCanvas = Color(0xFF0B0E14);

/// 设计规范 v2「Precision Instrument」的完整调色板。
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
    bg: Color(0xFF0B0E14),
    sidebar: Color(0xFF0F131B),
    surface: Color(0xFF141923),
    surfaceHover: Color(0xFF19202D),
    border: Color(0x14FFFFFF),
    borderStrong: Color(0x24FFFFFF),
    accent: Color(0xFF10B981),
    accentSoft: Color(0x1F10B981),
    accentBorder: Color(0x5210B981),
    amber: Color(0xFFF59E0B),
    textPrimary: Color(0xFFF1F5F9),
    textSecondary: Color(0xFF94A3B8),
    textMuted: Color(0xFF7C8EA6),
    switchOff: Color(0xFF273042),
  );

  static const light = ZnetPalette(
    bg: Color(0xFFF4F6F9),
    sidebar: Color(0xFFECEFF4),
    surface: Color(0xFFFFFFFF),
    surfaceHover: Color(0xFFF8FAFC),
    border: Color(0x140F172A),
    borderStrong: Color(0x290F172A),
    accent: Color(0xFF0D9488),
    accentSoft: Color(0x1A0D9488),
    accentBorder: Color(0x520D9488),
    amber: Color(0xFFD97706),
    textPrimary: Color(0xFF0F172A),
    textSecondary: Color(0xFF475569),
    textMuted: Color(0xFF64748B),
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
        onPrimary: Colors.white,
        surface: palette.surface,
        onSurface: palette.textPrimary,
        onSurfaceVariant: palette.textSecondary,
        outline: palette.borderStrong,
        outlineVariant: palette.border,
        error: dark ? const Color(0xFFF87171) : const Color(0xFFDC2626),
        onError: Colors.white,
        inverseSurface: dark
            ? const Color(0xFFF1F5F9)
            : const Color(0xFF1E293B),
        onInverseSurface: dark
            ? const Color(0xFF0F172A)
            : const Color(0xFFF8FAFC),
      );
  final snackBg = dark ? palette.surfaceHover : const Color(0xFF1E293B);
  final snackFg = dark ? palette.textPrimary : const Color(0xFFF8FAFC);
  final baseTypography = Typography.material2021(
    platform: TargetPlatform.macOS,
    colorScheme: scheme,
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
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: palette.border),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: palette.surface,
      elevation: 0,
      titleTextStyle: TextStyle(
        color: palette.textPrimary,
        fontSize: 17,
        fontWeight: FontWeight.w600,
      ),
      contentTextStyle: TextStyle(color: palette.textSecondary, fontSize: 13),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: palette.borderStrong),
      ),
    ),
    drawerTheme: DrawerThemeData(
      backgroundColor: palette.surface,
      scrimColor: Colors.black.withValues(alpha: dark ? 0.55 : 0.25),
    ),
    snackBarTheme: SnackBarThemeData(
      backgroundColor: snackBg,
      contentTextStyle: TextStyle(color: snackFg, fontSize: 13),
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
      textStyle: const TextStyle(color: Color(0xFFF8FAFC), fontSize: 12),
    ),
    chipTheme: ChipThemeData(
      backgroundColor: palette.surfaceHover,
      selectedColor: palette.accentSoft,
      checkmarkColor: palette.accent,
      side: BorderSide(color: palette.border),
      labelStyle: TextStyle(color: palette.textPrimary, fontSize: 12.5),
      secondaryLabelStyle: TextStyle(
        color: palette.accent,
        fontSize: 12.5,
        fontWeight: FontWeight.w600,
      ),
    ),
    listTileTheme: ListTileThemeData(
      textColor: palette.textPrimary,
      iconColor: palette.textSecondary,
      subtitleTextStyle: TextStyle(color: palette.textSecondary, fontSize: 12),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: palette.surface,
      textStyle: TextStyle(color: palette.textPrimary, fontSize: 13),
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
      hintStyle: TextStyle(color: palette.textMuted, fontSize: 13),
      labelStyle: TextStyle(color: palette.textSecondary, fontSize: 13),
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
        foregroundColor: Colors.white,
        elevation: 0,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: palette.textPrimary,
        side: BorderSide(color: palette.borderStrong),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: palette.accent,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        textStyle: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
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
        (states) => TextStyle(
          fontSize: 11.5,
          fontWeight: FontWeight.w600,
          color: states.contains(WidgetState.selected)
              ? palette.accent
              : palette.textSecondary,
        ),
      ),
    ),
    textTheme: (dark ? baseTypography.white : baseTypography.black).apply(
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
      child: MouseRegion(
        cursor: enabled ? SystemMouseCursors.click : SystemMouseCursors.basic,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: enabled ? () => onChanged!(!value) : null,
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
                          color: value ? onColor : activeColor ?? palette.amber,
                        ),
                      )
                    : null,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
