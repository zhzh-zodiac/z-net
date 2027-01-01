import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:znet_flutter/theme.dart';

double _contrastRatio(Color a, Color b) {
  final la = a.computeLuminance();
  final lb = b.computeLuminance();
  final lighter = la > lb ? la : lb;
  final darker = la > lb ? lb : la;
  return (lighter + 0.05) / (darker + 0.05);
}

void main() {
  for (final brightness in Brightness.values) {
    test('znetTheme($brightness) maintains readable contrast across surfaces', () {
      final theme = znetTheme(brightness);
      final palette = theme.extension<ZnetPalette>()!;

      final primary = theme.filledButtonTheme.style!;
      for (final states in [
        <WidgetState>{},
        {WidgetState.focused},
        {WidgetState.hovered},
      ]) {
        final base = primary.backgroundColor!.resolve(states)!;
        final overlay = primary.overlayColor?.resolve(states);
        expect(
          _contrastRatio(
            primary.foregroundColor!.resolve(states)!,
            overlay == null ? base : Color.alphaBlend(overlay, base),
          ),
          greaterThanOrEqualTo(4.5),
          reason: '$brightness primary button, $states',
        );
      }

      // SnackBar text must be clearly readable against SnackBar background.
      final snackBg = theme.snackBarTheme.backgroundColor!;
      final snackFg = theme.snackBarTheme.contentTextStyle!.color!;
      expect(
        _contrastRatio(snackFg, snackBg),
        greaterThanOrEqualTo(7.0),
        reason: '$brightness SnackBar text contrast too low',
      );

      // Tooltip text must be clearly readable against Tooltip background.
      final tooltipDeco = theme.tooltipTheme.decoration! as BoxDecoration;
      final tooltipFg = theme.tooltipTheme.textStyle!.color!;
      expect(
        _contrastRatio(tooltipFg, tooltipDeco.color!),
        greaterThanOrEqualTo(7.0),
        reason: '$brightness Tooltip text contrast too low',
      );

      // Core text hierarchy on surface and canvas backgrounds.
      expect(
        _contrastRatio(palette.textPrimary, palette.surface),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(palette.textPrimary, palette.bg),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(palette.textSecondary, palette.surface),
        greaterThanOrEqualTo(4.5),
      );
      expect(
        _contrastRatio(palette.textSecondary, palette.bg),
        greaterThanOrEqualTo(4.5),
      );
      expect(
        _contrastRatio(palette.textMuted, palette.surface),
        greaterThanOrEqualTo(4.5),
      );

      // Error / destructive actions on surface.
      expect(
        _contrastRatio(theme.colorScheme.error, palette.surface),
        greaterThanOrEqualTo(4.5),
      );

      // Dialog title & content on dialog surface.
      expect(
        _contrastRatio(
          theme.dialogTheme.titleTextStyle!.color!,
          theme.dialogTheme.backgroundColor!,
        ),
        greaterThanOrEqualTo(7.0),
      );
      expect(
        _contrastRatio(
          theme.dialogTheme.contentTextStyle!.color!,
          theme.dialogTheme.backgroundColor!,
        ),
        greaterThanOrEqualTo(4.5),
      );
    });
  }
}
