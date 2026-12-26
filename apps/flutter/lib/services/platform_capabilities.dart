import 'package:flutter/widgets.dart';

enum PlatformCapabilities {
  desktop,
  mobile;

  bool get isMobile => this == mobile;
}

class PlatformScope extends InheritedWidget {
  const PlatformScope({
    super.key,
    required super.child,
    required this.capabilities,
  });
  final PlatformCapabilities capabilities;
  static bool mobile(BuildContext context) =>
      context
          .dependOnInheritedWidgetOfExactType<PlatformScope>()
          ?.capabilities
          .isMobile ??
      false;
  @override
  bool updateShouldNotify(PlatformScope oldWidget) =>
      oldWidget.capabilities != capabilities;
}

bool hasProcessRule(Object? rules) => RegExp(
  r'\bPROCESS-(NAME|PATH(?:-REGEX)?)\b',
  caseSensitive: false,
).hasMatch('$rules');
