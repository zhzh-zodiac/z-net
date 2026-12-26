import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../theme.dart';

enum ShellWidth { compact, medium, expanded, large }

class ResponsiveShell extends StatelessWidget {
  const ResponsiveShell({
    super.key,
    required this.select,
    required this.refresh,
    required this.page,
    required this.scaffoldKey,
    required this.sidebar,
    required this.labels,
    required this.icons,
    required this.drawer,
    required this.content,
    this.inspector,
  });
  final ValueChanged<int> select;
  final VoidCallback refresh;
  final int page;
  final GlobalKey<ScaffoldState> scaffoldKey;
  final Widget Function() sidebar;
  final List<String> labels;
  final List<IconData> icons;
  final Widget? Function(double) drawer;
  final Widget Function(bool, ZnetPalette) content;
  final Widget? inspector;
  @override
  Widget build(BuildContext context) {
    final meta = {
      TargetPlatform.iOS,
      TargetPlatform.macOS,
    }.contains(Theme.of(context).platform);
    SingleActivator key(LogicalKeyboardKey k) =>
        SingleActivator(k, meta: meta, control: !meta);
    const digits = [
      LogicalKeyboardKey.digit1,
      LogicalKeyboardKey.digit2,
      LogicalKeyboardKey.digit3,
      LogicalKeyboardKey.digit4,
    ];
    return Shortcuts(
      shortcuts: {
        for (var i = 0; i < 4; i++)
          key(digits[i]): VoidCallbackIntent(() => select(i)),
        key(LogicalKeyboardKey.comma): VoidCallbackIntent(() => select(3)),
        key(LogicalKeyboardKey.keyR): VoidCallbackIntent(refresh),
      },
      child: Actions(
        actions: {
          VoidCallbackIntent: CallbackAction<VoidCallbackIntent>(
            onInvoke: (intent) {
              intent.callback();
              return null;
            },
          ),
        },
        child: Focus(
          autofocus: true,
          child: LayoutBuilder(
            builder: (context, size) {
              final palette = ZnetColors.of(context);
              final layout = switch (size.maxWidth) {
                < 600 => ShellWidth.compact,
                < 900 => ShellWidth.medium,
                < 1200 => ShellWidth.expanded,
                _ => ShellWidth.large,
              };
              final desktop = layout != ShellWidth.compact;
              return Scaffold(
                key: scaffoldKey,
                backgroundColor: palette.bg,
                endDrawer: drawer(size.maxWidth),
                body: SafeArea(
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (layout == ShellWidth.medium)
                        SizedBox(
                          width: 72,
                          child: NavigationRail(
                            scrollable: true,
                            minWidth: 72,
                            labelType: NavigationRailLabelType.all,
                            selectedIndex: page,
                            onDestinationSelected: select,
                            destinations: [
                              for (int i = 0; i < 4; i++)
                                NavigationRailDestination(
                                  icon: Icon(icons[i]),
                                  label: Text(labels[i]),
                                ),
                            ],
                          ),
                        )
                      else if (desktop)
                        sidebar(),
                      Expanded(child: content(desktop, palette)),
                      if (layout == ShellWidth.large && inspector != null)
                        inspector!,
                    ],
                  ),
                ),
                bottomNavigationBar: desktop
                    ? null
                    : Container(
                        decoration: BoxDecoration(
                          color: palette.sidebar,
                          border: Border(
                            top: BorderSide(color: palette.border),
                          ),
                        ),
                        child: NavigationBar(
                          selectedIndex: page,
                          onDestinationSelected: select,
                          destinations: List.generate(
                            4,
                            (index) => NavigationDestination(
                              icon: Icon(icons[index], size: 20),
                              label: labels[index],
                            ),
                          ),
                        ),
                      ),
              );
            },
          ),
        ),
      ),
    );
  }
}
