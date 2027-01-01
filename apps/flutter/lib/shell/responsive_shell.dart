import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../theme.dart';

enum DesktopPage {
  overview('网络概览', '概览', Icons.home_outlined),
  outbounds('出口线路', '线路', Icons.alt_route_rounded),
  scenes('场景分流', '场景', Icons.layers_outlined),
  mesh('组网设备', '组网', Icons.hub_outlined),
  monitor('监控与连接', '监控', Icons.show_chart_rounded),
  diagnostics('网络诊断', '诊断', Icons.health_and_safety_outlined),
  settings('系统设置', '设置', Icons.settings_outlined);

  const DesktopPage(this.title, this.shortTitle, this.icon);
  final String title, shortTitle;
  final IconData icon;
}

enum ShellWidth { compact, medium, expanded }

class ResponsiveShell extends StatelessWidget {
  const ResponsiveShell({
    super.key,
    required this.select,
    this.mobile = false,
    required this.refresh,
    required this.page,
    required this.scaffoldKey,
    required this.sidebar,
    required this.labels,
    required this.icons,
    required this.drawer,
    required this.content,
  });
  final ValueChanged<int> select;
  final bool mobile;
  final VoidCallback refresh;
  final int page;
  final GlobalKey<ScaffoldState> scaffoldKey;
  final Widget Function() sidebar;
  final List<String> labels;
  final List<IconData> icons;
  final Widget? Function(double) drawer;
  final Widget Function(bool, ZnetPalette) content;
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
    final shortcuts = mobile
        ? const [0, 1, 2, 3]
        : [
            DesktopPage.overview.index,
            DesktopPage.mesh.index,
            DesktopPage.monitor.index,
            DesktopPage.settings.index,
          ];
    return Shortcuts(
      shortcuts: {
        for (var i = 0; i < 4; i++)
          key(digits[i]): VoidCallbackIntent(() => select(shortcuts[i])),
        key(LogicalKeyboardKey.comma): VoidCallbackIntent(
          () => select(shortcuts.last),
        ),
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
              final layout = size.maxWidth <= (mobile ? 599 : 640)
                  ? ShellWidth.compact
                  : size.maxWidth <= (mobile ? 899 : 980)
                  ? ShellWidth.medium
                  : ShellWidth.expanded;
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
                            labelType: mobile
                                ? NavigationRailLabelType.all
                                : NavigationRailLabelType.none,
                            selectedIndex: page,
                            onDestinationSelected: select,
                            destinations: [
                              for (int i = 0; i < labels.length; i++)
                                NavigationRailDestination(
                                  icon: Icon(
                                    icons[i],
                                    key: mobile
                                        ? null
                                        : Key(
                                            'nav-${DesktopPage.values[i].name}',
                                          ),
                                  ),
                                  label: Text(
                                    mobile
                                        ? labels[i]
                                        : DesktopPage.values[i].title,
                                  ),
                                ),
                            ],
                          ),
                        )
                      else if (desktop)
                        sidebar(),
                      Expanded(child: content(desktop, palette)),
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
                          height: mobile ? null : 64,
                          labelBehavior:
                              !mobile &&
                                  (size.maxWidth < 470 ||
                                      MediaQuery.textScalerOf(
                                            context,
                                          ).scale(12) >
                                          16)
                              ? NavigationDestinationLabelBehavior
                                    .onlyShowSelected
                              : NavigationDestinationLabelBehavior.alwaysShow,
                          selectedIndex: page,
                          onDestinationSelected: select,
                          destinations: List.generate(
                            labels.length,
                            (index) => NavigationDestination(
                              icon: Icon(
                                icons[index],
                                size: 20,
                                key: mobile
                                    ? null
                                    : Key(
                                        'nav-${DesktopPage.values[index].name}',
                                      ),
                              ),
                              tooltip: mobile
                                  ? labels[index]
                                  : DesktopPage.values[index].title,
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
