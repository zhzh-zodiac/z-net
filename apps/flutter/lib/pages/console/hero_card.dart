import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../metrics_widgets.dart';
import '../../theme.dart';
import '../../widgets/badges.dart';

class ConsoleHeroCard extends StatelessWidget {
  const ConsoleHeroCard({
    super.key,
    required this.status,
    required this.connectionCount,
    required this.targetTitle,
    required this.pending,
    required this.takeoverOn,
    this.waitingNetwork = false,
    this.verifyingNetwork = false,
    required this.showTakeoverSwitch,
    required this.onToggle,
    required this.metricsOverview,
    this.modeSelector,
  });

  final Widget? modeSelector;
  final Map<String, dynamic> status;
  final int connectionCount;
  final String Function(String) targetTitle;
  final bool? pending;
  final bool takeoverOn;
  final bool waitingNetwork;
  final bool verifyingNetwork;
  final bool showTakeoverSwitch;
  final ValueChanged<bool>? onToggle;
  final Map<String, dynamic>? metricsOverview;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final phase = status['phase'];
    final pending = this.pending;
    final running = phase == 'running';
    final paused = phase == 'paused';
    final accent = pending != null
        ? (pending ? palette.accent : palette.amber)
        : waitingNetwork || verifyingNetwork
        ? palette.amber
        : running
        ? palette.accent
        : paused
        ? palette.textMuted
        : palette.amber;
    final title = pending != null
        ? (pending ? '正在开启单 TUN 接管...' : '正在暂停并还原系统网络...')
        : waitingNetwork
        ? '等待网络恢复后接管'
        : verifyingNetwork
        ? '接管已启动，正在核对网络'
        : running
        ? '单 TUN 接管运行中'
        : paused
        ? '已暂停接管（系统直连）'
        : phase == 'restore-failed'
        ? '系统网络还原失败'
        : phase == 'degraded'
        ? '仅控制面（空跑）'
        : '未连接';
    final exit = status['exit'];
    final summary =
        '虚拟 IP ${status['virtual_ipv4'] ?? '未分配'} · '
        '活跃连接 $connectionCount · '
        '默认出口 ${exit is String ? targetTitle(exit) : '未设置'}';
    final left = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Container(
          width: 40,
          height: 40,
          decoration: BoxDecoration(
            color: pending == true || (pending == null && running)
                ? palette.accentSoft
                : palette.surfaceHover,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
              color: pending == true || (pending == null && running)
                  ? palette.accentBorder
                  : palette.border,
            ),
          ),
          child: Center(
            child: pending == null
                ? Icon(Icons.shield_outlined, size: 19, color: accent)
                : SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: accent,
                    ),
                  ),
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 14.5,
                  fontWeight: FontWeight.w600,
                  letterSpacing: -0.2,
                  color: palette.textPrimary,
                ),
              ),
              const SizedBox(height: 5),
              Row(
                children: [
                  microTag(
                    palette,
                    '${status['platform']}' == 'macos-utun'
                        ? '${status['tun'] ?? 'utun'} · utun'
                        : 'znet0 · Wintun',
                    palette.textSecondary,
                  ),
                  const SizedBox(width: 6),
                  statusPill(
                    pending != null
                        ? (pending ? '开启中' : '还原中')
                        : waitingNetwork
                        ? '等待网络'
                        : verifyingNetwork
                        ? '核对中'
                        : paused
                        ? '系统直连'
                        : running
                        ? '运行中'
                        : '空跑',
                    accent,
                  ),
                ],
              ),
              const SizedBox(height: 7),
              Text(
                summary,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(fontSize: 10.5, color: palette.textSecondary),
              ),
            ],
          ),
        ),
      ],
    );
    return AnimatedContainer(
      duration: const Duration(milliseconds: 220),
      curve: Curves.easeOutCubic,
      clipBehavior: Clip.antiAlias,
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: running ? palette.accentBorder : palette.border,
        ),
        boxShadow: running
            ? [
                BoxShadow(
                  color: palette.accent.withValues(alpha: 0.07),
                  blurRadius: 22,
                  offset: const Offset(0, 6),
                ),
              ]
            : null,
      ),
      child: Stack(
        children: [
          Padding(
            padding: const EdgeInsets.all(16),
            child: LayoutBuilder(
              builder: (context, size) {
                final top = !showTakeoverSwitch
                    ? left
                    : size.maxWidth < 460
                    ? Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          left,
                          const SizedBox(height: 12),
                          Align(
                            alignment: Alignment.centerRight,
                            child: _takeoverControls(palette),
                          ),
                        ],
                      )
                    : Row(
                        children: [
                          Expanded(child: left),
                          const SizedBox(width: 14),
                          _takeoverControls(palette),
                        ],
                      );
                final overview = metricsOverview;
                if (overview == null) {
                  return modeSelector == null
                      ? top
                      : Column(children: [top, modeSelector!]);
                }
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    top,
                    ?modeSelector,
                    const SizedBox(height: 12),
                    Container(height: 1, color: palette.border),
                    const SizedBox(height: 10),
                    _heroMetricsStrip(overview, palette, size.maxWidth),
                  ],
                );
              },
            ),
          ),
          if (pending != null)
            Positioned(
              left: 0,
              right: 0,
              bottom: 0,
              child: LinearProgressIndicator(
                minHeight: 2,
                color: accent,
                backgroundColor: pending
                    ? palette.accentSoft
                    : palette.amber.withValues(alpha: 0.13),
              ),
            ),
        ],
      ),
    );
  }

  Widget _takeoverControls(ZnetPalette palette) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Column(
        crossAxisAlignment: CrossAxisAlignment.end,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            '系统接管',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              color: palette.textPrimary,
            ),
          ),
          const SizedBox(height: 2),
          Text(
            pending == null
                ? (waitingNetwork ? '关闭可取消自动恢复' : '关闭将还原路由与 DNS')
                : pending!
                ? '正在创建 znet0 与下发路由...'
                : '正在撤销路由与 NRPT DNS...',
            style: TextStyle(fontSize: 10, color: palette.textMuted),
          ),
        ],
      ),
      const SizedBox(width: 12),
      ZnetSwitch(
        key: const Key('takeover-switch'),
        value: pending ?? takeoverOn,
        loading: pending != null,
        activeColor: pending == false ? palette.amber : null,
        width: 42,
        height: 24,
        onChanged: pending != null ? null : onToggle,
      ),
    ],
  );

  Widget _heroMetricsStrip(
    Map<String, dynamic> overview,
    ZnetPalette palette,
    double maxWidth,
  ) {
    final proxy = overview['proxy_total'] is Map
        ? Map<String, dynamic>.from(overview['proxy_total'] as Map)
        : const <String, dynamic>{};
    final host = overview['host_physical'] is Map
        ? Map<String, dynamic>.from(overview['host_physical'] as Map)
        : const <String, dynamic>{};
    final rawProxySeries = overview['series_proxy'];
    final rawHostSeries = overview['series_host'];
    final series = rawProxySeries is List && rawProxySeries.isNotEmpty
        ? DaemonProtocol.objects(rawProxySeries)
        : rawHostSeries is List
        ? DaemonProtocol.objects(rawHostSeries)
        : const <Map<String, dynamic>>[];

    final readout = Wrap(
      spacing: 14,
      runSpacing: 6,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              '代理',
              style: TextStyle(fontSize: 10, color: palette.textMuted),
            ),
            Text(
              '↑ ${formatSpeed(proxy['up_bps'] as num?)}',
              style: monoStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w600,
                color: palette.amber,
              ),
            ),
            Text(
              '↓ ${formatSpeed(proxy['down_bps'] as num?)}',
              style: monoStyle(
                fontSize: 10.5,
                fontWeight: FontWeight.w600,
                color: palette.accent,
              ),
            ),
          ],
        ),
        Wrap(
          spacing: 6,
          runSpacing: 4,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              '整机',
              style: TextStyle(fontSize: 10, color: palette.textMuted),
            ),
            Text(
              '↑ ${formatSpeed(host['up_bps'] as num?)}',
              style: monoStyle(fontSize: 10.5, color: palette.textSecondary),
            ),
            Text(
              '↓ ${formatSpeed(host['down_bps'] as num?)}',
              style: monoStyle(fontSize: 10.5, color: palette.textSecondary),
            ),
          ],
        ),
      ],
    );

    final sparkline = SpeedSparkline(
      key: const Key('hero-sparkline'),
      series: series,
      height: 28,
      showGrid: false,
      strokeWidth: 1.5,
    );

    if (maxWidth < 500) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [readout, const SizedBox(height: 8), sparkline],
      );
    }
    return Row(
      children: [
        Expanded(child: readout),
        const SizedBox(width: 14),
        SizedBox(width: 150, child: sparkline),
      ],
    );
  }
}
