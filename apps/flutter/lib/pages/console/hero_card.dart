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

/// The background is decorative; only the separate speed chart uses telemetry.
class DesktopHero extends StatelessWidget {
  const DesktopHero({
    super.key,
    required this.title,
    required this.description,
    this.pending,
    required this.running,
    required this.fault,
    required this.control,
    required this.action,
  });

  final String title, description;
  final String? pending;
  final bool running, fault;
  final Widget control, action;

  @override
  Widget build(BuildContext context) => DecoratedBox(
    decoration: BoxDecoration(
      borderRadius: BorderRadius.circular(17),
      gradient: LinearGradient(
        colors: fault
            ? const [Color(0xff48252b), Color(0xff663039)]
            : running
            ? const [Color(0xff10262f), Color(0xff103c40), Color(0xff11343d)]
            : const [Color(0xff24323e), Color(0xff354652)],
      ),
    ),
    child: ClipRRect(
      borderRadius: BorderRadius.circular(17),
      child: CustomPaint(
        painter: _SignalLines(
          running
              ? 1
              : fault
              ? .08
              : .24,
        ),
        child: LayoutBuilder(
          builder: (context, box) {
            final narrow =
                box.maxWidth < 515 ||
                MediaQuery.textScalerOf(context).scale(14) > 19;
            final status = Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  crossAxisAlignment: WrapCrossAlignment.center,
                  spacing: 14,
                  children: [
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        title,
                        style: const TextStyle(
                          fontSize: 25,
                          fontWeight: FontWeight.w700,
                          color: Colors.white,
                          letterSpacing: -.5,
                        ),
                      ),
                    ),
                    control,
                    if (pending != null)
                      Text(
                        pending!,
                        style: const TextStyle(
                          color: Colors.white,
                          fontSize: 12,
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                Text(
                  description,
                  style: TextStyle(
                    fontSize: 13,
                    height: 1.5,
                    color: fault
                        ? const Color(0xffffe4e4)
                        : const Color(0xffcae7e3),
                  ),
                ),
                if (pending != null)
                  const Padding(
                    padding: EdgeInsets.only(top: 10),
                    child: LinearProgressIndicator(
                      minHeight: 2,
                      color: Color(0xff6fe3c2),
                      backgroundColor: Colors.white24,
                    ),
                  ),
              ],
            );
            return Container(
              constraints: const BoxConstraints(minHeight: 164),
              padding: EdgeInsets.symmetric(
                horizontal: narrow ? 18 : 30,
                vertical: narrow ? 16 : 24,
              ),
              child: narrow
                  ? Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [status, const SizedBox(height: 14), action],
                    )
                  : Row(
                      children: [
                        Expanded(child: status),
                        const SizedBox(width: 20),
                        SizedBox(
                          width: (box.maxWidth * .33).clamp(194.0, 300.0),
                          child: action,
                        ),
                      ],
                    ),
            );
          },
        ),
      ),
    ),
  );
}

class _SignalLines extends CustomPainter {
  const _SignalLines(this.opacity);
  final double opacity;
  @override
  void paint(Canvas canvas, Size size) {
    canvas.save();
    canvas.scale(size.width / 1000, size.height / 164);
    final ink = Paint()..style = PaintingStyle.stroke;
    const area = Rect.fromLTWH(195, 0, 885, 164);
    for (int i = 0; i < 42; i++) {
      final t = i / 41;
      final alpha = (.25 + .57 * t) * opacity;
      ink
        ..strokeWidth = i % 8 == 0 ? 1.35 : .86
        ..shader = LinearGradient(
          colors: [
            const Color(0x0034e9bb),
            Color(0xff23d6bc).withValues(alpha: .45 * alpha),
            Color(0xff64ffd7).withValues(alpha: .88 * alpha),
            Color(0xff14bfb4).withValues(alpha: .40 * alpha),
            const Color(0x0018a89f),
          ],
          stops: const [0, .29, .52, .8, 1],
        ).createShader(area);
      canvas.drawPath(
        Path()
          ..moveTo(195, 154 - 52 * t)
          ..cubicTo(334, 155 + 50 * t, 358, -56 + 177 * t, 487, 63 + 30 * t)
          ..cubicTo(616, 182 - 117 * t, 640, 214 - 260 * t, 814, 33 + 51 * t)
          ..cubicTo(988, -148 + 362 * t, 1040, 115, 1080, 99),
        ink,
      );
    }
    for (final p in const [
      Offset(366, 83),
      Offset(485, 76),
      Offset(621, 111),
      Offset(703, 56),
      Offset(556, 105),
      Offset(419, 49),
    ]) {
      canvas.drawCircle(
        p,
        12,
        Paint()
          ..shader = RadialGradient(
            colors: [
              const Color(0xff4affca).withValues(alpha: .7 * opacity),
              const Color(0x001cecc4),
            ],
          ).createShader(Rect.fromCircle(center: p, radius: 12)),
      );
      canvas.drawCircle(
        p,
        2.6,
        Paint()..color = const Color(0xffbaffed).withValues(alpha: opacity),
      );
    }
    canvas.restore();
  }

  @override
  bool shouldRepaint(_SignalLines oldDelegate) =>
      oldDelegate.opacity != opacity;
}

class OverviewTraffic extends StatefulWidget {
  const OverviewTraffic({
    super.key,
    required this.metrics,
    required this.running,
  });
  final Map<String, dynamic>? metrics;
  final bool running;
  @override
  State<OverviewTraffic> createState() => _OverviewTrafficState();
}

class _OverviewTrafficState extends State<OverviewTraffic> {
  bool host = false;
  @override
  Widget build(BuildContext context) {
    final p = ZnetColors.of(context);
    final data = widget.metrics;
    final allowed = host || widget.running;
    final rate = allowed
        ? (data?[host ? 'host_physical' : 'proxy_total'])
        : null;
    final series = data?[host ? 'series_host' : 'series_proxy'];
    final blue = p.isDark ? const Color(0xff94b2ff) : const Color(0xff4b6cd9);
    Widget field(bool down) {
      final n = rate is Map ? rate[down ? 'down_bps' : 'up_bps'] : null;
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            down ? '↓ 下载' : '↑ 上传',
            style: TextStyle(
              color: down ? p.accent : blue,
              fontWeight: FontWeight.w600,
              fontSize: 12,
            ),
          ),
          const SizedBox(height: 4),
          FittedBox(
            fit: BoxFit.scaleDown,
            child: Text(
              n is num ? formatSpeed(n) : '—',
              style: monoStyle(
                color: p.textPrimary,
                fontSize: 18,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            const Text(
              '实时速率',
              style: TextStyle(fontWeight: FontWeight.w600, fontSize: 16),
            ),
            SegmentedButton<bool>(
              showSelectedIcon: false,
              style: const ButtonStyle(
                visualDensity: VisualDensity.compact,
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              ),
              segments: const [
                ButtonSegment(value: false, label: Text('代理')),
                ButtonSegment(value: true, label: Text('整机')),
              ],
              selected: {host},
              onSelectionChanged: (v) => setState(() => host = v.first),
            ),
          ],
        ),
        const SizedBox(height: 14),
        Row(
          children: [
            Expanded(child: field(true)),
            Expanded(child: field(false)),
          ],
        ),
        const SizedBox(height: 14),
        if (allowed && series is List && series.isNotEmpty)
          Semantics(
            label: '近期下载与上传速率趋势',
            child: SpeedSparkline(
              key: const Key('hero-sparkline'),
              series: DaemonProtocol.objects(series),
              height: 86,
              upColor: blue,
            ),
          )
        else
          SizedBox(
            height: 86,
            child: Center(
              child: Text(
                !allowed && data != null ? '接管未就绪，可切换至整机速率' : '暂无速率数据',
                style: TextStyle(color: p.textMuted, fontSize: 12),
              ),
            ),
          ),
      ],
    );
  }
}
