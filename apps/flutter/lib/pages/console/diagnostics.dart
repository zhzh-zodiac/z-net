import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../theme.dart';

class DiagnosticsCard extends StatelessWidget {
  const DiagnosticsCard({
    super.key,
    required this.diagnostics,
    required this.onTap,
  });

  final DiagnosticsSummary diagnostics;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final (label, color) = switch (diagnostics.health) {
      'healthy' => ('健康', palette.accent),
      'degraded' => ('有告警', palette.amber),
      'unhealthy' => ('异常', Theme.of(context).colorScheme.error),
      _ => ('未知', palette.textMuted),
    };
    return Card(
      child: ListTile(
        key: const Key('diagnostics-summary'),
        leading: Icon(Icons.monitor_heart_outlined, color: color),
        title: Text('诊断 · $label'),
        subtitle: diagnostics.activeCount == 0
            ? null
            : Text(
                [
                  '${diagnostics.activeCount} 条活动告警',
                  if (diagnostics.topAlerts.isNotEmpty)
                    diagnostics.topAlerts.first.summary,
                ].join(' · '),
              ),
        trailing: const Icon(Icons.chevron_right),
        onTap: onTap,
      ),
    );
  }
}

Future<void> showDiagnosticsDialog(
  BuildContext context, {
  required ValueNotifier<int> sessionChanges,
  required bool Function() isCurrentSession,
  required Future<DiagnosticsDetail> Function() fetch,
  bool readOnly = false,
  Future<void> Function(String)? addFakeIpFilter,
}) async {
  var future = fetch();
  final applied = <String>{};
  String? applying;
  String? feedback;
  bool failed = false;
  Future<void> applyFilter(
    String pattern,
    BuildContext dialogContext,
    StateSetter update,
  ) async {
    if (!context.mounted || !dialogContext.mounted || !isCurrentSession()) {
      return;
    }
    update(() {
      applying = pattern;
      feedback = null;
    });
    try {
      await addFakeIpFilter!(pattern);
      if (!context.mounted || !dialogContext.mounted || !isCurrentSession()) {
        return;
      }
      update(() {
        future = fetch();
        applied.add(pattern);
        failed = false;
        feedback = '已加入 Fake-IP 过滤：$pattern';
        applying = null;
      });
    } catch (error) {
      if (!context.mounted || !dialogContext.mounted || !isCurrentSession()) {
        return;
      }
      update(() {
        failed = true;
        feedback = '加入过滤失败：$error';
        applying = null;
      });
    }
  }

  await showDialog<void>(
    context: context,
    builder: (dialogContext) => ValueListenableBuilder<int>(
      valueListenable: sessionChanges,
      builder: (context, _, _) => !isCurrentSession()
          ? AlertDialog(
              title: const Text('诊断详情'),
              content: const Text('诊断会话已更换，请重新打开详情'),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(dialogContext),
                  child: const Text('关闭'),
                ),
              ],
            )
          : StatefulBuilder(
              builder: (dialogContext, update) => AlertDialog(
                title: const Text('诊断详情'),
                scrollable: true,
                content: SizedBox(
                  width: 560,
                  child: FutureBuilder<DiagnosticsDetail>(
                    future: future,
                    builder: (context, snapshot) {
                      if (snapshot.connectionState == ConnectionState.waiting) {
                        return const Center(child: CircularProgressIndicator());
                      }
                      if (snapshot.hasError) {
                        return Text('读取诊断失败：${snapshot.error}');
                      }
                      final detail = snapshot.data;
                      if (detail == null) {
                        return const Center(child: CircularProgressIndicator());
                      }
                      final active = detail.alerts.where(
                        (alert) => alert.state == 'active',
                      );
                      final recovered =
                          detail.alerts
                              .where((alert) => alert.state == 'recovered')
                              .toList()
                            ..sort(
                              (a, b) =>
                                  b.lastSeenMillis.compareTo(a.lastSeenMillis),
                            );
                      final alertsById = {
                        for (final alert in detail.alerts) alert.id: alert,
                      };
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('${detail.summary.activeCount} 条活动告警'),
                          for (final alert in active)
                            _diagnosticAlert(
                              context,
                              alert,
                              alertsById,
                              action: readOnly || addFakeIpFilter == null
                                  ? null
                                  : (pattern) => OutlinedButton(
                                      onPressed:
                                          applying != null ||
                                              applied.contains(pattern)
                                          ? null
                                          : () => applyFilter(
                                              pattern,
                                              dialogContext,
                                              update,
                                            ),
                                      child: Text(
                                        applying == pattern
                                            ? '正在加入过滤…'
                                            : applied.contains(pattern)
                                            ? '已加入过滤'
                                            : '一键加入过滤',
                                      ),
                                    ),
                            ),
                          const SizedBox(height: 12),
                          Text(
                            '近期恢复记录',
                            style: Theme.of(context).textTheme.titleSmall,
                          ),
                          if (recovered.isEmpty) const Text('暂无恢复记录'),
                          for (final alert in recovered)
                            _diagnosticAlert(context, alert, alertsById),
                          _diagnosticEvidence(detail),
                        ],
                      );
                    },
                  ),
                ),
                actions: [
                  if (feedback case final message?)
                    Text(
                      message,
                      style: TextStyle(
                        color: failed
                            ? Theme.of(dialogContext).colorScheme.error
                            : null,
                      ),
                    ),
                  TextButton(
                    onPressed: () => Navigator.pop(dialogContext),
                    child: const Text('关闭'),
                  ),
                ],
              ),
            ),
    ),
  );
}

Widget _diagnosticAlert(
  BuildContext context,
  AlertSummary alert,
  Map<String, AlertSummary> alertsById, {
  Widget Function(String pattern)? action,
}) {
  final relatedId = alert.relatedAlertId;
  final confidence = switch (alert.confidence) {
    'confirmed' => '已确认',
    'suspected' => '疑似',
    _ => alert.confidence,
  };
  final pattern = alert.suggestedAction?.kind == 'add_fake_ip_filter'
      ? alert.suggestedAction?.pattern
      : null;
  return Padding(
    padding: const EdgeInsets.only(top: 10),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          alert.isUdpPortSpray ? 'UDP 端口扫描防护已触发' : alert.summary,
          style: Theme.of(context).textTheme.titleSmall,
        ),
        if (alert.isUdpPortSpray) ...[
          Text('同一目标的 UDP 目的端口过多，部分数据报已被限流。'),
          Text(alert.summary),
        ],
        Text(
          '范围 ${alert.scope} · ${alert.occurrences} ${alert.isUdpPortSpray ? '个数据报' : '次'}',
        ),
        Text('首次 ${_diagnosticTime(alert.firstSeenMillis)}'),
        Text('最近 ${_diagnosticTime(alert.lastSeenMillis)}'),
        Text('判定依据 · $confidence · ${alert.code}'),
        if (relatedId != null)
          Text(
            '${alert.isUdpPortSpray ? '同期检测到物理直连出口异常' : '关联告警'}'
            ' · ${alertsById[relatedId]?.summary ?? relatedId}',
          ),
        if (pattern != null && action != null) ...[
          Text('Fake-IP 过滤规则 · $pattern'),
          action(pattern),
        ],
      ],
    ),
  );
}

String _diagnosticTime(int millis) =>
    DateTime.fromMillisecondsSinceEpoch(millis).toString().split('.').first;

Widget _diagnosticEvidence(DiagnosticsDetail detail) => ExpansionTile(
  title: const Text('诊断计数与出口观测'),
  tilePadding: EdgeInsets.zero,
  expandedCrossAxisAlignment: CrossAxisAlignment.start,
  children: [
    if (detail.udpPortSprayThrottled case final count?)
      Text('UDP 端口扫描限流 · 已拦截 $count 个数据报'),
    for (
      var i = 0;
      i < detail.counterNames.length && i < detail.counters.length;
      i++
    )
      if (detail.counterNames[i] != DiagnosticsDetail.udpPortSprayCounter)
        Text('${detail.counterNames[i]} · ${detail.counters[i]}'),
    Text('丢弃观测 · ${detail.droppedObservations}'),
    for (final exit in detail.directExits) ...[
      Text('${exit['interface']} · ${exit['last_line']}'),
      for (final (label, field) in const [
        ('最近窗口', 'latest_window'),
        ('近 2 分钟', 'last_two_minutes'),
        ('近 10 分钟', 'last_ten_minutes'),
      ])
        if (exit[field] case final Map counts) ...[
          Text(
            '$label · 已连接 ${counts['connected']} · '
            '超时 ${counts['timeouts']} · 其他错误 ${counts['other_errors']}',
          ),
          if (counts.containsKey('dns_success'))
            Text(
              'DNS 成功 ${counts['dns_success']} · 否定 ${counts['dns_negative']} · '
              '超时 ${counts['dns_timeouts']} · 错误 ${counts['dns_errors']} · '
              '累计 ${counts['dns_elapsed_ms']} ms',
            ),
        ],
    ],
  ],
);
