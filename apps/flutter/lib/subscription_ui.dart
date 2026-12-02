import 'package:flutter/material.dart';
import 'daemon_client.dart';
import 'theme.dart';

String subscriptionSummary(Map<String, dynamic> sub) =>
    '已导入 ${sub['node_count']} 节点 · ${DaemonProtocol.objects(sub['regions'] ?? []).length} 地区 · 跳过 ${sub['skipped_count']}';

Future<void> showSubscriptionImport(
  BuildContext context,
  DaemonClient client,
  VoidCallback changed,
) async {
  var offline = false;
  var id = '';
  var name = '';
  var content = '';
  var policy = 'auto';
  var proxy = '';
  var include = '';
  var exclude = '';
  var regions = true;
  var busy = false;
  String? message;
  await showDialog<void>(
    context: context,
    builder: (context) => StatefulBuilder(
      builder: (context, update) => AlertDialog(
        key: const Key('subscription-import-dialog'),
        title: const Text('导入订阅'),
        content: SizedBox(
          width: 480,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    for (final item in [(false, '订阅链接'), (true, '离线文本 / 单节点')])
                      TextButton(
                        onPressed: busy
                            ? null
                            : () => update(() => offline = item.$1),
                        child: Text(
                          item.$2,
                          style: TextStyle(
                            color: offline == item.$1
                                ? ZnetColors.of(context).accent
                                : ZnetColors.of(context).textMuted,
                          ),
                        ),
                      ),
                  ],
                ),
                TextFormField(
                  key: const Key('subscription-id'),
                  decoration: const InputDecoration(
                    labelText: 'ID（可选，仅字母、数字、-、_）',
                  ),
                  onChanged: (v) => id = v,
                ),
                TextFormField(
                  key: const Key('subscription-name'),
                  decoration: const InputDecoration(labelText: '名称（可选）'),
                  onChanged: (v) => name = v,
                ),
                TextFormField(
                  key: ValueKey('subscription-content-$offline'),
                  minLines: offline ? 4 : 1,
                  maxLines: offline ? 8 : 1,
                  decoration: InputDecoration(
                    labelText: offline
                        ? 'Base64 / Clash YAML / anytls://'
                        : '订阅 URL',
                  ),
                  onChanged: (v) => content = v,
                ),
                if (!offline) ...[
                  DropdownButtonFormField<String>(
                    initialValue: policy,
                    decoration: const InputDecoration(labelText: '拉取策略'),
                    items: [
                      for (final p in ['auto', 'direct', 'proxy'])
                        DropdownMenuItem(value: p, child: Text(p)),
                    ],
                    onChanged: busy ? null : (v) => update(() => policy = v!),
                  ),
                  if (policy == 'proxy')
                    TextFormField(
                      decoration: const InputDecoration(labelText: '代理线路名'),
                      onChanged: (v) => proxy = v,
                    ),
                  Row(
                    children: [
                      const Expanded(child: Text('按地区自动分组')),
                      ZnetSwitch(
                        value: regions,
                        onChanged: busy
                            ? null
                            : (v) => update(() => regions = v),
                      ),
                    ],
                  ),
                  TextFormField(
                    decoration: const InputDecoration(labelText: '包含正则（可选）'),
                    onChanged: (v) => include = v,
                  ),
                  TextFormField(
                    decoration: const InputDecoration(labelText: '排除正则（可选）'),
                    onChanged: (v) => exclude = v,
                  ),
                ],
                if (message != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: SelectableText(
                      message!,
                      style: monoStyle(fontSize: 12),
                    ),
                  ),
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: busy ? null : () => Navigator.pop(context),
            child: const Text('关闭'),
          ),
          FilledButton(
            key: const Key('subscription-import-submit'),
            onPressed: busy
                ? null
                : () async {
                    update(() {
                      busy = true;
                      message = null;
                    });
                    try {
                      final key = id.trim().isEmpty
                          ? 'import-${DateTime.now().millisecondsSinceEpoch}'
                          : id.trim();
                      if (offline) {
                        await client.subscriptionImportText(
                          id: key,
                          name: name.trim().isEmpty ? null : name.trim(),
                          content: content,
                        );
                      } else {
                        await client.subscriptionUpsert({
                          'id': key,
                          'name': name.trim().isEmpty ? key : name.trim(),
                          'url': content.trim(),
                          'fetch_policy': policy == 'proxy'
                              ? 'proxy:${proxy.trim()}'
                              : policy,
                          'region_groups': regions,
                          if (include.isNotEmpty) 'include_regex': include,
                          if (exclude.isNotEmpty) 'exclude_regex': exclude,
                        });
                      }
                      final sub = (await client.subscriptionList()).firstWhere(
                        (s) => s['id'] == key,
                      );
                      changed();
                      if (context.mounted) {
                        update(
                          () => message =
                              '${subscriptionSummary(sub)}\n${DaemonProtocol.objects(sub['skipped'] ?? []).map((s) => '${s['protocol']}: ${s['reason']}').join('\n')}',
                        );
                      }
                    } catch (e) {
                      if (context.mounted) update(() => message = '$e');
                    } finally {
                      if (context.mounted) update(() => busy = false);
                    }
                  },
            child: Text(busy ? '导入中…' : '导入'),
          ),
        ],
      ),
    ),
  );
}

Future<void> showSubscriptionDetail(
  BuildContext context,
  DaemonClient client,
  Map<String, dynamic> initial,
  VoidCallback changed,
) async {
  await showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    showDragHandle: true,
    builder: (context) => FractionallySizedBox(
      heightFactor: .88,
      child: SubscriptionDetail(
        client: client,
        initial: initial,
        changed: changed,
      ),
    ),
  );
}

class SubscriptionDetail extends StatefulWidget {
  const SubscriptionDetail({
    super.key,
    required this.client,
    required this.initial,
    required this.changed,
  });
  final DaemonClient client;
  final Map<String, dynamic> initial;
  final VoidCallback changed;
  @override
  State<SubscriptionDetail> createState() => _SubscriptionDetailState();
}

class _SubscriptionDetailState extends State<SubscriptionDetail> {
  late Map<String, dynamic> sub = widget.initial;
  String? region;
  String query = '';
  String? error;
  bool busy = false;
  final Map<String, num?> latencies = {};
  String get group => 'sub:${sub['id']}${region == null ? '' : ':$region'}';
  bool get manual => region == null
      ? sub['select_mode'] == 'manual-select'
      : (sub['region_selections'] as Map? ?? {}).containsKey(region);
  String? get selected => region == null
      ? sub['selected_node'] as String?
      : (sub['region_selections'] as Map? ?? {})[region] as String?;
  Future<void> act(Future<void> Function() run) async {
    if (busy) return;
    setState(() {
      busy = true;
      error = null;
    });
    try {
      await run();
      final subs = await widget.client.subscriptionList();
      widget.changed();
      if (mounted) {
        setState(() => sub = subs.firstWhere((s) => s['id'] == sub['id']));
      }
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  String date(dynamic millis) => millis is num
      ? DateTime.fromMillisecondsSinceEpoch(
          millis.toInt(),
        ).toLocal().toString().split('.').first
      : '—';
  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final info = sub['userinfo'] as Map? ?? {};
    final used =
        ((info['upload'] as num?) ?? 0) + ((info['download'] as num?) ?? 0);
    final total = info['total'] as num?;
    final nodes = DaemonProtocol.objects(sub['nodes'] ?? [])
        .where(
          (n) =>
              (region == null || n['region_code'] == region) &&
              '${n['raw_name']}'.toLowerCase().contains(query.toLowerCase()),
        )
        .toList();
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  '${sub['name']}',
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              IconButton(
                tooltip: '关闭详情',
                onPressed: () => Navigator.pop(context),
                icon: const Icon(Icons.close, size: 18),
              ),
            ],
          ),
          Text(
            '${sub['url_masked']}',
            style: monoStyle(fontSize: 11, color: palette.textMuted),
          ),
          const SizedBox(height: 10),
          if (total != null && total > 0) ...[
            LinearProgressIndicator(
              value: (used / total).clamp(0, 1),
              minHeight: 3,
            ),
            const SizedBox(height: 6),
          ],
          Text(
            '${(used / 1073741824).toStringAsFixed(1)} / ${total == null ? '—' : (total / 1073741824).toStringAsFixed(1)} GiB · 到期 ${date(info['expire'] is num ? (info['expire'] as num) * 1000 : null)}',
            style: monoStyle(fontSize: 11),
          ),
          Text(
            '更新 ${date(sub['fetched_at_millis'])}',
            style: monoStyle(fontSize: 11, color: palette.textMuted),
          ),
          Wrap(
            spacing: 8,
            children: [
              TextButton.icon(
                onPressed: busy
                    ? null
                    : () => act(() async {
                        await widget.client.subscriptionRefresh(
                          id: '${sub['id']}',
                        );
                      }),
                icon: const Icon(Icons.refresh, size: 16),
                label: const Text('刷新订阅'),
              ),
              TextButton.icon(
                onPressed: busy
                    ? null
                    : () => act(() async {
                        final result = await widget.client.urltest(
                          group: group,
                        );
                        for (final g in DaemonProtocol.objects(
                          result['groups'] ?? [],
                        )) {
                          for (final n in DaemonProtocol.objects(
                            g['nodes'] ?? [],
                          )) {
                            latencies['${n['name']}'] = n['latency_ms'] as num?;
                          }
                        }
                      }),
                icon: const Icon(Icons.speed, size: 16),
                label: const Text('测试延迟'),
              ),
              TextButton(
                onPressed: busy
                    ? null
                    : () => act(() async {
                        await widget.client.exitSet(group);
                      }),
                child: const Text('设为默认出口'),
              ),
              TextButton(
                onPressed: busy
                    ? null
                    : () async {
                        try {
                          await widget.client.subscriptionDelete(
                            '${sub['id']}',
                          );
                          widget.changed();
                          if (context.mounted) Navigator.pop(context);
                        } catch (e) {
                          if (mounted) setState(() => error = '$e');
                        }
                      },
                child: const Text('删除订阅'),
              ),
            ],
          ),
          Wrap(
            spacing: 6,
            children: [
              for (final r in [
                {'code': null, 'label': '全部'},
                if (sub['region_groups'] == true)
                  ...DaemonProtocol.objects(sub['regions'] ?? []),
              ])
                TextButton(
                  key: Key('subscription-region-${r['code'] ?? 'all'}'),
                  style: TextButton.styleFrom(
                    backgroundColor: region == r['code']
                        ? palette.accentSoft
                        : null,
                    foregroundColor: region == r['code']
                        ? palette.accent
                        : palette.textSecondary,
                  ),
                  onPressed: busy
                      ? null
                      : () => setState(() => region = r['code'] as String?),
                  child: Text('${r['label']}'),
                ),
            ],
          ),
          TextField(
            key: const Key('subscription-search'),
            decoration: const InputDecoration(
              hintText: '搜索节点',
              prefixIcon: Icon(Icons.search, size: 16),
            ),
            onChanged: (v) => setState(() => query = v),
          ),
          Row(
            children: [
              for (final m in [
                ('auto-urltest', '自动选优'),
                ('manual-select', '手动指定'),
              ])
                TextButton(
                  onPressed: busy
                      ? null
                      : () => act(() async {
                          await widget.client.subscriptionSelect(
                            id: '${sub['id']}',
                            region: region,
                            mode: m.$1,
                            node: m.$1 == 'manual-select' && nodes.isNotEmpty
                                ? '${nodes.first['outbound_name']}'
                                : null,
                          );
                        }),
                  child: Text(
                    m.$2,
                    style: TextStyle(
                      color: manual == (m.$1 == 'manual-select')
                          ? palette.accent
                          : palette.textMuted,
                    ),
                  ),
                ),
            ],
          ),
          if (error != null)
            Text(error!, style: TextStyle(color: palette.amber)),
          Expanded(
            child: ListView.builder(
              itemCount: nodes.length,
              itemBuilder: (context, index) {
                final node = nodes[index];
                final name = '${node['outbound_name']}';
                final ms = latencies.containsKey(name)
                    ? latencies[name]
                    : node['latency_ms'];
                return ListTile(
                  key: Key('subscription-node-$name'),
                  dense: true,
                  selected: selected == name,
                  selectedTileColor: palette.accentSoft,
                  title: Text(
                    '${node['raw_name']}',
                    style: const TextStyle(fontSize: 12),
                  ),
                  subtitle: Text(
                    '${node['region_label']} · ${node['protocol']}',
                    style: TextStyle(fontSize: 10, color: palette.textMuted),
                  ),
                  trailing: Text(
                    ms == null ? '—' : '$ms ms',
                    style: monoStyle(
                      fontSize: 11,
                      color: latencyColor(context, ms as num?),
                    ),
                  ),
                  onTap: busy
                      ? null
                      : () => act(() async {
                          await widget.client.subscriptionSelect(
                            id: '${sub['id']}',
                            region: region,
                            mode: 'manual-select',
                            node: name,
                          );
                        }),
                );
              },
            ),
          ),
        ],
      ),
    );
  }
}
