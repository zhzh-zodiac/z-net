import 'dart:async';

import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../scene_rule_lookup.dart';
import '../../theme.dart';
import '../../widgets/badges.dart';

class DomainLookupDialog extends StatefulWidget {
  const DomainLookupDialog({
    super.key,
    required this.scenes,
    required this.initialGroups,
    required this.loadDetailedGroups,
    required this.targetLabel,
    required this.defaultOutbound,
    required this.onEditScene,
  });

  final List<Map<String, dynamic>> scenes;
  final List<SceneGroupSummary> initialGroups;
  final Future<List<SceneGroupSummary>> Function() loadDetailedGroups;
  final String Function(String outbound) targetLabel;
  final String defaultOutbound;
  final void Function(Map<String, dynamic> scene) onEditScene;

  @override
  State<DomainLookupDialog> createState() => _DomainLookupDialogState();
}

class _DomainLookupDialogState extends State<DomainLookupDialog> {
  final _controller = TextEditingController();
  late List<SceneGroupSummary> _detailedGroups = widget.initialGroups;
  bool _loadingGroups = true;

  @override
  void initState() {
    super.initState();
    unawaited(
      widget
          .loadDetailedGroups()
          .then((groups) {
            if (!mounted) return;
            setState(() {
              _detailedGroups = groups;
              _loadingGroups = false;
            });
          })
          .catchError((_) {
            if (!mounted) return;
            setState(() => _loadingGroups = false);
          }),
    );
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final rawQuery = _controller.text;
    final normalized = normalizeDomainQuery(rawQuery);
    final hits = lookupDomainInScenes(
      query: rawQuery,
      scenes: widget.scenes,
      sceneGroups: _detailedGroups,
    );
    final routingHitCount = hits
        .where((hit) => hit.primaryKind.isRoutingMatch)
        .length;
    final defaultExit = widget.targetLabel(widget.defaultOutbound);

    return AlertDialog(
      backgroundColor: palette.surface,
      title: Row(
        children: [
          Icon(Icons.manage_search_rounded, size: 20, color: palette.accent),
          const SizedBox(width: 8),
          const Expanded(child: Text('查询域名所属场景')),
          if (_loadingGroups)
            SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: palette.accent,
              ),
            ),
        ],
      ),
      content: SizedBox(
        width: 560,
        height: 420,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              key: const Key('domain-lookup-input'),
              controller: _controller,
              autofocus: true,
              style: const TextStyle(fontSize: 13),
              decoration: InputDecoration(
                hintText: '输入域名、URL 或关键字，如 api.openai.com',
                prefixIcon: const Icon(Icons.search_rounded, size: 18),
                suffixIcon: rawQuery.isEmpty
                    ? null
                    : IconButton(
                        key: const Key('domain-lookup-clear'),
                        tooltip: '清空',
                        icon: const Icon(Icons.close_rounded, size: 16),
                        onPressed: () {
                          _controller.clear();
                          setState(() {});
                        },
                      ),
              ),
              onChanged: (_) => setState(() {}),
            ),
            const SizedBox(height: 10),
            if (normalized.isEmpty)
              Text(
                '已扫描 ${widget.scenes.length} 个独立场景与 ${_detailedGroups.length} 个场景组。'
                '输入域名后可反查它在哪些已开启或未开启的场景中出现，避免重复添加规则。',
                style: TextStyle(fontSize: 12, color: palette.textMuted),
              )
            else
              Row(
                children: [
                  Expanded(
                    child: Text(
                      hits.isEmpty
                          ? '未在任何场景中找到「$normalized」的匹配规则（将走默认出口：$defaultExit）'
                          : '「$normalized」共命中 ${hits.length} 个场景',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: hits.isEmpty
                            ? palette.textSecondary
                            : palette.textPrimary,
                      ),
                    ),
                  ),
                  if (routingHitCount > 1)
                    statusPill('存在 $routingHitCount 处重复/重叠规则', palette.amber),
                ],
              ),
            const SizedBox(height: 10),
            Expanded(
              child: normalized.isEmpty
                  ? Center(
                      child: Text(
                        '支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD 及 Fake-IP 过滤规则反查',
                        style: TextStyle(
                          fontSize: 12,
                          color: palette.textMuted,
                        ),
                      ),
                    )
                  : hits.isEmpty
                  ? Center(
                      child: Text(
                        '没有匹配到任何场景规则，可放心新增规则',
                        style: TextStyle(
                          fontSize: 12.5,
                          color: palette.textMuted,
                        ),
                      ),
                    )
                  : ListView.separated(
                      itemCount: hits.length,
                      separatorBuilder: (_, _) => const SizedBox(height: 8),
                      itemBuilder: (context, index) {
                        final hit = hits[index];
                        final statusLabel = hit.isWinner
                            ? '当前生效'
                            : hit.enabled && hit.primaryKind.isRoutingMatch
                            ? '已开启 · 被前序覆盖'
                            : hit.enabled
                            ? '已开启'
                            : '未开启';
                        final statusColor = hit.isWinner
                            ? palette.accent
                            : hit.enabled && hit.primaryKind.isRoutingMatch
                            ? palette.amber
                            : palette.textMuted;
                        final standaloneScene = hit.isSubScene
                            ? null
                            : widget.scenes
                                  .where((s) => '${s['id']}' == hit.sceneId)
                                  .firstOrNull;
                        return Container(
                          key: Key(
                            'domain-hit-${hit.groupId ?? 'scene'}-${hit.sceneId}',
                          ),
                          padding: const EdgeInsets.all(11),
                          decoration: BoxDecoration(
                            color: hit.isWinner
                                ? palette.accentSoft
                                : palette.surfaceHover,
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: hit.isWinner
                                  ? palette.accentBorder
                                  : palette.border,
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      hit.isSubScene
                                          ? '${hit.groupName} · ${hit.sceneName}'
                                          : hit.sceneName,
                                      style: TextStyle(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w600,
                                        color: palette.textPrimary,
                                      ),
                                    ),
                                  ),
                                  statusPill(statusLabel, statusColor),
                                  if (standaloneScene != null) ...[
                                    const SizedBox(width: 6),
                                    TextButton(
                                      key: Key(
                                        'domain-hit-edit-${hit.sceneId}',
                                      ),
                                      style: TextButton.styleFrom(
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 8,
                                          vertical: 2,
                                        ),
                                        minimumSize: Size.zero,
                                        tapTargetSize:
                                            MaterialTapTargetSize.shrinkWrap,
                                      ),
                                      onPressed: () =>
                                          widget.onEditScene(standaloneScene),
                                      child: const Text('编辑'),
                                    ),
                                  ],
                                ],
                              ),
                              const SizedBox(height: 6),
                              routePill(
                                '→ ${widget.targetLabel(hit.outbound)}',
                                palette,
                              ),
                              const SizedBox(height: 6),
                              for (final item in hit.matches)
                                Padding(
                                  padding: const EdgeInsets.only(top: 3),
                                  child: Row(
                                    children: [
                                      statusPill(
                                        item.kind.label,
                                        item.kind.isRoutingMatch
                                            ? palette.accent
                                            : palette.textMuted,
                                      ),
                                      const SizedBox(width: 6),
                                      Expanded(
                                        child: Text(
                                          item.rule,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: monoStyle(
                                            fontSize: 11,
                                            color: palette.textSecondary,
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                            ],
                          ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('关闭'),
        ),
      ],
    );
  }
}
