import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../theme.dart';
import '../../widgets/badges.dart';

class SceneCard extends StatelessWidget {
  const SceneCard({
    super.key,
    required this.scene,
    required this.active,
    required this.paused,
    required this.targetTitle,
    this.latency,
    required this.onToggle,
    required this.onEdit,
  });

  final Map<String, dynamic> scene;
  final int active;
  final bool paused;
  final String targetTitle;
  final Widget? latency;
  final VoidCallback? onToggle;
  final VoidCallback onEdit;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final enabled = scene['enabled'] == true;
    // `enabled` 是配置态，`paused` 是总闸：两者都为真时必须显示「已开启 ·
    // 待接管」，否则用户点了卡片却仍看到「未开启」。
    final lit = enabled && !paused;
    final pending = enabled && paused;
    final dotColor = lit
        ? palette.accent
        : pending
        ? palette.accent.withValues(alpha: 0.65)
        : palette.textMuted;
    final rules = (scene['rules'] as List?)?.length ?? 0;
    return Material(
      color: Colors.transparent,
      child: InkWell(
        key: Key('scene-${scene['id']}'),
        borderRadius: BorderRadius.circular(16),
        onTap: onToggle,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.all(13),
          decoration: BoxDecoration(
            color: lit || pending ? palette.accentSoft : palette.surface,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(
              color: lit
                  ? palette.accentBorder
                  : pending
                  ? palette.accentBorder.withValues(alpha: 0.35)
                  : palette.border,
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Row(
                children: [
                  Container(
                    width: 6,
                    height: 6,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: dotColor,
                      boxShadow: lit
                          ? [
                              BoxShadow(
                                color: palette.accent.withValues(alpha: 0.5),
                                blurRadius: 6,
                              ),
                            ]
                          : null,
                    ),
                  ),
                  const SizedBox(width: 7),
                  Expanded(
                    child: Text(
                      '${scene['name']}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                        color: enabled
                            ? palette.textPrimary
                            : palette.textSecondary,
                      ),
                    ),
                  ),
                  const SizedBox(width: 6),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 7,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: lit
                          ? palette.accent
                          : pending
                          ? palette.accentSoft
                          : palette.surfaceHover,
                      borderRadius: BorderRadius.circular(20),
                      border: Border.all(
                        color: lit
                            ? palette.accent
                            : pending
                            ? palette.accentBorder
                            : palette.border,
                      ),
                    ),
                    child: Text(
                      !enabled
                          ? '未开启'
                          : pending
                          ? '已开启 · 待接管'
                          : '已开启',
                      style: TextStyle(
                        fontSize: 9,
                        fontWeight: FontWeight.w600,
                        letterSpacing: 0.2,
                        color: lit
                            ? Colors.white
                            : pending
                            ? palette.accent
                            : palette.textMuted,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 9),
              ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 30),
                child: Row(
                  children: [
                    Expanded(
                      child: Align(
                        alignment: Alignment.centerLeft,
                        child: Tooltip(
                          message: targetTitle,
                          child: routePill('→ $targetTitle', palette),
                        ),
                      ),
                    ),
                    ?latency,
                  ],
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 9),
                child: Container(height: 1, color: palette.border),
              ),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      !enabled
                          ? '点击卡片开启'
                          : pending
                          ? '恢复接管后生效'
                          : '$active 条活跃连接',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: monoStyle(
                        fontSize: 10.5,
                        color: lit && active > 0
                            ? palette.accent
                            : palette.textMuted,
                      ),
                    ),
                  ),
                  Text(
                    '$rules 条规则',
                    style: monoStyle(fontSize: 10, color: palette.textMuted),
                  ),
                  const SizedBox(width: 6),
                  Material(
                    color: Colors.transparent,
                    child: InkWell(
                      key: Key('edit-scene-${scene['id']}'),
                      borderRadius: BorderRadius.circular(6),
                      onTap: onEdit,
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 2,
                        ),
                        child: Text(
                          '编辑 ↗',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                            color: palette.accent,
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class SceneGroupCard extends StatelessWidget {
  const SceneGroupCard({
    super.key,
    required this.group,
    required this.onToggle,
    required this.onDetails,
  });

  final SceneGroupSummary group;
  final VoidCallback? onToggle;
  final VoidCallback onDetails;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    return Card(
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(
          color: group.enabled ? palette.accentBorder : palette.border,
        ),
      ),
      color: group.enabled ? palette.accentSoft : palette.surface,
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        key: Key('scene-group-${group.id}'),
        onTap: onToggle,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, 10, 10, 4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(group.name, overflow: TextOverflow.ellipsis),
                  ),
                  const SizedBox(width: 6),
                  Text(
                    group.enabled ? '已开启' : '未开启',
                    style: TextStyle(
                      fontSize: 11,
                      color: group.enabled ? palette.accent : palette.textMuted,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                group.scenes
                    .map((scene) {
                      final label = switch (scene.id) {
                        'direct' when group.isSubscription => '直连',
                        'proxy' when group.isSubscription => '代理',
                        _ => scene.name,
                      };
                      return '$label ${scene.ruleCount}';
                    })
                    .join(' · '),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(fontSize: 12, color: palette.textSecondary),
              ),
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  SceneGroupBadge(group: group),
                  TextButton(
                    key: Key('scene-group-details-${group.id}'),
                    onPressed: onDetails,
                    child: const Text('详情 ↗'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class SceneGroupBadge extends StatelessWidget {
  const SceneGroupBadge({super.key, required this.group});

  final SceneGroupSummary group;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: palette.surfaceHover,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: palette.border),
      ),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        child: Text(
          group.isSubscription ? '场景组 · 订阅' : '场景组',
          style: TextStyle(fontSize: 11, color: palette.textSecondary),
        ),
      ),
    );
  }
}

/// Stable row identity lets polling update labels without resetting the filter.
class SceneList extends StatefulWidget {
  const SceneList({super.key, required this.rows, required this.toolbar});
  final List<DesktopSceneRow> rows;
  final List<Widget> toolbar;
  @override
  State<SceneList> createState() => _SceneListState();
}

class _SceneListState extends State<SceneList> {
  int _category = 0;
  String _query = '';
  @override
  Widget build(BuildContext context) {
    final p = ZnetColors.of(context);
    final visible = widget.rows
        .where(
          (r) =>
              (_category == 0 || r.group == (_category == 2)) &&
              (_query.isEmpty || r.search.toLowerCase().contains(_query)),
        )
        .toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 8,
          children: [
            for (final entry in const ['全部场景', '普通场景', '场景组'].asMap().entries)
              TextButton(
                style: TextButton.styleFrom(
                  foregroundColor: _category == entry.key
                      ? p.accent
                      : p.textSecondary,
                  backgroundColor: _category == entry.key ? p.accentSoft : null,
                ),
                onPressed: () => setState(() => _category = entry.key),
                child: Text(entry.value),
              ),
          ],
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          alignment: WrapAlignment.spaceBetween,
          children: [
            SizedBox(
              width: 265,
              child: TextField(
                key: const Key('scene-search'),
                decoration: const InputDecoration(
                  isDense: true,
                  prefixIcon: Icon(Icons.search_rounded, size: 18),
                  hintText: '搜索场景、线路或规则',
                ),
                onChanged: (v) =>
                    setState(() => _query = v.trim().toLowerCase()),
              ),
            ),
            Wrap(spacing: 6, runSpacing: 6, children: widget.toolbar),
          ],
        ),
        const SizedBox(height: 16),
        Material(
          color: p.surface,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
            side: BorderSide(color: p.border),
          ),
          clipBehavior: Clip.antiAlias,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.all(18),
                child: Text(
                  '全局已启用 ${widget.rows.where((r) => r.enabled).length} / ${widget.rows.length}',
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                    color: p.textPrimary,
                  ),
                ),
              ),
              if (visible.isEmpty)
                Padding(
                  padding: const EdgeInsets.all(24),
                  child: Text(
                    widget.rows.isEmpty
                        ? '还没有场景。点击「新增场景」可从模板库创建，也可用「捕获分流」添加应用或网站。'
                        : '没有匹配的场景',
                    textAlign: TextAlign.center,
                  ),
                ),
              ...visible,
            ],
          ),
        ),
      ],
    );
  }
}

class DesktopSceneRow extends StatelessWidget {
  const DesktopSceneRow({
    super.key,
    required this.id,
    required this.name,
    required this.enabled,
    required this.group,
    required this.ruleCount,
    required this.search,
    required this.subtitle,
    required this.onOpen,
    required this.onToggle,
    required this.index,
    this.latency,
    this.warning = false,
    this.compact = false,
  });
  final String id, name, search, subtitle;
  final int ruleCount, index;
  final bool group, enabled, warning, compact;
  final VoidCallback onOpen;
  final ValueChanged<bool>? onToggle;
  final Widget? latency;

  @override
  Widget build(BuildContext context) {
    final p = ZnetColors.of(context);
    final colors = [
      p.accent,
      const Color(0xff5078d3),
      const Color(0xff8769cf),
      const Color(0xffc96d55),
      p.amber,
    ];
    final iconColor = colors[index % colors.length];
    return LayoutBuilder(
      builder: (context, size) {
        final w = size.maxWidth;
        final showCount =
            w > 365 && MediaQuery.textScalerOf(context).scale(14) <= 17;
        final text = [subtitle, if (!showCount) '$ruleCount 条规则'].join(' · ');
        return DecoratedBox(
          decoration: BoxDecoration(
            border: Border(top: BorderSide(color: p.border)),
          ),
          child: Row(
            children: [
              Expanded(
                child: InkWell(
                  key: Key(group ? 'scene-group-$id' : 'scene-$id'),
                  onTap: onOpen,
                  child: Padding(
                    key: Key(
                      group ? 'scene-group-details-$id' : 'edit-scene-$id',
                    ),
                    padding: EdgeInsets.fromLTRB(
                      w < 350 ? 10 : 18,
                      compact ? 10 : 13,
                      8,
                      compact ? 10 : 13,
                    ),
                    child: Row(
                      children: [
                        if (w >= 270) ...[
                          Container(
                            width: 34,
                            height: 34,
                            alignment: Alignment.center,
                            decoration: BoxDecoration(
                              color: iconColor.withValues(alpha: .12),
                              borderRadius: BorderRadius.circular(9),
                            ),
                            child: Icon(
                              group
                                  ? Icons.layers_outlined
                                  : Icons.route_outlined,
                              color: iconColor,
                              size: 18,
                            ),
                          ),
                          const SizedBox(width: 11),
                        ],
                        Expanded(
                          child: Tooltip(
                            message: '$name\n$text',
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  name,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontWeight: FontWeight.w600,
                                    fontSize: 14,
                                    color: p.textPrimary,
                                  ),
                                ),
                                const SizedBox(height: 3),
                                Text(
                                  text,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: warning ? p.amber : p.textSecondary,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              if (w > 465 && !compact && latency != null) latency!,
              if (showCount)
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                  child: Text(
                    '$ruleCount 条规则',
                    style: TextStyle(fontSize: 12, color: p.textSecondary),
                  ),
                ),
              Padding(
                padding: const EdgeInsets.only(right: 16, left: 6),
                child: Semantics(
                  label: '$name，${enabled ? '已启用' : '已关闭'}',
                  child: ZnetSwitch(
                    key: Key(
                      group ? 'toggle-scene-group-$id' : 'toggle-scene-$id',
                    ),
                    value: enabled,
                    onChanged: onToggle,
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}
