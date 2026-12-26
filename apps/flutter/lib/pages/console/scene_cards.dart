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
