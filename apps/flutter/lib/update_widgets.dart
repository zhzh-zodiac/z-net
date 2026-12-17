import 'package:flutter/material.dart';

import 'metrics_widgets.dart';
import 'theme.dart';

/// Returns true when [candidate] is strictly newer than [current].
bool isVersionNewer(String candidate, String current) {
  final next = _parseSemver(candidate);
  final prev = _parseSemver(current);
  if (next != null && prev != null) {
    for (var i = 0; i < 3; i++) {
      if (next[i] != prev[i]) return next[i] > prev[i];
    }
    return false;
  }
  final c = candidate.trim().replaceFirst(RegExp(r'^v'), '');
  final cur = current.trim().replaceFirst(RegExp(r'^v'), '');
  return c.isNotEmpty && cur.isNotEmpty && c != cur;
}

List<int>? _parseSemver(String raw) {
  final cleaned = raw.trim().replaceFirst(RegExp(r'^v'), '').split('-').first;
  final parts = cleaned.split('.');
  if (parts.length < 2 || parts.length > 3) return null;
  final nums = <int>[];
  for (final part in parts) {
    final parsed = int.tryParse(part);
    if (parsed == null) return null;
    nums.add(parsed);
  }
  while (nums.length < 3) {
    nums.add(0);
  }
  return nums;
}

class UpdateBanner extends StatelessWidget {
  const UpdateBanner({
    super.key,
    required this.version,
    required this.onDetails,
    required this.onDownload,
    required this.onIgnore,
  });

  final String version;
  final VoidCallback onDetails, onDownload, onIgnore;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    return Container(
      key: const Key('update-banner'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: palette.accentSoft,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: palette.accentBorder),
      ),
      child: Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 10,
        runSpacing: 8,
        children: [
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.system_update_alt_rounded,
                size: 17,
                color: palette.accent,
              ),
              const SizedBox(width: 8),
              Text(
                '新版本 $version 可用',
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  color: palette.textPrimary,
                ),
              ),
            ],
          ),
          TextButton(onPressed: onDetails, child: const Text('查看详情')),
          FilledButton(onPressed: onDownload, child: const Text('立即更新')),
          TextButton(onPressed: onIgnore, child: const Text('忽略此版本')),
        ],
      ),
    );
  }
}

class SoftwareUpdateCard extends StatelessWidget {
  const SoftwareUpdateCard({
    super.key,
    required this.appVersion,
    required this.daemonVersion,
    required this.status,
    required this.onCheck,
    required this.onConfig,
    required this.onDownload,
    required this.onInstall,
    required this.onCancel,
  });

  final String appVersion, daemonVersion;
  final Map<String, dynamic> status;
  final VoidCallback onCheck, onDownload, onInstall, onCancel;
  final ValueChanged<Map<String, dynamic>> onConfig;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final config = Map<String, dynamic>.from(status['config'] as Map? ?? {});
    final rawState = status['state'] as String? ?? 'idle';
    final manifest = status['manifest'] is Map
        ? Map<String, dynamic>.from(status['manifest'] as Map)
        : null;
    final latestVersion = manifest?['version']?.toString() ?? '';
    final alreadyOnLatest =
        latestVersion.isNotEmpty && !isVersionNewer(latestVersion, appVersion);
    final state =
        alreadyOnLatest && (rawState == 'ready' || rawState == 'available')
        ? 'up-to-date'
        : rawState;
    final checking = state == 'checking';
    final transferring = state == 'downloading' || state == 'verifying';
    final active = checking || transferring;
    final total = (status['total'] as num?)?.toDouble() ?? 0;
    final downloaded = (status['downloaded'] as num?)?.toDouble() ?? 0;
    final releaseNotes = (manifest?['notes']?.toString() ?? '').trim();
    final errorText = status['error']?.toString();

    final (badgeLabel, badgeColor) = _statusBadge(
      state: state,
      latestVersion: latestVersion,
      hasError: errorText != null && errorText.isNotEmpty,
      palette: palette,
    );

    return Container(
      key: const Key('software-update-card'),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: palette.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Text(
                          '当前版本 $appVersion',
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w600,
                            color: palette.textPrimary,
                          ),
                        ),
                        if (badgeLabel != null)
                          _statusPill(badgeLabel, badgeColor),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'App $appVersion · Daemon $daemonVersion',
                      style: monoStyle(
                        fontSize: 11,
                        color: palette.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  _primaryAction(
                    state: state,
                    checking: checking,
                    transferring: transferring,
                    palette: palette,
                  ),
                  const SizedBox(width: 4),
                  IconButton(
                    key: const Key('update-settings'),
                    tooltip: '更新设置',
                    visualDensity: VisualDensity.compact,
                    onPressed: active
                        ? null
                        : () => _showSettingsDialog(context, config),
                    icon: Icon(
                      Icons.tune_rounded,
                      size: 17,
                      color: palette.textMuted,
                    ),
                  ),
                ],
              ),
            ],
          ),
          if (transferring) ...[
            const SizedBox(height: 14),
            ClipRRect(
              borderRadius: BorderRadius.circular(4),
              child: LinearProgressIndicator(
                key: const Key('update-progress'),
                minHeight: 6,
                value: total > 0 ? (downloaded / total).clamp(0, 1) : null,
                backgroundColor: palette.surfaceHover,
                color: palette.accent,
              ),
            ),
            const SizedBox(height: 6),
            Row(
              children: [
                Expanded(
                  child: Text(
                    state == 'verifying' ? '正在校验安装包...' : '正在下载更新包...',
                    style: TextStyle(
                      fontSize: 11.5,
                      color: palette.textSecondary,
                    ),
                  ),
                ),
                Text(
                  total > 0
                      ? '${formatBytes(downloaded)} / ${formatBytes(total)} (${((downloaded / total).clamp(0, 1) * 100).round()}%)'
                      : formatBytes(downloaded),
                  style: monoStyle(fontSize: 11, color: palette.textMuted),
                ),
              ],
            ),
          ],
          if ((state == 'available' || state == 'ready') &&
              manifest != null) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: palette.surfaceHover,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: palette.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        '最新版本 $latestVersion',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textPrimary,
                        ),
                      ),
                      if (status['signature_verified'] == true)
                        _statusPill('签名已验证', palette.accent)
                      else if (status['signature_present'] == true)
                        _statusPill('未配置校验公钥', palette.textMuted),
                    ],
                  ),
                  if (releaseNotes.isNotEmpty) ...[
                    const SizedBox(height: 6),
                    Text(
                      releaseNotes,
                      style: TextStyle(
                        fontSize: 12,
                        height: 1.5,
                        color: palette.textSecondary,
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
          if (errorText != null && errorText.isNotEmpty) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
              decoration: BoxDecoration(
                color: palette.amber.withValues(alpha: 0.1),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(
                  color: palette.amber.withValues(alpha: 0.35),
                ),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.only(top: 1),
                    child: Icon(
                      Icons.error_outline_rounded,
                      size: 15,
                      color: palette.amber,
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      errorText,
                      style: TextStyle(
                        fontSize: 12,
                        color: palette.textPrimary,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _primaryAction({
    required String state,
    required bool checking,
    required bool transferring,
    required ZnetPalette palette,
  }) {
    if (transferring) {
      return OutlinedButton(
        key: const Key('update-cancel'),
        onPressed: onCancel,
        child: const Text('取消'),
      );
    }
    if (state == 'available') {
      return FilledButton.icon(
        key: const Key('update-download'),
        onPressed: onDownload,
        icon: const Icon(Icons.download_rounded, size: 16),
        label: const Text('立即更新'),
      );
    }
    if (state == 'ready') {
      return FilledButton.icon(
        key: const Key('update-install'),
        onPressed: onInstall,
        icon: const Icon(Icons.restart_alt_rounded, size: 16),
        label: const Text('重启并安装'),
      );
    }
    return FilledButton.icon(
      key: const Key('update-check'),
      onPressed: checking ? null : onCheck,
      icon: checking
          ? SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: palette.textMuted,
              ),
            )
          : const Icon(Icons.refresh_rounded, size: 16),
      label: Text(checking ? '检查中...' : '检查更新'),
    );
  }

  (String?, Color) _statusBadge({
    required String state,
    required String latestVersion,
    required bool hasError,
    required ZnetPalette palette,
  }) {
    if (hasError) return ('检查失败', palette.amber);
    return switch (state) {
      'checking' => ('检查中', palette.accent),
      'up-to-date' => ('已是最新版本', palette.accent),
      'available' => (
        latestVersion.isNotEmpty ? '有新版本 $latestVersion' : '发现新版本',
        palette.accent,
      ),
      'downloading' => ('下载中', palette.accent),
      'verifying' => ('校验中', palette.accent),
      'ready' => ('更新已就绪', palette.accent),
      _ => (null, palette.textMuted),
    };
  }

  Widget _statusPill(String text, Color color) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.12),
      borderRadius: BorderRadius.circular(20),
      border: Border.all(color: color.withValues(alpha: 0.28)),
    ),
    child: Text(
      text,
      style: TextStyle(
        color: color,
        fontSize: 10.5,
        fontWeight: FontWeight.w600,
      ),
    ),
  );

  Future<void> _showSettingsDialog(
    BuildContext context,
    Map<String, dynamic> initialConfig,
  ) async {
    final saved = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (_) => _UpdateSettingsDialog(initialConfig: initialConfig),
    );
    if (saved != null) {
      onConfig(saved);
    }
  }
}

class _UpdateSettingsDialog extends StatefulWidget {
  const _UpdateSettingsDialog({required this.initialConfig});

  final Map<String, dynamic> initialConfig;

  @override
  State<_UpdateSettingsDialog> createState() => _UpdateSettingsDialogState();
}

class _UpdateSettingsDialogState extends State<_UpdateSettingsDialog> {
  late String _channel;
  late bool _autoCheck;
  late final TextEditingController _feedController;

  @override
  void initState() {
    super.initState();
    _channel = widget.initialConfig['channel'] as String? ?? 'stable';
    _autoCheck = widget.initialConfig['auto_check'] == true;
    _feedController = TextEditingController(
      text: widget.initialConfig['feed_url'] as String? ?? '',
    );
  }

  @override
  void dispose() {
    _feedController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    return AlertDialog(
      title: const Text(
        '更新设置',
        style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
      ),
      content: SizedBox(
        width: 420,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '启动时自动检查更新',
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                          color: palette.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '后台静默检测新版本，不会自动强制重启',
                        style: TextStyle(
                          fontSize: 11,
                          color: palette.textMuted,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                ZnetSwitch(
                  key: const Key('update-auto-check'),
                  value: _autoCheck,
                  onChanged: (v) => setState(() => _autoCheck = v),
                ),
              ],
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Expanded(
                  child: Text(
                    '更新通道',
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                      color: palette.textPrimary,
                    ),
                  ),
                ),
                DropdownButton<String>(
                  key: const Key('update-channel'),
                  value: _channel,
                  underline: const SizedBox.shrink(),
                  items: const [
                    DropdownMenuItem(value: 'stable', child: Text('stable')),
                    DropdownMenuItem(value: 'beta', child: Text('beta')),
                  ],
                  onChanged: (v) {
                    if (v != null) setState(() => _channel = v);
                  },
                ),
              ],
            ),
            const SizedBox(height: 14),
            Text(
              '自定义更新源（HTTPS）',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: palette.textSecondary,
              ),
            ),
            const SizedBox(height: 6),
            TextField(
              key: const Key('update-feed-input'),
              controller: _feedController,
              style: monoStyle(fontSize: 11.5),
              decoration: const InputDecoration(
                hintText: 'https://.../latest.json',
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('取消'),
        ),
        FilledButton(
          key: const Key('update-settings-save'),
          onPressed: () => Navigator.pop(context, {
            ...widget.initialConfig,
            'channel': _channel,
            'auto_check': _autoCheck,
            'feed_url': _feedController.text.trim(),
          }),
          child: const Text('保存'),
        ),
      ],
    );
  }
}
