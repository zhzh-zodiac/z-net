import 'package:flutter/material.dart';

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
  Widget build(BuildContext context) => Card(
    key: const Key('update-banner'),
    child: Padding(
      padding: const EdgeInsets.all(12),
      child: Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 12,
        children: [
          Text('新版本 $version 可用'),
          TextButton(onPressed: onDetails, child: const Text('查看详情')),
          FilledButton(onPressed: onDownload, child: const Text('立即更新')),
          TextButton(onPressed: onIgnore, child: const Text('忽略此版本')),
        ],
      ),
    ),
  );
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
    final config = Map<String, dynamic>.from(status['config'] as Map? ?? {});
    final state = status['state'];
    final active = ['checking', 'downloading', 'verifying'].contains(state);
    final total = (status['total'] as num?)?.toDouble() ?? 0;
    final downloaded = (status['downloaded'] as num?)?.toDouble() ?? 0;
    return Card(
      key: const Key('software-update-card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('软件更新', style: Theme.of(context).textTheme.titleMedium),
            Text('App $appVersion · Daemon $daemonVersion'),
            const SizedBox(height: 8),
            Wrap(
              spacing: 12,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                FilledButton(
                  key: const Key('update-check'),
                  onPressed: active ? null : onCheck,
                  child: const Text('检查更新'),
                ),
                DropdownButton<String>(
                  key: const Key('update-channel'),
                  value: config['channel'] as String? ?? 'stable',
                  items: const [
                    DropdownMenuItem(value: 'stable', child: Text('stable')),
                    DropdownMenuItem(value: 'beta', child: Text('beta')),
                  ],
                  onChanged: active
                      ? null
                      : (v) {
                          if (v != null) onConfig({...config, 'channel': v});
                        },
                ),
                const Text('自动检查'),
                Switch(
                  key: const Key('update-auto-check'),
                  value: config['auto_check'] == true,
                  onChanged: (v) => onConfig({...config, 'auto_check': v}),
                ),
              ],
            ),
            TextFormField(
              key: ValueKey('update-feed-${config['feed_url']}'),
              initialValue: config['feed_url'] as String? ?? '',
              decoration: const InputDecoration(
                labelText: '自定义 feed_url（HTTPS）',
                helperText: '输入后按回车保存',
              ),
              onFieldSubmitted: active
                  ? null
                  : (v) => onConfig({...config, 'feed_url': v.trim()}),
            ),
            const SizedBox(height: 12),
            if (state == 'downloading' || state == 'verifying') ...[
              LinearProgressIndicator(
                key: const Key('update-progress'),
                value: total > 0 ? (downloaded / total).clamp(0, 1) : null,
              ),
              Text('${downloaded.toInt()} / ${total.toInt()} bytes'),
              TextButton(onPressed: onCancel, child: const Text('取消下载')),
            ],
            if (state == 'available')
              FilledButton(onPressed: onDownload, child: const Text('下载更新')),
            if (state == 'ready')
              FilledButton(
                key: const Key('update-install'),
                onPressed: onInstall,
                child: const Text('重启并安装'),
              ),
            if (state == 'up-to-date') const Text('已是最新版本'),
            if (status['error'] != null) Text('${status['error']}'),
            if (status['signature_verified'] == true)
              const Text('发布签名已验证')
            else if (status['signature_present'] == true)
              const Text('发布源包含签名；当前构建尚未配置公钥'),
            if (status['manifest'] is Map) ...[
              Text('最新版本：${status['manifest']['version']}'),
              Text('${status['manifest']['notes'] ?? ''}'),
            ],
          ],
        ),
      ),
    );
  }
}
