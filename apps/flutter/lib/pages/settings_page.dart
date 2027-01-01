part of '../app.dart';

extension _SettingsPageExt on _DashboardState {
  // ------------------------------------------------------------- 同步与设置

  Future<void> _export() async {
    final origin = _client, instance = _status['instance_id'];
    try {
      final snapshot = await origin.exportSnapshot();
      if (!mounted || origin != _client || instance != _status['instance_id']) {
        return;
      }
      _updateState(() => _snapshot = snapshot);
      _toast('脱敏快照已生成');
    } catch (error) {
      _toast('导出失败：$error');
    }
  }

  Future<void> _showImport() async {
    final palette = ZnetColors.of(context);
    String raw = '';
    bool replace = false, saving = false;
    String? failure;
    final origin = _client, instance = _status['instance_id'];
    Future<void> close(BuildContext dialog) async {
      if (saving) return;
      if (raw.isNotEmpty &&
          !await _confirmChange('放弃导入？', '已粘贴的快照将丢失。', '放弃导入')) {
        return;
      }
      if (dialog.mounted) Navigator.pop(dialog);
    }

    await showDialog<void>(
      barrierDismissible: false,
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (context, setDialogState) => PopScope(
          canPop: false,
          onPopInvokedWithResult: (popped, _) {
            if (!popped) close(context);
          },
          child: AbsorbPointer(
            absorbing: saving,
            child: AlertDialog(
              scrollable: true,
              title: const Text(
                '导入配置快照',
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
              ),
              content: SizedBox(
                width: 500,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (failure != null)
                      Text(
                        failure!,
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    TextField(
                      key: const Key('snapshot-input'),
                      onChanged: (value) => raw = value,
                      minLines: 6,
                      maxLines: 12,
                      style: monoStyle(fontSize: 11.5),
                      decoration: const InputDecoration(
                        hintText: '粘贴脱敏 JSON 快照。旧版直接写入，建议先导出备份。',
                      ),
                    ),
                    const SizedBox(height: 6),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            '替换现有可同步配置',
                            style: TextStyle(
                              fontSize: 12.5,
                              color: palette.textSecondary,
                            ),
                          ),
                        ),
                        ZnetSwitch(
                          value: replace,
                          onChanged: (value) =>
                              setDialogState(() => replace = value),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
              actions: [
                TextButton(
                  onPressed: saving ? null : () => close(context),
                  child: const Text('取消'),
                ),
                FilledButton(
                  key: const Key('confirm-import'),
                  onPressed: saving
                      ? null
                      : () async {
                          if (saving) return;
                          setDialogState(() {
                            failure = null;
                            saving = true;
                          });
                          try {
                            if (origin != _client ||
                                instance != _status['instance_id']) {
                              throw const DaemonException('后台已切换，请重新核对快照');
                            }
                            final snapshot = jsonDecode(raw);
                            if (snapshot is! Map<String, dynamic>) {
                              throw const FormatException();
                            }
                            final ok = await _submitForm(
                              () => origin.importSnapshot(
                                snapshot,
                                replace: replace,
                              ),
                              '快照已导入并热生效',
                            );
                            if (!ok) {
                              throw const DaemonException('后台已变化，请核对当前配置');
                            }
                            if (context.mounted) Navigator.pop(context);
                          } catch (e) {
                            if (context.mounted) {
                              setDialogState(() {
                                saving = false;
                                failure = e is FormatException
                                    ? '请输入有效的 JSON 对象'
                                    : '导入未确认，请核对配置后重试';
                              });
                            }
                          }
                        },
                  child: Text(saving ? '正在导入…' : '导入'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _helperUpgradeBanner(ZnetPalette palette) {
    final restore =
        _status['restore_error'] != null ||
        _status['phase'] == 'restore-failed';
    final version =
        '客户端 $_appVersion · 后台 ${_status['version'] ?? widget.launcher?.serviceVersion ?? '未连接'}';
    final problem = _serviceFailure ?? widget.launcher?.serviceProblem;
    final String message;
    final String label;
    VoidCallback? action = _installService;
    if (_installingService) {
      message = '正在维护并核验后台服务，已用时 $_serviceSeconds 秒。如系统提示，请确认授权。';
      label = '处理中';
    } else if (_serviceDisabled) {
      message = '系统已禁用后台服务，请先在 Windows 服务管理器中启用。';
      label = '已禁用';
      action = null;
    } else if (widget.launcher?.maintenanceNeedsRecovery == true) {
      message = '检测到中断的后台维护操作。将核对当前版本、启动状态和备份。';
      label = '继续修复后台';
    } else if (_serviceStopped) {
      message =
          problem ??
          (widget.launcher?.verificationPendingStart == true
              ? '后台文件已更新，启动后验证。'
              : widget.launcher?.maintenanceRegistered == true
              ? '后台已停止。'
              : '后台已停止。启动可能需要系统授权。');
      label = '启动后台';
      action = () => _installService(startOnly: true);
    } else if (_rollbackPending && !restore) {
      message = problem ?? '后台回滚尚未完成。请继续修复后再修改配置或开启接管。';
      label = '继续修复后台';
    } else if (_servicePending && !restore) {
      message = problem ?? '上次后台更新尚未确认，接管保持暂停。继续时会核对服务和备份。';
      label = '继续后台更新';
    } else if (_serviceFault) {
      message = restore
          ? '网络还原未完成。${_takeoverStatusError()}'
          : '接管已暂停。${_takeoverStatusError()}';
      label = restore ? '重试还原' : '重试接管';
      action = restore
          ? () => _action(
              () async => DaemonProtocol.object(
                await _client.desktopRequest('retry-restore'),
              ),
              (_) => '已请求重试还原，等待后台复核',
            )
          : () => _toggleTakeover(true);
    } else {
      message = problem ?? '后台有新版本。更新时会短暂中断连接，可能需要系统授权。';
      label = problem == null ? '更新后台服务' : '重试后台更新';
    }
    return Container(
      key: const Key('helper-upgrade-banner'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: palette.accent.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: palette.accent.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: [
          Icon(
            Icons.system_update_alt_rounded,
            size: 18,
            color: palette.accent,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              '$version\n$message',
              maxLines: 5,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 12.5, color: palette.textPrimary),
            ),
          ),
          const SizedBox(width: 10),
          if (!_installingService &&
              _serviceFault &&
              !restore &&
              _status['auto_takeover'] == true)
            TextButton(
              onPressed: _busy ? null : () => _toggleTakeover(false),
              child: const Text('关闭自动接管'),
            ),
          FilledButton(
            key: const Key('upgrade-helper-button'),
            onPressed: _busy ? null : action,
            child: _installingService
                ? const SizedBox.square(
                    dimension: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : Text(label),
          ),
        ],
      ),
    );
  }

  Future<void> _confirmResetNetwork() async {
    if (_busy || _systemUpdating) return;
    final palette = ZnetColors.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text(
          '还原网络配置',
          style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
        ),
        content: SizedBox(
          width: 440,
          child: Text(
            '将立即关闭代理接管与 EasyTier，强制清理残留虚拟路由与系统 DNS 规则并刷新 DNS 缓存。还原后请自行确认互联网连接。\n\n你的节点、订阅和组网配置都会保留，不会被删除。',
            style: TextStyle(
              fontSize: 12.5,
              height: 1.5,
              color: palette.textSecondary,
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('取消'),
          ),
          FilledButton(
            key: const Key('confirm-reset-network'),
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('立即还原'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _resetNetwork();
  }

  Future<void> _resetNetwork() async {
    if (_busy) return;
    _updateState(() => _busy = true);
    _toast('正在还原系统网络配置...');
    try {
      final report = await _client.resetNetwork();
      if (!mounted) return;
      await _refresh(silent: true);
      if (!mounted) return;
      final warnings = (report['warnings'] as List?)?.join('；') ?? '';
      final outcome = report['outcome'];
      final succeeded = (report['succeeded'] as num?) ?? 0;
      if (outcome == 'partial' ||
          (outcome == null && succeeded > 0 && warnings.isNotEmpty)) {
        _toast('网络配置部分还原：$warnings');
      } else if (outcome == 'failed' ||
          report['system_reset_executed'] != true ||
          succeeded == 0 ||
          warnings.isNotEmpty) {
        _toast('网络还原未完成：${warnings.isEmpty ? '后台未确认还原' : warnings}');
      } else {
        _toast('系统网络配置已还原，互联网连通性尚未验证');
      }
    } catch (error) {
      if (!mounted) return;
      if (error is DaemonUnavailableException &&
          !_demo &&
          widget.onEmergencyResetNetwork != null) {
        _toast('后台服务无响应，正在请求管理员权限执行离线急救还原...');
        try {
          final ok = await widget.onEmergencyResetNetwork!();
          if (!mounted) return;
          if (ok) {
            await _refresh(silent: true);
            if (!mounted) return;
            _toast('已通过离线急救脚本还原系统网络');
          } else {
            _toast('离线还原未完成，请检查管理员授权或运行急救脚本');
          }
        } catch (fallbackError) {
          if (mounted) _toast('还原失败：$fallbackError');
        }
      } else {
        _toast('还原失败：$error');
      }
    } finally {
      if (mounted) _updateState(() => _busy = false);
    }
  }

  Future<void> _setLogging(bool enabled) async {
    if (_busy) return;
    _updateState(() => _busy = true);
    try {
      final result = await _client.setLogging(enabled);
      if (!mounted) return;
      final active = result['enabled'] == true;
      _updateState(() {
        _status = {..._status, 'debug_logging': active};
        if (result['log_path'] is String) {
          _logPath = result['log_path'] as String;
        }
      });
      _toast(active ? '诊断日志已开启' : '诊断日志已关闭');
      await _refreshLogs(silent: true);
    } catch (error) {
      if (mounted) _toast('切换日志开关失败：$error');
    } finally {
      if (mounted) _updateState(() => _busy = false);
    }
  }

  Future<void> _refreshLogs({bool clear = false, bool silent = false}) async {
    if (_loadingLogs) return;
    if (clear &&
        (!await _confirmChange('清空诊断日志？', '已清空的日志无法恢复。', '确认清空') || !mounted)) {
      return;
    }
    final origin = _client;
    final request = ++_logRequest;
    if (!silent && mounted) _updateState(() => _loadingLogs = true);
    try {
      final result = await _client.logs(limit: 200, clear: clear);
      if (!mounted || origin != _client || request != _logRequest) return;
      final rawLines = result['lines'];
      final lines = rawLines is List
          ? rawLines.map((e) => e.toString()).toList()
          : <String>[];
      _updateState(() {
        _failedReads.remove('日志');
        _readTimes['日志'] = DateTime.now();
        _logLines = lines;
        if (result['log_path'] is String) {
          _logPath = result['log_path'] as String;
        }
        if (result['enabled'] is bool) {
          _status = {..._status, 'debug_logging': result['enabled'] == true};
        }
      });
      if (clear) _toast('诊断日志已清空');
    } catch (error) {
      if (!mounted || origin != _client || request != _logRequest) return;
      _updateState(() => _failedReads.add('日志'));
      if (!silent) _toast('读取日志失败：$error');
    } finally {
      if (mounted && request == _logRequest) {
        _updateState(() => _loadingLogs = false);
      }
    }
  }

  Future<void> _setMetricsPrivacy({
    bool? recordDomains,
    bool? recordProcesses,
  }) async {
    await _action(
      () => _client.metricsConfigSet(
        recordDomains: recordDomains,
        recordProcesses: recordProcesses,
      ),
      (_) => '监控隐私配置已更新',
    );
  }

  Future<void> _confirmClearMetricsHistory() async {
    if (_busy) return;
    final palette = ZnetColors.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text(
          '清空历史统计',
          style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
        ),
        content: SizedBox(
          width: 420,
          child: Text(
            '将删除本地 traffic.db 中所有历史时间序列与维度排行榜统计数据，此操作不可恢复。',
            style: TextStyle(
              fontSize: 12.5,
              height: 1.5,
              color: palette.textSecondary,
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('取消'),
          ),
          FilledButton(
            key: const Key('confirm-clear-metrics-history'),
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('确认清空'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _action(
      () => _client.metricsReset(target: 'history'),
      (_) => '已清空历史统计数据',
    );
  }

  Widget _metricsSettingsSection(ZnetPalette palette) {
    final overview = _metricsOverview;
    final retention = overview?['retention'] is Map
        ? Map<String, dynamic>.from(overview!['retention'] as Map)
        : const <String, dynamic>{};
    final dbSize = (overview?['db_size_bytes'] as num?) ?? 0;
    final dbMax = (overview?['db_max_bytes'] as num?) ?? 52428800;
    final usageRatio = dbMax > 0 ? (dbSize / dbMax).clamp(0.0, 1.0) : 0.0;
    final minutelyH = retention['minutely_retention_hours'] ?? 24;
    final hourlyD = retention['hourly_retention_days'] ?? 30;
    final dailyD = retention['daily_retention_days'] ?? 365;
    final recordDomains = retention['record_domains'] != false;
    final recordProcesses = retention['record_processes'] != false;

    return _section(
      '监控与数据管理',
      _card(
        Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    'traffic.db 存储占用',
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w600,
                      color: palette.textPrimary,
                    ),
                  ),
                ),
                Text(
                  '${formatBytes(dbSize)} / ${formatBytes(dbMax)}',
                  style: monoStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: palette.accent,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            ClipRRect(
              borderRadius: BorderRadius.circular(3),
              child: SizedBox(
                height: 4,
                child: Stack(
                  children: [
                    Container(color: palette.surfaceHover),
                    FractionallySizedBox(
                      widthFactor: usageRatio,
                      child: Container(
                        color: usageRatio > 0.85
                            ? palette.amber
                            : palette.accent,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 6),
            Text(
              '保留策略：分钟 ${minutelyH}h · 小时 ${hourlyD}d · 天 ${dailyD}d',
              style: monoStyle(fontSize: 10.5, color: palette.textMuted),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 12),
              child: Container(height: 1, color: palette.border),
            ),
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '记录域名与 IP 明细',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '关闭后不再按域名或目标 IP 聚合流量排行榜',
                        style: TextStyle(
                          fontSize: 10.5,
                          color: palette.textMuted,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                ZnetSwitch(
                  key: const Key('metrics-record-domains-switch'),
                  value: recordDomains,
                  onChanged: _busy
                      ? null
                      : (v) => _setMetricsPrivacy(recordDomains: v),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '记录应用进程明细',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '关闭后不再关联本机发起连接的进程名称',
                        style: TextStyle(
                          fontSize: 10.5,
                          color: palette.textMuted,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                ZnetSwitch(
                  key: const Key('metrics-record-processes-switch'),
                  value: recordProcesses,
                  onChanged: _busy
                      ? null
                      : (v) => _setMetricsPrivacy(recordProcesses: v),
                ),
              ],
            ),
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 12),
              child: Container(height: 1, color: palette.border),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  key: const Key('metrics-clear-closed-conns'),
                  onPressed: _busy
                      ? null
                      : () async {
                          if (await _confirmChange(
                                '清空已关闭记录？',
                                '此操作不可撤销，活跃连接不受影响。',
                                '确认清空',
                              ) &&
                              mounted) {
                            await _action(
                              () =>
                                  _client.metricsReset(target: 'closed_conns'),
                              (_) => '已清空已关闭连接记录',
                            );
                          }
                        },
                  icon: const Icon(Icons.cleaning_services_outlined, size: 15),
                  label: const Text('清空已关闭记录'),
                ),
                OutlinedButton.icon(
                  key: const Key('metrics-clear-history'),
                  onPressed: _busy ? null : _confirmClearMetricsHistory,
                  style: OutlinedButton.styleFrom(
                    foregroundColor: palette.amber,
                    side: BorderSide(
                      color: palette.amber.withValues(alpha: 0.55),
                    ),
                  ),
                  icon: const Icon(Icons.delete_outline_rounded, size: 15),
                  label: const Text('清空历史统计'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _autoStartCard(ZnetPalette palette) {
    final status = _autoStartStatus;
    final failed = _autoStartError != null || status?.hasUnknown == true;
    final installed = status?.daemonInstalled ?? false;
    final missing =
        status?.daemonInstallState == ServiceInstallState.notInstalled;
    final locked =
        _busy || _systemUpdating || _installingUpdate || _autoStartLoading;
    final editable =
        !locked && _autoStartError == null && widget.onSetAutoStart != null;
    final guiEditable =
        editable && status != null && status.guiState != AutoStartState.unknown;
    final label = switch (status) {
      _ when _autoStartLoading => '检查中',
      _ when failed => '状态异常',
      null => '检查中',
      AutoStartStatus(allEnabled: true) => '全部开启',
      AutoStartStatus(isPartial: true) => '部分开启',
      _ => '全部关闭',
    };

    Widget badge(String text, Color color, {Key? key}) => Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
      decoration: BoxDecoration(
        color: palette.surfaceHover,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: palette.border),
      ),
      child: Text(
        text,
        key: key,
        style: TextStyle(fontSize: 11, color: color),
      ),
    );

    Widget row(String title, ZnetSwitch toggle, {Widget? tag}) => Row(
      children: [
        Expanded(
          child: Wrap(
            spacing: 8,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                title,
                style: TextStyle(
                  color: palette.textPrimary,
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                ),
              ),
              ?tag,
            ],
          ),
        ),
        toggle,
      ],
    );

    Widget hint(String text, {bool warning = false}) => Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Text(
        text,
        style: TextStyle(
          fontSize: 11.5,
          color: warning ? palette.amber : palette.textSecondary,
        ),
      ),
    );

    return _card(
      Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          row(
            '开机自动启动',
            ZnetSwitch(
              key: const Key('autostart-master-switch'),
              value: status?.allEnabled ?? false,
              onChanged: editable && installed && !failed
                  ? (v) => _setAutoStart(daemon: v, gui: v)
                  : null,
            ),
            tag: badge(
              label,
              failed ? palette.amber : palette.accent,
              key: const Key('autostart-status-badge'),
            ),
          ),
          if (missing) hint('需先安装后台服务后才能一键管控两者（可单独开启下方桌面界面自启）'),
          if (failed) ...[
            hint(_autoStartError ?? '部分开机启动状态查询失败', warning: true),
            TextButton(
              key: const Key('autostart-retry'),
              onPressed: locked ? null : () => _refreshAutoStart(),
              child: const Text('重试'),
            ),
          ],
          Divider(height: 24, color: palette.border),
          row(
            '后台服务（znetd）',
            ZnetSwitch(
              key: const Key('autostart-daemon-switch'),
              value: status?.daemonEnabled ?? false,
              onChanged:
                  editable &&
                      installed &&
                      status?.daemonState != AutoStartState.unknown
                  ? (v) => _setAutoStart(daemon: v)
                  : null,
            ),
            tag: badge(
              installed
                  ? '已安装'
                  : missing
                  ? '未安装'
                  : '未知',
              palette.textSecondary,
            ),
          ),
          if (missing)
            TextButton(
              key: const Key('autostart-install-daemon'),
              onPressed: locked || widget.onInstallService == null
                  ? null
                  : _installService,
              child: Text(_installingService ? '正在安装并核验…' : '安装后台服务'),
            )
          else if (status != null) ...[
            if (!installed || status.daemonState == AutoStartState.unknown)
              hint(status.daemonError ?? '后台服务状态查询失败', warning: true)
            else if (status.daemonSystemDisabled)
              hint('已安装（系统中禁用）', warning: true)
            else
              hint(status.daemonEnabled ? '已启用' : '已安装（手动）'),
          ],
          const SizedBox(height: 16),
          row(
            '桌面界面（GUI）',
            ZnetSwitch(
              key: const Key('autostart-gui-switch'),
              value: status?.guiRegistered ?? false,
              onChanged: guiEditable ? (v) => _setAutoStart(gui: v) : null,
            ),
          ),
          if (status != null) ...[
            if (status.guiState == AutoStartState.unknown)
              hint(status.guiError ?? '桌面界面状态查询失败', warning: true),
            if (status.guiPathMismatch) ...[
              hint('当前启动路径：${status.guiTargetPath ?? '未知'}', warning: true),
              TextButton(
                key: const Key('autostart-gui-repair-path'),
                onPressed: guiEditable ? () => _setAutoStart(gui: true) : null,
                child: const Text('使用当前应用路径'),
              ),
            ],
            if (status.guiDisabledBySystem) ...[
              hint('系统已禁用桌面界面自启，请在系统设置中允许启动。', warning: true),
              TextButton(
                key: const Key('autostart-open-system-settings'),
                onPressed: widget.onOpenAutoStartSettings == null
                    ? null
                    : _openAutoStartSettings,
                child: const Text('打开系统设置'),
              ),
            ] else if (status.guiRegistered && !status.daemonEnabled)
              hint(
                status.daemonInstalled
                    ? widget.launcher?.maintenanceRegistered == true
                          ? '后台未设置自启。登录后可手动启动后台。'
                          : '后台未设置自启。登录后可手动启动后台，系统可能要求授权。'
                    : '尚未安装后台服务，安装时需要系统授权。',
              ),
          ],
          const SizedBox(height: 12),
          Text(
            Platform.isMacOS
                ? '关闭窗口后，代理和组网继续运行。⌘Q 退出客户端并暂停本次代理，系统服务仍可维持组网。'
                      '如需断开组网，请从菜单栏选择「完全退出并停止后台服务」。退出和在线更新均保留开机自启及接管偏好。'
                : '开机自启仅控制程序随系统启动。在线更新会保留主控台的系统接管开关。'
                      '手动退出时暂停本次接管，保留自动接管偏好。最小化到托盘不受影响。',
            style: TextStyle(fontSize: 11, color: palette.textMuted),
          ),
        ],
      ),
    );
  }

  Widget _diagnosticsPage() {
    final palette = ZnetColors.of(context);
    final fault = _status['phase'] == 'restore-failed';
    final fresh = _statusFresh;
    final summary = _diagnostics;
    final color = _phaseColor(palette);
    final exit = _status['exit']?.toString();
    final statusLine = !fresh
        ? '请检查本机后台服务是否已启动。'
        : fault
        ? '系统路由或 DNS 还原尚未完成，请重试或检查后台版本。'
        : _waitingForNetwork
        ? '网络恢复后将自动接管。'
        : _verifyingNetwork
        ? '正在核对系统路由与 DNS。'
        : summary == null
        ? '尚未取得后台诊断结果。'
        : '最近检查 ${_clockLabel(DateTime.fromMillisecondsSinceEpoch(summary.observedAtMillis))}';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _card(
          Wrap(
            spacing: 16,
            runSpacing: 10,
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    _phase,
                    style: TextStyle(
                      color: color,
                      fontSize: 18,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Text(
                    statusLine,
                    style: TextStyle(color: palette.textSecondary),
                  ),
                ],
              ),
              if (fault && fresh && _supportsDesktop('retry-restore'))
                FilledButton(
                  key: const Key('retry-restore'),
                  onPressed: _busy ? null : _retryRestore,
                  child: const Text('重试还原本机网络'),
                )
              else if (fault)
                FilledButton(
                  onPressed: () {
                    _settingsTab = 1;
                    _goTo(DesktopPage.settings);
                  },
                  child: const Text('检查后台与更新'),
                )
              else
                OutlinedButton.icon(
                  onPressed: _loading ? null : () => _refresh(),
                  icon: const Icon(Icons.refresh, size: 16),
                  label: Text(fresh ? '重新检查' : '重新连接'),
                ),
            ],
          ),
          borderColor: color.withValues(alpha: .3),
          color: color.withValues(alpha: .06),
        ),
        const SizedBox(height: 12),
        if (summary != null && fresh)
          DiagnosticsCard(diagnostics: summary, onTap: _showDiagnostics),
        const SizedBox(height: 12),
        _section(
          '网络检查',
          _card(
            Column(
              children: [
                _diagRow('后台服务', fresh ? '已连接' : '未连接', palette, mono: false),
                _diagRow('系统接管', _phaseShort, palette, mono: false),
                _diagRow('组网', _meshSummary, palette, mono: false),
                _diagRow(
                  '默认出口',
                  !fresh || exit == null ? '待确认' : _targetTitle(exit),
                  palette,
                  mono: false,
                  last: true,
                ),
                Wrap(
                  spacing: 12,
                  children: [
                    TextButton(
                      onPressed: _openTopology,
                      child: const Text('查看拓扑'),
                    ),
                    TextButton(
                      onPressed: () async {
                        await Clipboard.setData(
                          ClipboardData(
                            text:
                                '系统接管 $_phaseShort\n组网 $_meshSummary\n活动告警 ${summary?.activeCount ?? "未检查"}',
                          ),
                        );
                        _toast('已复制脱敏诊断摘要');
                      },
                      child: const Text('复制脱敏摘要'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        _diagnosticLogs(palette),
        _section(
          '诊断信息',
          _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _diagRow('状态', _phase, palette, mono: false),
                _diagRow('平台', '${_status['platform'] ?? '未知'}', palette),
                _diagRow('虚拟接口', '${_status['tun'] ?? '无'}', palette),
                _diagRow(
                  '本机虚拟 IP',
                  '${_status['virtual_ipv4'] ?? '未分配'}',
                  palette,
                ),
                _diagRow('活跃连接', '${_status['connections'] ?? 0}', palette),
                _diagRow(
                  '旁路',
                  _status['tun_available'] == true ? '可用' : '不可用',
                  palette,
                  last: true,
                  mono: false,
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _diagnosticLogs(ZnetPalette palette) {
    final debugLogging = _status['debug_logging'] == true;
    final logText = _logLines.join('\n');
    return _section(
      '诊断日志',
      _card(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '开启详细诊断日志',
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        '实时记录路由自检/恢复、Fake-IP DNS 解析与 TCP 代理拨号详情（问题排查完可随时关闭）',
                        style: TextStyle(
                          fontSize: 12,
                          color: palette.textSecondary,
                        ),
                      ),
                      if (_logPath != null && _logPath!.isNotEmpty) ...[
                        const SizedBox(height: 4),
                        SelectableText(
                          '日志文件：$_logPath',
                          style: monoStyle(
                            fontSize: 11,
                            color: palette.textMuted,
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(width: 12),
                ZnetSwitch(
                  key: const Key('debug-logging-switch'),
                  value: debugLogging,
                  onChanged: _busy ? null : _setLogging,
                ),
              ],
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  key: const Key('refresh-logs'),
                  onPressed: _loadingLogs ? null : () => _refreshLogs(),
                  icon: const Icon(Icons.refresh_rounded, size: 16),
                  label: const Text('刷新日志'),
                ),
                OutlinedButton.icon(
                  key: const Key('copy-logs'),
                  onPressed: logText.isEmpty
                      ? null
                      : () async {
                          if (!await _confirmChange(
                                '复制日志原文？',
                                '日志可能包含域名、IP、应用名或本机路径。请在分享前自行检查和脱敏。',
                                '复制原文',
                              ) ||
                              !mounted) {
                            return;
                          }
                          await Clipboard.setData(ClipboardData(text: logText));
                          _toast('已复制诊断日志');
                        },
                  icon: const Icon(Icons.copy_rounded, size: 16),
                  label: const Text('复制日志'),
                ),
                OutlinedButton.icon(
                  key: const Key('clear-logs'),
                  onPressed: _loadingLogs
                      ? null
                      : () => _refreshLogs(clear: true),
                  icon: const Icon(Icons.delete_outline_rounded, size: 16),
                  label: const Text('清空日志'),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Container(
              constraints: const BoxConstraints(minHeight: 110, maxHeight: 260),
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: palette.surfaceHover,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: palette.border),
              ),
              child: SingleChildScrollView(
                child: SelectableText(
                  logText.isEmpty
                      ? (debugLogging
                            ? '诊断日志已开启，点击「刷新日志」查看最新记录...'
                            : '诊断日志未开启。遇到网站打不开或连接异常时可打开上方开关排查。')
                      : logText,
                  key: const Key('diagnostic-log-view'),
                  style: monoStyle(
                    fontSize: 10.5,
                    color: palette.textSecondary,
                    height: 1.5,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _settings() {
    final palette = ZnetColors.of(context);
    final json = _snapshot == null
        ? null
        : const JsonEncoder.withIndent('  ').convert(_snapshot);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (!_mobile) ...[
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: [
                for (final entry in const [
                  '常规',
                  '后台与更新',
                  '配置同步',
                  '隐私与数据',
                ].asMap().entries)
                  _metricsSegmentPill(
                    key: Key('settings-tab-${entry.key}'),
                    label: entry.value,
                    selected: _settingsTab == entry.key,
                    palette: palette,
                    onTap: () {
                      _updateState(() => _settingsTab = entry.key);
                      if (entry.key == 3) unawaited(_refreshMetrics());
                    },
                  ),
              ],
            ),
          ),
          const SizedBox(height: 18),
          if (_settingsTab == 1) ...[
            Text(
              '客户端 $_appVersion · 后台 ${_status['version'] ?? "未连接"}',
              style: TextStyle(color: palette.textSecondary),
            ),
            const SizedBox(height: 10),
            ValueListenableBuilder<String?>(
              valueListenable: DesktopUpgrade.notice,
              builder: (_, notice, _) => notice == null
                  ? const SizedBox.shrink()
                  : Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: SelectableText(notice),
                    ),
            ),
            _section('软件更新', _softwareUpdateCard()),

            _section(
              '后台服务',
              _card(
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    if (widget.launcher != null &&
                        !_mobile &&
                        !widget.launcher!.isCustomEndpoint)
                      TextButton.icon(
                        onPressed: () async {
                          await Clipboard.setData(
                            const ClipboardData(
                              text:
                                  'https://github.com/zhzh-zodiac/z-net/releases/latest',
                            ),
                          );
                          if (mounted) _toast('已复制官方完整安装包下载页地址');
                        },
                        icon: const Icon(Icons.link, size: 16),
                        label: const Text('复制官方安装包链接'),
                      ),
                    if (widget.onInstallService != null)
                      OutlinedButton.icon(
                        key: const Key('install-windows-service'),
                        onPressed: _busy || _serviceDisabled || _systemUpdating
                            ? null
                            : () => _installService(repair: true),
                        icon: const Icon(Icons.security_rounded, size: 16),
                        label: Text(
                          _installingService
                              ? '正在安装并核验…'
                              : widget.launcher?.maintenanceRegistered == true
                              ? '修复后台（需授权）'
                              : _serviceStopped || _helperOutdated
                              ? '更新后台服务'
                              : _serviceRegistered
                              ? '修复后台'
                              : '安装后台服务',
                        ),
                      ),
                    if (!_demo &&
                        !_serviceStopped &&
                        widget.launcher?.maintenanceRegistered == true &&
                        !_serviceDisabled)
                      OutlinedButton.icon(
                        key: const Key('restart-background-service'),
                        onPressed: _busy || _systemUpdating
                            ? null
                            : () => _installService(restart: true),
                        icon: const Icon(Icons.restart_alt, size: 15),
                        label: const Text('重启后台'),
                      ),
                    if (_serviceStopped && !_serviceDisabled)
                      OutlinedButton.icon(
                        key: const Key('start-background-service'),
                        onPressed: _busy
                            ? null
                            : () => _installService(startOnly: true),
                        icon: const Icon(Icons.play_arrow_rounded, size: 16),
                        label: const Text('启动后台'),
                      ),
                    if (widget.onStopService != null && !_serviceStopped)
                      OutlinedButton.icon(
                        key: const Key('stop-background-service'),
                        onPressed: _busy ? null : _stopService,
                        icon: const Icon(Icons.stop_circle_outlined, size: 16),
                        label: const Text('停止后台服务'),
                      ),
                    if (widget.onUninstallService != null)
                      OutlinedButton.icon(
                        key: const Key('uninstall-background-service'),
                        onPressed: _busy || _systemUpdating
                            ? null
                            : _uninstallService,
                        icon: const Icon(Icons.delete_outline, size: 16),
                        label: const Text('卸载后台服务'),
                      ),
                    OutlinedButton.icon(
                      key: const Key('reset-network-button'),
                      onPressed: _busy || _systemUpdating
                          ? null
                          : _confirmResetNetwork,
                      style: OutlinedButton.styleFrom(
                        foregroundColor: palette.amber,
                        side: BorderSide(
                          color: palette.amber.withValues(alpha: 0.55),
                        ),
                      ),
                      icon: const Icon(
                        Icons.settings_backup_restore_rounded,
                        size: 16,
                      ),
                      label: const Text('还原网络配置'),
                    ),
                  ],
                ),
              ),
            ),
          ],
          if (_settingsTab == 0)
            if (widget.onLoadAutoStart != null)
              _section('开机启动', _autoStartCard(palette)),

          if (_settingsTab == 2)
            _section(
              '配置同步',
              _card(
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        if (_supportsDesktop('sync-v2'))
                          FilledButton.icon(
                            key: const Key('desktop-sync'),
                            onPressed: _busy
                                ? null
                                : () async {
                                    final client = _client;
                                    await showDialog<bool>(
                                      context: context,
                                      barrierDismissible: false,
                                      builder: (_) => DesktopSyncDialog(
                                        local: client.desktopRequest,
                                        pull: (catalog, peer) =>
                                            pullDesktopBundle(
                                              client,
                                              catalog,
                                              peer,
                                            ),
                                      ),
                                    );
                                    if (mounted) await _refresh(silent: true);
                                  },
                            icon: const Icon(Icons.sync, size: 16),
                            label: const Text('跨设备配置同步'),
                          )
                        else ...[
                          FilledButton.icon(
                            key: const Key('export-snapshot'),
                            onPressed: _export,
                            icon: const Icon(Icons.ios_share_rounded, size: 16),
                            label: const Text('导出配置快照'),
                          ),
                          OutlinedButton.icon(
                            key: const Key('import-snapshot'),
                            onPressed: _showImport,
                            icon: const Icon(Icons.download_rounded, size: 16),
                            label: const Text('导入快照'),
                          ),
                        ],
                        if (json != null)
                          OutlinedButton.icon(
                            key: const Key('copy-snapshot'),
                            onPressed: () async {
                              await Clipboard.setData(
                                ClipboardData(text: json),
                              );
                              _toast('已复制快照 JSON');
                            },
                            icon: const Icon(Icons.copy_rounded, size: 16),
                            label: const Text('复制 JSON'),
                          ),
                      ],
                    ),
                    if (json != null) ...[
                      const SizedBox(height: 12),
                      Container(
                        constraints: const BoxConstraints(maxHeight: 250),
                        width: double.infinity,
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: palette.surfaceHover,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: palette.border),
                        ),
                        child: SingleChildScrollView(
                          child: SelectableText(
                            json,
                            key: const Key('snapshot-json'),
                            style: monoStyle(
                              fontSize: 10.5,
                              color: palette.textSecondary,
                              height: 1.5,
                            ),
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
        ] else if (_tunnel case final tunnel?)
          _section(
            '隧道配置',
            _card(
              Wrap(
                children: [
                  if (_status['generation'] case final int generation)
                    TextButton(
                      onPressed: () => _action(() async {
                        await tunnel.applyConfig(generation);
                        return {};
                      }, (_) => '配置已应用'),
                      child: Text('应用配置 · $generation'),
                    ),
                  TextButton(
                    onPressed: () => _action(() async {
                      await tunnel.flushDns();
                      return {};
                    }, (_) => 'DNS 缓存已清理'),
                    child: const Text('清理 DNS 缓存'),
                  ),
                ],
              ),
            ),
          ),

        if (_mobile || _settingsTab == 0)
          _section(
            '外观与模式',
            _card(
              Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text(
                    '主题模式',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: palette.textPrimary,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      _themeSegment(ThemeMode.system, '跟随系统'),
                      const SizedBox(width: 6),
                      _themeSegment(ThemeMode.light, '浅色'),
                      const SizedBox(width: 6),
                      _themeSegment(ThemeMode.dark, '深色'),
                    ],
                  ),
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    child: Container(height: 1, color: palette.border),
                  ),
                  Row(
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(
                              '演示模式',
                              style: TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w600,
                                color: palette.textPrimary,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              '使用本地示例数据体验界面',
                              style: TextStyle(
                                fontSize: 10.5,
                                color: palette.textMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      ZnetSwitch(
                        key: const Key('demo-switch'),
                        value: _demo,
                        onChanged:
                            widget.demoClient == null ||
                                _busy ||
                                _installingUpdate
                            ? null
                            : _switchDemo,
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),

        if (!_mobile && _settingsTab == 3) _metricsSettingsSection(palette),
      ],
    );
  }

  Widget _diagRow(
    String label,
    String value,
    ZnetPalette palette, {
    bool last = false,
    bool mono = true,
  }) => Container(
    padding: const EdgeInsets.symmetric(vertical: 7),
    decoration: BoxDecoration(
      border: last ? null : Border(bottom: BorderSide(color: palette.border)),
    ),
    child: Row(
      children: [
        Expanded(
          child: Text(
            label,
            style: TextStyle(fontSize: 11.5, color: palette.textSecondary),
          ),
        ),
        Flexible(
          child: Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            textAlign: TextAlign.right,
            style: mono
                ? monoStyle(fontSize: 11, color: palette.textPrimary)
                : TextStyle(fontSize: 11.5, color: palette.textPrimary),
          ),
        ),
      ],
    ),
  );

  Widget _themeSegment(ThemeMode mode, String label) {
    final palette = ZnetColors.of(context);
    final selected = widget.themeMode == mode;
    return Expanded(
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(8),
        child: InkWell(
          key: Key('theme-${mode.name}'),
          borderRadius: BorderRadius.circular(8),
          onTap: () {
            widget.onThemeChanged?.call(mode);
            _toast('已切换为$label主题');
          },
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            padding: const EdgeInsets.symmetric(vertical: 8),
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: selected ? palette.accentSoft : palette.surfaceHover,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: selected ? palette.accentBorder : palette.border,
              ),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                color: selected ? palette.accent : palette.textSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }
}
