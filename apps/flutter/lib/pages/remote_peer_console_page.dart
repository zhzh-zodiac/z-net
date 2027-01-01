part of '../app.dart';

class RemotePeerConsolePage extends StatefulWidget {
  const RemotePeerConsolePage({
    super.key,
    required this.local,
    required this.peer,
    required this.network,
    this.exits = const [],
    this.port,
    this.isCurrent,
    this.resumeAfterRestart,
    this.onChanged,
    this.credentials,
  });
  final DaemonClient local;
  final Map<String, dynamic> peer;
  final String network;
  final List<Map<String, dynamic>> exits;
  final int? port;
  final bool Function()? isCurrent, resumeAfterRestart;
  final VoidCallback? onChanged;
  final RemoteTokenStore? credentials;
  @override
  State<RemotePeerConsolePage> createState() => _RemoteConsoleState();
}

class _RemoteConsoleState extends State<RemotePeerConsolePage> {
  late final credentials =
      widget.credentials ??
      (widget.local is MobileDaemonAdapter
          ? (widget.local as MobileDaemonAdapter).credentials
          : Platform.isIOS || Platform.isAndroid
          ? MobileCredentialStore()
          : RemoteCredentials());
  late final vip = deviceIp(widget.peer['vip']);
  late final credentialId =
      widget.local is MobileDaemonAdapter ||
          credentials is MobileCredentialStore
      ? widget.peer['peer_id']
      : credentialPeerId(widget.peer);
  late final identity = jsonEncode([widget.network, credentialId, vip]);
  final diagnosticSession = ValueNotifier(0);
  RemoteDaemonClient? client;
  LatencyController? latency;
  Timer? timer;
  AppLifecycleListener? lifecycle;
  bool foreground = true;
  int tab = 0;
  bool busy = false, authenticated = false;
  String? error, upgrade;
  Map<String, dynamic> status = {}, update = {};
  Map<String, dynamic>? overview, acl;
  DiagnosticsDetail? diagnostics;
  List<Map<String, dynamic>> lines = [], subscriptions = [], connections = [];
  List<dynamic> logs = [];
  late final exits = {
    for (final e in widget.exits)
      if (e['id'] != 'default') '${e['id']}': e,
  };
  bool get current => mounted && (widget.isCurrent?.call() ?? true);
  @override
  void initState() {
    super.initState();
    if (widget.local is MobileDaemonAdapter ||
        credentials is MobileCredentialStore) {
      lifecycle = AppLifecycleListener(
        onStateChange: (state) {
          if (state == AppLifecycleState.hidden ||
              state == AppLifecycleState.paused) {
            foreground = false;
            timer?.cancel();
          }
          if (state == AppLifecycleState.resumed) {
            foreground = true;
            if (authenticated) unawaited(_run());
          }
        },
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _login();
    });
  }

  @override
  void dispose() {
    lifecycle?.dispose();
    timer?.cancel();
    client?.disconnect();
    latency?.dispose();
    credentials.close();
    diagnosticSession.dispose();
    super.dispose();
  }

  void _applyStatus(Map<String, dynamic> info) {
    status = info;
    final rawExits = info['shared_exits'];
    if (rawExits is List) {
      exits
        ..clear()
        ..addEntries(
          rawExits.whereType<Map>().map((e) {
            final map = Map<String, dynamic>.from(e);
            return MapEntry('${map['id']}', map);
          }),
        );
    }
    final rawAcl = info['sharing_acl'];
    if (rawAcl is Map) {
      acl = Map<String, dynamic>.from(rawAcl);
    }
  }

  void _expired() {
    timer?.cancel();
    if (mounted) {
      setState(() {
        authenticated = false;
        credentials.close();
        error = '鉴权失败，请重新输入密钥';
      });
    }
  }

  Future<void> _login() async {
    String? saved;
    String? warning;
    try {
      if (credentialId != null) saved = await credentials.read(identity);
    } catch (_) {
      warning = '无法读取已保存密钥，可使用会话密钥';
    }
    if (!mounted) return;
    var token = saved ?? '';
    var remember = saved != null;
    var port = client?.port ?? widget.port ?? 10798;
    var revision = 0;
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, refresh) => AlertDialog(
          title: Text('远程鉴权 · $vip'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextFormField(
                  initialValue: '$port',
                  decoration: const InputDecoration(labelText: '管理端口'),
                  keyboardType: TextInputType.number,
                  onChanged: (v) => port = int.tryParse(v) ?? 0,
                ),
                TextFormField(
                  key: ValueKey('remote-token-$revision'),
                  initialValue: token,
                  obscureText: true,
                  enableSuggestions: false,
                  autocorrect: false,
                  decoration: const InputDecoration(labelText: '64 位十六进制密钥'),
                  onChanged: (v) => token = v.trim(),
                ),
                if (credentialId != null)
                  CheckboxListTile(
                    value: remember,
                    title: const Text('记住此节点密钥'),
                    onChanged: (v) => refresh(() => remember = v == true),
                  ),
                if (credentialId != null)
                  TextButton(
                    onPressed: () async {
                      try {
                        await credentials.clear(identity);
                        if (ctx.mounted) {
                          refresh(() {
                            saved = null;
                            remember = false;
                            token = '';
                            revision++;
                            warning = '已清除';
                          });
                        }
                      } catch (_) {
                        if (ctx.mounted) refresh(() => warning = '清除失败');
                      }
                    },
                    child: const Text('清除已保存密钥'),
                  ),
                if (warning != null) Text(warning!),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () {
                if (port < 1 ||
                    port > 65535 ||
                    [10799, 10800, 10801].contains(port) ||
                    !RemoteDaemonClient.validToken(token)) {
                  refresh(() => warning = '请检查端口和 64 位十六进制密钥');
                  return;
                }
                Navigator.pop(ctx, true);
              },
              child: const Text('连接'),
            ),
          ],
        ),
      ),
    );
    if (!mounted) return;
    if (confirmed != true) {
      Navigator.pop(context);
      return;
    }
    client?.disconnect();
    client = RemoteDaemonClient(
      local: widget.local,
      transport: widget.local is MobileDaemonAdapter
          ? (widget.local as MobileDaemonAdapter).transport
          : null,
      peer: vip,
      port: port,
      token: token,
      onAuthFailure: _expired,
      isCurrent: () => current,
    );
    latency?.dispose();
    latency = LatencyController(client!.urltest);
    await _run((c) async {
      _applyStatus(await c.status());
      if (!current) return;
      authenticated = true;
      try {
        if (!remember && saved != null) await credentials.clear(identity);
        if (credentialId != null) {
          await credentials.save(identity, token, remember: remember);
        }
      } catch (_) {
        error = credentials is MobileCredentialStore
            ? '无法保存到系统安全存储'
            : '密钥存储失败，请检查文件权限';
      }
    });
  }

  // A single owner runs a poll, a mutation or a modal workflow. Only its
  // completion arms the next timer, even if the visible tab changed.
  Future<void> _run([
    Future<void> Function(RemoteDaemonClient)? operation,
  ]) async {
    if (!foreground || busy || client == null || !mounted) return;
    if (operation == null && ModalRoute.isCurrentOf(context) == false) {
      timer = Timer(const Duration(seconds: 8), () => _run());
      return;
    }
    timer?.cancel();
    final selected = tab;
    final c = client!;
    setState(() {
      busy = true;
      error = null;
    });
    try {
      if (!current) throw const DaemonException('组网会话已变更，请返回本机');
      if (operation != null) await operation(c);
      if (!current || !authenticated || selected != tab) return;
      bool valid() => current && selected == tab && authenticated;
      switch (selected) {
        case 0:
          final info = operation == null ? await c.status() : status;
          if (!valid()) return;
          final rows = await c.outboundList();
          if (valid()) {
            _applyStatus(info);
            lines = rows;
          }
        case 1:
          final subs = await c.subscriptionList();
          if (!valid()) return;
          final rows = await c.outboundList();
          if (valid()) {
            subscriptions = subs;
            latency!.syncSubscriptions(subs);
            lines = rows;
          }
        case 2:
          final metrics = await c.metricsOverview();
          if (!valid()) return;
          final rows = await c.conns();
          if (valid()) {
            overview = metrics;
            connections = rows;
          }
        case 3:
          final info = await c.updateStatus();
          if (!valid()) return;
          update = info;
          final detail = await c.fetchDiagnostics();
          if (!valid()) return;
          final result = await c.logs();
          if (valid()) {
            diagnostics = detail;
            logs = result['lines'] ?? [];
          }
      }
    } catch (e) {
      error = '$e';
    } finally {
      if (mounted) {
        if (!current) {
          authenticated = false;
          c.disconnect();
          error = '组网会话已变更，请返回本机';
        }
        setState(() => busy = false);
        if (foreground && authenticated) {
          timer = Timer(
            selected == tab ? const Duration(seconds: 8) : Duration.zero,
            () => _run(),
          );
        }
      }
    }
  }

  Future<void> _apply(RemoteDaemonClient c) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('确认安装并重启节点？'),
        content: Text('${widget.peer['hostname']} · $vip 将暂时断开，节点上的连接会中断。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('确认重启'),
          ),
        ],
      ),
    );
    if (!current || ok != true) return;
    final before = status['version'];
    String? target;
    try {
      target = (await c.updateApply())['version'];
    } on RemoteUnreachableException {
      /* Restart can interrupt the acknowledgement. */
    }
    if (!mounted) return;
    setState(() => upgrade = '正在等待节点重启并核对版本…');
    final end = DateTime.now().add(const Duration(seconds: 45));
    bool offline = false;
    for (
      var attempt = 0;
      mounted && attempt < 23 && DateTime.now().isBefore(end);
      attempt++
    ) {
      final left = end.difference(DateTime.now());
      const delay = Duration(seconds: 2);
      await Future<void>.delayed(left < delay ? left : delay);
      if (!mounted) return;
      if (!current && widget.resumeAfterRestart?.call() != true) {
        offline = true;
        continue;
      }
      final remaining = end.difference(DateTime.now());
      if (remaining <= Duration.zero) break;
      try {
        final info = await c.status().timeout(remaining);
        if (!current) {
          offline = true;
          continue;
        }
        status = info;
        final version = info['version'];
        if (version != null &&
            version != before &&
            (target == null || version == target)) {
          upgrade = '升级成功 · $version';
          return;
        }
        if (info['rolled_back'] == true) {
          upgrade = '节点已自动回滚 · $version';
          return;
        }
        offline = false;
      } on RemoteUnreachableException {
        offline = true;
      } on TimeoutException {
        offline = true;
        break;
      }
    }
    upgrade = offline ? '45 秒内未能重连，升级结果未知' : '仍运行原版本，可能已自动回滚或安装失败';
  }

  Widget _body(RemoteDaemonClient c) => switch (tab) {
    0 => Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text("${status['platform']} · v${status['version']} · 管理端口 ${c.port}"),
        const SizedBox(height: 16),
        SharedExitsPanel(
          client: c,
          status: {
            ...status,
            'shared_exits': exits.values.toList(),
            'sharing_acl': ?acl,
          },
          lines: lines,
          busy: busy,
          remoteMode: true,
          remoteControlPort: c.port,
          onExit: (id, value) {
            if (value == null) {
              exits.remove(id);
            } else {
              exits[id] = value;
            }
            widget.onChanged?.call();
          },
          onAcl: (value) {
            acl = value;
            widget.onChanged?.call();
          },
          action: (run, success) => _run((_) async {
            final result = await run();
            if (mounted) {
              ScaffoldMessenger.of(
                context,
              ).showSnackBar(SnackBar(content: Text(success(result))));
            }
          }),
        ),
      ],
    ),
    1 => Column(
      children: [
        Wrap(
          children: [
            TextButton(
              onPressed: () => _run(
                (c) =>
                    showSubscriptionImport(context, c, () {}, remoteMode: true),
              ),
              child: const Text('导入订阅'),
            ),
            TextButton(
              onPressed: () => _run((c) async {
                final warning = subscriptionRefreshWarning(
                  await c.subscriptionRefresh(),
                );
                if (warning != null) error = warning;
              }),
              child: const Text('刷新全部订阅'),
            ),
            ListenableBuilder(
              listenable: latency!,
              builder: (context, _) => TextButton(
                onPressed: latency!.canTest(const LatencyTarget.all())
                    ? () => _run(
                        (_) => latency!.measure(const LatencyTarget.all()),
                      )
                    : null,
                child: const Text('测试延迟（最长 90 秒）'),
              ),
            ),
          ],
        ),
        for (final sub in subscriptions)
          ListTile(
            title: Text('${sub['name'] ?? sub['id']}'),
            subtitle: Text(subscriptionSummary(sub)),
            onTap: () => _run(
              (c) => showSubscriptionDetail(
                context,
                c,
                sub,
                () {},
                latency: latency!,
                remoteMode: true,
              ),
            ),
          ),
        OutboundPanel(
          readOnly: true,
          currentExit: null,
          rows: lines,
          latency: latency!,
          subscriptions: subscriptions,
          scenes: const [],
          outboundMetrics: const {},
          busy: busy,
          targetTitle: (s) => s,
          onSetDefault: (_) {},
          onDelete: (_) {},
          onImport: () {},
          onRefresh: (_) {},
          onPickNode: (_, _) {},
          onManage: (_, _) {},
        ),
      ],
    ),
    2 => TrafficPanel(
      overview: overview,
      connections: connections,
      hideReset: true,
    ),
    _ => Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          "更新 · ${update['state'] ?? '—'} · ${update['current_version'] ?? status['version']}",
        ),
        if (update['state'] == 'downloading')
          Text(
            "${formatBytes(update['downloaded'] ?? 0)} / ${formatBytes(update['total'] ?? 0)}",
          ),
        if (upgrade != null) Text(upgrade!),
        if (update.isNotEmpty && update['channel'] != 'stable')
          const Text('请先在远端升级后台服务，再检查稳定版更新')
        else if (update['channel'] == 'stable')
          Wrap(
            children: [
              TextButton(
                onPressed: () => _run((c) async {
                  update = await c.updateCheck();
                }),
                child: const Text('检查更新'),
              ),
              if (update['state'] == 'available')
                TextButton(
                  onPressed: () => _run((c) async {
                    update = await c.updateDownload();
                  }),
                  child: const Text('下载更新'),
                ),
              if (status['can_remote_apply'] == true &&
                  update['state'] == 'ready')
                FilledButton(
                  onPressed: () => _run(_apply),
                  child: const Text('安装并重启节点'),
                ),
            ],
          ),
        if (diagnostics != null)
          DiagnosticsCard(
            diagnostics: diagnostics!.summary,
            onTap: () => _run(
              (c) => showDiagnosticsDialog(
                context,
                readOnly: true,
                sessionChanges: diagnosticSession,
                isCurrentSession: () => current && authenticated,
                fetch: c.fetchDiagnostics,
              ),
            ),
          ),
        const Text('节点日志（只读）'),
        for (final line in logs) SelectableText('$line'),
      ],
    ),
  };
  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Material(
            color: Theme.of(context).colorScheme.tertiaryContainer,
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      "远程管理 · ${widget.peer['hostname']} · $vip · RTT ${widget.peer['latency_ms'] ?? '—'} ms${status['headless'] == true ? ' · Headless' : ''}",
                      style: const TextStyle(fontWeight: FontWeight.bold),
                    ),
                  ),
                  TextButton(
                    onPressed: () => Navigator.pop(context),
                    child: const Text('断开并返回本机'),
                  ),
                ],
              ),
            ),
          ),
          if (busy && ModalRoute.isCurrentOf(context) == true)
            const LinearProgressIndicator(),
          if (error != null)
            Text(error!, maxLines: 3, overflow: TextOverflow.ellipsis),
          if (!authenticated && !busy && current)
            TextButton(onPressed: _login, child: const Text('重新输入密钥')),
          if (authenticated) ...[
            Wrap(
              children: [
                for (final entry in [
                  '概览与共享出口',
                  '订阅与线路',
                  '流量与连接',
                  '诊断与更新',
                ].asMap().entries)
                  Padding(
                    padding: const EdgeInsets.all(4),
                    child: Semantics(
                      selected: tab == entry.key,
                      child: TextButton(
                        style: TextButton.styleFrom(
                          foregroundColor: tab == entry.key
                              ? ZnetColors.of(context).accent
                              : ZnetColors.of(context).textSecondary,
                          backgroundColor: tab == entry.key
                              ? ZnetColors.of(context).accentSoft
                              : null,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(8),
                          ),
                        ),
                        onPressed: () {
                          if (tab != entry.key) {
                            setState(() => tab = entry.key);
                            _run();
                          }
                        },
                        child: Text(entry.value),
                      ),
                    ),
                  ),
              ],
            ),
            Expanded(
              child: AbsorbPointer(
                absorbing: busy,
                child: SingleChildScrollView(
                  key: ValueKey(tab),
                  padding: const EdgeInsets.all(16),
                  child: _body(client!),
                ),
              ),
            ),
          ],
        ],
      ),
    ),
  );
}
