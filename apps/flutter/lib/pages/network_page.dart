part of '../app.dart';

extension _NetworkPageExt on _DashboardState {
  // ------------------------------------------------------------ 组网与设备

  List<String> _stringList(Object? value) => value is List
      ? value
            .map((item) => '$item'.trim())
            .where((item) => item.isNotEmpty)
            .toList()
      : const <String>[];

  List<String> _splitLines(String raw) => raw
      .split('\n')
      .map((line) => line.trim())
      .where((line) => line.isNotEmpty)
      .toList();

  Future<void> _showMeshConfig() async {
    final palette = ZnetColors.of(context);
    var enableExitNode = _status['enable_exit_node'] == true;
    final instanceNameController = TextEditingController(
      text: '${_status['instance_name'] ?? ''}'.trim(),
    );
    final nameController = TextEditingController(
      text: '${_status['network_name'] ?? ''}'.trim(),
    );
    final secretController = TextEditingController();
    final ipController = TextEditingController(
      text: '${_status['virtual_ipv4'] ?? ''}'.trim(),
    );
    final peersController = TextEditingController(
      text: _stringList(_status['peers_config']).join('\n'),
    );
    final subnetsController = TextEditingController(
      text: _stringList(_status['subnets_config']).join('\n'),
    );
    String? error;
    var saving = false;
    final origin = _client;
    final session = _devices.session;
    final inputs = [
      instanceNameController,
      nameController,
      secretController,
      ipController,
      peersController,
      subnetsController,
    ];
    final initial = inputs.map((c) => c.text).toList();
    await showGeneralDialog<void>(
      context: context,
      barrierDismissible: false,
      barrierLabel: '配置组网',
      barrierColor: Colors.black.withValues(alpha: 0.45),
      transitionDuration: const Duration(milliseconds: 200),
      pageBuilder: (dialogContext, _, _) => DisposeOnUnmount(
        controllers: [
          instanceNameController,
          nameController,
          secretController,
          ipController,
          peersController,
          subnetsController,
        ],
        child: StatefulBuilder(
          builder: (dialogContext, setDialogState) {
            final width = MediaQuery.sizeOf(dialogContext).width;
            final panelWidth = width >= 560 ? 420.0 : width;

            Widget field({
              required Key key,
              required TextEditingController controller,
              required String label,
              required String tooltip,
              String? hint,
              int minLines = 1,
              int maxLines = 1,
              bool obscure = false,
            }) => Padding(
              padding: const EdgeInsets.only(bottom: 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Flexible(
                        child: Text(
                          label,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w600,
                            color: palette.textSecondary,
                          ),
                        ),
                      ),
                      const SizedBox(width: 4),
                      Tooltip(
                        message: tooltip,
                        waitDuration: const Duration(milliseconds: 150),
                        child: Icon(
                          Icons.help_outline_rounded,
                          size: 14,
                          color: palette.textMuted,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    key: key,
                    controller: controller,
                    obscureText: obscure,
                    minLines: minLines,
                    maxLines: maxLines,
                    style: monoStyle(fontSize: 12, color: palette.textPrimary),
                    decoration: InputDecoration(hintText: hint, isDense: true),
                  ),
                ],
              ),
            );

            Future<void> close() async {
              if (saving) return;
              final dirty =
                  inputs.asMap().entries.any(
                    (e) => e.value.text != initial[e.key],
                  ) ||
                  enableExitNode != (_status['enable_exit_node'] == true);
              if (dirty &&
                  !await _confirmChange('放弃组网修改？', '未保存的内容将丢失。', '放弃修改')) {
                return;
              }
              if (dialogContext.mounted) Navigator.pop(dialogContext);
            }

            Future<void> save() async {
              if (saving) return;
              if (!mounted ||
                  origin != _client ||
                  session != _devices.session) {
                setDialogState(() => error = '组网会话已变化，请重新打开配置。');
                return;
              }
              final instanceName = instanceNameController.text.trim();
              final name = nameController.text.trim();
              final ip = ipController.text.trim();
              if (name.isEmpty || ip.isEmpty) {
                setDialogState(() => error = '网络名称与本机虚拟 IP 不能为空');
                return;
              }
              final secret = secretController.text.trim();
              final peers = _splitLines(peersController.text);
              final subnets = _splitLines(subnetsController.text);
              setDialogState(() {
                saving = true;
                error = null;
              });
              try {
                final ok = await _submitForm(
                  () => origin.netJoin(
                    instanceName: instanceName.isEmpty ? null : instanceName,
                    networkName: name,
                    networkSecret: secret.isEmpty ? null : secret,
                    virtualIpv4: ip,
                    peers: peers,
                    subnets: subnets,
                    enableExitNode: enableExitNode,
                  ),
                  '组网配置已保存，正在连接 EasyTier…',
                );
                if (!ok) throw const DaemonException('组网会话已变化，请重新检查');
                if (dialogContext.mounted) Navigator.pop(dialogContext);
              } catch (e) {
                if (dialogContext.mounted) {
                  setDialogState(() {
                    error = '组网失败：$e';
                    saving = false;
                  });
                }
              }
            }

            return PopScope(
              canPop: false,
              onPopInvokedWithResult: (popped, _) {
                if (!popped) unawaited(close());
              },
              child: Align(
                alignment: Alignment.centerRight,
                child: Material(
                  color: palette.bg,
                  child: Container(
                    width: panelWidth,
                    height: double.infinity,
                    decoration: BoxDecoration(
                      border: Border(left: BorderSide(color: palette.border)),
                    ),
                    child: SafeArea(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Padding(
                            padding: const EdgeInsets.fromLTRB(18, 16, 10, 14),
                            child: Row(
                              children: [
                                Container(
                                  width: 32,
                                  height: 32,
                                  decoration: BoxDecoration(
                                    color: palette.accentSoft,
                                    borderRadius: BorderRadius.circular(9),
                                    border: Border.all(
                                      color: palette.accentBorder,
                                    ),
                                  ),
                                  child: Icon(
                                    Icons.hub_outlined,
                                    size: 16,
                                    color: palette.accent,
                                  ),
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      Text(
                                        '配置组网',
                                        style: TextStyle(
                                          fontSize: 14.5,
                                          fontWeight: FontWeight.w600,
                                          color: palette.textPrimary,
                                        ),
                                      ),
                                      const SizedBox(height: 2),
                                      Text(
                                        'EasyTier Mesh 网络与节点',
                                        style: TextStyle(
                                          fontSize: 10,
                                          color: palette.textMuted,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                                IconButton(
                                  onPressed: saving ? null : close,
                                  icon: const Icon(
                                    Icons.close_rounded,
                                    size: 18,
                                  ),
                                  color: palette.textSecondary,
                                  visualDensity: VisualDensity.compact,
                                ),
                              ],
                            ),
                          ),
                          Divider(height: 1, color: palette.border),
                          Expanded(
                            child: SingleChildScrollView(
                              padding: const EdgeInsets.fromLTRB(18, 16, 18, 8),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  field(
                                    key: const Key('mesh-instance-name'),
                                    controller: instanceNameController,
                                    label: '本机设备名称',
                                    hint: DaemonLauncher.defaultInstanceName(),
                                    tooltip:
                                        '本机在 EasyTier 组网中的节点名称，对端设备列表会显示此名称。'
                                        '留空表示沿用当前名称；首次安装默认取本机主机名。',
                                  ),
                                  field(
                                    key: const Key('mesh-network-name'),
                                    controller: nameController,
                                    label: '网络名称',
                                    hint: 'rea-home',
                                    tooltip:
                                        '同一虚拟内网的标识，网络名称与密钥一致的节点才会互相发现。'
                                        '示例：rea-home（公司内所有电脑 / 服务器填写相同名称）。',
                                  ),
                                  field(
                                    key: const Key('mesh-network-secret'),
                                    controller: secretController,
                                    label: '网络密钥（留空保持不变）',
                                    hint: '••••••',
                                    obscure: true,
                                    tooltip:
                                        '节点入网校验口令，必须与网络内其它节点完全一致。'
                                        '留空表示沿用当前密钥；示例：n3t-2024-secret。',
                                  ),
                                  field(
                                    key: const Key('mesh-virtual-ip'),
                                    controller: ipController,
                                    label: '本机虚拟 IP/CIDR',
                                    hint: '10.144.0.3/24',
                                    tooltip:
                                        '本机在虚拟内网中的地址与前缀长度，需在同一网段内唯一。'
                                        '示例：10.144.0.3/24（/24 表示 10.144.0.x 同网段）。',
                                  ),
                                  field(
                                    key: const Key('mesh-peers'),
                                    controller: peersController,
                                    label: '连接节点（中继 / 入口服务器）',
                                    hint: 'tcp://public.easytier.top:11010',
                                    minLines: 3,
                                    maxLines: 6,
                                    tooltip:
                                        '用于发现其它节点的中继 / 入口服务器地址，每行一个。'
                                        '公网节点直接填公共中继，纯内网组网填公司服务器地址。'
                                        '示例：tcp://public.easytier.top:11010 或 tcp://172.20.63.125:11010。',
                                  ),
                                  field(
                                    key: const Key('mesh-subnets'),
                                    controller: subnetsController,
                                    label: '发布的本地子网（可选，每行一个）',
                                    hint: '192.168.1.0/24',
                                    minLines: 2,
                                    maxLines: 4,
                                    tooltip:
                                        '把本机所在的真实局域网共享给其它节点访问，填写本地网段即可。'
                                        '示例：192.168.1.0/24（对端可直接访问 192.168.1.x 设备）。',
                                  ),
                                  Row(
                                    children: [
                                      const Expanded(
                                        child: Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.start,
                                          children: [
                                            Text('允许作为共享出口节点'),
                                            SizedBox(height: 3),
                                            Text(
                                              '开启后，同组网的其他 z-net 设备可直接选择本机作为出口，无需填写端口',
                                              style: TextStyle(fontSize: 11),
                                            ),
                                          ],
                                        ),
                                      ),
                                      ZnetSwitch(
                                        key: const Key('mesh-enable-exit-node'),
                                        value: enableExitNode,
                                        onChanged: (value) => setDialogState(
                                          () => enableExitNode = value,
                                        ),
                                      ),
                                    ],
                                  ),
                                  if (_sharingDeniesRemote)
                                    const Padding(
                                      padding: EdgeInsets.only(top: 6),
                                      child: Text(
                                        '全局 ACL 默认拒绝远端，请在「本机共享出口 → 访问控制」放行组网设备。',
                                        style: TextStyle(fontSize: 11),
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                          Divider(height: 1, color: palette.border),
                          Padding(
                            padding: const EdgeInsets.fromLTRB(18, 8, 18, 0),
                            child: Text(
                              error ?? '重新连接将中断当前组网连接及依赖它的出口。',
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: error == null
                                    ? palette.textSecondary
                                    : palette.amber,
                                fontSize: 12,
                              ),
                            ),
                          ),
                          Padding(
                            padding: const EdgeInsets.fromLTRB(18, 12, 18, 16),
                            child: FilledButton.icon(
                              key: const Key('mesh-save'),
                              onPressed: saving ? null : save,
                              icon: const Icon(Icons.link_rounded, size: 16),
                              label: Text(saving ? '保存中…' : '保存并连接'),
                              style: FilledButton.styleFrom(
                                minimumSize: const Size.fromHeight(40),
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            );
          },
        ),
      ),
      transitionBuilder: (dialogContext, animation, _, child) {
        final curved = CurvedAnimation(
          parent: animation,
          curve: Curves.easeOutCubic,
        );
        return SlideTransition(
          position: Tween<Offset>(
            begin: const Offset(1, 0),
            end: Offset.zero,
          ).animate(curved),
          child: FadeTransition(opacity: curved, child: child),
        );
      },
    );
  }

  Map<String, dynamic> get _sharingAcl =>
      DaemonProtocol.object(_status['sharing_acl'] ?? <String, dynamic>{});

  bool get _sharingDeniesRemote =>
      _sharingAcl['allow_any'] != true &&
      _stringList(_sharingAcl['peers']).isEmpty;

  ProbeKey _probeKey(Map<String, dynamic> peer) => (
    '${_status['network_name'] ?? ''}',
    _mobile ? '${peer['peer_id']}' : deviceId(peer),
    deviceIp(peer['vip']),
    _status['mesh_session'] ??
        _status['overlay_generation'] ??
        _status['virtual_ipv4'] ??
        0,
  );
  void _probePeers(Map<String, dynamic> status) {
    final peers = DaemonProtocol.objects(status['peers'] ?? []);
    final keys = peers
        .where(
          (p) =>
              (_mobile || _devices.allows(p)) &&
              deviceIp(p['vip']).isNotEmpty &&
              p['vip'] != '${status['virtual_ipv4']}'.split('/').first &&
              p['vip_conflict'] != true,
        )
        .map(_probeKey)
        .toList();
    if (status['overlay_enabled'] == false ||
        status['overlay_running'] == false ||
        status['overlay_snapshot_fresh'] == false ||
        status['vip_conflict'] == true) {
      _probes.clear();
      return;
    }
    _probes.reconcile(keys);
    if (_mobile) return;
    for (final key in keys) {
      final session = _probes.session(key);
      if (session == null || !_probes.due(key) || !_probing.add(session)) {
        continue;
      }
      unawaited(
        _client
            .discoverPeerExits(key.$3)
            .then<void>((data) {
              if (mounted && _probes.put(key, session, data)) {
                _updateState(() {});
              }
            })
            .catchError((Object _) {
              if (mounted && _probes.failed(key, session)) _updateState(() {});
            })
            .whenComplete(() => _probing.remove(session)),
      );
    }
  }

  Future<void> _manage(Map<String, dynamic> peer) async {
    if (!_canUsePeer(peer)) return;
    final key = _probeKey(peer);
    var session = _probes.session(key);
    if (session == null) return;
    final client = _client;
    bool current() =>
        mounted &&
        _client == client &&
        _canUsePeer(peer) &&
        _probes.session(key) == session;
    final catalog = _probes[key];
    final previous = DaemonProtocol.objects(catalog?['exits'] ?? []);
    var changed = false;
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        fullscreenDialog: true,
        builder: (_) => RemotePeerConsolePage(
          local: client,
          peer: peer,
          network: key.$1,
          credentials: client is MobileDaemonAdapter
              ? client.credentials
              : _mobile
              ? MobileCredentialStore()
              : null,
          port: _mobile
              ? peer['control_port'] ?? peer['remote_control_port']
              : catalog?['remote_control_port'],
          exits: previous,
          isCurrent: current,
          // Rebind only after a confirmed restart request, for this exact peer.
          resumeAfterRestart: () {
            if (!mounted || _client != client) return false;
            final active = _probes.session(key);
            if (active == null) return false;
            session = active;
            return true;
          },
          onChanged: () => changed = true,
        ),
      ),
    );
    if (!current() || !changed) return;
    if (_mobile) {
      await _refresh();
      return;
    }
    try {
      final fresh = await client.discoverPeerExits(key.$3);
      if (!current() || !_probes.put(key, session!, fresh)) return;
      _updateState(() {});
      final lines = [...await client.outboundList()];
      if (!current()) return;
      for (final exit in DaemonProtocol.objects(fresh['exits'] ?? [])) {
        if (previous.any(
              (e) => e['id'] == exit['id'] && e['port'] == exit['port'],
            ) ||
            lines.any(
              (e) => e['peer'] == key.$3 && e['port'] == exit['port'],
            )) {
          continue;
        }
        final base = '${peer['hostname']} · ${exit['name']}';
        var name = base;
        for (var n = 2; lines.any((e) => e['name'] == name); n++) {
          name = '$base $n';
        }
        if (!mounted || !current()) return;
        final ok = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: const Text('发现新的共享出口'),
            content: Text('$name · ${key.$3}:${exit['port']}'),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: const Text('暂不添加'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(ctx, true),
                child: const Text('一键添加为本机线路'),
              ),
            ],
          ),
        );
        if (!current()) return;
        if (ok == true) {
          if (exit['auth_required'] == true) {
            await _openOutboundDialog(
              peer: {
                ...peer,
                'suggested_port': exit['port'],
                'suggested_name': name,
              },
            );
            return;
          }
          await _action(
            () => client.createOutbound({
              'type': 'peer-exit',
              'peer': key.$3,
              'port': exit['port'],
              'name': name,
            }),
            (_) => '已添加本机线路',
          );
          lines.add({'name': name});
        }
      }
    } catch (e) {
      if (current()) _toast('刷新对端出口失败：$e');
    }
  }

  String _peerSpeedtestKey(Map<String, dynamic> peer) =>
      '${deviceId(peer)}|${deviceIp(peer['vip'])}';

  Future<void> _runPeerSpeedtest(Map<String, dynamic> peer) async {
    if (!_canUsePeer(peer)) return;
    final vip = deviceIp(peer['vip']);
    if (vip.isEmpty || _speedtestRunningKey != null) return;
    final key = _peerSpeedtestKey(peer);
    final client = _client;
    final seq = ++_speedtestSeq;
    _updateState(() => _speedtestRunningKey = key);
    try {
      final result = await client.netSpeedtest(vip);
      if (!mounted || seq != _speedtestSeq || !identical(client, _client)) {
        return;
      }
      if (!_canUsePeer(peer)) {
        _updateState(() => _speedtestRunningKey = null);
        return;
      }
      _updateState(() {
        _speedtestRunningKey = null;
        _speedtestResults[key] = {'data': result};
      });
    } catch (error) {
      if (!mounted || seq != _speedtestSeq || !identical(client, _client)) {
        return;
      }
      final message = error is DaemonException ? error.message : '$error';
      if (!_canUsePeer(peer)) {
        _updateState(() => _speedtestRunningKey = null);
        return;
      }
      _updateState(() {
        _speedtestRunningKey = null;
        _speedtestResults[key] = {'error': message};
      });
    }
  }

  Widget _peerSpeedtestSummary(
    ZnetPalette palette,
    String peerKey,
    String vip,
    Map<String, dynamic> entry,
  ) {
    final error = entry['error'] as String?;
    final data = entry['data'] as Map<String, dynamic>?;
    final errorColor = Theme.of(context).colorScheme.error;
    final String summary;
    if (error != null) {
      summary = '测速失败：$error';
    } else if (data != null) {
      final parts = <String>[];
      final up = (data['upload'] as Map?)?['mbps'];
      final down = (data['download'] as Map?)?['mbps'];
      final rtt = data['rtt'] as Map?;
      if (up is num) parts.add('↑ ${up.toStringAsFixed(1)} Mbps');
      if (down is num) parts.add('↓ ${down.toStringAsFixed(1)} Mbps');
      if (rtt is Map && rtt['avg_ms'] is num) {
        final avg = (rtt['avg_ms'] as num).toStringAsFixed(1);
        final jitter = rtt['jitter_ms'] is num
            ? ' (±${(rtt['jitter_ms'] as num).toStringAsFixed(1)})'
            : '';
        parts.add('RTT $avg ms$jitter');
      }
      summary = parts.isEmpty ? '测速完成' : parts.join(' · ');
    } else {
      return const SizedBox.shrink();
    }
    final isError = error != null;
    return Container(
      key: Key('peer-speedtest-result-$vip'),
      margin: const EdgeInsets.only(top: 6),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
      decoration: BoxDecoration(
        color: isError ? errorColor.withValues(alpha: 0.1) : palette.accentSoft,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(
          color: isError
              ? errorColor.withValues(alpha: 0.35)
              : palette.accentBorder,
        ),
      ),
      child: Row(
        children: [
          Icon(
            isError ? Icons.error_outline_rounded : Icons.speed_rounded,
            size: 13,
            color: isError ? errorColor : palette.accent,
          ),
          const SizedBox(width: 6),
          Expanded(
            child: Text(
              summary,
              style: monoStyle(
                fontSize: 10.5,
                color: isError ? errorColor : palette.textPrimary,
              ),
            ),
          ),
          InkWell(
            onTap: () => _updateState(() => _speedtestResults.remove(peerKey)),
            borderRadius: BorderRadius.circular(4),
            child: Padding(
              padding: const EdgeInsets.all(2),
              child: Icon(
                Icons.close_rounded,
                size: 13,
                color: palette.textMuted,
              ),
            ),
          ),
        ],
      ),
    );
  }

  String? _meshReportedLabel(Object? value) {
    if (value is! String) return null;
    final label = value.trim();
    return switch (label.toLowerCase()) {
      '' || '-' || 'unknown' => null,
      _ => label,
    };
  }

  bool _isSymmetricNat(String? type) => type?.toLowerCase() == 'symmetric';

  String _meshNatLabel(String? type) => switch (type?.toLowerCase()) {
    'symmetric' => '对称 NAT',
    'fullcone' => '完全锥形 NAT',
    'restrictedcone' => '地址受限 NAT',
    'portrestricted' || 'portrestrictedcone' => '端口受限 NAT',
    null => '未知',
    _ => type!,
  };

  Widget _mobileNetwork() {
    final peers = DaemonProtocol.objects(_status['peers'] ?? []);
    return _section(
      '网关与节点',
      _card(
        Material(
          type: MaterialType.transparency,
          child: Column(
            children: [
              if (peers.isEmpty) const Text('暂无可管理节点，请连接网关'),
              for (final peer in peers)
                ListTile(
                  title: Text('${peer['hostname'] ?? peer['peer_id']}'),
                  subtitle: Text('${peer['vip']}'),
                  trailing: const Icon(Icons.chevron_right),
                  onTap: _probes.session(_probeKey(peer)) == null
                      ? null
                      : () => _manage(peer),
                ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _network() {
    final palette = ZnetColors.of(context);
    final peers = _devices.peers;
    final devices = peers
        .where(
          (p) =>
              (!_onlyIssues || p['issue'] != null) &&
              [deviceId(p), p['hostname'], p['vip']].any(
                (v) =>
                    v != null &&
                    v.toString().toLowerCase().contains(
                      _deviceSearch.text.trim().toLowerCase(),
                    ),
              ),
        )
        .toList();
    final homes = _routes
        .where((route) => route['kind'] == 'home-subnet')
        .toList();
    final networkName = '${_status['network_name'] ?? ''}'.trim();
    final overlayError = '${_status['overlay_error'] ?? ''}'.trim();
    final overlayEnabled = _status['overlay_enabled'] != false;
    final stale =
        !_statusFresh ||
        (_status['overlay_running'] == true && !_devices.fresh);
    final overlayRunning =
        overlayEnabled &&
        !stale &&
        (_status['overlay_running'] ?? _status['overlay_wired']) == true;
    final peersConfig = _stringList(_status['peers_config']);
    final localNat = _meshReportedLabel(_status['nat_type']);
    final supportsProtection = _status['disable_sym_hole_punching'] is bool;
    final parsedStatus = DaemonStatus.fromJson(_status);
    final protectionEnabled = parsedStatus.disableSymHolePunching;
    final supportsLatencyFirst = _status['latency_first'] is bool;
    final latencyFirstEnabled = parsedStatus.latencyFirst;
    final supportsKcpProxy = _status['enable_kcp_proxy'] is bool;
    final kcpProxyEnabled = parsedStatus.enableKcpProxy;
    final overlayLabel = !overlayEnabled
        ? '组网已关闭'
        : stale
        ? '等待 EasyTier 刷新节点和路由'
        : overlayRunning
        ? 'EasyTier 已联通'
        : overlayError.isNotEmpty
        ? 'EasyTier 未联通'
        : 'EasyTier 未启动';
    final overlayColor = !overlayEnabled
        ? palette.textMuted
        : overlayRunning
        ? palette.accent
        : overlayError.isNotEmpty
        ? palette.amber
        : palette.textMuted;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (stale && _devices.readAt != null)
          Text('组网数据过期 · 上次读取 ${_clockLabel(_devices.readAt)}，暂停设备操作'),
        if (_meshSection == _MeshSection.topology) _networkMap(),
        if (_meshSection == _MeshSection.sharing)
          SharedExitsPanel(
            client: _client,
            status: _status,
            lines: _lines,
            busy: _busy || !_statusFresh,
            action: _action,
          ),
        if (_meshSection == _MeshSection.devices ||
            _meshSection == _MeshSection.advanced)
          _section(
            '本机虚拟 IP',
            _card(
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Container(
                        width: 36,
                        height: 36,
                        decoration: BoxDecoration(
                          color: palette.accentSoft,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: palette.accentBorder),
                        ),
                        child: Icon(
                          Icons.lan_outlined,
                          size: 17,
                          color: palette.accent,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(
                              '${_status['virtual_ipv4'] ?? '未分配'}',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: monoStyle(
                                fontSize: 15,
                                fontWeight: FontWeight.w600,
                                color: palette.textPrimary,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              () {
                                final instanceName =
                                    '${_status['instance_name'] ?? ''}'.trim();
                                return instanceName.isNotEmpty
                                    ? '$instanceName · EasyTier Mesh'
                                    : 'EasyTier Mesh';
                              }(),
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 10.5,
                                color: palette.textMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      if (networkName.isNotEmpty)
                        _pill('网络 $networkName', palette.accent),
                      _pill(overlayLabel, overlayColor),
                      if (peersConfig.isNotEmpty)
                        _microTag(
                          '已配置 ${peersConfig.length} 个节点',
                          palette.textSecondary,
                        ),
                    ],
                  ),
                  if (overlayEnabled && !overlayRunning) ...[
                    const SizedBox(height: 8),
                    Text(
                      overlayError.isNotEmpty
                          ? overlayError
                          : '点击右上角「配置组网」填写网络与节点',
                      style: TextStyle(
                        fontSize: 10.5,
                        color: overlayError.isNotEmpty
                            ? palette.amber
                            : palette.textMuted,
                      ),
                    ),
                  ],
                  const SizedBox(height: 12),
                  if (localNat != null) ...[
                    Text('本机 NAT 类型 · ${_meshNatLabel(localNat)}'),
                    const SizedBox(height: 8),
                  ],
                  if (_meshSection == _MeshSection.advanced) ...[
                    Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text('防扫端口保护（禁用对称 NAT 打洞）'),
                              const SizedBox(height: 3),
                              Text(
                                supportsProtection
                                    ? '公司和企业网络建议开启。家庭等宽松网络如需尝试对称 NAT 穿透，可关闭。'
                                    : '当前 daemon 版本未提供此设置。',
                                style: TextStyle(
                                  fontSize: 11,
                                  color: palette.textSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 12),
                        ZnetSwitch(
                          key: const Key('sym-hole-punching-protection'),
                          value: protectionEnabled,
                          onChanged:
                              _busy || !_statusFresh || !supportsProtection
                              ? null
                              : (protect) => _action(
                                  () => _client.setSymHolePunching(!protect),
                                  (_) => protect ? '已开启防扫端口保护' : '已关闭防扫端口保护',
                                ),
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
                              const Text('低延迟优先选路'),
                              const SizedBox(height: 3),
                              Text(
                                supportsLatencyFirst
                                    ? '让 EasyTier 优先考虑延迟选择路径。实际效果取决于当前网络，可随时关闭。'
                                    : '当前 daemon 版本未提供此设置。',
                                style: TextStyle(
                                  fontSize: 11,
                                  color: palette.textSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 12),
                        ZnetSwitch(
                          key: const Key('overlay-latency-first'),
                          value: latencyFirstEnabled,
                          onChanged:
                              _busy || !_statusFresh || !supportsLatencyFirst
                              ? null
                              : (enabled) => _action(
                                  () => _client.setLatencyFirst(enabled),
                                  (_) => enabled ? '已开启低延迟优先选路' : '已关闭低延迟优先选路',
                                ),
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
                              const Text('KCP 代理（enable_kcp_proxy）'),
                              const SizedBox(height: 3),
                              Text(
                                supportsKcpProxy
                                    ? '启用 EasyTier 的 KCP 代理选项。实际效果取决于链路状况，可随时关闭。'
                                    : '当前 daemon 版本未提供此设置。',
                                style: TextStyle(
                                  fontSize: 11,
                                  color: palette.textSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                        const SizedBox(width: 12),
                        ZnetSwitch(
                          key: const Key('overlay-kcp-proxy'),
                          value: kcpProxyEnabled,
                          onChanged: _busy || !_statusFresh || !supportsKcpProxy
                              ? null
                              : (enabled) => _action(
                                  () => _client.setKcpProxy(enabled),
                                  (_) =>
                                      enabled ? '已开启 KCP 代理加速' : '已关闭 KCP 代理加速',
                                ),
                        ),
                      ],
                    ),
                  ],
                  ...() {
                    final localVipRaw = '${_status['virtual_ipv4'] ?? ''}'
                        .trim();
                    final localIp = localVipRaw.split('/').first.trim();
                    final others = peers
                        .where(
                          (p) =>
                              localIp.isNotEmpty &&
                              deviceIp(p['vip']) == localIp,
                        )
                        .map(
                          (p) =>
                              '${p['hostname'] ?? '未命名设备'} · ID ${deviceId(p).isEmpty ? '未知' : deviceId(p)}',
                        )
                        .toList();
                    if (others.isEmpty && _status['vip_conflict'] != true) {
                      return const <Widget>[];
                    }
                    final bannerColor = Theme.of(context).colorScheme.error;
                    final bannerText =
                        '本机虚拟 IP $localIp 存在冲突。${others.isEmpty ? '' : '同地址设备 ${others.join('、')}。'}请核对节点 ID 并在「配置组网」中分配不同地址。';
                    return <Widget>[
                      const SizedBox(height: 10),
                      Container(
                        key: const Key('vip-conflict-banner'),
                        width: double.infinity,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: bannerColor.withValues(alpha: 0.12),
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(
                            color: bannerColor.withValues(alpha: 0.45),
                          ),
                        ),
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Icon(
                              Icons.warning_amber_rounded,
                              size: 16,
                              color: bannerColor,
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                bannerText,
                                style: TextStyle(
                                  fontSize: 11.5,
                                  color: bannerColor,
                                  height: 1.35,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ];
                  }(),
                ],
              ),
            ),
          ),
        if (_meshSection == _MeshSection.devices) ...[
          Wrap(
            spacing: 12,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              SizedBox(
                width: 240,
                child: TextFormField(
                  key: const Key('device-search'),
                  controller: _deviceSearch,
                  decoration: const InputDecoration(
                    prefixIcon: Icon(Icons.search),
                    hintText: '搜索设备、IP 或节点 ID',
                  ),
                  onChanged: (_) => _updateState(() {}),
                ),
              ),
              FilterChip(
                label: Text('异常 $_meshIssueCount'),
                selected: _onlyIssues,
                onSelected: (v) => _updateState(() => _onlyIssues = v),
              ),
              TextButton.icon(
                onPressed: () =>
                    _updateState(() => _meshSection = _MeshSection.topology),
                icon: const Icon(Icons.hub_outlined, size: 16),
                label: const Text('返回拓扑'),
              ),
            ],
          ),
          const SizedBox(height: 12),
          _section(
            '对端设备',
            devices.isEmpty
                ? _card(
                    Text(
                      peers.isNotEmpty
                          ? '没有匹配的设备'
                          : overlayEnabled
                          ? '暂无对端设备'
                          : '组网已关闭，开启上方开关即可重新连接',
                      style: TextStyle(
                        fontSize: 11.5,
                        color: palette.textMuted,
                      ),
                    ),
                  )
                : _card(
                    Column(
                      children: devices.asMap().entries.map((entry) {
                        final peer = entry.value;
                        final kind = peer['route_kind'] ?? peer['cost'];
                        final relay = kind == 'relay';
                        final pending = stale || peer['path_pending'] == true;
                        final hop = peer['route_next_hop_id'];
                        final next = hop == null
                            ? null
                            : peers
                                  .where((p) => deviceId(p) == hop.toString())
                                  .firstOrNull;
                        final via = relay
                            ? next == null
                                  ? ' · 下一跳未知'
                                  : pending
                                  ? ' · ${next['hostname'] ?? hop} ${next['offline'] == true ? '已离线' : '待确认'}'
                                  : ' · 经 ${next['hostname'] ?? hop}'
                            : '';
                        final stamp = peer['last_read_at'];
                        final last = stamp is int
                            ? _clockLabel(
                                DateTime.fromMillisecondsSinceEpoch(stamp),
                              )
                            : '未知';
                        final peerNat = _meshReportedLabel(peer['nat_type']);
                        final protocol = _meshReportedLabel(
                          peer['tunnel_proto'],
                        );
                        final ms = peer['latency_ms'];
                        final symmetric =
                            _isSymmetricNat(localNat) ||
                            _isSymmetricNat(peerNat);
                        final direct = kind == 'direct' || kind == 'p2p';
                        final linkLabel = pending
                            ? '路径待确认'
                            : direct
                            ? 'P2P 直连'
                            : relay
                            ? '经中继'
                            : '连接方式未知';
                        final String? result;
                        if (pending) {
                          result = '上次读取 $last，当前路径待确认';
                        } else if (direct) {
                          result = 'P2P 直连成功';
                        } else if (relay &&
                            symmetric &&
                            supportsProtection &&
                            protectionEnabled) {
                          final router = _isSymmetricNat(localNat)
                              ? '本机'
                              : '对端';
                          result =
                              '已启用防扫描保护，对称 NAT 打洞已禁用，当前路径经中继。'
                              '如需直连，可在$router 的路由器开启 UPnP 或配置端口映射，也可在允许穿透的网络中关闭防扫描保护。';
                        } else if (relay) {
                          result = '当前通过中继连接。';
                        } else {
                          result = null;
                        }
                        final selectable =
                            peer['identity_unknown'] != true &&
                            deviceId(peer).isNotEmpty;
                        final expanded =
                            selectable && deviceId(peer) == _deviceDetails;
                        return InkWell(
                          key: selectable
                              ? Key('device-row-${deviceId(peer)}')
                              : null,
                          onTap: selectable ? () => _revealDevice(peer) : null,
                          child: Container(
                            padding: const EdgeInsets.fromLTRB(14, 11, 14, 11),
                            decoration: BoxDecoration(
                              border: entry.key == 0
                                  ? null
                                  : Border(
                                      top: BorderSide(color: palette.border),
                                    ),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                Row(
                                  children: [
                                    Icon(
                                      Icons.devices_rounded,
                                      size: 16,
                                      color: palette.textSecondary,
                                    ),
                                    const SizedBox(width: 10),
                                    Expanded(
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          Text(
                                            '${peer['hostname'] ?? '未命名设备'}',
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: TextStyle(
                                              fontSize: 12.5,
                                              fontWeight: FontWeight.w600,
                                              color: palette.textPrimary,
                                            ),
                                          ),
                                          const SizedBox(height: 2),
                                          Text(
                                            '${peer['vip'] ?? '无虚拟 IP'} · #${deviceId(peer)}$via',
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: monoStyle(
                                              fontSize: 10,
                                              color: palette.textMuted,
                                            ),
                                          ),
                                          const SizedBox(height: 4),
                                          Wrap(
                                            spacing: 8,
                                            runSpacing: 4,
                                            crossAxisAlignment:
                                                WrapCrossAlignment.center,
                                            children: [
                                              _pill(
                                                linkLabel,
                                                relay
                                                    ? palette.amber
                                                    : direct
                                                    ? palette.accent
                                                    : palette.textMuted,
                                              ),
                                              Text(
                                                '对端 NAT 类型 · ${_meshNatLabel(peerNat)}',
                                              ),
                                              if (protocol != null)
                                                Text(protocol.toUpperCase()),
                                              if (peer['issue'] != null)
                                                _pill(
                                                  peer['issue'].toString(),
                                                  palette.amber,
                                                ),
                                              if (ms != null)
                                                Text(
                                                  '${pending ? '上次 ' : ''}$ms ms',
                                                  style: monoStyle(
                                                    fontSize: 10.5,
                                                    color: latencyColor(
                                                      context,
                                                      ms,
                                                    ),
                                                  ),
                                                ),
                                            ],
                                          ),
                                          if (result != null)
                                            Padding(
                                              padding: const EdgeInsets.only(
                                                top: 4,
                                              ),
                                              child: Text(
                                                result,
                                                style: TextStyle(
                                                  fontSize: 11,
                                                  color: palette.textSecondary,
                                                ),
                                              ),
                                            ),
                                          if (_speedtestResults[_peerSpeedtestKey(
                                                peer,
                                              )] !=
                                              null)
                                            _peerSpeedtestSummary(
                                              palette,
                                              _peerSpeedtestKey(peer),
                                              '${peer['vip'] ?? ''}'.trim(),
                                              _speedtestResults[_peerSpeedtestKey(
                                                peer,
                                              )]!,
                                            ),
                                        ],
                                      ),
                                    ),
                                    if ('${peer['vip'] ?? ''}'
                                        .trim()
                                        .isNotEmpty) ...[
                                      const SizedBox(width: 8),
                                      Builder(
                                        builder: (_) {
                                          final vip = '${peer['vip'] ?? ''}'
                                              .trim();
                                          final peerKey = _peerSpeedtestKey(
                                            peer,
                                          );
                                          final isThisRunning =
                                              _speedtestRunningKey == peerKey;
                                          final anyRunning =
                                              _speedtestRunningKey != null;
                                          return TextButton.icon(
                                            key: Key('peer-speedtest-$vip'),
                                            onPressed:
                                                (!overlayRunning ||
                                                    anyRunning ||
                                                    !_canUsePeer(peer))
                                                ? null
                                                : () => _runPeerSpeedtest(peer),
                                            icon: isThisRunning
                                                ? SizedBox(
                                                    width: 12,
                                                    height: 12,
                                                    child:
                                                        CircularProgressIndicator(
                                                          strokeWidth: 1.8,
                                                          color: palette.accent,
                                                        ),
                                                  )
                                                : const Icon(
                                                    Icons.speed_rounded,
                                                    size: 15,
                                                  ),
                                            label: Text(
                                              isThisRunning ? '测速中' : '测速',
                                              style: const TextStyle(
                                                fontSize: 11.5,
                                              ),
                                            ),
                                          );
                                        },
                                      ),
                                      Builder(
                                        builder: (_) {
                                          final key = _probeKey(peer);
                                          final port =
                                              _probes[key]?['remote_control_port'];
                                          final enabled =
                                              overlayRunning &&
                                              _canUsePeer(peer) &&
                                              _probes.session(key) != null;
                                          return port is int
                                              ? TextButton(
                                                  key: Key(
                                                    'peer-manage-${key.$3}',
                                                  ),
                                                  onPressed: enabled
                                                      ? () => _manage(peer)
                                                      : null,
                                                  child: const Text('管理'),
                                                )
                                              : IconButton(
                                                  key: Key(
                                                    'peer-manual-${key.$3}',
                                                  ),
                                                  tooltip: '手动管理（输入端口）',
                                                  onPressed: enabled
                                                      ? () => _manage(peer)
                                                      : null,
                                                  icon: const Icon(
                                                    Icons.settings_remote,
                                                    size: 17,
                                                  ),
                                                );
                                        },
                                      ),
                                    ],
                                  ],
                                ),
                                if (expanded) _devicePanel(peer),
                              ],
                            ),
                          ),
                        );
                      }).toList(),
                    ),
                    padding: EdgeInsets.zero,
                  ),
          ),
        ],
        if (_meshSection == _MeshSection.advanced)
          _section(
            '家庭子网',
            homes.isEmpty
                ? _card(
                    Text(
                      '暂无家庭子网',
                      style: TextStyle(
                        fontSize: 11.5,
                        color: palette.textMuted,
                      ),
                    ),
                  )
                : _card(
                    Column(
                      children: homes.asMap().entries.map((entry) {
                        final route = entry.value;
                        return Container(
                          padding: const EdgeInsets.fromLTRB(14, 11, 14, 11),
                          decoration: BoxDecoration(
                            border: entry.key == 0
                                ? null
                                : Border(
                                    top: BorderSide(color: palette.border),
                                  ),
                          ),
                          child: Row(
                            children: [
                              Icon(
                                Icons.home_outlined,
                                size: 16,
                                color: palette.textSecondary,
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  '${route['cidr']}',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: monoStyle(
                                    fontSize: 12,
                                    color: palette.textPrimary,
                                  ),
                                ),
                              ),
                              Text(
                                '经 ${route['via_vip'] ?? route['via_peer']}',
                                style: monoStyle(
                                  fontSize: 10,
                                  color: palette.textMuted,
                                ),
                              ),
                            ],
                          ),
                        );
                      }).toList(),
                    ),
                  ),
          ),
      ],
    );
  }
}

typedef PanelAction =
    Future<void> Function(
      Future<Map<String, dynamic>> Function(),
      String Function(Map<String, dynamic>),
    );

class SharedExitsPanel extends StatefulWidget {
  const SharedExitsPanel({
    super.key,
    required this.client,
    required this.status,
    required this.lines,
    required this.busy,
    required this.action,
    this.remoteMode = false,
    this.remoteControlPort,
    this.onExit,
    this.onAcl,
  });
  final DaemonClient client;
  final Map<String, dynamic> status;
  final List<Map<String, dynamic>> lines;
  final bool busy, remoteMode;
  final int? remoteControlPort;
  final PanelAction action;
  final void Function(String, Map<String, dynamic>?)? onExit;
  final ValueChanged<Map<String, dynamic>>? onAcl;
  @override
  State<SharedExitsPanel> createState() => _SharedExitsState();
}

class _SharedExitsState extends State<SharedExitsPanel> with _PanelStyle {
  Map<String, dynamic> get _status => widget.status;
  List<Map<String, dynamic>> get _lines => widget.lines;
  bool get _busy => widget.busy;
  PanelAction get _action => widget.action;
  bool _reserved(int port) =>
      port == 10798 ||
      port == widget.remoteControlPort ||
      port == _status['remote_control']?['port'];
  void _toast(String msg) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  Future<Map<String, dynamic>> _upsert(Map<String, dynamic> exit) async {
    final callback = widget.onExit;
    final result = await widget.client.sharedExitUpsert(exit);
    callback?.call(exit['id'], exit);
    return result;
  }

  Future<Map<String, dynamic>> _delete(String id) async {
    final callback = widget.onExit;
    final result = await widget.client.sharedExitDelete(id);
    callback?.call(id, null);
    return result;
  }

  Future<Map<String, dynamic>> _setAcl(
    Map<String, dynamic> acl, {
    required bool keepPassword,
  }) async {
    final callback = widget.onAcl;
    final result = await widget.client.sharingAclSet(
      acl,
      keepPassword: keepPassword,
    );
    callback?.call({
      for (final item in acl.entries)
        if (item.key != 'password') item.key: item.value,
      'auth_required': keepPassword || acl['username'] != null,
    });
    return result;
  }

  @override
  Widget build(BuildContext context) => _sharedExitsSection();
  List<String> _stringList(Object? value) => value is List
      ? value
            .map((item) => '$item'.trim())
            .where((item) => item.isNotEmpty)
            .toList()
      : const <String>[];

  List<String> _splitLines(String raw) => raw
      .split('\n')
      .map((line) => line.trim())
      .where((line) => line.isNotEmpty)
      .toList();

  Map<String, dynamic> get _sharingAcl =>
      DaemonProtocol.object(_status['sharing_acl'] ?? <String, dynamic>{});

  String _sharingAclSummary() {
    if (widget.remoteMode && !_status.containsKey('sharing_acl')) {
      return '节点未返回 ACL，编辑将全量替换';
    }
    final acl = _sharingAcl;
    final peers = _stringList(acl['peers']);
    final allowLoopback = acl['allow_loopback'] != false;
    final policy = acl['allow_any'] == true
        ? '允许全部组网设备'
        : peers.isNotEmpty
        ? '白名单 ${peers.length} 条${allowLoopback ? '，允许本机回环' : ''}'
        : allowLoopback
        ? '仅本机回环（远端无法连接）'
        : '拒绝所有连接';
    final auth = acl['auth_required'] == true;
    return '$policy · ${auth ? '要求账密认证' : '无需账密认证'}';
  }

  Future<void> _openSharingAclDialog() async {
    final acl = _sharingAcl;
    var allowAny = !widget.remoteMode && acl['allow_any'] == true;
    var allowLoopback = acl['allow_loopback'] != false;
    var peers = _stringList(acl['peers']).join('\n');
    var username = '${acl['username'] ?? ''}';
    final hadAuth = acl['auth_required'] == true;
    var password = '';
    String? error;
    var saving = false;
    final origin = widget.client;
    final session = (_status['instance_id'], _status['mesh_session']);
    final initial = (allowAny, allowLoopback, peers, username, password);
    var closing = false;
    Future<void> close(BuildContext ctx) async {
      if (saving || closing) return;
      closing = true;
      final discard =
          initial == (allowAny, allowLoopback, peers, username, password) ||
          await confirmDiscardChanges(ctx);
      closing = false;
      if (discard && ctx.mounted) Navigator.pop(ctx);
    }

    await showDialog<void>(
      barrierDismissible: false,
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (dialogContext, update) => PopScope(
          canPop: false,
          onPopInvokedWithResult: (popped, _) {
            if (!popped) close(dialogContext);
          },
          child: AbsorbPointer(
            absorbing: saving,
            child: AlertDialog(
              key: const Key('sharing-acl-dialog'),
              title: const Text(
                '全局访问控制（ACL）',
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
              ),
              content: SizedBox(
                width: 400,
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (widget.remoteMode &&
                          !_status.containsKey('sharing_acl'))
                        const Text('节点未返回原 ACL。保存会替换全部访问规则和认证设置。'),
                      if (!widget.remoteMode)
                        Row(
                          children: [
                            const Expanded(child: Text('允许全部组网设备')),
                            ZnetSwitch(
                              key: const Key('sharing-acl-allow-any'),
                              value: allowAny,
                              onChanged: (value) =>
                                  update(() => allowAny = value),
                            ),
                          ],
                        ),
                      Row(
                        children: [
                          const Expanded(child: Text('允许本机回环')),
                          ZnetSwitch(
                            key: const Key('sharing-acl-allow-loopback'),
                            value: allowLoopback,
                            onChanged: (value) =>
                                update(() => allowLoopback = value),
                          ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      TextFormField(
                        key: const Key('sharing-acl-peers'),
                        initialValue: peers,
                        minLines: 2,
                        maxLines: 4,
                        decoration: const InputDecoration(
                          labelText: '对端 IP/CIDR 白名单',
                          hintText: '每行一个 IP 或 CIDR',
                        ),
                        onChanged: (value) => peers = value,
                      ),
                      const SizedBox(height: 12),
                      TextFormField(
                        key: const Key('sharing-acl-username'),
                        initialValue: username,
                        decoration: const InputDecoration(labelText: '用户名（可选）'),
                        onChanged: (value) => username = value,
                      ),
                      const SizedBox(height: 12),
                      TextFormField(
                        key: const Key('sharing-acl-password'),
                        obscureText: true,
                        decoration: InputDecoration(
                          labelText: '密码（可选）',
                          helperText: hadAuth ? '留空保持当前密码；清空用户名可关闭认证' : null,
                        ),
                        onChanged: (value) => password = value,
                      ),
                      error != null
                          ? Text(
                              error!,
                              style: TextStyle(
                                color: Theme.of(
                                  dialogContext,
                                ).colorScheme.error,
                              ),
                            )
                          : const SizedBox.shrink(),
                    ],
                  ),
                ),
              ),
              actions: [
                TextButton(
                  onPressed: saving ? null : () => close(dialogContext),
                  child: const Text('取消'),
                ),
                FilledButton(
                  key: const Key('save-sharing-acl'),
                  onPressed: saving
                      ? null
                      : () async {
                          if (saving ||
                              !mounted ||
                              origin != widget.client ||
                              session !=
                                  (
                                    _status['instance_id'],
                                    _status['mesh_session'],
                                  ) ||
                              _busy) {
                            update(() => error = '设备状态已变化或暂不可用，请刷新后重试');
                            return;
                          }
                          final user = username.trim();
                          final keepPassword =
                              hadAuth && user.isNotEmpty && password.isEmpty;
                          if (!keepPassword &&
                              user.isEmpty != password.isEmpty) {
                            update(() => error = '请同时填写用户名和密码');
                            return;
                          }
                          update(() {
                            saving = true;
                            error = null;
                          });
                          var saved = false;
                          await _action(
                            () => _setAcl({
                              'allow_any': allowAny,
                              'allow_loopback': allowLoopback,
                              'peers': _splitLines(peers),
                              if (user.isNotEmpty) 'username': user,
                              if (password.isNotEmpty) 'password': password,
                            }, keepPassword: keepPassword),
                            (_) {
                              saved = true;
                              return '全局共享 ACL 已更新';
                            },
                          );
                          if (!dialogContext.mounted) return;
                          if (saved) {
                            Navigator.pop(dialogContext);
                          } else {
                            update(() {
                              saving = false;
                              error = '未能确认保存，请检查连接与权限后重试';
                            });
                          }
                        },
                  child: Text(saving ? '正在保存…' : '保存并热生效'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Future<void> _openSharedExitDialog({Map<String, dynamic>? existing}) async {
    final choices = _lines
        .where((line) => line['type'] != 'peer-exit')
        .toList();
    final originalOutbound = existing?['outbound'] as String?;
    if (choices.isEmpty && originalOutbound == null) return;
    final unavailable =
        originalOutbound != null &&
        !choices.any((line) => line['name'] == originalOutbound);
    var outbound = originalOutbound ?? '${choices.first['name']}';
    var name = '${existing?['name'] ?? outbound}';
    final used = DaemonProtocol.objects(_status['shared_exits'] ?? []);
    var nextPort = 10802;
    while (_reserved(nextPort) ||
        nextPort == DaemonProtocol.speedtestPort ||
        used.any((item) => item['port'] == nextPort)) {
      nextPort++;
    }
    var port = '${existing?['port'] ?? nextPort}';
    String? error;
    var allowed = _stringList(existing?['allowed_peers']).join(', ');
    var saving = false;
    final origin = widget.client;
    final session = (_status['instance_id'], _status['mesh_session']);
    final initial = (outbound, name, port, allowed);
    var closing = false;
    Future<void> close(BuildContext ctx) async {
      if (saving || closing) return;
      closing = true;
      final discard =
          initial == (outbound, name, port, allowed) ||
          await confirmDiscardChanges(ctx);
      closing = false;
      if (discard && ctx.mounted) Navigator.pop(ctx);
    }

    await showDialog<void>(
      barrierDismissible: false,
      context: context,
      builder: (dialogContext) => StatefulBuilder(
        builder: (dialogContext, update) => PopScope(
          canPop: false,
          onPopInvokedWithResult: (popped, _) {
            if (!popped) close(dialogContext);
          },
          child: AbsorbPointer(
            absorbing: saving,
            child: AlertDialog(
              key: const Key('shared-exit-dialog'),
              title: Text(
                existing == null ? '新增共享出口' : '编辑共享出口',
                style: const TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w600,
                ),
              ),
              content: SizedBox(
                width: 400,
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      error != null
                          ? Text(
                              error!,
                              style: TextStyle(
                                color: Theme.of(
                                  dialogContext,
                                ).colorScheme.error,
                              ),
                            )
                          : const SizedBox.shrink(),
                      DropdownButtonFormField<String>(
                        key: const Key('shared-exit-outbound'),
                        isExpanded: true,
                        initialValue: outbound,
                        decoration: const InputDecoration(labelText: '本机线路'),
                        items: [
                          if (unavailable)
                            DropdownMenuItem(
                              value: originalOutbound,
                              child: Text('$originalOutbound（当前不可用）'),
                            ),
                          for (final line in choices)
                            DropdownMenuItem(
                              value: '${line['name']}',
                              child: Text('${line['name']}'),
                            ),
                        ],
                        onChanged: (value) => update(() {
                          if (value != null) {
                            outbound = value;
                            if (existing == null) name = value;
                          }
                        }),
                      ),
                      const SizedBox(height: 12),
                      TextFormField(
                        key: ValueKey('shared-exit-name-$outbound'),
                        initialValue: name,
                        decoration: const InputDecoration(labelText: '共享名称'),
                        onChanged: (value) => name = value,
                      ),
                      const SizedBox(height: 12),
                      TextFormField(
                        key: const Key('shared-exit-port'),
                        initialValue: port,
                        keyboardType: TextInputType.number,
                        decoration: const InputDecoration(labelText: '组网端口'),
                        onChanged: (value) => port = value,
                      ),
                      const SizedBox(height: 12),
                      TextFormField(
                        key: const Key('shared-exit-peers'),
                        initialValue: allowed,
                        decoration: const InputDecoration(
                          labelText: '允许访问的对端 VIP（可选）',
                          hintText: '填写对端 VIP，多个用逗号分隔',
                          helperText: '留空遵循全局共享 ACL',
                        ),
                        onChanged: (value) => allowed = value,
                      ),
                    ],
                  ),
                ),
              ),
              actions: [
                TextButton(
                  onPressed: saving ? null : () => close(dialogContext),
                  child: const Text('取消'),
                ),
                FilledButton(
                  key: const Key('save-shared-exit'),
                  onPressed: saving
                      ? null
                      : () async {
                          if (saving ||
                              !mounted ||
                              origin != widget.client ||
                              session !=
                                  (
                                    _status['instance_id'],
                                    _status['mesh_session'],
                                  ) ||
                              _busy) {
                            update(() => error = '设备状态已变化或暂不可用，请刷新后重试');
                            return;
                          }
                          final selectedPort = int.tryParse(port.trim());
                          final peers = allowed
                              .split(RegExp(r'[,\s]+'))
                              .where((value) => value.isNotEmpty)
                              .toList();
                          if (selectedPort != null &&
                              _reserved(selectedPort) &&
                              (selectedPort != existing?['port'] ||
                                  widget.remoteMode)) {
                            update(() => error = '端口已为节点远程管理保留，请更换端口');
                            return;
                          }
                          if (name.trim().isEmpty ||
                              selectedPort == null ||
                              selectedPort < 1 ||
                              selectedPort > 65535 ||
                              (selectedPort == DaemonProtocol.speedtestPort &&
                                  selectedPort != existing?['port']) ||
                              selectedPort == 10800 ||
                              selectedPort == 10801 ||
                              peers.any(
                                (value) =>
                                    InternetAddress.tryParse(value) == null,
                              )) {
                            update(() => error = '请填写有效的名称、端口和对端 VIP');
                            return;
                          }
                          if (widget.remoteMode &&
                              existing != null &&
                              !existing.containsKey('allowed_peers') &&
                              peers.isEmpty) {
                            update(() => error = '节点未返回原白名单，请明确填写允许的 VIP 后再替换');
                            return;
                          }
                          final baseId = '$outbound-$selectedPort';
                          var id = '${existing?['id'] ?? baseId}';
                          if (existing == null) {
                            var suffix = 2;
                            while (used.any((item) => item['id'] == id)) {
                              id = '$baseId-${suffix++}';
                            }
                          }
                          update(() {
                            saving = true;
                            error = null;
                          });
                          var saved = false;
                          await _action(
                            () => _upsert({
                              'id': id,
                              'name': name.trim(),
                              'outbound': outbound,
                              'port': selectedPort,
                              'enabled': existing?['enabled'] != false,
                              'allowed_peers': peers,
                            }),
                            (_) {
                              saved = true;
                              return existing == null ? '已新增共享出口' : '共享出口已更新';
                            },
                          );
                          if (!dialogContext.mounted) return;
                          if (saved) {
                            Navigator.pop(dialogContext);
                          } else {
                            update(() {
                              saving = false;
                              error = '未能确认保存，请检查连接与权限后重试';
                            });
                          }
                        },
                  child: Text(saving ? '正在保存…' : '保存并热生效'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _sharedExitsSection() {
    final palette = ZnetColors.of(context);
    final exits = DaemonProtocol.objects(_status['shared_exits'] ?? []);
    final statuses = {
      for (final status in DaemonProtocol.objects(
        _status['shared_exit_status'] ?? [],
      ))
        status['id']: status,
    };
    final builtInEnabled = _status['enable_exit_node'] == true;
    final defaultStatus = builtInEnabled ? statuses['default'] : null;
    final discoveryError = _status['discovery_error'];
    final runtimeStyle = TextStyle(fontSize: 11, color: palette.textSecondary);

    String listenerRuntime(
      Map<String, dynamic>? status, {
      bool enabled = true,
    }) {
      final error = status?['error'];
      if (error is String && error.isNotEmpty) return '监听异常：$error';
      if (status?['running'] == true) {
        return '运行中 ${status?['listen_addr'] ?? ''}'.trimRight();
      }
      return enabled ? '未运行' : '已停用';
    }

    final exitList = exits.isEmpty
        ? _card(
            Text(
              widget.remoteMode
                  ? '暂无可见出口，可新增共享出口。'
                  : '尚未共享本机线路，点击右上角「新增共享出口」可将本机直连或 atrust 等线路共享给同组网设备。',
              style: TextStyle(fontSize: 12.5, color: palette.textMuted),
            ),
          )
        : _card(
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ...exits.map((exit) {
                  final peers = exit['allowed_peers'] is List
                      ? exit['allowed_peers'] as List
                      : const [];
                  final runtime =
                      widget.remoteMode && statuses[exit['id']] == null
                      ? '节点未返回监听状态'
                      : listenerRuntime(
                          statuses[exit['id']],
                          enabled: exit['enabled'] != false,
                        );
                  return Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                '${exit['name']}',
                                style: TextStyle(
                                  color: palette.textPrimary,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                '${exit['outbound']}  ·  :${exit['port']}  ·  ${!exit.containsKey('allowed_peers')
                                    ? '白名单未知'
                                    : peers.isEmpty
                                    ? '遵循全局 ACL'
                                    : '仅 ${peers.length} 台白名单设备'}',
                                style: TextStyle(
                                  color: palette.textSecondary,
                                  fontSize: 11,
                                ),
                              ),
                              Text(runtime, style: runtimeStyle),
                            ],
                          ),
                        ),
                        IconButton(
                          key: Key('shared-exit-edit-${exit['id']}'),
                          tooltip: '编辑',
                          icon: const Icon(Icons.edit_outlined, size: 18),
                          onPressed: _busy
                              ? null
                              : () => _openSharedExitDialog(existing: exit),
                        ),
                        if (!widget.remoteMode ||
                            exit.containsKey('allowed_peers'))
                          ZnetSwitch(
                            key: Key('shared-exit-toggle-${exit['id']}'),
                            value: exit['enabled'] != false,
                            onChanged: (value) {
                              if (value &&
                                  widget.remoteMode &&
                                  _reserved(exit['port'])) {
                                _toast('该端口已为节点远程管理保留');
                                return;
                              }
                              _action(
                                () => _upsert({...exit, 'enabled': value}),
                                (_) => '共享出口已更新',
                              );
                            },
                          ),
                        IconButton(
                          key: Key('shared-exit-delete-${exit['id']}'),
                          icon: const Icon(Icons.delete_outline, size: 18),
                          onPressed: _busy
                              ? null
                              : () async {
                                  final origin = widget.client;
                                  final session = (
                                    _status['instance_id'],
                                    _status['mesh_session'],
                                  );
                                  final previous = jsonEncode(exit);
                                  final ok = await showDialog<bool>(
                                    context: context,
                                    builder: (ctx) => AlertDialog(
                                      title: const Text('删除共享出口？'),
                                      content: Text(
                                        '删除“${exit['name']}”后，其他设备将无法再使用此出口。',
                                      ),
                                      actions: [
                                        TextButton(
                                          onPressed: () =>
                                              Navigator.pop(ctx, false),
                                          child: const Text('取消'),
                                        ),
                                        FilledButton(
                                          key: const Key(
                                            'confirm-delete-share',
                                          ),
                                          onPressed: () =>
                                              Navigator.pop(ctx, true),
                                          child: const Text('确认删除'),
                                        ),
                                      ],
                                    ),
                                  );
                                  if (ok != true ||
                                      !mounted ||
                                      _busy ||
                                      origin != widget.client ||
                                      session !=
                                          (
                                            _status['instance_id'],
                                            _status['mesh_session'],
                                          ) ||
                                      !DaemonProtocol.objects(
                                        _status['shared_exits'] ?? [],
                                      ).any(
                                        (row) =>
                                            row['id'] == exit['id'] &&
                                            jsonEncode(row) == previous,
                                      )) {
                                    return;
                                  }
                                  await _action(
                                    () => _delete('${exit['id']}'),
                                    (_) => '已删除共享出口',
                                  );
                                },
                        ),
                      ],
                    ),
                  );
                }),
              ],
            ),
          );
    return _section(
      widget.remoteMode ? '节点共享出口' : '本机共享出口',
      Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _card(
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('全局访问控制（ACL）'),
                      Text(
                        _sharingAclSummary(),
                        style: TextStyle(
                          fontSize: 11,
                          color: palette.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
                TextButton(
                  key: const Key('edit-sharing-acl'),
                  onPressed: _busy ? null : _openSharingAclDialog,
                  child: const Text('编辑'),
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),
          if (!widget.remoteMode && (builtInEnabled || exits.isNotEmpty)) ...[
            _card(
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    discoveryError is String && discoveryError.isNotEmpty
                        ? '出口发现异常：$discoveryError'
                        : '出口发现：${_status['discovery_running'] == true ? '运行中' : '未运行'}',
                    style: runtimeStyle,
                  ),
                  if (defaultStatus != null)
                    Text(
                      '默认直连出口 · ${listenerRuntime(defaultStatus)}',
                      style: runtimeStyle,
                    ),
                ],
              ),
            ),
            const SizedBox(height: 8),
          ],
          exitList,
        ],
      ),
      action: TextButton.icon(
        key: const Key('add-shared-exit'),
        onPressed: _busy ? null : _openSharedExitDialog,
        icon: const Icon(Icons.add, size: 16),
        label: const Text('新增共享出口'),
      ),
    );
  }
}
