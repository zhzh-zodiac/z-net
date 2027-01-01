part of '../app.dart';

enum _MeshSection {
  topology('网络拓扑'),
  devices('设备管理'),
  sharing('共享出口'),
  advanced('组网设置');

  const _MeshSection(this.label);
  final String label;
}

extension _MeshState on _DashboardState {
  void _invalidateMeshReads() {
    _probes.clear();
    _speedtestSeq++;
    _speedtestRunningKey = null;
    _speedtestResults.clear();
  }

  void _acceptMesh(Map<String, dynamic> next) {
    final changed = _devices.update(next, DateTime.now());
    if (changed) {
      _deviceDetails = null;
      _onlyIssues = false;
      _deviceSearch.clear();
    }
    if (changed || !_devices.fresh) {
      _invalidateMeshReads();
    }
    // The mounted card ingests the same snapshot during didUpdateWidget.
    // Away from the map, keep session invalidation and details in sync here.
    if (_page != DesktopPage.mesh || _meshSection != _MeshSection.topology) {
      _topology.syncLocal(_devices.status);
    }
  }

  bool _canUsePeer(Map<String, dynamic> p) =>
      _mobile || (_statusFresh && _devices.allows(p));
  bool _canUseVip(String vip) =>
      _mobile ||
      (_statusFresh &&
          _devices.peers.any(
            (p) => deviceIp(p['vip']) == deviceIp(vip) && _devices.allows(p),
          ));
  int get _meshIssueCount => _devices.issues;
  String get _meshSummary {
    if (!_statusFresh) return '组网状态未知';
    if (_status['overlay_enabled'] == false) return '组网已关闭';
    if (_status['overlay_running'] != true) return '组网未联通';
    if (!_devices.fresh) return '组网数据过期';
    return '组网 · $_peerCount 个对端${_meshIssueCount > 0 ? " · $_meshIssueCount 项异常" : ""}';
  }

  Future<void> _setOverlayEnabled(bool value) async {
    final origin = _client;
    final identity = _devices.session;
    if (!value &&
        !await _confirmChange(
          '关闭组网？',
          '将中断组网连接、远程管理及依赖组网的共享出口。系统接管保持原设置。',
          '关闭组网',
        )) {
      return;
    }
    if (!mounted ||
        origin != _client ||
        identity != _devices.session ||
        !_statusFresh) {
      return;
    }
    await _action(
      () => origin.setOverlay(value),
      (_) => value ? '已开启 EasyTier 组网' : '已关闭 EasyTier 组网',
    );
  }

  Widget _meshContext(ZnetPalette p) => Row(
    children: [
      Icon(
        Icons.hub_outlined,
        color: _devices.fresh ? p.accent : p.textMuted,
        size: 17,
      ),
      const SizedBox(width: 8),
      Expanded(
        child: Tooltip(
          message: '$_meshSummary · ${_status['virtual_ipv4'] ?? '本机地址未分配'}',
          child: Text(
            '${_status['network_name'] ?? '未配置组网'} · ${deviceIp(_status['virtual_ipv4'])} · ${_devices.fresh ? "$_peerCount 个对端" : _meshSummary}',
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 13, color: p.textSecondary),
          ),
        ),
      ),
      if (_meshIssueCount > 0 && _devices.fresh)
        TextButton(
          onPressed: () => _updateState(() {
            _meshSection = _MeshSection.devices;
            _deviceSearch.clear();
            _onlyIssues = true;
          }),
          child: Text('$_meshIssueCount 异常', style: TextStyle(color: p.amber)),
        ),
      Semantics(
        label: '组网',
        child: ZnetSwitch(
          key: const Key('overlay-toggle'),
          width: 40,
          height: 23,
          value: _status['overlay_enabled'] != false,
          onChanged: _busy || !_statusFresh ? null : _setOverlayEnabled,
        ),
      ),
    ],
  );

  Widget _meshNav(ZnetPalette p, {bool horizontal = false}) {
    final items = [
      for (final section in _MeshSection.values)
        TextButton(
          key: Key('mesh-${section.name}'),
          style: TextButton.styleFrom(
            alignment: Alignment.centerLeft,
            foregroundColor: _meshSection == section
                ? p.accent
                : p.textSecondary,
            backgroundColor: _meshSection == section ? p.accentSoft : null,
            minimumSize: const Size(0, 34),
            textStyle: Theme.of(
              context,
            ).textTheme.bodyMedium!.copyWith(inherit: true, fontSize: 13),
            padding: const EdgeInsets.symmetric(horizontal: 12),
            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(8),
            ),
          ),
          onPressed: () => _updateState(() {
            _meshSection = section;
            _onlyIssues = false;
          }),
          child: Text(section.label),
        ),
    ];
    if (horizontal) {
      return SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Row(children: items),
      );
    }
    return Padding(
      padding: const EdgeInsets.only(left: 28, right: 10, bottom: 6),
      child: Container(
        padding: const EdgeInsets.only(left: 10),
        decoration: BoxDecoration(
          border: Border(left: BorderSide(color: p.border)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: items,
        ),
      ),
    );
  }

  Future<Map<String, dynamic>> _loadCenter() async {
    final client = _client;
    final scope = _devices.session;
    if (!_statusFresh || !_supportsDesktop('mesh-peer-center')) {
      throw const DaemonException('本机后台暂不可用');
    }
    final response = DaemonProtocol.object(
      await client.desktopRequest('mesh-peer-center'),
    );
    if (!mounted ||
        client != _client ||
        scope != _devices.session ||
        response['session'] != _status['mesh_session']) {
      throw const DaemonException('组网会话已变化');
    }
    return response;
  }

  void _openSharing() {
    _meshSection = _MeshSection.sharing;
    _goTo(DesktopPage.mesh);
  }

  void _revealDevice(DeviceRow peer, {bool fromMap = false}) {
    final id = deviceId(peer);
    if (id.isEmpty || peer['identity_unknown'] == true) return;
    _updateState(() {
      if (fromMap) {
        _meshSection = _MeshSection.devices;
        _deviceSearch.clear();
        _onlyIssues = false;
      }
      _deviceDetails = fromMap || _deviceDetails != id ? id : null;
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || _deviceDetails != id) return;
      final ctx = _expandedDevice.currentContext;
      if (ctx != null) Scrollable.ensureVisible(ctx, alignment: .35);
    });
  }

  Widget _devicePanel(DeviceRow peer) {
    final id = deviceId(peer);
    final node = _topology.snapshot.nodes[id];
    final at = peer['last_read_at'];
    final history =
        peer['path_pending'] == true || !_devices.fresh || !_statusFresh;
    final hop = _topology.snapshot.nodes[node?.hop];
    final data = hop?.offline == true
        ? '${hop!.label} 已离线，原路径待确认'
        : node == null
        ? '当前无路径记录'
        : _topology.snapshot.path(id);
    final usable = _canUsePeer(peer);
    return Padding(
      key: _expandedDevice,
      padding: const EdgeInsets.fromLTRB(26, 10, 4, 0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SelectableText(
            '${peer['hostname'] ?? '未命名设备'} · ID $id · ${deviceIp(peer['vip']).isEmpty ? '无虚拟 IP' : deviceIp(peer['vip'])}',
          ),
          Text(
            '本机路径  $data · ${history ? '上次 ' : ''}RTT ${node?.latency ?? '—'} · ${history ? '上次' : ''}丢包 ${node?.loss ?? '—'} · 读取 ${at is int ? _clockLabel(DateTime.fromMillisecondsSinceEpoch(at)) : '未知'}',
          ),
          if (node != null && node.subnets.isNotEmpty)
            SelectableText('子网  ${node.subnets.join('、')}'),
          if (!usable) Text('${peer['issue'] ?? '设备数据不可用或地址未确认'}，暂停定向操作'),
          Wrap(
            spacing: 8,
            children: [
              TextButton(
                onPressed: node == null
                    ? null
                    : () {
                        _topology.showLocal();
                        _topology
                          ..filter = '全部'
                          ..search = ''
                          ..chooseLocal(id);
                        _updateState(
                          () => _meshSection = _MeshSection.topology,
                        );
                      },
                child: const Text('查看本机路径'),
              ),
              if (node != null && node.ip.isNotEmpty)
                TextButton(
                  onPressed: () async {
                    await Clipboard.setData(ClipboardData(text: node.ip));
                    if (mounted) _toast('已复制虚拟 IP');
                  },
                  child: const Text('复制 VIP'),
                ),
              TextButton(
                onPressed: usable
                    ? () => _openOutboundDialog(peer: peer)
                    : null,
                child: const Text('配置对端出口'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _networkMap() {
    final size = MediaQuery.sizeOf(context);
    final compact = size.width <= 980;
    final height =
        (size.height -
                (size.width <= 640
                    ? 238
                    : compact
                    ? 164
                    : 92))
            .clamp(470.0, 1020.0);
    return SizedBox(
      height: height,
      width: double.infinity,
      child: MeshTopologyCard(
        key: ObjectKey(_topology),
        peers: _devices.peers,
        status: _devices.status,
        controller: _topology,
        active:
            _foreground && _statusFresh && _status['overlay_running'] == true,
        loadCenter: _supportsDesktop('mesh-peer-center') ? _loadCenter : null,
        overlayEnabled: _status['overlay_enabled'] != false,
        instanceName: '${_status['instance_name'] ?? ''}'.trim(),
        virtualIpv4: '${_status['virtual_ipv4'] ?? ''}'.trim(),
        tunAvailable: _devices.fresh,
        onCopyVip: (vip) async {
          await Clipboard.setData(ClipboardData(text: vip));
          _toast('已复制 $vip');
        },
        onDevice: (peer) => _revealDevice(peer, fromMap: true),
        onSetExit: (peer) {
          if (!_canUsePeer(peer)) {
            _toast('设备地址冲突、不可用或已过期，请重新核对');
            return;
          }
          _openOutboundDialog(peer: peer);
        },
      ),
    );
  }
}
