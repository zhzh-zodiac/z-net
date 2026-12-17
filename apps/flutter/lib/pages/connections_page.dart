part of '../app.dart';

extension _ConnectionsPageExt on _DashboardState {
  // -------------------------------------------------------------- 监控与连接

  Widget _connections(bool desktop) {
    final palette = ZnetColors.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _metricsSubTabBar(palette),
        const SizedBox(height: 14),
        switch (_metricsTab) {
          'overview' => _metricsOverviewView(desktop, palette),
          'connections' => _connectionsListView(desktop, palette),
          _ => _metricsBreakdownView(desktop, palette),
        },
      ],
    );
  }

  Widget _metricsSubTabBar(ZnetPalette palette) {
    const tabs = [
      ('overview', '实时总览'),
      ('outbound', '出口线路'),
      ('domain', '域名 / IP'),
      ('process', '应用进程'),
      ('scene', '场景 / 对端'),
      ('connections', '实时连接'),
    ];
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: Row(
        children: [
          for (final (id, label) in tabs)
            _metricsSegmentPill(
              key: Key('metrics-tab-$id'),
              label: label,
              selected:
                  _metricsTab == id || (id == 'scene' && _metricsTab == 'peer'),
              onTap: () {
                _updateState(() => _metricsTab = id);
                unawaited(_refreshMetrics());
              },
              palette: palette,
            ),
        ],
      ),
    );
  }

  Widget _metricsSegmentPill({
    required Key key,
    required String label,
    required bool selected,
    required VoidCallback onTap,
    required ZnetPalette palette,
    bool compact = false,
  }) => Padding(
    padding: const EdgeInsets.only(right: 6),
    child: Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(20),
      child: InkWell(
        key: key,
        borderRadius: BorderRadius.circular(20),
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 150),
          padding: EdgeInsets.symmetric(
            horizontal: compact ? 9 : 11,
            vertical: compact ? 4 : 6,
          ),
          decoration: BoxDecoration(
            color: selected ? palette.accentSoft : palette.surface,
            borderRadius: BorderRadius.circular(20),
            border: Border.all(
              color: selected ? palette.accentBorder : palette.border,
            ),
          ),
          child: Text(
            label,
            style: TextStyle(
              fontSize: compact ? 10.5 : 11.5,
              fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
              color: selected ? palette.accent : palette.textSecondary,
            ),
          ),
        ),
      ),
    ),
  );

  // -------------------------------------------------------------- 实时总览

  Map<String, dynamic> _mapField(Map<String, dynamic>? root, String key) {
    final value = root?[key];
    return value is Map ? Map<String, dynamic>.from(value) : const {};
  }

  Widget _metricsOverviewView(bool desktop, ZnetPalette palette) {
    final overview = _metricsOverview;
    if (overview == null) {
      return _card(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              '监控数据未就绪',
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: palette.textPrimary,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              '当前后台服务未返回流量监控指标，或尚未启用监控采集。',
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
            ),
          ],
        ),
      );
    }

    final host = _mapField(overview, 'host_physical');
    final proxy = _mapField(overview, 'proxy_total');
    final proxyLocal = _mapField(overview, 'proxy_local');
    final proxyShared = _mapField(overview, 'proxy_shared');
    final easytier = _mapField(overview, 'easytier');
    final dns = _mapField(overview, 'dns');

    final proxySeries = overview['series_proxy'] is List
        ? DaemonProtocol.objects(overview['series_proxy'])
        : const <Map<String, dynamic>>[];
    final hostSeries = overview['series_host'] is List
        ? DaemonProtocol.objects(overview['series_host'])
        : const <Map<String, dynamic>>[];
    final chartSeries = proxySeries.isNotEmpty ? proxySeries : hostSeries;

    final activeConns = _connInt(
      overview['active_connections'] ?? _conns.length,
    );
    final closedBuffered = _connInt(overview['closed_connections_buffered']);
    final dbSize = (overview['db_size_bytes'] as num?) ?? 0;
    final dbMax = (overview['db_max_bytes'] as num?) ?? 0;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        LayoutBuilder(
          builder: (context, size) {
            final cols = size.maxWidth >= 700 ? 3 : 1;
            const gap = 10.0;
            final cardWidth = (size.maxWidth - gap * (cols - 1)) / cols;
            final cards = [
              _kpiSpeedCard(
                key: const Key('kpi-host-physical'),
                title: '整机物理网速',
                badge: 'HOST',
                upBps: host['up_bps'] as num?,
                downBps: host['down_bps'] as num?,
                bytesUp: host['bytes_up'] as num?,
                bytesDown: host['bytes_down'] as num?,
                footer: '峰值 ↓ ${formatSpeed(host['peak_down_bps'] as num?)}',
                palette: palette,
              ),
              _kpiSpeedCard(
                key: const Key('kpi-proxy-total'),
                title: '代理接管网速',
                badge: 'PROXY',
                upBps: proxy['up_bps'] as num?,
                downBps: proxy['down_bps'] as num?,
                bytesUp: proxy['bytes_up'] as num?,
                bytesDown: proxy['bytes_down'] as num?,
                footer:
                    '本机 ↓ ${formatSpeed(proxyLocal['down_bps'] as num?)} · 共享 ↓ ${formatSpeed(proxyShared['down_bps'] as num?)}',
                highlight: true,
                palette: palette,
              ),
              _kpiSpeedCard(
                key: const Key('kpi-easytier'),
                title: 'EasyTier 组网网速',
                badge: 'MESH',
                upBps: easytier['up_bps'] as num?,
                downBps: easytier['down_bps'] as num?,
                bytesUp: easytier['bytes_up'] as num?,
                bytesDown: easytier['bytes_down'] as num?,
                footer: '活跃连接 $activeConns · 已关闭缓冲 $closedBuffered',
                palette: palette,
              ),
            ];
            return Wrap(
              spacing: gap,
              runSpacing: gap,
              children: [
                for (final card in cards) SizedBox(width: cardWidth, child: card),
              ],
            );
          },
        ),
        const SizedBox(height: 12),
        _card(
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      '实时速率曲线（60s）',
                      style: TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                        color: palette.textPrimary,
                      ),
                    ),
                  ),
                  _legendDot(
                    '下载 ${formatSpeed(proxy['down_bps'] as num?)}',
                    palette.accent,
                    palette,
                  ),
                  const SizedBox(width: 12),
                  _legendDot(
                    '上传 ${formatSpeed(proxy['up_bps'] as num?)}',
                    palette.amber,
                    palette,
                  ),
                ],
              ),
              const SizedBox(height: 12),
              SpeedSparkline(
                key: const Key('overview-sparkline'),
                series: chartSeries,
                height: 120,
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        _card(
          Wrap(
            spacing: 18,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _statPair(
                'DNS 查询',
                formatCompactCount(dns['queries'] as num?),
                palette,
              ),
              _statPair(
                'Fake-IP 命中',
                formatCompactCount(dns['fake_ip_hits'] as num?),
                palette,
              ),
              _statPair(
                '缓存命中',
                formatCompactCount(dns['cache_hits'] as num?),
                palette,
              ),
              _statPair(
                'QPS',
                '${dns['qps'] ?? 0}/s',
                palette,
              ),
              _statPair(
                'DNS 延迟',
                '${dns['avg_latency_ms'] ?? 0} ms',
                palette,
              ),
              _statPair(
                'DNS 失败',
                '${dns['failures'] ?? 0}',
                palette,
                valueColor: _connInt(dns['failures']) > 0
                    ? palette.amber
                    : null,
              ),
              _statPair(
                'traffic.db',
                dbMax > 0
                    ? '${formatBytes(dbSize)} / ${formatBytes(dbMax)}'
                    : formatBytes(dbSize),
                palette,
              ),
            ],
          ),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
          radius: 12,
        ),
      ],
    );
  }

  Widget _kpiSpeedCard({
    required Key key,
    required String title,
    required String badge,
    required num? upBps,
    required num? downBps,
    required num? bytesUp,
    required num? bytesDown,
    required String footer,
    required ZnetPalette palette,
    bool highlight = false,
  }) => Container(
    key: key,
    padding: const EdgeInsets.all(14),
    decoration: BoxDecoration(
      color: palette.surface,
      borderRadius: BorderRadius.circular(14),
      border: Border.all(
        color: highlight ? palette.accentBorder : palette.border,
      ),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: palette.textPrimary,
                ),
              ),
            ),
            _microTag(
              badge,
              highlight ? palette.accent : palette.textSecondary,
              border: highlight ? palette.accentBorder : palette.border,
              fill: highlight ? palette.accentSoft : palette.surfaceHover,
            ),
          ],
        ),
        const SizedBox(height: 10),
        Row(
          children: [
            Expanded(
              child: Text(
                '↓ ${formatSpeed(downBps)}',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w700,
                  color: palette.accent,
                ),
              ),
            ),
            const SizedBox(width: 8),
            Text(
              '↑ ${formatSpeed(upBps)}',
              style: monoStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: palette.amber,
              ),
            ),
          ],
        ),
        const SizedBox(height: 6),
        Text(
          '累计 ↓ ${formatBytes(bytesDown)} · ↑ ${formatBytes(bytesUp)}',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: monoStyle(fontSize: 10, color: palette.textSecondary),
        ),
        const SizedBox(height: 3),
        Text(
          footer,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: monoStyle(fontSize: 9.5, color: palette.textMuted),
        ),
      ],
    ),
  );

  Widget _legendDot(String text, Color color, ZnetPalette palette) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Container(
        width: 7,
        height: 7,
        decoration: BoxDecoration(color: color, shape: BoxShape.circle),
      ),
      const SizedBox(width: 5),
      Text(
        text,
        style: monoStyle(fontSize: 10, color: palette.textSecondary),
      ),
    ],
  );

  Widget _statPair(
    String label,
    String value,
    ZnetPalette palette, {
    Color? valueColor,
  }) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Text(
        label,
        style: TextStyle(fontSize: 10.5, color: palette.textMuted),
      ),
      const SizedBox(width: 6),
      Text(
        value,
        style: monoStyle(
          fontSize: 11,
          fontWeight: FontWeight.w600,
          color: valueColor ?? palette.textPrimary,
        ),
      ),
    ],
  );

  // -------------------------------------------------------------- 维度排行榜

  Future<void> _resetOutboundBilling(String outboundKey) async {
    await _action(
      () => _client.metricsReset(target: 'outbound_counter', key: outboundKey),
      (_) => '已重置「$outboundKey」计费计数',
    );
  }

  Widget _metricsBreakdownView(bool desktop, ZnetPalette palette) {
    const ranges = [
      ('session', '会话'),
      ('today', '今日'),
      ('7d', '7天'),
      ('30d', '30天'),
    ];
    const origins = [
      ('all', '全部'),
      ('local', '本机'),
      ('shared', '共享'),
    ];
    const domainModes = [
      ('domain', '完整域名'),
      ('root_domain', '根域名'),
      ('ip', 'IP'),
    ];
    const sceneModes = [
      ('scene', '按场景'),
      ('peer', '按对端'),
    ];

    final breakdown = _metricsBreakdownFilter == _metricsFilter
        ? _metricsBreakdown
        : null;
    final items = breakdown != null && breakdown['items'] is List
        ? DaemonProtocol.objects(breakdown['items'])
        : const <Map<String, dynamic>>[];
    final totalUp = (breakdown?['total_bytes_up'] as num?) ?? 0;
    final totalDown = (breakdown?['total_bytes_down'] as num?) ?? 0;
    final isOutbound = _metricsTab == 'outbound';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final (id, label) in ranges)
                  _metricsSegmentPill(
                    key: Key('metrics-range-$id'),
                    label: label,
                    selected: _metricsRange == id,
                    compact: true,
                    palette: palette,
                    onTap: () {
                      _updateState(() => _metricsRange = id);
                      unawaited(_refreshMetrics());
                    },
                  ),
              ],
            ),
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final (id, label) in origins)
                  _metricsSegmentPill(
                    key: Key('metrics-origin-$id'),
                    label: label,
                    selected: _metricsOrigin == id,
                    compact: true,
                    palette: palette,
                    onTap: () {
                      _updateState(() => _metricsOrigin = id);
                      unawaited(_refreshMetrics());
                    },
                  ),
              ],
            ),
            if (_metricsTab == 'domain')
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  for (final (id, label) in domainModes)
                    _metricsSegmentPill(
                      key: Key('metrics-domain-mode-$id'),
                      label: label,
                      selected: _domainMode == id,
                      compact: true,
                      palette: palette,
                      onTap: () {
                        _updateState(() => _domainMode = id);
                        unawaited(_refreshMetrics());
                      },
                    ),
                ],
              ),
            if (_metricsTab == 'scene' || _metricsTab == 'peer')
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  for (final (id, label) in sceneModes)
                    _metricsSegmentPill(
                      key: Key('metrics-scene-mode-$id'),
                      label: label,
                      selected: _metricsTab == id,
                      compact: true,
                      palette: palette,
                      onTap: () {
                        _updateState(() => _metricsTab = id);
                        unawaited(_refreshMetrics());
                      },
                    ),
                ],
              ),
          ],
        ),
        const SizedBox(height: 10),
        Text(
          '共 ${items.length} 项 · 累计 ↑ ${formatBytes(totalUp)} · ↓ ${formatBytes(totalDown)} · 总计 ${formatBytes(totalUp + totalDown)}',
          style: monoStyle(fontSize: 10.5, color: palette.textMuted),
        ),
        const SizedBox(height: 8),
        if (items.isEmpty)
          _card(
            Text(
              '当前筛选条件下暂无流量统计记录',
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
            ),
          )
        else
          _card(
            Column(
              children: [
                if (desktop)
                  Container(
                    padding: const EdgeInsets.fromLTRB(14, 9, 14, 9),
                    decoration: BoxDecoration(
                      color: palette.surfaceHover,
                      borderRadius: const BorderRadius.vertical(
                        top: Radius.circular(16),
                      ),
                    ),
                    child: Row(
                      children: [
                        Expanded(flex: 4, child: _columnLabel('对象 / 占比', palette)),
                        Expanded(
                          flex: 2,
                          child: Align(
                            alignment: Alignment.centerRight,
                            child: _columnLabel('实时速率', palette),
                          ),
                        ),
                        Expanded(
                          flex: 3,
                          child: Align(
                            alignment: Alignment.centerRight,
                            child: _columnLabel('累计流量 (↑ / ↓ / 总)', palette),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Align(
                            alignment: Alignment.centerRight,
                            child: _columnLabel('连接 / 延迟', palette),
                          ),
                        ),
                      ],
                    ),
                  ),
                ...items.asMap().entries.map((entry) {
                  final item = entry.value;
                  return _breakdownRow(
                    item,
                    palette: palette,
                    desktop: desktop,
                    first: entry.key == 0 && !desktop,
                    isOutbound: isOutbound,
                  );
                }),
              ],
            ),
            padding: EdgeInsets.zero,
          ),
      ],
    );
  }

  Widget _breakdownRow(
    Map<String, dynamic> item, {
    required ZnetPalette palette,
    required bool desktop,
    required bool first,
    required bool isOutbound,
  }) {
    final rawKey = '${item['key'] ?? ''}';
    final displayKey = _metricsTab == 'scene' ? _sceneName(rawKey) : rawKey;
    final sharePct = ((item['share_pct'] as num?) ?? 0).toDouble().clamp(
      0.0,
      100.0,
    );
    final upBps = (item['up_bps'] as num?) ?? 0;
    final downBps = (item['down_bps'] as num?) ?? 0;
    final bytesUp = (item['bytes_up'] as num?) ?? 0;
    final bytesDown = (item['bytes_down'] as num?) ?? 0;
    final totalBytes = (item['total_bytes'] as num?) ?? (bytesUp + bytesDown);
    final activeConns = _connInt(item['active_conns']);
    final totalConns = _connInt(item['total_conns']);
    final avgDial = _connInt(item['avg_dial_ms']);
    final primaryOutbound = '${item['primary_outbound'] ?? ''}'.trim();
    final billingUp = (item['billing_bytes_up'] as num?) ?? 0;
    final billingDown = (item['billing_bytes_down'] as num?) ?? 0;
    final billingTotal = billingUp + billingDown;

    final shareBar = Row(
      children: [
        Expanded(
          child: ClipRRect(
            borderRadius: BorderRadius.circular(2),
            child: SizedBox(
              height: 3,
              child: Stack(
                children: [
                  Container(color: palette.surfaceHover),
                  FractionallySizedBox(
                    widthFactor: (sharePct / 100.0).clamp(0.0, 1.0),
                    child: Container(color: palette.accent),
                  ),
                ],
              ),
            ),
          ),
        ),
        const SizedBox(width: 8),
        SizedBox(
          width: 40,
          child: Text(
            '${sharePct.toStringAsFixed(1)}%',
            textAlign: TextAlign.right,
            style: monoStyle(fontSize: 9.5, color: palette.textMuted),
          ),
        ),
      ],
    );

    final titleBlock = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Flexible(
              child: Text(
                displayKey,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: palette.textPrimary,
                ),
              ),
            ),
            if (!isOutbound && primaryOutbound.isNotEmpty) ...[
              const SizedBox(width: 6),
              _microTag(primaryOutbound, palette.accent),
            ],
          ],
        ),
        const SizedBox(height: 5),
        shareBar,
      ],
    );

    final billingRow = isOutbound
        ? Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    '计费累计 ${formatBytes(billingTotal)}（↑ ${formatBytes(billingUp)} / ↓ ${formatBytes(billingDown)}）',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: monoStyle(fontSize: 10, color: palette.textMuted),
                  ),
                ),
                const SizedBox(width: 8),
                SizedBox(
                  height: 24,
                  child: OutlinedButton(
                    key: Key('reset-billing-$rawKey'),
                    onPressed: _busy ? null : () => _resetOutboundBilling(rawKey),
                    style: OutlinedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 8),
                      visualDensity: VisualDensity.compact,
                      side: BorderSide(color: palette.borderStrong),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(6),
                      ),
                    ),
                    child: Text(
                      '重置计费',
                      style: TextStyle(
                        fontSize: 10,
                        fontWeight: FontWeight.w600,
                        color: palette.textSecondary,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          )
        : null;

    return Container(
      padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
      decoration: BoxDecoration(
        border: first ? null : Border(top: BorderSide(color: palette.border)),
      ),
      child: desktop
          ? Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(flex: 4, child: titleBlock),
                    const SizedBox(width: 10),
                    Expanded(
                      flex: 2,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.end,
                        children: [
                          Text(
                            '↓ ${formatSpeed(downBps)}',
                            style: monoStyle(
                              fontSize: 10.5,
                              fontWeight: FontWeight.w600,
                              color: downBps > 0
                                  ? palette.accent
                                  : palette.textMuted,
                            ),
                          ),
                          Text(
                            '↑ ${formatSpeed(upBps)}',
                            style: monoStyle(
                              fontSize: 9.5,
                              color: upBps > 0
                                  ? palette.amber
                                  : palette.textMuted,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      flex: 3,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.end,
                        children: [
                          Text(
                            formatBytes(totalBytes),
                            style: monoStyle(
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              color: palette.textPrimary,
                            ),
                          ),
                          Text(
                            '↑ ${formatBytes(bytesUp)} / ↓ ${formatBytes(bytesDown)}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 9.5,
                              color: palette.textMuted,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      flex: 2,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.end,
                        children: [
                          Text(
                            '$activeConns 活 / $totalConns',
                            style: monoStyle(
                              fontSize: 10.5,
                              color: palette.textSecondary,
                            ),
                          ),
                          Text(
                            avgDial > 0 ? '$avgDial ms' : '—',
                            style: monoStyle(
                              fontSize: 9.5,
                              color: latencyColor(
                                context,
                                avgDial > 0 ? avgDial : null,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                ?billingRow,
              ],
            )
          : Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                titleBlock,
                const SizedBox(height: 6),
                Wrap(
                  spacing: 10,
                  runSpacing: 4,
                  children: [
                    Text(
                      '↓ ${formatSpeed(downBps)} · ↑ ${formatSpeed(upBps)}',
                      style: monoStyle(fontSize: 10, color: palette.accent),
                    ),
                    Text(
                      '总计 ${formatBytes(totalBytes)}',
                      style: monoStyle(
                        fontSize: 10,
                        color: palette.textPrimary,
                      ),
                    ),
                    Text(
                      '$activeConns 活 / $totalConns · ${avgDial > 0 ? '$avgDial ms' : '—'}',
                      style: monoStyle(fontSize: 10, color: palette.textMuted),
                    ),
                  ],
                ),
                ?billingRow,
              ],
            ),
    );
  }

  // ---------------------------------------------------------------- 实时连接

  Widget _connectionTarget(
    Map<String, dynamic> conn,
    ZnetPalette palette, {
    required bool desktop,
  }) {
    final protocol = '${conn['protocol'] ?? ''}'.trim().toUpperCase();
    final peer = '${conn['peer'] ?? ''}'.trim();
    final process = '${conn['process_name'] ?? ''}'.trim();
    final dialMs = conn['dial_latency_ms'];
    final closeReason = '${conn['close_reason'] ?? ''}'.trim();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            if (protocol.isNotEmpty) ...[
              _microTag(
                protocol,
                protocol == 'UDP' ? palette.amber : palette.accent,
              ),
              const SizedBox(width: 6),
            ],
            Expanded(
              child: Text(
                '${conn['target']}',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(
                  fontSize: desktop ? 11.5 : 12,
                  fontWeight: desktop ? null : FontWeight.w600,
                  color: palette.textPrimary,
                ),
              ),
            ),
          ],
        ),
        if (peer.isNotEmpty ||
            process.isNotEmpty ||
            dialMs is num ||
            closeReason.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Wrap(
              spacing: 8,
              runSpacing: 2,
              children: [
                if (peer.isNotEmpty)
                  Text(
                    '对端 $peer',
                    style: monoStyle(fontSize: 10, color: palette.textMuted),
                  ),
                if (process.isNotEmpty)
                  Text(
                    process,
                    style: monoStyle(
                      fontSize: 10,
                      color: palette.textSecondary,
                    ),
                  ),
                if (dialMs is num && dialMs > 0)
                  Text(
                    '${dialMs.round()}ms',
                    style: monoStyle(
                      fontSize: 10,
                      color: latencyColor(context, dialMs),
                    ),
                  ),
                if (closeReason.isNotEmpty)
                  Text(
                    closeReason,
                    style: monoStyle(fontSize: 9.5, color: palette.textMuted),
                  ),
              ],
            ),
          ),
      ],
    );
  }

  Widget _connectionsListView(bool desktop, ZnetPalette palette) {
    final searchText = _connSearchController.text;
    final query = searchText.trim().toLowerCase();
    final source = _showClosedConns ? _closedConns : _conns;
    final sceneExists =
        _filter == 'all' || _scenes.any((scene) => scene['id'] == _filter);
    final activeFilter = sceneExists ? _filter : 'all';
    final visible = source
        .where(
          (conn) =>
              (activeFilter == 'all' || conn['scene'] == activeFilter) &&
              '${conn['target']} ${conn['scene']} ${conn['outbound']} ${conn['process_name'] ?? ''} ${conn['protocol'] ?? ''}'
                  .toLowerCase()
                  .contains(query),
        )
        .toList()
      ..sort((a, b) {
        final timeKey = _showClosedConns ? 'closed_millis' : 'opened_millis';
        final timeCmp = _connInt(b[timeKey] ?? b['opened_millis']).compareTo(
          _connInt(a[timeKey] ?? a['opened_millis']),
        );
        if (timeCmp != 0) return timeCmp;
        return _connInt(b['id']).compareTo(_connInt(a['id']));
      });

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('connection-search'),
                controller: _connSearchController,
                style: const TextStyle(fontSize: 12.5),
                decoration: InputDecoration(
                  prefixIcon: Icon(
                    Icons.search_rounded,
                    size: 17,
                    color: palette.textMuted,
                  ),
                  prefixIconConstraints: const BoxConstraints(
                    minWidth: 36,
                    minHeight: 32,
                  ),
                  suffixIcon: searchText.isEmpty
                      ? null
                      : IconButton(
                          key: const Key('connection-search-clear'),
                          tooltip: '清空搜索',
                          icon: Icon(
                            Icons.close_rounded,
                            size: 16,
                            color: palette.textMuted,
                          ),
                          onPressed: () {
                            _connSearchController.clear();
                            _updateState(() {});
                          },
                        ),
                  suffixIconConstraints: const BoxConstraints(
                    minWidth: 32,
                    minHeight: 32,
                  ),
                  hintText: '搜索目标、进程或线路',
                ),
                onChanged: (_) => _updateState(() {}),
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                _metricsSegmentPill(
                  key: const Key('conns-mode-active'),
                  label: '活跃连接 (${_conns.length})',
                  selected: !_showClosedConns,
                  compact: true,
                  palette: palette,
                  onTap: () {
                    _updateState(() => _showClosedConns = false);
                  },
                ),
                _metricsSegmentPill(
                  key: const Key('conns-mode-closed'),
                  label: '已关闭记录 (${_closedConns.length})',
                  selected: _showClosedConns,
                  compact: true,
                  palette: palette,
                  onTap: () {
                    _updateState(() => _showClosedConns = true);
                    unawaited(_refreshMetrics());
                  },
                ),
              ],
            ),
          ],
        ),
        const SizedBox(height: 8),
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            children: [
              _filterPill('all', '全部场景'),
              ..._scenes.map(
                (scene) => _filterPill('${scene['id']}', '${scene['name']}'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Text(
          _showClosedConns
              ? '${visible.length} 条已关闭连接'
              : '${visible.length} 条活跃连接',
          style: monoStyle(fontSize: 10.5, color: palette.textMuted),
        ),
        const SizedBox(height: 8),
        if (visible.isEmpty)
          _card(
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '没有符合条件的连接',
                        style: TextStyle(
                          fontSize: 11.5,
                          color: palette.textMuted,
                        ),
                      ),
                      if (source.isNotEmpty) ...[
                        const SizedBox(height: 2),
                        Text(
                          '当前有 ${source.length} 条记录被筛选条件隐藏',
                          style: TextStyle(
                            fontSize: 10.5,
                            color: palette.textMuted,
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
                if (source.isNotEmpty)
                  TextButton(
                    key: const Key('connection-reset-filters'),
                    onPressed: () {
                      _connSearchController.clear();
                      _updateState(() => _filter = 'all');
                    },
                    child: const Text('重置筛选'),
                  ),
              ],
            ),
          ),
        if (desktop && visible.isNotEmpty)
          _card(
            Column(
              children: [
                Container(
                  padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
                  decoration: BoxDecoration(
                    color: palette.surfaceHover,
                    borderRadius: const BorderRadius.vertical(
                      top: Radius.circular(16),
                    ),
                  ),
                  child: Row(
                    children: [
                      Expanded(flex: 4, child: _columnLabel('目标', palette)),
                      Expanded(flex: 2, child: _columnLabel('场景', palette)),
                      Expanded(flex: 2, child: _columnLabel('实际线路', palette)),
                      Expanded(
                        flex: 2,
                        child: Align(
                          alignment: Alignment.centerRight,
                          child: _columnLabel('流量 / 速率', palette),
                        ),
                      ),
                      Expanded(
                        flex: 2,
                        child: Align(
                          alignment: Alignment.centerRight,
                          child: _columnLabel('请求时间', palette),
                        ),
                      ),
                    ],
                  ),
                ),
                ...visible.map((conn) {
                  final up = (conn['bytes_up'] as num?) ?? 0;
                  final down = (conn['bytes_down'] as num?) ?? 0;
                  final upBps = (conn['speed_up_bps'] as num?) ?? 0;
                  final downBps = (conn['speed_down_bps'] as num?) ?? 0;
                  final hasSpeed = !_showClosedConns && (upBps > 0 || downBps > 0);
                  return Container(
                    padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
                    decoration: BoxDecoration(
                      border: Border(top: BorderSide(color: palette.border)),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          flex: 4,
                          child: _connectionTarget(
                            conn,
                            palette,
                            desktop: true,
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            _sceneName(conn['scene']),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 11.5,
                              color: palette.textSecondary,
                            ),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            '${conn['outbound'] ?? '默认'}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: monoStyle(
                              fontSize: 11,
                              color: palette.accent,
                            ),
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.end,
                            children: [
                              Text(
                                '↑${formatBytes(up)} ↓${formatBytes(down)}',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: monoStyle(
                                  fontSize: 10,
                                  color: palette.textPrimary,
                                ),
                              ),
                              if (hasSpeed)
                                Text(
                                  '↑${formatSpeed(upBps)} ↓${formatSpeed(downBps)}',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: monoStyle(
                                    fontSize: 9.5,
                                    color: palette.accent,
                                  ),
                                ),
                            ],
                          ),
                        ),
                        Expanded(
                          flex: 2,
                          child: Text(
                            _formatOpenedTime(conn['opened_millis']),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            textAlign: TextAlign.right,
                            style: monoStyle(
                              fontSize: 10.5,
                              color: palette.textMuted,
                            ),
                          ),
                        ),
                      ],
                    ),
                  );
                }),
              ],
            ),
            padding: EdgeInsets.zero,
          ),
        if (!desktop)
          ...visible.map((conn) {
            final up = (conn['bytes_up'] as num?) ?? 0;
            final down = (conn['bytes_down'] as num?) ?? 0;
            final upBps = (conn['speed_up_bps'] as num?) ?? 0;
            final downBps = (conn['speed_down_bps'] as num?) ?? 0;
            final hasTraffic = up > 0 || down > 0 || upBps > 0 || downBps > 0;
            return Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: _card(
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Expanded(
                          child: _connectionTarget(
                            conn,
                            palette,
                            desktop: false,
                          ),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          _formatOpenedTime(conn['opened_millis']),
                          style: monoStyle(
                            fontSize: 10,
                            color: palette.textMuted,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 7),
                    Row(
                      children: [
                        _pill(_sceneName(conn['scene']), palette.accent),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            '线路 ${conn['outbound'] ?? '默认'}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            textAlign: TextAlign.right,
                            style: monoStyle(
                              fontSize: 10,
                              color: palette.textMuted,
                            ),
                          ),
                        ),
                      ],
                    ),
                    if (hasTraffic) ...[
                      const SizedBox(height: 5),
                      Text(
                        '↑ ${formatBytes(up)} · ↓ ${formatBytes(down)}'
                        '${!_showClosedConns && (upBps > 0 || downBps > 0) ? '  (↓ ${formatSpeed(downBps)})' : ''}',
                        style: monoStyle(
                          fontSize: 10,
                          color: palette.textSecondary,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            );
          }),
      ],
    );
  }

  Widget _columnLabel(String text, ZnetPalette palette) => Text(
    text,
    style: TextStyle(
      fontSize: 10,
      fontWeight: FontWeight.w600,
      letterSpacing: 0.3,
      color: palette.textMuted,
    ),
  );

  Widget _filterPill(String id, String label) {
    final palette = ZnetColors.of(context);
    final selected = _filter == id;
    return Padding(
      padding: const EdgeInsets.only(right: 6),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(20),
        child: InkWell(
          key: Key('filter-$id'),
          borderRadius: BorderRadius.circular(20),
          onTap: () => _updateState(() => _filter = id),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 150),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
            decoration: BoxDecoration(
              color: selected ? palette.accentSoft : palette.surface,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(
                color: selected ? palette.accentBorder : palette.border,
              ),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontSize: 11,
                fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                color: selected ? palette.accent : palette.textSecondary,
              ),
            ),
          ),
        ),
      ),
    );
  }

  String _sceneName(Object? id) {
    for (final scene in _scenes) {
      if (scene['id'] == id) return '${scene['name']}';
    }
    return id?.toString() ?? '默认';
  }

  int _connInt(Object? value) {
    if (value is int) return value;
    if (value is num) return value.toInt();
    return int.tryParse('$value') ?? 0;
  }

  String _formatOpenedTime(Object? raw) {
    final millis = _connInt(raw);
    if (millis <= 0) return '-';
    final dt = DateTime.fromMillisecondsSinceEpoch(millis).toLocal();
    final now = DateTime.now();
    String two(int n) => n.toString().padLeft(2, '0');
    final time = '${two(dt.hour)}:${two(dt.minute)}:${two(dt.second)}';
    if (dt.year == now.year && dt.month == now.month && dt.day == now.day) {
      return time;
    }
    return '${two(dt.month)}-${two(dt.day)} $time';
  }
}
