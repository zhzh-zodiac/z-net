part of '../app.dart';

extension _ConnectionsPageExt on _DashboardState {
  // ---------------------------------------------------------------- 实时连接

  Widget _connectionTarget(
    Map<String, dynamic> conn,
    ZnetPalette palette, {
    required bool desktop,
  }) {
    final peer = '${conn['peer'] ?? ''}'.trim();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '${conn['target']}',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: monoStyle(
            fontSize: desktop ? 11.5 : 12,
            fontWeight: desktop ? null : FontWeight.w600,
            color: palette.textPrimary,
          ),
        ),
        if (peer.isNotEmpty)
          Text(
            '对端 $peer',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: monoStyle(fontSize: 10, color: palette.textMuted),
          ),
      ],
    );
  }

  Widget _connections(bool desktop) {
    final palette = ZnetColors.of(context);
    final query = _query.toLowerCase();
    final visible = _conns
        .where(
          (conn) =>
              (_filter == 'all' || conn['scene'] == _filter) &&
              '${conn['target']} ${conn['scene']} ${conn['outbound']}'
                  .toLowerCase()
                  .contains(query),
        )
        .toList()
      ..sort((a, b) {
        final timeCmp = _connInt(b['opened_millis']).compareTo(
          _connInt(a['opened_millis']),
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
                  hintText: '搜索目标或线路',
                ),
                onChanged: (value) => _updateState(() => _query = value),
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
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
          '${visible.length} 条活跃连接',
          style: monoStyle(fontSize: 10.5, color: palette.textMuted),
        ),
        const SizedBox(height: 8),
        if (visible.isEmpty)
          _card(
            Text(
              '没有符合条件的连接',
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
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
                          child: _columnLabel('请求时间', palette),
                        ),
                      ),
                    ],
                  ),
                ),
                ...visible.map((conn) {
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
          ...visible.map(
            (conn) => Padding(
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
                  ],
                ),
              ),
            ),
          ),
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
