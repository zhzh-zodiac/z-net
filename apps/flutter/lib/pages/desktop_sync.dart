import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../daemon_client.dart';
import '../remote_credentials.dart';
import '../device_snapshot.dart';

typedef SyncMap = Map<String, dynamic>;
typedef DesktopCommand = Future<Object?> Function(String, Map<String, Object?>);

/// Only credentials for the existing network + peer + VIP can be reused.
/// Never enable remote management, request a new key or widen an ACL here.
Future<SyncMap> pullDesktopBundle(
  DaemonClient local,
  SyncMap catalog,
  SyncMap peer,
) async {
  final vip = peer['vip'] as String;
  final id = credentialPeerId(peer);
  if (id == null) throw const DaemonException('无法完整识别设备 ID，请改用文件同步');
  final identity = jsonEncode([catalog['network'], id, vip]);
  final credentials = RemoteCredentials();
  RemoteDaemonClient? remote;
  try {
    final key = await credentials.read(identity);
    if (key == null) {
      throw const DaemonException('没有该设备已保存的远控授权，请改用文件同步');
    }
    Future<void> check() async {
      final current = DaemonProtocol.object(
        await local.desktopRequest('sync-catalog'),
      );
      if (jsonEncode(current['session']) != jsonEncode(catalog['session']) ||
          current['network'] != catalog['network'] ||
          !_objects(
            current['peers'],
          ).any((p) => p['vip'] == vip && credentialPeerId(p) == id)) {
        throw const DaemonException('组网或设备已变化，请刷新后重新选择');
      }
    }

    await check();
    final discovery = await local.discoverPeerExits(vip);
    final port = discovery['remote_control_port'];
    if (port is! int || discovery['peer'] != vip) {
      throw const DaemonException('对端未开放远控，请改用文件同步');
    }
    await check();
    remote = RemoteDaemonClient(
      local: local,
      peer: vip,
      port: port,
      token: key,
    );
    final result = DaemonProtocol.object(
      await remote.request('sync-pull', {'version': 2}),
    );
    await check();
    if (result['version'] != 2) {
      throw const DaemonException('对端不支持 v2 同步，请改用文件');
    }
    return result;
  } finally {
    remote?.disconnect();
    credentials.close();
  }
}

List<SyncMap> _objects(Object? value) =>
    value == null ? const [] : (value as List).cast<SyncMap>();
const _maxBytes = 4 * 1024 * 1024;

Future<SyncMap> readSyncFile(String path) async {
  if (await FileSystemEntity.type(path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw const FormatException('请填写普通 JSON 文件的完整路径');
  }
  final handle = await File(path).open();
  try {
    final bytes = await handle.read(_maxBytes + 1);
    if (bytes.length > _maxBytes) {
      throw const FormatException('文件超过 4 MiB，请缩小同步范围');
    }
    return DaemonProtocol.object(jsonDecode(utf8.decode(bytes)));
  } finally {
    await handle.close();
  }
}

Future<void> saveSyncFile(String path, SyncMap bundle) async {
  if (!path.toLowerCase().endsWith('.json')) {
    throw const FormatException('请填写以 .json 结尾的新文件路径');
  }
  final body = jsonEncode(bundle);
  if (utf8.encode(body).length > _maxBytes) {
    throw const FormatException('文件超过 4 MiB，请缩小同步范围');
  }
  final file = await File(path).create(exclusive: true);
  try {
    if (!Platform.isWindows &&
        (await Process.run('/bin/chmod', ['600', file.path])).exitCode != 0) {
      throw const FileSystemException('无法保护配置文件');
    }
    await file.writeAsString(body, flush: true);
  } catch (_) {
    await file.delete();
    rethrow;
  }
}

class DesktopSyncDialog extends StatefulWidget {
  const DesktopSyncDialog({super.key, required this.local, required this.pull});
  final DesktopCommand local;
  final Future<SyncMap> Function(SyncMap, SyncMap) pull;
  @override
  State<DesktopSyncDialog> createState() => _SyncState();
}

class _SyncState extends State<DesktopSyncDialog> {
  final _raw = TextEditingController(),
      _file = TextEditingController(),
      _save = TextEditingController();
  final _selected = <String>{},
      _skip = <String>{},
      _enable = <String>{},
      _replace = <String>{},
      _dns = <String>{};
  final _map = <String, String>{},
      _rename = <String, String>{},
      _create = <String, String>{};
  final _scroll = ScrollController();
  SyncMap _catalog = {},
      _out = {},
      _source = {},
      _bundle = {},
      _preview = {},
      _receipt = {};
  String? _peer, _error, _notice, _pending;
  bool _busy = false, _send = false, _changed = false;
  int _revision = 0;

  @override
  void initState() {
    super.initState();
    final home =
        Platform.environment[Platform.isWindows ? 'USERPROFILE' : 'HOME'];
    if (home != null) {
      _save.text =
          '$home/Downloads/z-net-${DateTime.now().millisecondsSinceEpoch}.json';
    }
    _run(_load);
  }

  @override
  void dispose() {
    for (final c in [_raw, _file, _save]) {
      c.dispose();
    }
    _scroll.dispose();
    super.dispose();
  }

  Future<SyncMap> _call(String command, [SyncMap fields = const {}]) async =>
      DaemonProtocol.object(await widget.local(command, fields));

  Future<void> _load() async {
    _catalog = await _call('sync-catalog');
    _peer = null;
    if (_source.isNotEmpty) _preview = {};
    _selected.retainAll(_objects(_catalog['items']).map((m) => m['key']));
    _out = {};
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy) {
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    try {
      await action();
    } catch (e) {
      final message = e.toString();
      _error = message.contains('sync_not_granted')
          ? '未获得一次性许可，或许可已失效，请对端重新授权'
          : message.contains('sync_expired_or_changed')
          ? '授权或连接已变化，请重新授权'
          : message.contains('sync_direct_connection_required')
          ? '需在同一加密组网内直连，当前请使用文件'
          : e is FileSystemException
          ? '读写失败，请核对权限和路径。保存时不能覆盖已有文件'
          : e is FormatException
          ? '文件或 JSON 格式无效。请检查版本及 4 MiB 大小限制'
          : message;
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  void _reset() {
    for (final s in [_skip, _enable, _replace, _dns]) {
      s.clear();
    }
    for (final m in [_map, _rename, _create]) {
      m.clear();
    }
    _source = {};
    _bundle = {};
    _preview = {};
    _receipt = {};
    _revision++;
  }

  Future<void> _compare([SyncMap? source]) async {
    if (source != null) {
      _reset();
      _source = source;
    }
    _preview = {};
    final data = await _call('sync-preview', {
      'bundle': _source,
      'choices': {
        'skip': _skip.toList(),
        'mapping': _map,
        'create': _create,
        'enable': _enable.toList(),
        'replace': _replace.toList(),
        'rename': _rename,
        'confirmed_dns': _dns.toList(),
      },
    });
    _preview = data;
    _bundle = DaemonProtocol.object(data["bundle"]);
    if (_scroll.hasClients) {
      _scroll.jumpTo(0);
    }
  }

  Future<void> _result(SyncMap receipt) async {
    if (receipt['id'] != _pending) {
      throw const DaemonException('操作号不符，请重新查询');
    }
    if (receipt['state'] == 'busy') {
      _notice = '后台正在处理，请稍后查询结果';
      return;
    }
    _pending = null;
    _preview = {};
    if (!['committed', 'unchanged'].contains(receipt['state'])) {
      throw const DaemonException('未能确认提交，已停止自动重试，请重新比较本机配置');
    }
    _changed |= receipt['state'] == 'committed';
    _receipt = receipt;
    _source = {};
    _bundle = {};
    await _load();
  }

  Future<void> _query() async =>
      _result(await _call('sync-result', {'id': _pending}));

  Future<void> _apply() async {
    _pending = _preview['id'] as String;
    SyncMap result;
    try {
      result = await _call('sync-apply', {'id': _pending});
    } on DaemonException {
      _pending = null;
      _preview = {};
      rethrow;
    } catch (_) {
      await _query();
      return;
    }
    await _result(result);
  }

  void _edit(VoidCallback update) => setState(() {
    update();
    _preview = {};
    _error = null;
    _notice = null;
  });

  Widget _path(TextEditingController controller, String label) => TextField(
    controller: controller,
    decoration: InputDecoration(labelText: label, hintText: '请输入 JSON 文件完整路径'),
    maxLines: 1,
  );

  Widget _peers(bool grant) {
    final peers = _objects(
      _catalog['peers'],
    ).where((p) => !grant || p['can_grant'] == true).toList();
    final chosen = peers.where((p) => p['vip'] == _peer).firstOrNull;
    if (peers.isEmpty) {
      return const Text('没有符合直连和授权条件的设备，可通过文件同步。');
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('组网  ${_catalog['network']} · 仅使用已有远控授权'),
        DropdownButton<String>(
          key: const Key('sync-peer'),
          value: chosen?['vip'],
          isExpanded: true,
          hint: const Text('选择桌面设备'),
          items: [
            for (final p in peers)
              DropdownMenuItem(
                value: p['vip'] as String,
                child: Text(
                  '${p['name']} · ${p['vip']} · EasyTier ${p['version'] ?? '未知'}',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
          ],
          onChanged: (v) => setState(() => _peer = v),
        ),
        OutlinedButton.icon(
          icon: Icon(
            grant ? Icons.lock_clock_outlined : Icons.download_outlined,
          ),
          label: Text(grant ? '允许此设备拉取一次' : '从设备拉取并预览'),
          onPressed: chosen == null || (grant && _catalog['grant'] != null)
              ? null
              : () => _run(() async {
                  if (grant) {
                    final id = credentialPeerId(chosen);
                    if (id is! int || id != chosen['peer_id']) {
                      throw const DaemonException('当前授权协议无法无损传递此节点 ID，请改用文件同步');
                    }
                    _catalog['grant'] = await _call('sync-grant', {
                      'peer': _peer,
                      'peer_id': id,
                      'session': _catalog['session'],
                      'selection': _selected.toList(),
                      'confirmed': _out,
                    });
                    if (_scroll.hasClients) {
                      _scroll.jumpTo(0);
                    }
                    _notice = '许可 5 分钟内有效。已拉取的内容无法收回。';
                  } else {
                    await _compare(await widget.pull(_catalog, chosen));
                  }
                }),
        ),
      ],
    );
  }

  List<Widget> _share() => [
    const Text('只分享勾选的内容。域名、网段、线路名称和选中的共享地址对接收者可见。凭据、应用规则及网卡标识留在本机。'),
    for (final row in _objects(_catalog['items']))
      CheckboxListTile(
        dense: true,
        contentPadding: EdgeInsets.zero,
        key: ValueKey('share-${row['key']}'),
        value: _selected.contains(row['key']),
        title: Text('${row['name']} · ${row['kind'] ?? row['key']}'),
        onChanged: (v) => setState(() {
          if (v == true) {
            _selected.add(row['key']);
          } else {
            _selected.remove(row['key']);
          }
          _out = {};
          _notice = null;
        }),
      ),
    OutlinedButton(
      key: const Key('check-share'),
      onPressed: _selected.isEmpty
          ? null
          : () => _run(() async {
              _out = await _call('sync-export', {
                'selection': _selected.toList(),
              });
            }),
      child: const Text('核对分享内容'),
    ),
    if (_out.isNotEmpty) ...[
      const Text('将分享以下内容，包括域名、网段与线路引用。'),
      _bundleDetails(_out),
      _path(_save, '保存到新文件'),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          FilledButton(
            onPressed: () => _run(() async {
              await saveSyncFile(_save.text.trim(), _out);
              _notice = '已保存到 ${_save.text.trim()}';
            }),
            child: const Text('保存 JSON 文件'),
          ),
          TextButton(
            onPressed: () => _run(() async {
              await Clipboard.setData(ClipboardData(text: jsonEncode(_out)));
              _notice = '已复制分享内容，请注意剪贴板隐私';
            }),
            child: const Text('复制 JSON'),
          ),
        ],
      ),
      const Divider(),
      _peers(true),
    ],
  ];

  Widget _bundleDetails(SyncMap bundle) => ExpansionTile(
    tilePadding: EdgeInsets.zero,
    title: Text(
      '${_objects(bundle['scenes']).length} 个场景 · ${_objects(bundle['groups']).length} 个分组 · ${_objects(bundle['lines']).length} 条线路引用',
    ),
    subtitle: const Text('展开查看实际规则和排除项'),
    children: [
      Align(
        alignment: Alignment.centerLeft,
        child: SelectableText(
          const JsonEncoder.withIndent('  ').convert(bundle),
          style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
        ),
      ),
    ],
  );

  List<Widget> _receive() => [
    const Text('只导入可信来源。可读 v2 配置和 v1 旧快照，比较后才写入本机。'),
    _path(_file, '从文件导入'),
    OutlinedButton(
      onPressed: () =>
          _run(() async => _compare(await readSyncFile(_file.text.trim()))),
      child: const Text('读取文件并比较'),
    ),
    TextField(
      key: const Key('sync-json'),
      controller: _raw,
      minLines: 2,
      maxLines: 5,
      decoration: const InputDecoration(labelText: '或粘贴 JSON'),
    ),
    OutlinedButton(
      key: const Key('compare-json'),
      onPressed: () => _run(() async {
        if (utf8.encode(_raw.text).length > _maxBytes) {
          throw const FormatException();
        }
        await _compare(DaemonProtocol.object(jsonDecode(_raw.text)));
      }),
      child: const Text('比较粘贴内容'),
    ),
    const Divider(),
    _peers(false),
  ];

  Widget _mapping(SyncMap line) {
    final id = line['id'] as String, key = 'line:$id';
    final kind = line['kind'] as SyncMap;
    final targets = _objects(_catalog['targets']).where(
      (t) =>
          t['ready'] == true &&
          (line['strict'] != true || t['strict'] == true) &&
          (line['udp'] != true || t['udp'] == true),
    );
    final current = _skip.contains(key)
        ? 'skip'
        : _create.containsKey(id)
        ? 'new'
        : _map.containsKey(id)
        ? 'map:${_map[id]}'
        : 'auto';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '$id · ${line['label']} · ${line['strict'] == true ? '需指定网卡' : kind['type']} ${kind['server'] ?? ''} ${line['udp'] == true ? 'TCP + UDP' : 'TCP'}',
        ),
        if (kind['reason'] != null)
          Text('仅保留引用 · ${_reason[kind['reason']] ?? kind['reason']}'),
        DropdownButton<String>(
          key: ValueKey('mapping-$id'),
          value: current,
          isExpanded: true,
          items: [
            const DropdownMenuItem(
              value: 'auto',
              child: Text('仅复用完全一致的静态线路，否则待映射'),
            ),
            if (_map.containsKey(id) &&
                !targets.any((t) => t['name'] == _map[id]))
              DropdownMenuItem(
                value: current,
                enabled: false,
                child: Text('${_map[id]} 已不可用，请重选'),
              ),
            for (final t in targets)
              DropdownMenuItem(
                value: 'map:${t['name']}',
                child: Text(
                  '映射到 ${t['name']}  ${t['interface'] ?? ''}',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            if (kind['type'] != 'mapping')
              const DropdownMenuItem(value: 'new', child: Text('按来源新建线路')),
            const DropdownMenuItem(value: 'skip', child: Text('跳过此线路及依赖项')),
          ],
          onChanged: (v) => _edit(() {
            _map.remove(id);
            _create.remove(id);
            _skip.remove(key);
            if (v == 'skip') {
              _skip.add(key);
            }
            if (v == 'new') {
              _create[id] = line['label'];
            }
            if (v != null && v.startsWith('map:')) {
              _map[id] = v.substring(4);
            }
          }),
        ),
        if (_create.containsKey(id))
          TextFormField(
            key: ValueKey('create-$_revision-$id'),
            initialValue: _create[id],
            decoration: const InputDecoration(labelText: '新线路名'),
            onChanged: (v) => _edit(() => _create[id] = v.trim()),
          ),
      ],
    );
  }

  static const _reason = {
    'local': '本机地址',
    'credentials': '凭据未分享',
    'network-interface': '网卡留本机',
    'subscription': '订阅留本机',
    'not-selected': '来源未勾选线路',
    'no-resolve': '解析选项留本机',
    'group': '测速组留本机',
  };
  Widget _option(Set<String> set, String key, String text) => FilterChip(
    label: Text(text),
    selected: set.contains(key),
    onSelected: (v) => _edit(() {
      if (v) {
        set.add(key);
      } else {
        set.remove(key);
      }
    }),
  );

  Widget _scene(SyncMap s, bool group) {
    final key = '${group ? 'group' : 'scene'}:${s['id']}';
    final children = group ? _objects(s['scenes']) : [s];
    final dns = children.any((s) => s['local_dns'] == true);
    final exists = _objects(_catalog['items']).any((v) => v['key'] == key);
    return ExpansionTile(
      tilePadding: EdgeInsets.zero,
      title: Text('${s['name']} · $key'),
      subtitle: Text(
        children
            .map(
              (c) =>
                  '${c['name']} → ${c['line']} · ${(c['rules'] as List).length} 条规则，排除 ${c['excluded_process'] ?? 0} 条应用规则',
            )
            .join('\n'),
      ),
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            _option(_skip, key, '跳过'),
            if (exists && !_rename.containsKey(key))
              _option(_replace, key, '覆盖本机可移植内容'),
            _option(_enable, key, group ? '启用组及所选子场景' : '同时启用'),
            if (dns) _option(_dns, key, '已在本机确认 DNS 例外'),
          ],
        ),
        TextFormField(
          key: ValueKey('rename-$_revision-$key'),
          initialValue: _rename[key],
          decoration: const InputDecoration(labelText: '另存为新的本机 ID（可选）'),
          onChanged: (v) => _edit(() {
            if (v.trim().isEmpty) {
              _rename.remove(key);
            } else {
              _rename[key] = v.trim();
              _replace.remove(key);
            }
          }),
        ),
        for (final c in children)
          SelectableText(
            '${c['name']}\n${(c['rules'] as List).join('\n')}',
            style: const TextStyle(fontSize: 12),
          ),
      ],
    );
  }

  static const _labels = {
    'added': '新增',
    'updated': '更新',
    'kept': '保留本机',
    'same': '相同',
    'mapped': '映射本机',
    'blocked': '暂不应用',
    'skipped': '跳过',
    'undo': '撤销',
  };
  List<Widget> _comparison() => [
    if (_source.isNotEmpty) ...[
      const Text('新场景默认关闭，同名冲突默认保留本机。展开场景可选择另存、覆盖和启用。'),
      for (final line in _objects(_bundle['lines'])) _mapping(line),
      if (_objects(_catalog['exit_peers']).isNotEmpty)
        ExpansionTile(
          tilePadding: EdgeInsets.zero,
          title: const Text('核对本机可用的共享出口'),
          subtitle: const Text('仅在启用依赖共享出口的场景时需要。核对后请在 30 秒内重新比较并提交。'),
          children: [
            for (final peer in _objects(_catalog['exit_peers']))
              ListTile(
                title: Text('${peer['name']} · ${peer['vip']}'),
                trailing: OutlinedButton(
                  onPressed: () => _run(() async {
                    _preview = {};
                    final result = await _call('peer-exits-discover', {
                      'peer': peer['vip'],
                    });
                    if (result['peer'] != peer['vip']) {
                      throw const DaemonException('设备已变化，请刷新设备后重新核对');
                    }
                    final exits = _objects(
                      result['exits'],
                    ).where((e) => e['auth_required'] != true);
                    _notice = exits.isEmpty
                        ? '没有可直接使用的共享出口，请核实对端授权'
                        : '${peer['vip']} 可用端口 ${exits.map((e) => "${e['port']}${e['udp'] == true ? ' (UDP)' : ''}").join('、')}。请重新比较。';
                  }),
                  child: const Text('核对端口'),
                ),
              ),
          ],
        ),

      for (final scene in _objects(_bundle['scenes'])) _scene(scene, false),
      for (final group in _objects(_bundle['groups'])) _scene(group, true),
      _bundleDetails(_bundle),
    ],
    if (_preview.isNotEmpty) ...[
      const Divider(),
      const Text('将应用的变化', style: TextStyle(fontWeight: FontWeight.w600)),
      for (final c in _objects(_preview['changes']))
        Text(
          '${_labels[c['status']] ?? c['status']}  ${c['key']} ${c['reason'] ?? ''}',
          style: TextStyle(
            color: c['status'] == 'blocked'
                ? Theme.of(context).colorScheme.error
                : null,
          ),
        ),
      for (final row in _objects(_preview['order']))
        Text(
          '优先级 ${row['position']} · ${row['scene']} → ${row['outbound']} ${row['interface'] ?? ''} · ${row['enabled'] == true ? '启用' : '关闭'}',
        ),
      for (final warning in _preview['warnings'] ?? []) Text('提示  $warning'),
      Text(
        '当前 ${_preview['connections'] ?? 0} 条连接，预计影响 ${_preview['affected'] ?? 0} 条。${switch (_preview['scope']) {
          'all' => '将断开全部连接',
          'scenes' => '只处理受影响的场景',
          _ => '没有配置变化',
        }}。',
      ),
      Text('仅应用 ${(_preview['applied'] as List).length} 项 · 预览 5 分钟内有效'),
    ] else
      const Text('选项已调整，请重新比较。'),
  ];

  @override
  Widget build(BuildContext context) {
    final grant = _catalog['grant'];
    final previewing = _source.isNotEmpty || _preview.isNotEmpty;
    final active = !_busy && _pending == null;
    return PopScope(
      canPop: !_busy,
      child: AlertDialog(
        title: const Text('跨设备配置同步'),
        content: SizedBox(
          width: 630,
          height: 540,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (!previewing)
                Wrap(
                  spacing: 6,
                  children: [
                    for (final send in [false, true])
                      ChoiceChip(
                        label: Text(send ? '分享配置' : '接收配置'),
                        selected: _send == send,
                        onSelected: !active
                            ? null
                            : (_) => setState(() {
                                _send = send;
                                _peer = null;
                                _notice = null;
                                _error = null;
                              }),
                      ),
                    IconButton(
                      onPressed: active ? () => _run(_load) : null,
                      icon: const Icon(Icons.refresh),
                      tooltip: '刷新设备与许可',
                    ),
                  ],
                ),
              if (_busy) const LinearProgressIndicator(),
              if (_error != null || _notice != null)
                SelectableText(
                  _error ?? _notice!,
                  maxLines: 4,
                  style: TextStyle(
                    color: _error == null
                        ? null
                        : Theme.of(context).colorScheme.error,
                  ),
                ),
              const SizedBox(height: 8),
              Expanded(
                child: AbsorbPointer(
                  absorbing: !active,
                  child: ListView(
                    controller: _scroll,
                    children: [
                      if (grant != null)
                        ListTile(
                          contentPadding: EdgeInsets.zero,
                          title: Text(
                            '已允许 ${grant['peer']} 拉取 ${grant['items']} 项',
                          ),
                          subtitle: Text(
                            '上次查询剩余 ${grant['expires_in']} 秒，拉取一次后失效',
                          ),
                          trailing: TextButton(
                            onPressed: () => _run(() async {
                              await _call('sync-revoke', {'id': grant['id']});
                              await _load();
                              _notice = '许可已撤销';
                            }),
                            child: const Text('撤销许可'),
                          ),
                        ),
                      if (!previewing && _receipt.isNotEmpty) ...[
                        Text(
                          _receipt['state'] == 'unchanged'
                              ? '未改动本机配置'
                              : '${_receipt['undo'] == true ? '已撤销' : '已应用'} ${(_receipt['applied'] as List).join('、')}。断开 ${_receipt['connections_cancelled'] ?? '未知数量的'} 条连接。',
                        ),
                        if (_receipt['warning'] != null)
                          Text('${_receipt['warning']}'),
                      ],
                      if (!previewing && _catalog['undo_id'] != null)
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton.icon(
                            key: const Key('sync-undo'),
                            icon: const Icon(Icons.undo),
                            label: const Text('撤销上次同步 · 先预览'),
                            onPressed: () => _run(() async {
                              _reset();
                              _preview = await _call('sync-undo', {
                                'id': _catalog['undo_id'],
                              });
                            }),
                          ),
                        ),
                      for (final item
                          in previewing
                              ? _comparison()
                              : _send
                              ? _share()
                              : _receive())
                        Padding(
                          padding: const EdgeInsets.only(bottom: 10),
                          child: item,
                        ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: _busy ? null : () => Navigator.pop(context, _changed),
            child: const Text('关闭'),
          ),
          if (_pending != null)
            OutlinedButton(
              onPressed: _busy ? null : () => _run(_query),
              child: const Text('查询提交结果'),
            )
          else if (previewing) ...[
            TextButton(
              onPressed: active ? () => setState(_reset) : null,
              child: const Text('返回'),
            ),
            if (_source.isNotEmpty)
              OutlinedButton(
                key: const Key('sync-preview'),
                onPressed: active ? () => _run(_compare) : null,
                child: const Text('重新比较'),
              ),
            FilledButton(
              key: const Key('sync-apply'),
              onPressed:
                  active && (_preview['applied'] as List?)?.isNotEmpty == true
                  ? () => _run(_apply)
                  : null,
              child: Text(_source.isEmpty ? '确认撤销' : '应用所列变化'),
            ),
          ],
        ],
      ),
    );
  }
}
