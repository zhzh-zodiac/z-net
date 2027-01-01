import 'dart:io';

import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../theme.dart';
import '../../widgets/dispose_on_unmount.dart';

import 'scene_editor.dart' show confirmDiscardChanges;

const int _defaultPeerExitPort = 10801;

Future<void> showOutboundDialog(
  BuildContext context, {
  Map<String, dynamic>? peer,
  Map<String, dynamic>? editing,
  Future<List<Map<String, dynamic>>> Function()? listInterfaces,
  required List<Map<String, dynamic>> peers,
  required Future<Map<String, dynamic>> Function(String vip) discoverPeerExits,
  bool Function(String name)? nameExists,
  required ValueChanged<String> onError,
  required Future<void> Function(Map<String, dynamic> outbound) onSave,
}) async {
  final palette = ZnetColors.of(context);
  var type =
      editing?['type'] as String? ?? (peer == null ? 'socks5' : 'peer-exit');
  String? selectedId = editing?['interface_id'] as String?;
  Future<List<Map<String, dynamic>>>? inventory;
  if (type == 'direct-interface') inventory = listInterfaces?.call();
  final nameController = TextEditingController(
    text:
        editing?['name'] ??
        peer?['suggested_name'] ??
        (peer == null ? '' : '${peer['hostname'] ?? ''}'.toLowerCase()),
  );
  final hostController = TextEditingController(
    text: peer == null ? '' : '${peer['vip'] ?? peer['virtualIp'] ?? ''}',
  );
  String? autoFilledName;
  var host = hostController.text;
  final portController = TextEditingController(
    text: peer?['suggested_port']?.toString(),
  );
  String? nameError;
  var username = '';
  var password = '';
  var sni = '';
  var skipVerify = false;
  var peerExitAdvanced = peer?['suggested_port'] != null;
  var discoveryLoading = false;
  var discoveredExits = <Map<String, dynamic>>[];
  var selectedPeerName = '';
  final availablePeers = peers.where((peer) {
    final vip = '${peer['virtualIp'] ?? peer['vip'] ?? ''}'.trim();
    return vip.isNotEmpty && InternetAddress.tryParse(vip) != null;
  }).toList();
  var saving = false;
  var closing = false;
  var discoveryGeneration = 0;
  String? submitError;
  Object snapshot() => (
    type,
    selectedId,
    nameController.text,
    hostController.text,
    portController.text,
    username,
    password,
    sni,
    skipVerify,
  );
  final initial = snapshot();
  await showDialog<void>(
    context: context,
    builder: (dialogContext) => DisposeOnUnmount(
      controllers: [nameController, hostController, portController],
      child: StatefulBuilder(
        builder: (dialogContext, update) {
          Future<void> close() async {
            if (saving || closing) return;
            closing = true;
            final discard =
                snapshot() == initial ||
                await confirmDiscardChanges(dialogContext);
            if (discard && dialogContext.mounted) Navigator.pop(dialogContext);
            closing = false;
          }

          void report(String error) {
            if (!dialogContext.mounted) return;
            update(() => submitError = error);
            onError(error);
          }

          return PopScope<void>(
            canPop: false,
            onPopInvokedWithResult: (popped, _) {
              if (!popped) close();
            },
            child: AbsorbPointer(
              absorbing: saving,
              child: AlertDialog(
                title: Text(
                  editing == null ? '新增线路' : '调整直连线路',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                ),
                content: SizedBox(
                  width: 400,
                  child: SingleChildScrollView(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        DropdownButtonFormField<String>(
                          key: const Key('outbound-type'),
                          initialValue: type,
                          decoration: const InputDecoration(labelText: '线路类型'),
                          items: [
                            if (listInterfaces != null) ...[
                              const DropdownMenuItem(
                                value: 'direct',
                                child: Text('直连 · 自动选择'),
                              ),
                              const DropdownMenuItem(
                                value: 'direct-interface',
                                child: Text('直连 · 指定网卡'),
                              ),
                            ],
                            DropdownMenuItem(
                              value: 'socks5',
                              child: Text('SOCKS5'),
                            ),
                            DropdownMenuItem(
                              value: 'http',
                              child: Text('HTTP'),
                            ),
                            DropdownMenuItem(
                              value: 'peer-exit',
                              child: Text('组网对端出口 PeerExit'),
                            ),
                            DropdownMenuItem(
                              value: 'anytls',
                              child: Text('AnyTLS'),
                            ),
                          ],
                          onChanged: (value) => update(() {
                            type = value ?? type;
                            if (type == 'direct-interface') {
                              inventory = listInterfaces?.call();
                            }
                          }),
                        ),
                        if (type == 'peer-exit') ...[
                          const SizedBox(height: 12),
                          Align(
                            alignment: Alignment.centerLeft,
                            child: Text(
                              '在线对端设备',
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: palette.textSecondary,
                              ),
                            ),
                          ),
                          const SizedBox(height: 7),
                          if (availablePeers.isEmpty)
                            Container(
                              width: double.infinity,
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: palette.surfaceHover,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: palette.border),
                              ),
                              child: Text(
                                '暂无带虚拟 IP 的在线对端设备，可在下方手动填写对端 VIP',
                                style: TextStyle(
                                  fontSize: 11.5,
                                  color: palette.textMuted,
                                ),
                              ),
                            )
                          else
                            ...availablePeers.map((peer) {
                              final vip = '${peer['virtualIp'] ?? peer['vip']}'
                                  .trim();
                              final hostname = '${peer['hostname'] ?? ''}'
                                  .trim();
                              final selected =
                                  hostController.text.trim() == vip;
                              final kind = peer['route_kind'] ?? peer['cost'];
                              final path = peer['path_pending'] == true
                                  ? '路径待确认'
                                  : switch (kind) {
                                      'direct' || 'p2p' => 'P2P',
                                      'relay' => '经中继',
                                      _ => '路径未知',
                                    };
                              final latency =
                                  peer['latencyMs'] ?? peer['latency_ms'];
                              final isExitNode =
                                  peer['is_exit_node'] == true ||
                                  peer['isExitNode'] == true;
                              return Padding(
                                padding: const EdgeInsets.only(bottom: 6),
                                child: InkWell(
                                  key: Key('peer-exit-pick-$vip'),
                                  borderRadius: BorderRadius.circular(8),
                                  onTap: () {
                                    update(() {
                                      discoveryGeneration++;
                                      discoveryLoading = true;
                                      discoveredExits = [];
                                      portController.clear();
                                      selectedPeerName = hostname.isEmpty
                                          ? 'peer-$vip'
                                          : hostname.toLowerCase();
                                    });
                                    final request = discoveryGeneration;
                                    discoverPeerExits(vip)
                                        .then((result) {
                                          if (!dialogContext.mounted ||
                                              request != discoveryGeneration ||
                                              hostController.text.trim() !=
                                                  vip) {
                                            return;
                                          }
                                          update(() {
                                            discoveredExits =
                                                DaemonProtocol.objects(
                                                  result['exits'] ?? [],
                                                );
                                            discoveryLoading = false;
                                          });
                                        })
                                        .catchError((Object _) {
                                          if (dialogContext.mounted &&
                                              request == discoveryGeneration) {
                                            update(() {
                                              discoveryLoading = false;
                                              discoveredExits = [];
                                            });
                                          }
                                        });
                                    update(() {
                                      final defaultName = hostname.isEmpty
                                          ? 'peer-$vip'
                                          : hostname.toLowerCase();
                                      if (nameController.text.trim().isEmpty ||
                                          nameController.text.trim() ==
                                              autoFilledName) {
                                        nameController.text = defaultName;
                                        autoFilledName = defaultName;
                                      }
                                      hostController.text = vip;
                                      host = vip;
                                    });
                                  },
                                  child: Container(
                                    width: double.infinity,
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 12,
                                      vertical: 9,
                                    ),
                                    decoration: BoxDecoration(
                                      color: selected
                                          ? palette.accentSoft
                                          : palette.surfaceHover,
                                      borderRadius: BorderRadius.circular(8),
                                      border: Border.all(
                                        color: selected
                                            ? palette.accentBorder
                                            : palette.border,
                                      ),
                                    ),
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: [
                                        Row(
                                          children: [
                                            Flexible(
                                              child: Text(
                                                hostname.isEmpty
                                                    ? 'peer-$vip'
                                                    : hostname,
                                                maxLines: 1,
                                                overflow: TextOverflow.ellipsis,
                                                style: TextStyle(
                                                  fontSize: 12.5,
                                                  fontWeight: FontWeight.w600,
                                                  color: selected
                                                      ? palette.accent
                                                      : palette.textPrimary,
                                                ),
                                              ),
                                            ),
                                            if (isExitNode) ...[
                                              const SizedBox(width: 8),
                                              Text(
                                                '共享出口',
                                                style: TextStyle(
                                                  fontSize: 10,
                                                  color: palette.accent,
                                                ),
                                              ),
                                            ],
                                          ],
                                        ),
                                        const SizedBox(height: 3),
                                        Text(
                                          '$vip  ·  $path${latency == null ? '' : '  ·  $latency ms'}',
                                          style: monoStyle(
                                            fontSize: 10.5,
                                            color: palette.textSecondary,
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                              );
                            }),
                        ],
                        if (type == 'peer-exit' && discoveryLoading)
                          const Padding(
                            padding: EdgeInsets.all(6),
                            child: Text('正在探测该设备的共享出口...'),
                          ),
                        if (type == 'peer-exit' && discoveredExits.isNotEmpty)
                          Wrap(
                            spacing: 6,
                            children: discoveredExits
                                .map(
                                  (exit) => ActionChip(
                                    key: Key(
                                      'peer-exit-discovered-${exit['port']}',
                                    ),
                                    label: Text(
                                      [
                                        '${exit['name']} (${exit['port']})',
                                        if (exit['udp'] == true) 'UDP',
                                        if (exit['auth_required'] == true)
                                          '需认证',
                                      ].join(' · '),
                                    ),
                                    onPressed: () => update(() {
                                      portController.text = '${exit['port']}';
                                      if (exit['auth_required'] == true) {
                                        peerExitAdvanced = true;
                                      }
                                      final suffix = exit['id'] == 'default'
                                          ? ''
                                          : '-${exit['id']}';
                                      final nextName =
                                          '$selectedPeerName$suffix';
                                      if (nameController.text.trim().isEmpty ||
                                          nameController.text.trim() ==
                                              autoFilledName) {
                                        nameController.text = nextName;
                                        autoFilledName = nextName;
                                      }
                                    }),
                                  ),
                                )
                                .toList(),
                          ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const Key('outbound-name'),
                          controller: nameController,
                          readOnly: editing != null,
                          decoration: InputDecoration(
                            labelText: '名称',
                            errorText: nameError,
                          ),
                          onChanged: (_) {
                            if (nameError != null) {
                              update(() => nameError = null);
                            }
                          },
                        ),
                        const SizedBox(height: 10),
                        if (type == 'direct-interface') ...[
                          FutureBuilder<List<Map<String, dynamic>>>(
                            future: inventory,
                            builder: (context, snapshot) {
                              if (snapshot.connectionState !=
                                  ConnectionState.done) {
                                return const LinearProgressIndicator();
                              }
                              final rows = snapshot.data ?? [];
                              final selected = rows
                                  .where((row) => row['id'] == selectedId)
                                  .firstOrNull;
                              return Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  if (snapshot.hasError)
                                    Text('读取网卡失败 · ${snapshot.error}'),
                                  if (rows.isEmpty)
                                    const Text('未发现可用的 IPv4 物理网卡。请检查连接后刷新。'),
                                  DropdownButtonFormField<String>(
                                    key: ValueKey(inventory),
                                    initialValue: selected?['id'],
                                    isExpanded: true,
                                    decoration: const InputDecoration(
                                      labelText: '本机网卡',
                                    ),
                                    items: [
                                      for (final row in rows)
                                        DropdownMenuItem(
                                          value: row['id'],
                                          child: Text(
                                            '${row['label']} · ${row['address']}',
                                            overflow: TextOverflow.ellipsis,
                                          ),
                                        ),
                                    ],
                                    onChanged: (id) =>
                                        update(() => selectedId = id),
                                  ),
                                  if (selected != null)
                                    Text(
                                      (selected['dns'] as List).isEmpty
                                          ? '未发现网卡 DNS，仅支持真实 IP'
                                          : '网卡 DNS · ${(selected['dns'] as List).join('、')}',
                                    ),
                                  TextButton.icon(
                                    onPressed: () => update(() {
                                      selectedId = null;
                                      inventory = listInterfaces?.call();
                                    }),
                                    icon: const Icon(Icons.refresh, size: 15),
                                    label: const Text('刷新网卡'),
                                  ),
                                ],
                              );
                            },
                          ),
                          const Text(
                            '仅处理进入代理 TUN 的 IPv4 流量。断开时停止此线路，不切换到其他网卡。',
                          ),
                        ],
                        if (type != 'direct' && type != 'direct-interface')
                          TextField(
                            key: const Key('outbound-host'),
                            controller: hostController,
                            decoration: InputDecoration(
                              labelText: type == 'peer-exit' ? '对端 VIP' : '地址',
                              hintText: type == 'peer-exit'
                                  ? '例如 10.144.144.11'
                                  : null,
                            ),
                            onChanged: (value) => update(() {
                              host = value;
                              discoveryGeneration++;
                              discoveryLoading = false;
                              discoveredExits = [];
                            }),
                          ),
                        const SizedBox(height: 10),
                        if (type == 'peer-exit') ...[
                          Align(
                            alignment: Alignment.centerLeft,
                            child: Text(
                              '默认使用 z-net 内置共享出口，无需填写端口',
                              style: TextStyle(
                                fontSize: 11,
                                color: palette.textMuted,
                              ),
                            ),
                          ),
                          TextButton.icon(
                            key: const Key('peer-exit-advanced-toggle'),
                            onPressed: () => update(
                              () => peerExitAdvanced = !peerExitAdvanced,
                            ),
                            icon: Icon(
                              peerExitAdvanced
                                  ? Icons.expand_less
                                  : Icons.expand_more,
                              size: 16,
                            ),
                            label: const Text('高级选项（自定义端口 / 第三方 SOCKS5 代理）'),
                          ),
                        ],
                        if (type != 'direct' &&
                            type != 'direct-interface' &&
                            (type != 'peer-exit' || peerExitAdvanced))
                          TextField(
                            key: const Key('outbound-port'),
                            keyboardType: TextInputType.number,
                            decoration: InputDecoration(
                              labelText: '端口',
                              hintText: type == 'peer-exit'
                                  ? '对端 SOCKS5 代理端口，如 7890 / 1080'
                                  : null,
                            ),
                            controller: portController,
                          ),
                        if (type == 'socks5' ||
                            type == 'http' ||
                            (type == 'peer-exit' && peerExitAdvanced)) ...[
                          const SizedBox(height: 10),
                          TextField(
                            key: const Key('outbound-username'),
                            decoration: const InputDecoration(
                              labelText: '用户名（可选）',
                            ),
                            onChanged: (value) => username = value,
                          ),
                          const SizedBox(height: 10),
                          TextField(
                            key: const Key('outbound-password'),
                            decoration: const InputDecoration(
                              labelText: '密码（可选）',
                            ),
                            obscureText: true,
                            onChanged: (value) => password = value,
                          ),
                        ],
                        if (type == 'anytls') ...[
                          const SizedBox(height: 10),
                          TextField(
                            key: const Key('outbound-sni'),
                            decoration: const InputDecoration(
                              labelText: 'SNI（可选）',
                            ),
                            onChanged: (value) => sni = value,
                          ),
                          const SizedBox(height: 10),
                          TextField(
                            key: const Key('outbound-password'),
                            decoration: const InputDecoration(labelText: '密码'),
                            obscureText: true,
                            onChanged: (value) => password = value,
                          ),
                          const SizedBox(height: 6),
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '跳过证书校验',
                                  style: TextStyle(
                                    fontSize: 12.5,
                                    color: palette.textSecondary,
                                  ),
                                ),
                              ),
                              ZnetSwitch(
                                key: const Key('outbound-skip-cert'),
                                value: skipVerify,
                                onChanged: (value) =>
                                    update(() => skipVerify = value),
                              ),
                            ],
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                actions: [
                  if (submitError != null)
                    Text(
                      submitError!,
                      key: const Key('outbound-submit-error'),
                      style: TextStyle(
                        color: Theme.of(dialogContext).colorScheme.error,
                        fontSize: 12,
                      ),
                      maxLines: 3,
                      overflow: TextOverflow.ellipsis,
                    ),
                  TextButton(
                    onPressed: saving ? null : close,
                    child: const Text('取消'),
                  ),
                  FilledButton(
                    key: const Key('save-outbound'),
                    onPressed: saving
                        ? null
                        : () async {
                            if (saving || closing) return;
                            update(() {
                              saving = true;
                              submitError = null;
                            });
                            try {
                              final name = nameController.text.trim();
                              if (editing == null &&
                                  nameExists?.call(name) == true) {
                                update(() => nameError = '线路名称已存在，请更换名称');
                                return;
                              }
                              if (type == 'direct' ||
                                  type == 'direct-interface') {
                                if (name.isEmpty ||
                                    name.toLowerCase() == 'direct') {
                                  report('请为新线路起一个独立名称，direct 保留为自动直连');
                                  return;
                                }
                                if (type == 'direct-interface') {
                                  try {
                                    final devices = await inventory;
                                    if (devices == null ||
                                        selectedId == null ||
                                        !devices.any(
                                          (d) => d['id'] == selectedId,
                                        )) {
                                      report('请选择当前可用的网卡');
                                      return;
                                    }
                                  } catch (e) {
                                    report('无法核对网卡 · $e');
                                    return;
                                  }
                                }
                                if (!dialogContext.mounted) return;
                                await onSave({
                                  'type': type,
                                  'name': name,
                                  if (type == 'direct-interface')
                                    'interface_id': selectedId,
                                });
                                if (dialogContext.mounted) {
                                  Navigator.pop(dialogContext);
                                }
                                return;
                              }
                              host = hostController.text;
                              final port = portController.text.trim();
                              final parsedPort =
                                  type == 'peer-exit' && port.isEmpty
                                  ? _defaultPeerExitPort
                                  : int.tryParse(port);
                              if (name.isEmpty ||
                                  host.trim().isEmpty ||
                                  parsedPort == null ||
                                  parsedPort < 1 ||
                                  parsedPort > 65535 ||
                                  (type == 'anytls' && password.isEmpty)) {
                                report('请填写有效的名称、地址、端口及必需密码');
                                return;
                              }
                              final outbound = <String, dynamic>{
                                'type': type,
                                'name': name,
                              };
                              if (type == 'peer-exit') {
                                outbound['peer'] = host.trim();
                                outbound['port'] = parsedPort;
                              } else {
                                outbound['server'] =
                                    '${host.trim()}:$parsedPort';
                              }
                              if (type == 'anytls') {
                                outbound['password'] = password;
                                if (sni.trim().isNotEmpty) {
                                  outbound['sni'] = sni.trim();
                                }
                                outbound['skip_cert_verify'] = skipVerify;
                              } else {
                                if (username.trim().isNotEmpty) {
                                  outbound['username'] = username.trim();
                                }
                                if (password.isNotEmpty) {
                                  outbound['password'] = password;
                                }
                              }
                              await onSave(outbound);
                              if (dialogContext.mounted) {
                                Navigator.pop(dialogContext);
                              }
                            } catch (error) {
                              if (dialogContext.mounted) {
                                update(() => submitError = '保存失败 · $error');
                              }
                            } finally {
                              if (dialogContext.mounted) {
                                update(() => saving = false);
                              }
                            }
                          },
                    child: Text(saving ? '正在保存…' : '保存并热生效'),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    ),
  );
}
