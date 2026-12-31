import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

import 'services/remote_control_transport.dart';

const stableUpdateFeed =
    'https://github.com/zhzh-zodiac/z-net/releases/latest/download/latest.json';

// A desktop app can be upgraded independently of the installed system service.
bool usesStableUpdateFeed(Map<String, dynamic> status) {
  final config = status['config'];
  return config is Map &&
      config['channel'] == 'stable' &&
      config['feed_url'] == stableUpdateFeed &&
      (config['fallback_urls'] as List? ?? const []).isEmpty &&
      (status['manifest']?['channel'] ?? 'stable') == 'stable';
}

String? windowsServiceDirectory() {
  if (!Platform.isWindows) return null;
  final programFiles =
      Platform.environment['ProgramW6432'] ??
      Platform.environment['ProgramFiles'];
  return programFiles == null ? null : '$programFiles\\z-net';
}

/// Default local control endpoint, preferring an installed Unix helper.
String? defaultDaemonEndpoint() {
  if (Platform.isWindows) return 'tcp://127.0.0.1:17777';
  if (Platform.isMacOS || Platform.isLinux) {
    return FileSystemEntity.typeSync('/var/run/znetd.sock') !=
            FileSystemEntityType.notFound
        ? '/var/run/znetd.sock'
        : '${Directory.systemTemp.path}/znet-daemon.sock';
  }
  return null;
}

/// A single daemon response. The daemon reports command failures with ok=false.
class DaemonException implements Exception {
  const DaemonException(this.message);
  final String message;
  @override
  String toString() => message;
}

class DaemonUnavailableException extends DaemonException {
  const DaemonUnavailableException(super.message);
}

class DaemonProtocol {
  static const speedtestPort = 10799;

  static String encode(
    String command, [
    Map<String, Object?> fields = const {},
  ]) => '${jsonEncode({'cmd': command, ...fields})}\n';

  static Object? decode(String line, {bool includeFailureData = false}) {
    final Object? value = jsonDecode(line.trim());
    if (value is! Map<String, dynamic> || value['ok'] is! bool) {
      throw const FormatException('Invalid daemon response');
    }
    if (value['ok'] == false &&
        !(includeFailureData && value['data'] is Map<String, dynamic>)) {
      throw DaemonException(
        value['error']?.toString() ?? 'Daemon command failed',
      );
    }
    return value['data'];
  }

  static Map<String, dynamic> object(Object? value) =>
      value is Map<String, dynamic>
      ? value
      : throw const FormatException('Expected object');

  static List<Map<String, dynamic>> objects(Object? value) => value is List
      ? value.map((item) => object(item)).toList()
      : throw const FormatException('Expected list');
}

class DaemonStatus {
  DaemonStatus.fromJson(Map<String, dynamic> json)
    : disableSymHolePunching =
          json['disable_sym_hole_punching'] as bool? ?? true,
      latencyFirst = json['latency_first'] as bool? ?? false,
      enableKcpProxy = json['enable_kcp_proxy'] as bool? ?? false,
      diagnostics = json['diagnostics'] == null
          ? null
          : DiagnosticsSummary.fromJson(
              DaemonProtocol.object(json['diagnostics']),
            );

  final bool disableSymHolePunching;
  final bool latencyFirst;
  final bool enableKcpProxy;
  final DiagnosticsSummary? diagnostics;
}

class DiagnosticsSummary {
  DiagnosticsSummary.fromJson(Map<String, dynamic> json)
    : observedAtMillis = json['observed_at_millis'] as int,
      health = json['health'] as String,
      activeCount = json['active_count'] as int,
      topAlerts = DaemonProtocol.objects(
        json['top_alerts'],
      ).map(AlertSummary.fromJson).toList();

  final int observedAtMillis, activeCount;
  final String health;
  final List<AlertSummary> topAlerts;
}

class AlertSummary {
  AlertSummary.fromJson(Map<String, dynamic> json)
    : id = json['id'] as String,
      code = json['code'] as String,
      severity = json['severity'] as String,
      confidence = json['confidence'] as String,
      state = json['state'] as String,
      scope = json['scope'] as String,
      occurrences = json['occurrences'] as int,
      firstSeenMillis = json['first_seen_millis'] as int,
      lastSeenMillis = json['last_seen_millis'] as int,
      summary = json['summary'] as String,
      suggestedAction = json['suggested_action'] == null
          ? null
          : SuggestedAction.fromJson(
              DaemonProtocol.object(json['suggested_action']),
            ),
      relatedAlertId = json['related_alert_id'] as String?,
      lastNotificationMillis = json['last_notification_millis'] as int?;

  final String id, code, severity, confidence, state, scope, summary;
  final int occurrences, firstSeenMillis, lastSeenMillis;
  final SuggestedAction? suggestedAction;
  final String? relatedAlertId;
  final int? lastNotificationMillis;

  bool get isUdpPortSpray => code == 'udp_port_spray';
}

class SuggestedAction {
  SuggestedAction.fromJson(Map<String, dynamic> json)
    : kind = json['kind'] as String,
      pattern = json['pattern'] as String?;

  final String kind;
  final String? pattern;
}

class DiagnosticsDetail {
  DiagnosticsDetail.fromJson(Map<String, dynamic> json)
    : summary = DiagnosticsSummary.fromJson(
        DaemonProtocol.object(json['summary']),
      ),
      alerts = DaemonProtocol.objects(
        json['alerts'],
      ).map(AlertSummary.fromJson).toList(),
      counters = List<int>.from(json['counters']),
      counterNames = List<String>.from(json['counter_names']),
      directExits = DaemonProtocol.objects(json['direct_exits']),
      droppedObservations = json['dropped_observations'] as int,
      takeoverEpoch = json['takeover_epoch'] as int,
      networkGeneration = json['network_generation'] as int;

  final DiagnosticsSummary summary;
  final List<AlertSummary> alerts;
  final List<int> counters;
  final List<String> counterNames;
  final List<Map<String, dynamic>> directExits;
  final int droppedObservations, takeoverEpoch, networkGeneration;

  static const udpPortSprayCounter = 'udp_port_spray_throttled';

  int? get udpPortSprayThrottled {
    final index = counterNames.indexOf(udpPortSprayCounter);
    return index >= 0 && index < counters.length ? counters[index] : null;
  }
}

class SubSceneSummary {
  SubSceneSummary.fromJson(Map<String, dynamic> json)
    : id = json['id'] as String,
      name = json['name'] as String,
      outbound = json['outbound'] as String,
      enabled = json['enabled'] == true,
      ruleCount = (json['rule_count'] as num?)?.toInt() ?? 0,
      rules = List<String>.from(json['rules'] ?? const []);

  final String id, name, outbound;
  final bool enabled;
  final int ruleCount;
  final List<String> rules;
}

class SceneGroupSummary {
  SceneGroupSummary.fromJson(Map<String, dynamic> json)
    : id = json['id'] as String,
      name = json['name'] as String,
      enabled = json['enabled'] == true,
      isSubscription = (json['source'] as Map?)?['kind'] == 'subscription',
      scenes = DaemonProtocol.objects(
        json['scenes'] ?? const [],
      ).map(SubSceneSummary.fromJson).toList(),
      skippedRuleCount = (json['skipped_rule_count'] as num?)?.toInt() ?? 0,
      skippedSamples = List<String>.from(json['skipped_samples'] ?? const []);

  final String id, name;
  final bool enabled, isSubscription;
  final List<SubSceneSummary> scenes;
  final int skippedRuleCount;
  final List<String> skippedSamples;
}

extension LocalDesktopRequests on DaemonClient {
  Future<Object?> desktopRequest(
    String cmd, [
    Map<String, Object?> fields = const {},
  ]) {
    final client = this;
    if (client is! DaemonCommands || client is RemoteDaemonClient) {
      throw const DaemonException('仅本机桌面后台支持此操作');
    }
    return client.request(cmd, fields);
  }
}

abstract class DaemonClient {
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  });
  Future<Map<String, dynamic>> updateApply();
  Future<Map<String, dynamic>> updateCheck();
  Future<Map<String, dynamic>> updateStatus();
  Future<Map<String, dynamic>> updateDownload({String? platform});
  Future<Map<String, dynamic>> updateCancel();
  Future<Map<String, dynamic>> updateIgnore(String? version);
  Future<Map<String, dynamic>> updateConfigSet(Map<String, dynamic> config);
  Future<List<Map<String, dynamic>>> subscriptionList();
  Future<Map<String, dynamic>> subscriptionUpsert(
    Map<String, dynamic> subscription, {
    bool refresh = true,
  });
  Future<Map<String, dynamic>> subscriptionDelete(String id);
  Future<Map<String, dynamic>> subscriptionRefresh({String? id});
  Future<Map<String, dynamic>> subscriptionSelect({
    required String id,
    String? region,
    required String mode,
    String? node,
  });
  Future<Map<String, dynamic>> subscriptionImportText({
    required String id,
    String? name,
    required String content,
    bool? importRules,
  });

  Future<Map<String, dynamic>> subscriptionSetImportRules(
    String id,
    bool enabled,
  );
  Future<List<SceneGroupSummary>> listSceneGroups({bool includeRules = false});
  Future<Map<String, dynamic>> toggleSceneGroup(String id, {bool? enabled});
  Future<Map<String, dynamic>> toggleSceneGroupSub(
    String groupId,
    String sceneId, {
    bool? enabled,
  });

  Future<Map<String, dynamic>> updateSceneGroupSub(
    String groupId,
    String sceneId, {
    String? name,
    bool? enabled,
    String? outbound,
    List<String>? rules,
  });

  Future<Map<String, dynamic>> status();
  Future<DiagnosticsDetail> fetchDiagnostics({int? limit, String? alertId});
  Future<void> addFakeIpFilter(String pattern);
  Future<List<Map<String, dynamic>>> sceneList();
  Future<List<Map<String, dynamic>>> outboundList();
  Future<Map<String, dynamic>> createOutbound(Map<String, dynamic> outbound);
  Future<Map<String, dynamic>> upsertOutbound(Map<String, dynamic> outbound);
  Future<Map<String, dynamic>> deleteOutbound(String name);
  Future<Map<String, dynamic>> sharingAclSet(
    Map<String, dynamic> acl, {
    bool keepPassword = false,
  });
  Future<Map<String, dynamic>> sharedExitUpsert(Map<String, dynamic> exit);
  Future<Map<String, dynamic>> sharedExitDelete(String id);
  Future<Map<String, dynamic>> discoverPeerExits(String peerVip);
  Future<Map<String, dynamic>> upsertScene(Map<String, dynamic> scene);
  Future<Map<String, dynamic>> deleteScene(String id);
  Future<Map<String, dynamic>> sceneToggle(String id, {bool? enabled});
  Future<List<Map<String, dynamic>>> conns();
  Future<List<Map<String, dynamic>>> netRoutes();
  Future<Map<String, dynamic>> exitSet(String outbound);
  Future<Map<String, dynamic>> urltest({String? group, List<String>? nodes});
  Future<Map<String, dynamic>> reload(String config);
  Future<Map<String, dynamic>> exportSnapshot();
  Future<Map<String, dynamic>> importSnapshot(
    Map<String, dynamic> snapshot, {
    bool replace = false,
  });
  Future<Map<String, dynamic>> setTakeover(bool enabled);
  Future<Map<String, dynamic>> setOverlay(bool enabled);
  Future<Map<String, dynamic>> setSymHolePunching(bool enabled);
  Future<Map<String, dynamic>> setLatencyFirst(bool enabled);
  Future<Map<String, dynamic>> setKcpProxy(bool enabled);
  Future<Map<String, dynamic>> resetNetwork();
  Future<Map<String, dynamic>> setLogging(bool enabled);
  Future<Map<String, dynamic>> logs({int limit = 200, bool clear = false});
  Future<Map<String, dynamic>> netJoin({
    String? instanceName,
    required String networkName,
    String? networkSecret,
    required String virtualIpv4,
    required List<String> peers,
    List<String>? subnets,
    bool? enableExitNode,
  });
  Future<Map<String, dynamic>> metricsOverview({int seriesSecs = 60});
  Future<Map<String, dynamic>> metricsBreakdown({
    required String dim,
    String range = 'session',
    String? origin,
    String? outbound,
    int limit = 50,
    String sort = 'total',
  });
  Future<Map<String, dynamic>> metricsHistory({
    required String scopeType,
    String scopeKey = 'all',
    String range = '1h',
  });
  Future<Map<String, dynamic>> metricsReset({
    required String target,
    String? key,
  });
  Future<Map<String, dynamic>> metricsConfigSet({
    bool? enabled,
    bool? recordDomains,
    bool? recordProcesses,
    int? minutelyRetentionHours,
    int? hourlyRetentionDays,
    int? dailyRetentionDays,
    int? maxDbSizeMb,
  });
  Future<List<Map<String, dynamic>>> closedConns({int limit = 200});
  Future<Map<String, dynamic>> discoverActive();
  Future<Map<String, dynamic>> netSpeedtest(
    String target, {
    int durationSecs = 3,
    int streams = 4,
    String mode = 'both',
  });
}

final controlChallenge = RegExp(r'^([a-fA-F0-9]{64}) ([a-fA-F0-9]{64})$');

bool controlProofMatches(Hmac mac, String proof, String message) {
  final expected = mac.convert(utf8.encode(message)).toString();
  var difference = 0;
  for (var i = 0; i < expected.length; i++) {
    difference |= expected.codeUnitAt(i) ^ proof.codeUnitAt(i);
  }
  return difference == 0;
}

/// Base JSON-Lines socket client shared by UDS (macOS/Linux) and loopback TCP (Windows).
mixin DaemonCommands implements DaemonClient {
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]);
  @override
  Future<Map<String, dynamic>> updateApply() async =>
      DaemonProtocol.object(await request('update-apply'));
  @override
  Future<Map<String, dynamic>> updateCheck() async =>
      DaemonProtocol.object(await request('update-check'));
  @override
  Future<Map<String, dynamic>> updateStatus() async =>
      DaemonProtocol.object(await request('update-status'));
  @override
  Future<Map<String, dynamic>> updateDownload({String? platform}) async =>
      DaemonProtocol.object(
        await request('update-download', {'platform': ?platform}),
      );
  @override
  Future<Map<String, dynamic>> updateCancel() async =>
      DaemonProtocol.object(await request('update-cancel'));
  @override
  Future<Map<String, dynamic>> updateIgnore(String? version) async =>
      DaemonProtocol.object(
        await request('update-ignore', {'version': version}),
      );
  @override
  Future<Map<String, dynamic>> updateConfigSet(
    Map<String, dynamic> config,
  ) async => DaemonProtocol.object(
    await request('update-config-set', {'config': config}),
  );

  @override
  Future<List<Map<String, dynamic>>> subscriptionList() async =>
      DaemonProtocol.objects(
        DaemonProtocol.object(
          await request('subscription-list'),
        )['subscriptions'],
      );
  @override
  Future<Map<String, dynamic>> subscriptionUpsert(
    Map<String, dynamic> subscription, {
    bool refresh = true,
  }) async => DaemonProtocol.object(
    await request('subscription-upsert', {
      'subscription': subscription,
      'refresh': refresh,
    }, const Duration(seconds: 30)),
  );
  @override
  Future<Map<String, dynamic>> subscriptionDelete(String id) async =>
      DaemonProtocol.object(await request('subscription-delete', {'id': id}));
  @override
  Future<Map<String, dynamic>> subscriptionRefresh({String? id}) async =>
      DaemonProtocol.object(
        await request(
          'subscription-refresh',
          {'id': id},
          // The daemon allows two minutes for serial batch fetches.
          Duration(seconds: id == null ? 150 : 30),
        ),
      );
  @override
  Future<Map<String, dynamic>> subscriptionSelect({
    required String id,
    String? region,
    required String mode,
    String? node,
  }) async => DaemonProtocol.object(
    await request('subscription-select', {
      'id': id,
      'region': region,
      'mode': mode,
      'node': node,
    }),
  );
  @override
  Future<Map<String, dynamic>> subscriptionImportText({
    required String id,
    String? name,
    required String content,
    bool? importRules,
  }) async => DaemonProtocol.object(
    await request('subscription-import-text', {
      'id': id,
      'name': name,
      'content': content,
      'import_rules': ?importRules,
    }),
  );

  @override
  Future<Map<String, dynamic>> subscriptionSetImportRules(
    String id,
    bool enabled,
  ) async => DaemonProtocol.object(
    await request('subscription-set-import-rules', {
      'id': id,
      'enabled': enabled,
    }),
  );

  @override
  Future<List<SceneGroupSummary>> listSceneGroups({
    bool includeRules = false,
  }) async => DaemonProtocol.objects(
    await request('scene-group-list', {'include_rules': includeRules}),
  ).map(SceneGroupSummary.fromJson).toList();

  @override
  Future<Map<String, dynamic>> toggleSceneGroup(
    String id, {
    bool? enabled,
  }) async => DaemonProtocol.object(
    await request('scene-group-toggle', {'id': id, 'enabled': ?enabled}),
  );

  @override
  Future<Map<String, dynamic>> toggleSceneGroupSub(
    String groupId,
    String sceneId, {
    bool? enabled,
  }) async => DaemonProtocol.object(
    await request('scene-group-sub-toggle', {
      'group_id': groupId,
      'scene_id': sceneId,
      'enabled': ?enabled,
    }),
  );

  @override
  Future<Map<String, dynamic>> updateSceneGroupSub(
    String groupId,
    String sceneId, {
    String? name,
    bool? enabled,
    String? outbound,
    List<String>? rules,
  }) async => DaemonProtocol.object(
    await request('scene-group-sub-update', {
      'group_id': groupId,
      'scene_id': sceneId,
      'name': ?name,
      'enabled': ?enabled,
      'outbound': ?outbound,
      'rules': ?rules,
    }),
  );

  @override
  Future<Map<String, dynamic>> status() async {
    final status = DaemonProtocol.object(await request('status'));
    return {...status, 'enable_exit_node': status['enable_exit_node'] == true};
  }

  @override
  Future<DiagnosticsDetail> fetchDiagnostics({
    int? limit,
    String? alertId,
  }) async => DiagnosticsDetail.fromJson(
    DaemonProtocol.object(
      await request('diagnostics', {'limit': ?limit, 'alert_id': ?alertId}),
    ),
  );

  @override
  Future<void> addFakeIpFilter(String pattern) async {
    await request('add_fake_ip_filter', {'pattern': pattern});
  }

  @override
  Future<List<Map<String, dynamic>>> sceneList() async =>
      DaemonProtocol.objects(await request('scene-list'));
  @override
  Future<List<Map<String, dynamic>>> outboundList() async =>
      DaemonProtocol.objects(await request('outbound-list'));
  @override
  Future<Map<String, dynamic>> sharingAclSet(
    Map<String, dynamic> acl, {
    bool keepPassword = false,
  }) async => DaemonProtocol.object(
    await request('sharing-acl-set', {
      'acl': acl,
      if (keepPassword) 'keep_password': true,
    }),
  );

  @override
  Future<Map<String, dynamic>> sharedExitUpsert(
    Map<String, dynamic> exit,
  ) async => DaemonProtocol.object(
    await request('shared-exit-upsert', {'exit': exit}),
  );
  @override
  Future<Map<String, dynamic>> sharedExitDelete(String id) async =>
      DaemonProtocol.object(await request('shared-exit-delete', {'id': id}));
  @override
  Future<Map<String, dynamic>> discoverPeerExits(String peerVip) async =>
      DaemonProtocol.object(
        await request('peer-exits-discover', {
          'peer': peerVip,
        }, const Duration(seconds: 10)),
      );

  @override
  Future<Map<String, dynamic>> createOutbound(
    Map<String, dynamic> outbound,
  ) async {
    try {
      return DaemonProtocol.object(
        await request('create-outbound', {'outbound': outbound}),
      );
    } on DaemonException catch (error) {
      final message = error.message.toLowerCase();
      if (message.contains('unknown command') ||
          (message.contains('unknown variant') &&
              message.contains('create-outbound'))) {
        // An old daemon's upsert could silently replace a line created by another client.
        throw const DaemonException('当前后台不支持安全新增线路，请先升级后台服务');
      }
      rethrow;
    }
  }

  @override
  Future<Map<String, dynamic>> upsertOutbound(
    Map<String, dynamic> outbound,
  ) async => DaemonProtocol.object(
    await request('upsert-outbound', {'outbound': outbound}),
  );
  @override
  Future<Map<String, dynamic>> deleteOutbound(String name) async =>
      DaemonProtocol.object(await request('delete-outbound', {'name': name}));
  @override
  Future<Map<String, dynamic>> upsertScene(Map<String, dynamic> scene) async =>
      DaemonProtocol.object(await request('upsert-scene', {'scene': scene}));
  @override
  Future<Map<String, dynamic>> deleteScene(String id) async =>
      DaemonProtocol.object(await request('delete-scene', {'id': id}));
  @override
  Future<Map<String, dynamic>> sceneToggle(String id, {bool? enabled}) async {
    final fields = <String, Object?>{'id': id};
    if (enabled != null) fields['enabled'] = enabled;
    return DaemonProtocol.object(await request('scene-toggle', fields));
  }

  @override
  Future<List<Map<String, dynamic>>> conns() async =>
      DaemonProtocol.objects(await request('conns'));
  @override
  Future<List<Map<String, dynamic>>> netRoutes() async =>
      DaemonProtocol.objects(await request('net-routes'));
  @override
  Future<Map<String, dynamic>> exitSet(String outbound) async =>
      DaemonProtocol.object(await request('exit-set', {'outbound': outbound}));
  @override
  Future<Map<String, dynamic>> urltest({
    String? group,
    List<String>? nodes,
  }) async {
    final fields = <String, Object?>{};
    if (group != null) fields['group'] = group;
    if (nodes != null) fields['nodes'] = nodes;
    return DaemonProtocol.object(
      await request('url-test', fields, const Duration(seconds: 60)),
    );
  }

  @override
  Future<Map<String, dynamic>> reload(String config) async =>
      DaemonProtocol.object(await request('reload', {'config': config}));

  @override
  Future<Map<String, dynamic>> exportSnapshot() async =>
      DaemonProtocol.object(await request('export-snapshot'));

  @override
  Future<Map<String, dynamic>> importSnapshot(
    Map<String, dynamic> snapshot, {
    bool replace = false,
  }) async => DaemonProtocol.object(
    await request('import-snapshot', {
      'snapshot': snapshot,
      'replace': replace,
    }),
  );

  @override
  Future<Map<String, dynamic>> setTakeover(bool enabled) async =>
      DaemonProtocol.object(
        await request('set-takeover', {
          'enabled': enabled,
        }, const Duration(seconds: 15)),
      );

  @override
  Future<Map<String, dynamic>> setOverlay(bool enabled) async =>
      DaemonProtocol.object(await request('set-overlay', {'enabled': enabled}));

  @override
  Future<Map<String, dynamic>> resetNetwork() async => DaemonProtocol.object(
    await request('reset-network', const {}, const Duration(seconds: 60)),
  );

  @override
  Future<Map<String, dynamic>> setLogging(bool enabled) async =>
      DaemonProtocol.object(await request('set-logging', {'enabled': enabled}));

  @override
  Future<Map<String, dynamic>> logs({
    int limit = 200,
    bool clear = false,
  }) async => DaemonProtocol.object(
    await request('logs', {'limit': limit, 'clear': clear}),
  );

  @override
  Future<Map<String, dynamic>> setSymHolePunching(bool enabled) async =>
      DaemonProtocol.object(
        await request('set-sym-hole-punching', {'enabled': enabled}),
      );

  @override
  Future<Map<String, dynamic>> setLatencyFirst(bool enabled) async =>
      DaemonProtocol.object(
        await request('set-latency-first', {'enabled': enabled}),
      );

  @override
  Future<Map<String, dynamic>> setKcpProxy(bool enabled) async =>
      DaemonProtocol.object(
        await request('set-kcp-proxy', {'enabled': enabled}),
      );

  @override
  Future<Map<String, dynamic>> netJoin({
    String? instanceName,
    required String networkName,
    String? networkSecret,
    required String virtualIpv4,
    required List<String> peers,
    List<String>? subnets,
    bool? enableExitNode,
  }) async => DaemonProtocol.object(
    await request('net-join', {
      if (instanceName != null && instanceName.trim().isNotEmpty)
        'instance_name': instanceName.trim(),
      'network_name': networkName,
      if (networkSecret != null && networkSecret.isNotEmpty)
        'network_secret': networkSecret,
      'virtual_ipv4': virtualIpv4,
      'peers': peers,
      'subnets': ?subnets,
      'enable_exit_node': ?enableExitNode,
    }),
  );

  @override
  Future<Map<String, dynamic>> metricsOverview({int seriesSecs = 60}) async =>
      DaemonProtocol.object(
        await request('metrics-overview', {'series_secs': seriesSecs}),
      );

  @override
  Future<Map<String, dynamic>> metricsBreakdown({
    required String dim,
    String range = 'session',
    String? origin,
    String? outbound,
    int limit = 50,
    String sort = 'total',
  }) async => DaemonProtocol.object(
    await request('metrics-breakdown', {
      'dim': dim,
      'range': range,
      'origin': ?origin,
      if (outbound != null && outbound.trim().isNotEmpty)
        'outbound': outbound.trim(),
      'limit': limit,
      'sort': sort,
    }),
  );

  @override
  Future<Map<String, dynamic>> metricsHistory({
    required String scopeType,
    String scopeKey = 'all',
    String range = '1h',
  }) async => DaemonProtocol.object(
    await request('metrics-history', {
      'scope_type': scopeType,
      'scope_key': scopeKey,
      'range': range,
    }),
  );

  @override
  Future<Map<String, dynamic>> metricsReset({
    required String target,
    String? key,
  }) async => DaemonProtocol.object(
    await request('metrics-reset', {'target': target, 'key': ?key}),
  );

  @override
  Future<Map<String, dynamic>> metricsConfigSet({
    bool? enabled,
    bool? recordDomains,
    bool? recordProcesses,
    int? minutelyRetentionHours,
    int? hourlyRetentionDays,
    int? dailyRetentionDays,
    int? maxDbSizeMb,
  }) async => DaemonProtocol.object(
    await request('metrics-config-set', {
      'enabled': ?enabled,
      'record_domains': ?recordDomains,
      'record_processes': ?recordProcesses,
      'minutely_retention_hours': ?minutelyRetentionHours,
      'hourly_retention_days': ?hourlyRetentionDays,
      'daily_retention_days': ?dailyRetentionDays,
      'max_db_size_mb': ?maxDbSizeMb,
    }),
  );

  @override
  Future<List<Map<String, dynamic>>> closedConns({int limit = 200}) async =>
      DaemonProtocol.objects(await request('closed-conns', {'limit': limit}));

  @override
  Future<Map<String, dynamic>> discoverActive() async => DaemonProtocol.object(
    await request('discover-active', const {}, const Duration(seconds: 10)),
  );

  static Duration _speedtestTimeout(String mode, int durationSecs) {
    final daemonSecs = switch (mode) {
      'ping' => 10,
      'upload' || 'download' => durationSecs + 12,
      _ => durationSecs * 2 + 16,
    };
    return Duration(seconds: daemonSecs + 5);
  }

  @override
  Future<Map<String, dynamic>> netSpeedtest(
    String target, {
    int durationSecs = 3,
    int streams = 4,
    String mode = 'both',
  }) async {
    try {
      return DaemonProtocol.object(
        await request('net-speedtest', {
          'target': target,
          'duration_secs': durationSecs,
          'streams': streams,
          'mode': mode,
        }, _speedtestTimeout(mode, durationSecs)),
      );
    } on DaemonException catch (err) {
      final lower = err.message.toLowerCase();
      if (lower.contains('unknown command') ||
          (lower.contains('unknown variant') &&
              lower.contains('net-speedtest'))) {
        throw const DaemonException('当前 znetd 版本不支持内置测速，请升级服务');
      }
      rethrow;
    }
  }
}

abstract class _SocketDaemonClient with DaemonCommands implements DaemonClient {
  _SocketDaemonClient({this.timeout = const Duration(seconds: 5)});
  final Duration timeout;

  Future<Socket> connectSocket();

  String? get controlToken => null;

  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    final Socket socket;
    try {
      socket = await connectSocket();
    } catch (error) {
      if (command == 'reset-network') {
        throw DaemonUnavailableException(error.toString());
      }
      rethrow;
    }
    final lines = StreamIterator(
      _frames(
        socket,
        command == 'remote-control-exchange',
      ).transform(utf8.decoder).transform(const LineSplitter()),
    );
    try {
      return await (() async {
        final token = controlToken;
        String? challenge;
        Hmac? mac;
        final request = DaemonProtocol.encode(command, fields);
        if (token == null) {
          socket.write(request);
        } else {
          final greeting = await lines.moveNext()
              ? controlChallenge.firstMatch(lines.current)
              : null;
          mac = Hmac(sha256, utf8.encode(token));
          challenge = greeting?.group(2);
          if (challenge == null ||
              !controlProofMatches(
                mac,
                greeting!.group(1)!,
                'challenge:$challenge\n$challenge',
              )) {
            throw const FormatException(
              'Control challenge authentication failed',
            );
          }
          final proof = mac.convert(
            utf8.encode('request:$challenge\n${request.trimRight()}'),
          );
          socket.write('$proof $request');
        }
        await socket.flush();
        if (!await lines.moveNext()) {
          throw const FormatException('Daemon closed the control connection');
        }
        var response = lines.current;
        if (mac == null && controlChallenge.hasMatch(response)) {
          throw const FormatException(
            'TCP daemon requires ZNET_CONTROL_TOKEN or access to the Windows service token',
          );
        }
        if (mac != null) {
          if (response.length < 65 || response[64] != ' ') {
            throw const FormatException(
              'Control response authentication failed',
            );
          }
          final proof = response.substring(0, 64);
          response = response.substring(65);
          if (!controlProofMatches(
            mac,
            proof,
            'response:$challenge\n$response',
          )) {
            throw const FormatException(
              'Control response authentication failed',
            );
          }
        }
        return DaemonProtocol.decode(
          response,
          includeFailureData: command == 'reset-network',
        );
      })().timeout(requestTimeout ?? timeout);
    } finally {
      socket.destroy();
      await lines.cancel();
    }
  }

  @override
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  }) => this.request(
    'remote-control-exchange',
    {
      'peer': peer,
      'port': port,
      'token': token,
      'request': request,
      'connect_timeout_ms': connectTimeout.inMilliseconds,
      'request_timeout_ms': requestTimeout.inMilliseconds,
    },
    connectTimeout + requestTimeout + const Duration(seconds: 5),
  );
}

Stream<List<int>> _frames(Socket socket, bool limited) async* {
  var count = 0;
  await for (final chunk in socket) {
    if (limited) {
      for (final byte in chunk) {
        if (++count > 8 * 1024 * 1024) {
          throw const RemoteDeniedException('远程响应超过 8 MiB');
        }
        if (byte == 10) count = 0;
      }
    }
    yield chunk;
  }
}

class RemoteAuthException extends DaemonException {
  const RemoteAuthException([super.message = '远程鉴权失败，请重新输入密钥']);
}

class RemoteDeniedException extends DaemonException {
  const RemoteDeniedException(super.message);
}

class RemoteUnreachableException extends DaemonException {
  const RemoteUnreachableException(super.message);
}

class RemoteDaemonClient with DaemonCommands implements DaemonClient {
  RemoteDaemonClient({
    required this.local,
    RemoteControlTransport? transport,
    required this.peer,
    required this.port,
    required String token,
    this.onAuthFailure,
    this.isCurrent,
  }) : transport = transport ?? DesktopRelayTransport(local),
       _token = token {
    if (!validToken(token)) throw const RemoteAuthException('请输入 64 位十六进制密钥');
  }
  static bool validToken(String value) =>
      RegExp(r'^[a-fA-F0-9]{64}$').hasMatch(value);
  final DaemonClient local;
  final RemoteControlTransport transport;
  final String peer;
  final int port;
  final bool Function()? isCurrent;
  final void Function()? onAuthFailure;
  String _token;
  void disconnect() => _token = '';

  @override
  Future<Object?> remoteControlExchange({
    required String peer,
    required int port,
    required String token,
    required Map<String, dynamic> request,
    Duration connectTimeout = const Duration(seconds: 8),
    Duration requestTimeout = const Duration(seconds: 15),
  }) async => throw const RemoteDeniedException('禁止嵌套转发');

  @override
  Future<Map<String, dynamic>> updateDownload({String? platform}) async =>
      DaemonProtocol.object(
        await request('update-download', {'platform': null}),
      );

  @override
  Future<Object?> request(
    String command, [
    Map<String, Object?> fields = const {},
    Duration? requestTimeout,
  ]) async {
    if (isCurrent?.call() == false) {
      throw const RemoteUnreachableException("组网会话已变更");
    }
    if (_token.isEmpty) throw const RemoteAuthException();
    final payload = <String, dynamic>{'cmd': command, ...fields};
    // SHA-256 proof, separator and newline are part of the signed frame.
    if (utf8.encode(jsonEncode(payload)).length + 66 > 6 * 1024 * 1024) {
      throw const RemoteDeniedException('远程请求超过 6 MiB');
    }
    final seconds = switch (command) {
      'subscription-refresh' => fields['id'] == null ? 150 : 45,
      'subscription-import-text' || 'subscription-upsert' => 45,
      'url-test' => 90,
      _ => 15,
    };
    try {
      final data = await transport.exchange(
        peer: peer,
        port: port,
        token: _token,
        request: payload,
        connectTimeout: const Duration(seconds: 8),
        requestTimeout: Duration(seconds: seconds),
      );
      if (isCurrent?.call() == false || _token.isEmpty) {
        throw const RemoteUnreachableException("组网会话已变更");
      }
      if (utf8.encode(jsonEncode(data)).length > 8 * 1024 * 1024) {
        throw const RemoteDeniedException('远程响应超过 8 MiB');
      }
      return data;
    } on DaemonException catch (e) {
      if (e is RemoteAuthException || e.message == 'auth_failed') {
        disconnect();
        onAuthFailure?.call();
        throw const RemoteAuthException();
      }
      switch (e.message) {
        case 'remote_denied':
          throw const RemoteDeniedException('节点拒绝了该操作');
        case 'frame_too_large':
          throw const RemoteDeniedException('远程帧过大');
        case 'peer_offline':
        case 'timeout':
        case 'interface_unbound':
          throw RemoteUnreachableException(e.message);
        default:
          rethrow;
      }
    } on TimeoutException {
      throw const RemoteUnreachableException('远程请求超时');
    } on SocketException {
      throw const RemoteUnreachableException('连接中断');
    } on FormatException {
      throw const RemoteUnreachableException('未收到有效响应');
    }
  }
}

/// One JSON request and one JSON response per Unix socket connection.
class UdsDaemonClient extends _SocketDaemonClient {
  UdsDaemonClient(this.path, {super.timeout});
  String path;

  @override
  Future<Socket> connectSocket() => Socket.connect(
    InternetAddress(path, type: InternetAddressType.unix),
    0,
    timeout: timeout,
  );
}

/// Loopback TCP JSON-Lines client used on Windows (or tcp:// endpoints on any OS).
class TcpDaemonClient extends _SocketDaemonClient {
  TcpDaemonClient(this.host, this.port, {super.timeout}) {
    final parsed = InternetAddress.tryParse(host);
    final isLoopback = host == 'localhost' || (parsed?.isLoopback ?? false);
    if (!isLoopback) {
      throw ArgumentError('TCP daemon endpoint must be loopback: $host');
    }
    if (port <= 0 || port > 65535) {
      throw ArgumentError('Invalid TCP daemon port: $port');
    }
  }

  factory TcpDaemonClient.fromUri(
    String endpoint, {
    Duration timeout = const Duration(seconds: 5),
  }) {
    final uri = Uri.parse(endpoint);
    if (uri.scheme != 'tcp' || uri.host.isEmpty || !uri.hasPort) {
      throw FormatException('Invalid tcp:// daemon endpoint: $endpoint');
    }
    return TcpDaemonClient(uri.host, uri.port, timeout: timeout);
  }

  final String host;
  final int port;

  String? runtimeToken;

  @override
  String? get controlToken {
    final configured =
        runtimeToken ?? Platform.environment['ZNET_CONTROL_TOKEN'];
    if (configured != null) return configured;
    if (!Platform.isWindows || host != '127.0.0.1' || port != 17777) {
      return null;
    }
    final serviceDirectory = windowsServiceDirectory();
    if (serviceDirectory == null) return null;
    try {
      return File('$serviceDirectory\\control.token').readAsStringSync().trim();
    } on FileSystemException {
      return null;
    }
  }

  @override
  Future<Socket> connectSocket() =>
      Socket.connect(host, port, timeout: timeout);
}

/// Creates either a [TcpDaemonClient] (for `tcp://...`) or [UdsDaemonClient].
DaemonClient createDaemonClient(
  String endpoint, {
  Duration timeout = const Duration(seconds: 5),
}) {
  if (endpoint.startsWith('tcp://')) {
    return TcpDaemonClient.fromUri(endpoint, timeout: timeout);
  }
  return UdsDaemonClient(endpoint, timeout: timeout);
}
