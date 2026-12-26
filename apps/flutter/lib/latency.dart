import 'package:flutter/material.dart';

import 'daemon_client.dart';
import 'theme.dart';

/// Only an explicit "all" may omit both fields. The daemon treats [] as all.
class LatencyTarget {
  const LatencyTarget.all() : group = null, nodes = null;
  const LatencyTarget.group(String name) : group = name, nodes = null;
  LatencyTarget.node(String name) : this.nodes([name]);
  const LatencyTarget.nodes(List<String> names) : nodes = names, group = null;

  final String? group;
  final List<String>? nodes;
  bool get all => group == null && nodes == null;
  String? get name => group ?? (nodes?.length == 1 ? nodes!.first : null);
}

typedef LatencySample = ({num? ms, int? at, String? fastest});

/// One per daemon session. Node measurements and the last group decision
/// deliberately have different keys. A partial retest never elects a winner.
class LatencyController extends ChangeNotifier {
  LatencyController(this._test);

  final Future<Map<String, dynamic>> Function({
    String? group,
    List<String>? nodes,
  })
  _test;
  final _samples = <String, LatencySample>{};
  final _members = <String, List<String>>{};
  final _pending = <String>{};
  final _errors = <String, String>{};
  // Open dialogs share the latest list without rebuilding it on every probe.
  final subscriptions = ValueNotifier<List<Map<String, dynamic>>>(const []);
  Map<String, Object?> _versions = {};
  bool _all = false;
  bool _closed = false;

  LatencySample? operator [](String name) => _samples[name];
  Iterable<String> get groups => _members.keys;

  /// SubscriptionList can arrive while url-test is clearing or repopulating
  /// the daemon cache. Never replace a newer result with an older poll.
  void syncSubscriptions(List<Map<String, dynamic>> subscriptions) {
    if (_closed) return;
    final versions = <String, Object?>{};
    var changed = false;
    for (final sub in subscriptions) {
      if (sub['enabled'] != true) continue;
      final group = 'sub:${sub['id']}';
      versions[group] = sub['fetched_at_millis'];
      if (_versions.containsKey(group) && _versions[group] != versions[group]) {
        _forget(group);
        changed = true;
      }
      _members[group] = [];
      for (final node in DaemonProtocol.objects(sub['nodes'] ?? [])) {
        final name = node['outbound_name'] as String;
        _members[group]!.add(name);
        final at = (node['tested_at_millis'] as num?)?.toInt();
        final ms = node['latency_ms'] as num?;
        if (at == null && ms == null) continue;
        final previous = _samples[name];
        if (previous != null && (at == null || at <= (previous.at ?? 0))) {
          continue;
        }
        _errors.remove(name);
        _samples[name] = (
          ms: node['available'] == false ? null : ms,
          at: at,
          fastest: null,
        );
        changed = true;
      }
      if (sub['region_groups'] == true) {
        for (final region in DaemonProtocol.objects(sub['regions'] ?? [])) {
          _members['$group:${region['code']}'] = List<String>.from(
            region['nodes'] ?? [],
          );
        }
      }
    }
    for (final group in _versions.keys.where(
      (key) => !versions.containsKey(key),
    )) {
      _forget(group);
      changed = true;
    }
    _versions = versions;
    this.subscriptions.value = subscriptions;
    if (changed) notifyListeners();
  }

  void _forget(String group) {
    bool belongs(String name) =>
        name == group ||
        name.startsWith('$group:') ||
        name.startsWith('$group/');
    _samples.removeWhere((name, _) => belongs(name));
    _members.removeWhere((name, _) => belongs(name));
    _errors.removeWhere((name, _) => belongs(name));
  }

  List<String> _nodes(LatencyTarget target) =>
      target.nodes ?? _members[target.group] ?? const [];

  bool running(LatencyTarget target) =>
      _all ||
      (target.group != null
          ? _pending.contains(target.group)
          : target.nodes?.isNotEmpty == true &&
                target.nodes!.every(_pending.contains));

  bool canTest(LatencyTarget target) {
    if (_closed || _all || target.nodes?.isEmpty == true) return false;
    if (target.all) return _pending.isEmpty;
    if (target.group != null && _pending.contains(target.group)) return false;
    return !_nodes(target).any(_pending.contains);
  }

  String? errorFor(LatencyTarget target) {
    final names = target.nodes;
    if (target.group != null) return _errors[target.group];
    if (names == null || names.isEmpty || !names.every(_errors.containsKey)) {
      return null;
    }
    return _errors[names.first];
  }

  Future<void> measure(LatencyTarget target) async {
    if (!canTest(target)) return;
    final keys = {..._nodes(target), ?target.group};
    final versions = _versions;
    bool isCurrent(String key) {
      if (!key.startsWith('sub:')) return true;
      final id = key.split('/').first.split(':')[1];
      final sub = 'sub:$id';
      return _versions.containsKey(sub) && versions[sub] == _versions[sub];
    }

    _all = target.all;
    _pending.addAll(keys);
    notifyListeners();
    try {
      final data = await _test(group: target.group, nodes: target.nodes);
      if (_closed) return;
      if (data['triggered'] == false) throw const DaemonException('服务未执行测速');
      final groups = DaemonProtocol.objects(data['groups']);
      if (groups.isEmpty && !target.all) throw const DaemonException('未返回测速结果');
      for (final group in groups) {
        final name = group['name'] as String;
        final at =
            (group['tested_at_millis'] as num?)?.toInt() ??
            DateTime.now().millisecondsSinceEpoch;
        final members = <String>[];
        final fastest = group['fastest'] as String?;
        num? winnerMs;
        for (final node in DaemonProtocol.objects(group['nodes'])) {
          final key = node['name'] as String;
          if (!isCurrent(key)) continue;
          members.add(key);
          final ms = node['available'] == false
              ? null
              : node['latency_ms'] as num?;
          if (key == fastest) winnerMs = ms;
          // A group can finish now using an older cached node measurement.
          final previous = _samples[key];
          final nodeTime = (node['tested_at_millis'] as num?)?.toInt();
          // Old daemons only send the group timestamp. Only explicit retests
          // bypass their cache, so an all-lines check cannot date a node.
          final measuredAt =
              nodeTime ??
              (target.all ? (previous?.ms == ms ? previous?.at : null) : at);
          if ((nodeTime ?? at) < (previous?.at ?? 0)) continue;
          _errors.remove(key);
          _samples[key] = (ms: ms, at: measuredAt, fastest: null);
        }
        if (target.nodes != null ||
            name == 'outbounds' ||
            members.isEmpty ||
            !isCurrent(name) ||
            at < (_samples[name]?.at ?? 0)) {
          continue;
        }
        _errors.remove(name);
        _members[name] = members;
        _samples[name] = (
          ms: winnerMs,
          at: at,
          fastest: winnerMs == null ? null : fastest,
        );
      }
    } catch (error) {
      if (_closed) return;
      if (target.all) rethrow;
      // Transport errors apply to the request, not group members' availability.
      for (final key in target.nodes ?? [target.group!]) {
        if (isCurrent(key)) _errors[key] = '$error';
      }
    } finally {
      _pending.removeAll(keys);
      _all = false;
      if (!_closed) notifyListeners();
    }
  }

  @override
  void dispose() {
    _closed = true;
    subscriptions.dispose();
    super.dispose();
  }
}

class LatencyButton extends StatelessWidget {
  const LatencyButton({
    super.key,
    required this.controller,
    required this.target,
    this.label,
    this.enabled = true,
    this.iconOnly = false,
  });

  final LatencyController controller;
  final LatencyTarget target;
  final String? label;
  final bool enabled;
  final bool iconOnly;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: controller,
    builder: (context, _) {
      final palette = ZnetColors.of(context);
      final error = controller.errorFor(target);
      final name = target.name;
      final sample = name == null ? null : controller[name];
      final pending = controller.running(target);
      final active = enabled && controller.canTest(target);
      final ms = sample?.ms;
      final failed =
          error != null || (label == null && sample != null && ms == null);
      final text = pending
          ? '测速中'
          : failed
          ? '失败 · 重试'
          : label ??
                (ms != null
                    ? '$ms ms'
                    : target.group != null
                    ? '测本组'
                    : '测延迟');
      final color = failed
          ? palette.amber
          : ms == null
          ? palette.accent
          : latencyColor(context, ms);
      final at = sample?.at;
      final hint = [
        if (error != null) '测速失败 · $error',
        if (label != null)
          label!
        else if (target.group != null)
          '测试本组延迟'
        else
          '测试节点延迟',
        if (sample?.fastest case final String fastest) '上次组测最快 · $fastest',
        if (iconOnly && sample != null) ms == null ? '测量失败' : '$ms ms',
        if (at != null)
          '上次测试 · ${DateTime.fromMillisecondsSinceEpoch(at).toLocal().toString().split('.').first}',
      ].join('\n');
      // Absorb taps while disabled, even inside a tappable scene or exit row.
      return Tooltip(
        message: hint,
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: active ? null : () {},
          excludeFromSemantics: true,
          child: TextButton(
            onPressed: active ? () => controller.measure(target) : null,
            style: TextButton.styleFrom(
              foregroundColor: color,
              minimumSize: const Size(28, 30),
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              padding: const EdgeInsets.symmetric(horizontal: 5),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (pending)
                  const SizedBox.square(
                    dimension: 12,
                    child: CircularProgressIndicator(strokeWidth: 1.5),
                  )
                else
                  Icon(
                    failed ? Icons.refresh_rounded : Icons.bolt_rounded,
                    size: 15,
                  ),
                if (!iconOnly)
                  Flexible(
                    child: Text(
                      text,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 12),
                    ),
                  ),
              ],
            ),
          ),
        ),
      );
    },
  );
}
