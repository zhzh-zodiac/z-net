import 'daemon_client.dart';

/// How a scene rule matched a queried domain or keyword.
enum RuleMatchKind {
  /// Exact `DOMAIN,<host>` match.
  exact,

  /// `DOMAIN-SUFFIX,<suffix>` match (`host == suffix` or `host.endsWith('.$suffix')`).
  suffix,

  /// `DOMAIN-KEYWORD,<kw>` match (`host.contains(kw)`).
  keyword,

  /// `fake_ip_filter` pattern match.
  fakeIpFilter,

  /// Related rule (e.g. a subdomain rule `DOMAIN,api.example.com` when querying
  /// `example.com`, or an IP/process/text match).
  related,
}

extension RuleMatchKindLabel on RuleMatchKind {
  String get label => switch (this) {
    RuleMatchKind.exact => '精确匹配',
    RuleMatchKind.suffix => '后缀匹配',
    RuleMatchKind.keyword => '关键字匹配',
    RuleMatchKind.fakeIpFilter => 'Fake-IP 过滤',
    RuleMatchKind.related => '关联子规则',
  };

  /// Whether this match participates in actual scene routing precedence.
  bool get isRoutingMatch =>
      this == RuleMatchKind.exact ||
      this == RuleMatchKind.suffix ||
      this == RuleMatchKind.keyword;
}

/// A matched rule inside a scene or subscription sub-scene.
class MatchedRuleItem {
  const MatchedRuleItem({required this.rule, required this.kind});

  final String rule;
  final RuleMatchKind kind;
}

/// A scene (or scene-group sub-scene) that contains rules matching the query.
class SceneRuleHit {
  const SceneRuleHit({
    required this.sceneId,
    required this.sceneName,
    required this.outbound,
    required this.enabled,
    required this.matches,
    required this.primaryKind,
    this.groupId,
    this.groupName,
    this.isWinner = false,
  });

  final String sceneId;
  final String sceneName;
  final String outbound;
  final bool enabled;
  final List<MatchedRuleItem> matches;
  final RuleMatchKind primaryKind;
  final String? groupId;
  final String? groupName;

  /// True for the first enabled scene that would actually take effect.
  final bool isWinner;

  bool get isSubScene => groupId != null;

  SceneRuleHit copyWith({bool? isWinner}) => SceneRuleHit(
    sceneId: sceneId,
    sceneName: sceneName,
    outbound: outbound,
    enabled: enabled,
    matches: matches,
    primaryKind: primaryKind,
    groupId: groupId,
    groupName: groupName,
    isWinner: isWinner ?? this.isWinner,
  );
}

/// Normalizes a user-entered domain, URL, or `host:port` into a lowercase host.
String normalizeDomainQuery(String raw) {
  var text = raw.trim().toLowerCase();
  if (text.isEmpty) return '';

  final schemeIdx = text.indexOf('://');
  if (schemeIdx >= 0) {
    text = text.substring(schemeIdx + 3);
  }
  final slashIdx = text.indexOf('/');
  if (slashIdx >= 0) {
    text = text.substring(0, slashIdx);
  }
  final queryIdx = text.indexOf('?');
  if (queryIdx >= 0) {
    text = text.substring(0, queryIdx);
  }
  if (text.startsWith('[')) {
    final endBracket = text.indexOf(']');
    if (endBracket > 0) {
      text = text.substring(1, endBracket);
    }
  } else {
    final firstColon = text.indexOf(':');
    final lastColon = text.lastIndexOf(':');
    // Single colon indicates host:port rather than bare IPv6 address.
    if (firstColon > 0 && firstColon == lastColon) {
      text = text.substring(0, firstColon);
    }
  }
  while (text.startsWith('.')) {
    text = text.substring(1);
  }
  while (text.endsWith('.')) {
    text = text.substring(0, text.length - 1);
  }
  return text;
}

/// Evaluates whether [rule] matches [normalizedQuery]. Returns `null` if not.
MatchedRuleItem? matchRuleAgainstQuery(String rule, String normalizedQuery) {
  final trimmed = rule.trim();
  if (trimmed.isEmpty || trimmed.startsWith('#') || normalizedQuery.isEmpty) {
    return null;
  }

  final parts = trimmed.split(',');
  if (parts.length < 2) {
    if (trimmed.toLowerCase().contains(normalizedQuery)) {
      return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.related);
    }
    return null;
  }

  final type = parts[0].trim().toUpperCase();
  final value = normalizeDomainQuery(parts[1]);
  final rawValue = parts[1].trim().toLowerCase();

  switch (type) {
    case 'DOMAIN':
      if (value == normalizedQuery) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.exact);
      }
      if (value.contains(normalizedQuery)) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.related);
      }
      return null;
    case 'DOMAIN-SUFFIX':
      if (value.isNotEmpty &&
          (normalizedQuery == value || normalizedQuery.endsWith('.$value'))) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.suffix);
      }
      if (value.contains(normalizedQuery)) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.related);
      }
      return null;
    case 'DOMAIN-KEYWORD':
      if (rawValue.isNotEmpty && normalizedQuery.contains(rawValue)) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.keyword);
      }
      if (rawValue.contains(normalizedQuery)) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.related);
      }
      return null;
    default:
      if (rawValue.contains(normalizedQuery)) {
        return MatchedRuleItem(rule: trimmed, kind: RuleMatchKind.related);
      }
      return null;
  }
}

bool _matchesFakeIpFilter(String pattern, String normalizedQuery) {
  final p = pattern.trim().toLowerCase();
  if (p.isEmpty || normalizedQuery.isEmpty) return false;
  if (p == normalizedQuery) return true;
  if (p.startsWith('*.')) {
    final suffix = p.substring(2);
    return normalizedQuery == suffix || normalizedQuery.endsWith('.$suffix');
  }
  if (p.startsWith('.')) {
    final suffix = p.substring(1);
    return normalizedQuery == suffix || normalizedQuery.endsWith('.$suffix');
  }
  return normalizedQuery.contains(p) || p.contains(normalizedQuery);
}

RuleMatchKind _bestKind(List<MatchedRuleItem> items) {
  var best = items.first.kind;
  for (final item in items.skip(1)) {
    if (item.kind.index < best.index) {
      best = item.kind;
    }
  }
  return best;
}

/// Finds all standalone scenes and scene-group sub-scenes that match [query].
List<SceneRuleHit> lookupDomainInScenes({
  required String query,
  required List<Map<String, dynamic>> scenes,
  List<SceneGroupSummary> sceneGroups = const [],
}) {
  final normalized = normalizeDomainQuery(query);
  if (normalized.isEmpty) return const [];

  final hits = <SceneRuleHit>[];

  for (final scene in scenes) {
    final rules = (scene['rules'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final filters = (scene['fake_ip_filter'] as List? ?? const [])
        .map((e) => '$e')
        .toList();
    final matched = <MatchedRuleItem>[];
    for (final rule in rules) {
      final item = matchRuleAgainstQuery(rule, normalized);
      if (item != null) matched.add(item);
    }
    for (final filter in filters) {
      if (_matchesFakeIpFilter(filter, normalized)) {
        matched.add(
          MatchedRuleItem(
            rule: 'fake-ip-filter: $filter',
            kind: RuleMatchKind.fakeIpFilter,
          ),
        );
      }
    }
    if (matched.isNotEmpty) {
      hits.add(
        SceneRuleHit(
          sceneId: '${scene['id']}',
          sceneName: '${scene['name']}',
          outbound: '${scene['outbound'] ?? ''}',
          enabled: scene['enabled'] == true,
          matches: matched,
          primaryKind: _bestKind(matched),
        ),
      );
    }
  }

  for (final group in sceneGroups) {
    for (final sub in group.scenes) {
      final matched = <MatchedRuleItem>[];
      for (final rule in sub.rules) {
        final item = matchRuleAgainstQuery(rule, normalized);
        if (item != null) matched.add(item);
      }
      if (matched.isNotEmpty) {
        hits.add(
          SceneRuleHit(
            sceneId: sub.id,
            sceneName: sub.name,
            outbound: sub.outbound,
            enabled: group.enabled && sub.enabled,
            matches: matched,
            primaryKind: _bestKind(matched),
            groupId: group.id,
            groupName: group.name,
          ),
        );
      }
    }
  }

  // Mark the first enabled routing hit as the effective winner.
  var winnerAssigned = false;
  return [
    for (final hit in hits)
      if (!winnerAssigned && hit.enabled && hit.primaryKind.isRoutingMatch)
        (() {
          winnerAssigned = true;
          return hit.copyWith(isWinner: true);
        })()
      else
        hit,
  ];
}
