import 'dart:convert';

import 'package:flutter/material.dart';

import 'scene_drafts.dart';

class SceneTemplate {
  const SceneTemplate._(this.id, this.name, this.rules);

  final String id, name;
  final List<String> rules;

  static Future<List<SceneTemplate>> load(AssetBundle bundle) =>
      bundle.loadStructuredData('assets/scenes/templates.json', _parse);

  static Future<List<SceneTemplate>> _parse(String source) async {
    final entries = jsonDecode(source) as List;
    final ids = <String>{};
    return List<SceneTemplate>.unmodifiable(
      entries.map((entry) {
        final id = (entry['id'] as String).trim();
        final name = (entry['name'] as String).trim();
        final rules = List<String>.unmodifiable(entry['rules'] as List);
        if (id.isEmpty ||
            !ids.add(id) ||
            name.isEmpty ||
            rules.isEmpty ||
            rules.any((rule) => rule.trim().isEmpty)) {
          throw const FormatException('场景模板缺少必要字段或 ID 重复');
        }
        return SceneTemplate._(id, name, rules);
      }),
    );
  }

  void applyTo(SceneDraft draft, Set<String> occupied) {
    var nextId = id;
    var nextName = name;
    var suffix = 1;
    while (occupied.contains(nextId) || occupied.contains(nextName)) {
      suffix++;
      nextId = '$id-$suffix';
      nextName = '$name ($suffix)';
    }
    // Templates describe matches only. Never inherit an exit or active state.
    draft.load(null, defaultOutbound: () => '');
    draft
      ..id = nextId
      ..name = nextName
      ..rules = List.of(rules)
      ..ruleType = 'DOMAIN-SUFFIX';
  }
}

Future<SceneTemplate?> pickSceneTemplate(BuildContext context) {
  final bundle = DefaultAssetBundle.of(context);
  late final templates = SceneTemplate.load(bundle);
  return showDialog<SceneTemplate>(
    context: context,
    builder: (dialog) => AlertDialog(
      title: const Text('场景模板库'),
      scrollable: true,
      content: SizedBox(
        width: 400,
        child: FutureBuilder<List<SceneTemplate>>(
          future: templates,
          builder: (_, snapshot) {
            if (snapshot.hasError) return const Text('模板加载失败，仍可手动创建场景。');
            if (!snapshot.hasData) return const LinearProgressIndicator();
            if (snapshot.data!.isEmpty) return const Text('暂无可用模板');
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Text('选择模板后可修改规则。请自行选择目标线路，场景默认关闭。'),
                const SizedBox(height: 12),
                for (final template in snapshot.data!)
                  ListTile(
                    key: Key('scene-template-${template.id}'),
                    contentPadding: EdgeInsets.zero,
                    title: Text(
                      '${template.name} · ${template.rules.length} 条规则',
                    ),
                    subtitle: Text(
                      template.rules
                          .map((r) => r.split(',').elementAtOrNull(1) ?? r)
                          .join('、'),
                    ),
                    trailing: const Icon(Icons.chevron_right),
                    onTap: () => Navigator.pop(dialog, template),
                  ),
              ],
            );
          },
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialog),
          child: const Text('取消'),
        ),
      ],
    ),
  );
}
