import '../../daemon_client.dart';

class SceneDraft {
  String id = '';
  String name = '';
  bool enabled = false;
  String outbound = '';
  List<String> rules = [];
  String ruleType = 'DOMAIN-SUFFIX';

  // Keep the last rule type when switching between standalone scenes.
  void load(
    Map<String, dynamic>? scene, {
    required String Function() defaultOutbound,
  }) {
    id = '${scene?['id'] ?? ''}';
    name = '${scene?['name'] ?? ''}';
    enabled = scene?['enabled'] == true;
    outbound = '${scene?['outbound'] ?? defaultOutbound()}';
    rules = List<String>.from(scene?['rules'] ?? []);
  }
}

class SubSceneDraft {
  SubSceneDraft(this.scene)
    : enabled = scene.enabled,
      outbound = scene.outbound,
      rules = List.of(scene.rules);

  final SubSceneSummary scene;
  bool enabled;
  String outbound;
  final List<String> rules;
  String query = '';
  String ruleType = 'DOMAIN-SUFFIX';
}
