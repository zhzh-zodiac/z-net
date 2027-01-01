import 'package:flutter/material.dart';

import '../../daemon_client.dart';
import '../../theme.dart';
import 'rule_editor.dart';
import 'scene_cards.dart';
import 'scene_editor.dart' show confirmDiscardChanges;
import 'scene_drafts.dart';

class SceneGroupDrawer extends StatelessWidget {
  const SceneGroupDrawer({
    super.key,
    required this.availableWidth,
    required this.currentGroup,
    required this.details,
    required this.busy,
    required this.targetTitle,
    required this.targetLatency,
    required this.onClose,
    required this.onToggle,
    required this.onEdit,
  });

  final double availableWidth;
  final SceneGroupSummary? currentGroup;
  final Future<SceneGroupSummary>? details;
  final bool busy;
  final String Function(String) targetTitle;
  final Widget? Function(String) targetLatency;
  final VoidCallback onClose;
  final void Function(SceneGroupSummary, SubSceneSummary, bool) onToggle;
  final void Function(SceneGroupSummary, SubSceneSummary) onEdit;

  @override
  Widget build(BuildContext context) {
    final group = currentGroup;
    return Drawer(
      width: availableWidth.clamp(0.0, 420.0).toDouble(),
      backgroundColor: ZnetColors.of(context).surface,
      child: SafeArea(
        child: group == null
            ? ListTile(
                title: const Text('场景组已移除'),
                trailing: _sceneGroupCloseButton(),
              )
            : _sceneGroupOverview(context, group),
      ),
    );
  }

  Widget _sceneGroupCloseButton() => IconButton(
    tooltip: '关闭',
    onPressed: onClose,
    icon: const Icon(Icons.close_rounded),
  );

  Widget _sceneGroupOverview(BuildContext context, SceneGroupSummary group) {
    final palette = ZnetColors.of(context);
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(group.name),
          subtitle: Align(
            alignment: Alignment.centerLeft,
            child: SceneGroupBadge(group: group),
          ),
          trailing: _sceneGroupCloseButton(),
        ),
        const SizedBox(height: 12),
        for (final scene in group.scenes)
          Card(
            color: palette.surfaceHover,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(10),
              side: BorderSide(color: palette.border),
            ),
            margin: const EdgeInsets.only(bottom: 8),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 10, 8, 4),
              child: Column(
                children: [
                  Row(
                    children: [
                      Expanded(child: Text(scene.name)),
                      ZnetSwitch(
                        key: Key('scene-group-sub-${group.id}-${scene.id}'),
                        value: scene.enabled,
                        onChanged: busy
                            ? null
                            : (enabled) => onToggle(group, scene, enabled),
                      ),
                    ],
                  ),
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          '→ ${targetTitle(scene.outbound)} · ${scene.ruleCount} 条规则',
                          style: monoStyle(
                            fontSize: 11,
                            color: palette.textSecondary,
                          ),
                        ),
                      ),
                      ?targetLatency(scene.outbound),
                      TextButton(
                        key: Key(
                          'scene-group-sub-edit-${group.id}-${scene.id}',
                        ),
                        onPressed: busy ? null : () => onEdit(group, scene),
                        child: const Text('编辑 ›'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        if (group.skippedRuleCount > 0) ...[
          ListTile(title: Text('跳过规则 ${group.skippedRuleCount} 条')),
          FutureBuilder<SceneGroupSummary>(
            future: details,
            builder: (context, snapshot) {
              if (snapshot.hasError) {
                return Text('读取跳过规则失败：${snapshot.error}');
              }
              final samples = snapshot.data?.skippedSamples;
              if (samples == null) return const LinearProgressIndicator();
              return Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  for (final sample in samples)
                    Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 4,
                      ),
                      child: SelectableText(sample),
                    ),
                ],
              );
            },
          ),
        ],
      ],
    );
  }
}

// A modal route owns the draft. The scaffold drawer itself can be dismissed
// by drag, Esc or scrim tap without consulting PopScope.
class SubSceneEditor extends StatefulWidget {
  const SubSceneEditor({
    super.key,
    required this.group,
    required this.editor,
    required this.targetField,
    required this.onSave,
  });

  final SceneGroupSummary group;
  final Future<SubSceneDraft> editor;
  final TargetFieldBuilder targetField;
  final Future<void> Function(SubSceneDraft) onSave;

  @override
  State<SubSceneEditor> createState() => _SubSceneEditorState();
}

class _SubSceneEditorState extends State<SubSceneEditor> {
  final ruleInput = TextEditingController();
  bool busy = false;
  bool asking = false;

  @override
  void dispose() {
    ruleInput.dispose();
    super.dispose();
  }

  Future<void> leave(SubSceneDraft? draft, {bool back = false}) async {
    if (busy || asking) return;
    asking = true;
    final dirty =
        draft != null && (draft.hasChanges || ruleInput.text.trim().isNotEmpty);
    final discard = !dirty || await confirmDiscardChanges(context);
    if (mounted && discard) Navigator.pop(context, back);
    asking = false;
  }

  Future<void> save(SubSceneDraft draft) async {
    if (busy || asking) return;
    if (ruleInput.text.trim().isNotEmpty) {
      addRule(ruleInput, setState, draft.rules, draft.ruleType);
    }
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      draft.error = null;
    });
    try {
      await widget.onSave(draft);
      draft.markSaved();
    } catch (e) {
      draft.error = '保存失败 · $e';
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<SubSceneDraft>(
    future: widget.editor,
    builder: (context, snapshot) => PopScope<bool>(
      canPop: false,
      onPopInvokedWithResult: (popped, _) {
        if (!popped) leave(snapshot.data);
      },
      child: Align(
        alignment: Alignment.centerRight,
        child: SizedBox(
          width: 420,
          child: Material(
            color: ZnetColors.of(context).surface,
            child: SafeArea(
              child: AbsorbPointer(
                absorbing: busy,
                child: _subSceneEditorView(context, snapshot),
              ),
            ),
          ),
        ),
      ),
    ),
  );

  Widget _subSceneEditorView(
    BuildContext context,
    AsyncSnapshot<SubSceneDraft> snapshot,
  ) {
    final draft = snapshot.data;
    final palette = ZnetColors.of(context);
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              TextButton(
                key: const Key('scene-group-sub-back'),
                onPressed: busy ? null : () => leave(draft, back: true),
                child: const Text('← 返回'),
              ),
              Expanded(
                child: Text(
                  draft == null ? '编辑子场景' : '编辑「${draft.scene.name}」',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  textAlign: TextAlign.center,
                ),
              ),
              IconButton(
                tooltip: '关闭',
                onPressed: busy ? null : () => leave(draft),
                icon: const Icon(Icons.close_rounded),
              ),
            ],
          ),
          Expanded(
            child: switch (draft) {
              final draft? => LayoutBuilder(
                builder: (context, size) => SingleChildScrollView(
                  child: SizedBox(
                    height: size.maxHeight
                        .clamp(
                          540.0 *
                              (MediaQuery.textScalerOf(context).scale(14) / 14)
                                  .clamp(1, 3),
                          double.infinity,
                        )
                        .toDouble(),
                    child: _subSceneEditorFields(widget.group, draft, palette),
                  ),
                ),
              ),
              null when snapshot.hasError => Center(
                child: Text('读取子场景失败：${snapshot.error}'),
              ),
              null => const Center(child: CircularProgressIndicator()),
            },
          ),
        ],
      ),
    );
  }

  Widget _subSceneEditorFields(
    SceneGroupSummary group,
    SubSceneDraft draft,
    ZnetPalette palette,
  ) {
    final query = draft.query.trim().toLowerCase();
    final matches = [
      for (var i = 0; i < draft.rules.length; i++)
        if (query.isEmpty || draft.rules[i].toLowerCase().contains(query)) i,
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            const Expanded(child: Text('启用此子场景')),
            ZnetSwitch(
              value: draft.enabled,
              onChanged: busy
                  ? null
                  : (value) => setState(() => draft.enabled = value),
            ),
          ],
        ),
        const SizedBox(height: 10),
        const Text('目标线路'),
        widget.targetField(
          const Key('scene-group-sub-outbound'),
          draft.outbound,
          (value) {
            if (mounted && !busy) setState(() => draft.outbound = value);
          },
        ),
        const SizedBox(height: 10),
        TextField(
          key: const Key('scene-group-sub-search'),
          decoration: const InputDecoration(
            labelText: '搜索规则',
            prefixIcon: Icon(Icons.search),
          ),
          onChanged: (value) => setState(() => draft.query = value),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Text(
            query.isEmpty
                ? '共 ${draft.rules.length} 条'
                : '命中 ${matches.length} / 共 ${draft.rules.length} 条',
            style: TextStyle(fontSize: 12, color: palette.textSecondary),
          ),
        ),
        Expanded(
          child: ListView.builder(
            key: ValueKey('scene-group-sub-rules:$query'),
            primary: false,
            itemCount: matches.length,
            itemBuilder: (context, index) {
              final ruleIndex = matches[index];
              return ruleRow(
                palette,
                draft.rules[ruleIndex],
                busy
                    ? null
                    : () => setState(() => draft.rules.removeAt(ruleIndex)),
              );
            },
          ),
        ),
        const SizedBox(height: 6),
        RuleEntry(
          controller: ruleInput,
          typeKey: const Key('scene-group-sub-rule-type'),
          inputKey: const Key('scene-group-sub-new-rule'),
          addKey: const Key('scene-group-sub-add-rule'),
          type: draft.ruleType,
          onTypeChanged: (value) => setState(() => draft.ruleType = value),
          onAdd: busy
              ? null
              : () => addRule(ruleInput, setState, draft.rules, draft.ruleType),
        ),
        if (group.isSubscription)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Text(
              '订阅刷新时将覆盖手动修改，如需永久自定义请使用独立场景',
              style: TextStyle(fontSize: 11, color: palette.textSecondary),
            ),
          ),
        if (draft.error != null)
          Text(
            draft.error!,
            key: const Key('scene-group-sub-error'),
            style: TextStyle(color: palette.amber, fontSize: 12),
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
          ),
        const SizedBox(height: 10),
        SizedBox(
          width: double.infinity,
          child: FilledButton(
            key: const Key('scene-group-sub-save'),
            onPressed: busy ? null : () => save(draft),
            child: Text(busy ? '保存中…' : '保存并热生效'),
          ),
        ),
      ],
    );
  }
}
