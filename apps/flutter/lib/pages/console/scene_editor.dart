import 'package:flutter/material.dart';

import '../../theme.dart';
import 'rule_editor.dart';
import 'scene_drafts.dart';

class SceneEditor extends StatelessWidget {
  const SceneEditor({
    super.key,
    required this.scene,
    required this.draft,
    required this.busy,
    required this.update,
    required this.ruleInput,
    required this.targetField,
    required this.onClose,
    required this.onSave,
    required this.onDelete,
  });

  final Map<String, dynamic> scene;
  final SceneDraft draft;
  final bool busy;
  final StateSetter update;
  final TextEditingController ruleInput;
  final TargetFieldBuilder targetField;
  final VoidCallback onClose;
  final VoidCallback onSave;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final palette = ZnetColors.of(context);
    final editor = Material(
      color: palette.surface,
      child: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      scene.isEmpty ? '新增场景' : '编辑「${scene['name']}」',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                        letterSpacing: -0.2,
                        color: palette.textPrimary,
                      ),
                    ),
                  ),
                  IconButton(
                    onPressed: onClose,
                    iconSize: 18,
                    icon: const Icon(Icons.close_rounded),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              TextFormField(
                key: const Key('scene-id'),
                initialValue: draft.id,
                enabled: scene.isEmpty,
                decoration: const InputDecoration(labelText: '场景 ID'),
                onChanged: (value) => draft.id = value,
              ),
              const SizedBox(height: 10),
              TextFormField(
                key: const Key('scene-name'),
                initialValue: draft.name,
                decoration: const InputDecoration(labelText: '场景名称'),
                onChanged: (value) => draft.name = value,
              ),
              const SizedBox(height: 6),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      '启用场景',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: palette.textSecondary,
                      ),
                    ),
                  ),
                  ZnetSwitch(
                    value: draft.enabled,
                    onChanged: (value) => update(() => draft.enabled = value),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Text(
                '目标线路',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: palette.textSecondary,
                ),
              ),
              const SizedBox(height: 6),
              targetField(
                const Key('edit-outbound'),
                draft.outbound,
                (value) => update(() => draft.outbound = value),
              ),
              const SizedBox(height: 14),
              Text(
                '域名后缀 / 进程名 / 规则',
                style: TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w600,
                  color: palette.textSecondary,
                ),
              ),
              const SizedBox(height: 6),
              Expanded(
                child: ListView(
                  primary: false,
                  children: [
                    for (final entry in draft.rules.asMap().entries)
                      ruleRow(
                        palette,
                        entry.value,
                        () => update(() => draft.rules.removeAt(entry.key)),
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 6),
              RuleEntry(
                controller: ruleInput,
                typeKey: const Key('rule-type'),
                inputKey: const Key('new-rule'),
                addKey: const Key('add-rule'),
                type: draft.ruleType,
                onTypeChanged: (value) => update(() => draft.ruleType = value),
                onAdd: () =>
                    addRule(ruleInput, update, draft.rules, draft.ruleType),
              ),
              const SizedBox(height: 10),
              SizedBox(
                width: double.infinity,
                child: FilledButton(
                  key: const Key('save-scene'),
                  onPressed: busy ? null : onSave,
                  child: const Text('保存并热生效'),
                ),
              ),
              if (scene.isNotEmpty)
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    key: const Key('delete-scene'),
                    onPressed: busy ? null : onDelete,
                    icon: const Icon(Icons.delete_outline_rounded, size: 16),
                    label: const Text('删除场景'),
                    style: TextButton.styleFrom(
                      foregroundColor: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
    // Keep the target and save actions reachable in short desktop windows.
    return LayoutBuilder(
      builder: (context, size) => SingleChildScrollView(
        child: SizedBox(
          height: size.maxHeight.clamp(600.0, double.infinity),
          child: editor,
        ),
      ),
    );
  }
}
