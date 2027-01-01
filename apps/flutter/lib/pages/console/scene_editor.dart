import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import '../../theme.dart';
import 'rule_editor.dart';
import 'scene_drafts.dart';
import 'scene_templates.dart';

Future<bool> confirmDiscardChanges(
  BuildContext context, {
  bool replacing = false,
}) async =>
    await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        title: Text(replacing ? '用模板替换当前草稿？' : '放弃未保存的修改？'),
        content: Text(replacing ? '当前填写的内容将被替换，目标线路需要重新选择。' : '关闭后将丢失本次填写的内容。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialog, false),
            child: const Text('继续编辑'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialog, true),
            child: Text(replacing ? '替换草稿' : '放弃修改'),
          ),
        ],
      ),
    ) ??
    false;

class SceneEditor extends StatefulWidget {
  const SceneEditor({
    super.key,
    required this.scene,
    this.templateConflicts,
    required this.draft,
    required this.ruleInput,
    required this.targetField,
    required this.onSave,
    required this.onDelete,
  });
  final Map<String, dynamic> scene;
  final Set<String>? templateConflicts;
  final SceneDraft draft;
  final TextEditingController ruleInput;
  final TargetFieldBuilder targetField;
  final Future<bool> Function() onSave, onDelete;

  @override
  State<SceneEditor> createState() => _SceneEditorState();
}

class _SceneEditorState extends State<SceneEditor> {
  SceneDraft get draft => widget.draft;
  bool get creating => widget.scene.isEmpty;
  String get signature => jsonEncode([
    draft.id,
    draft.name,
    draft.enabled,
    draft.outbound,
    draft.rules,
    draft.exceptions,
  ]);
  late final String initial;
  bool busy = false, asking = false;
  String? error, ruleError;
  var form = GlobalKey<FormState>();
  bool get changed =>
      signature != initial || widget.ruleInput.text.trim().isNotEmpty;

  @override
  void initState() {
    super.initState();
    initial = signature;
  }

  Future<void> close() async {
    if (busy || asking) return;
    asking = true;
    final discard = !changed || await confirmDiscardChanges(context);
    if (mounted && discard) Navigator.pop(context);
    asking = false;
  }

  Future<void> chooseTemplate() async {
    if (busy || asking) return;
    asking = true;
    try {
      final template = await pickSceneTemplate(context);
      if (!mounted || template == null) return;
      if (changed && !await confirmDiscardChanges(context, replacing: true)) {
        return;
      }
      if (!mounted) return;
      setState(() {
        template.applyTo(draft, widget.templateConflicts!);
        widget.ruleInput.clear();
        error = ruleError = null;
        // Recreate fields so their initial values reflect the new draft.
        form = GlobalKey<FormState>();
      });
    } finally {
      asking = false;
    }
  }

  bool add() {
    final value = widget.ruleInput.text.trim();
    if (value.isEmpty) return true;
    final rule = value.contains(',') ? value : '${draft.ruleType},$value';
    final parts = rule.split(',');
    final type = parts.first.trim().toUpperCase();
    final target = parts[1].trim();
    String? message;
    if (type.isEmpty || target.isEmpty) {
      message = '请填写规则类型与匹配内容';
    } else if (type == 'IP-CIDR' || type == 'IP-CIDR6') {
      final fields = target.split('/');
      final ip = InternetAddress.tryParse(fields.first);
      final mask = int.tryParse(fields.last);
      if (fields.length != 2 ||
          ip == null ||
          mask == null ||
          mask < 0 ||
          mask > (ip.type == InternetAddressType.IPv4 ? 32 : 128)) {
        message = '网段格式无效，例如 192.168.1.0/24';
      }
    } else if ((type == 'DOMAIN' || type == 'DOMAIN-SUFFIX') &&
        RegExp(r'[\s/:]').hasMatch(target)) {
      message = '请只填写域名，去掉协议、端口和路径';
    }
    if (draft.rules.contains(rule)) message = '此规则已存在';
    setState(() => ruleError = message);
    if (message != null) return false;
    addRule(widget.ruleInput, setState, draft.rules, draft.ruleType);
    return true;
  }

  Future<void> submit({bool delete = false}) async {
    if (busy || asking) return;
    if (!delete) {
      if (!form.currentState!.validate() || !add()) return;
      if (draft.outbound.isEmpty) {
        setState(() => error = '请选择目标线路');
        return;
      }
    }
    FocusScope.of(context).unfocus();
    setState(() {
      busy = true;
      error = null;
    });
    try {
      final saved = await (delete ? widget.onDelete() : widget.onSave());
      if (!mounted) return;
      if (saved) {
        Navigator.pop(context);
      } else if (!delete) {
        setState(() => error = '后台正忙，稍后可重试');
      }
    } catch (e) {
      if (mounted) setState(() => error = '$e');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = ZnetColors.of(context);
    final danger = Theme.of(context).colorScheme.error;
    return PopScope<void>(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) close();
      },
      child: Material(
        color: p.surface,
        child: SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        creating ? '新增场景' : '编辑「${widget.scene['name']}」',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontWeight: FontWeight.w600,
                          fontSize: 18,
                        ),
                      ),
                    ),
                    if (creating && widget.templateConflicts != null)
                      TextButton.icon(
                        key: const Key('scene-template-library'),
                        onPressed: busy ? null : chooseTemplate,
                        icon: const Icon(
                          Icons.library_books_outlined,
                          size: 16,
                        ),
                        label: const Text('模板库'),
                      ),
                    IconButton(
                      onPressed: busy ? null : close,
                      tooltip: '关闭',
                      icon: const Icon(Icons.close_rounded, size: 19),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Expanded(
                  child: AbsorbPointer(
                    absorbing: busy,
                    child: Form(
                      key: form,
                      child: SingleChildScrollView(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            TextFormField(
                              key: const Key('scene-id'),
                              initialValue: draft.id,
                              enabled: creating,
                              decoration: const InputDecoration(
                                labelText: '场景 ID',
                              ),
                              validator: (v) => v == null || v.trim().isEmpty
                                  ? '请输入场景 ID'
                                  : null,
                              onChanged: (v) => draft.id = v,
                            ),
                            const SizedBox(height: 14),
                            TextFormField(
                              key: const Key('scene-name'),
                              initialValue: draft.name,
                              decoration: const InputDecoration(
                                labelText: '场景名称',
                              ),
                              validator: (v) => v == null || v.trim().isEmpty
                                  ? '请输入场景名称'
                                  : null,
                              onChanged: (v) => draft.name = v,
                            ),
                            const SizedBox(height: 14),
                            Row(
                              children: [
                                const Expanded(child: Text('启用场景')),
                                ZnetSwitch(
                                  value: draft.enabled,
                                  onChanged: (v) =>
                                      setState(() => draft.enabled = v),
                                ),
                              ],
                            ),
                            const SizedBox(height: 14),
                            const Text('目标线路'),
                            const SizedBox(height: 6),
                            widget.targetField(
                              const Key('edit-outbound'),
                              draft.outbound,
                              (v) {
                                if (!mounted) return;
                                setState(() {
                                  draft.outbound = v;
                                  error = null;
                                });
                              },
                            ),
                            const SizedBox(height: 16),
                            Text('匹配规则 · ${draft.rules.length}'),
                            const SizedBox(height: 8),
                            RuleEntry(
                              controller: widget.ruleInput,
                              typeKey: const Key('rule-type'),
                              inputKey: const Key('new-rule'),
                              addKey: const Key('add-rule'),
                              type: draft.ruleType,
                              onTypeChanged: (type) =>
                                  setState(() => draft.ruleType = type),
                              onAdd: add,
                            ),
                            if (ruleError != null)
                              Text(ruleError!, style: TextStyle(color: danger)),
                            const SizedBox(height: 8),
                            for (final entry in draft.rules.asMap().entries)
                              ruleRow(
                                p,
                                entry.value,
                                () => setState(
                                  () => draft.rules.removeAt(entry.key),
                                ),
                              ),
                            const SizedBox(height: 12),
                            TextFormField(
                              key: const Key('scene-exceptions'),
                              initialValue: draft.exceptions.join('\n'),
                              decoration: const InputDecoration(
                                labelText: 'DNS 例外',
                                hintText: '每行一个域名或匹配模式',
                              ),
                              minLines: 1,
                              maxLines: 6,
                              onChanged: (v) =>
                                  draft.exceptions = const LineSplitter()
                                      .convert(v)
                                      .map((s) => s.trim())
                                      .where((s) => s.isNotEmpty)
                                      .toList(),
                            ),
                            const SizedBox(height: 12),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
                if (error != null)
                  Semantics(
                    liveRegion: true,
                    child: Tooltip(
                      message: error!,
                      child: Text(
                        error!,
                        maxLines: 3,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(color: danger),
                      ),
                    ),
                  ),
                const SizedBox(height: 10),
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  runSpacing: 4,
                  children: [
                    if (!creating)
                      TextButton(
                        key: const Key('delete-scene'),
                        onPressed: busy ? null : () => submit(delete: true),
                        child: Text('删除场景', style: TextStyle(color: danger)),
                      ),
                    TextButton(
                      onPressed: busy ? null : close,
                      child: const Text('取消'),
                    ),
                    FilledButton(
                      key: const Key('save-scene'),
                      onPressed: busy ? null : submit,
                      child: Text(
                        busy
                            ? '处理中…'
                            : error != null
                            ? '重试保存'
                            : '保存并热生效',
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
