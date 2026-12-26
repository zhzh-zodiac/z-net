import 'package:flutter/material.dart';

import '../../services/platform_capabilities.dart';
import '../../theme.dart';

typedef TargetFieldBuilder =
    Widget Function(Key key, String target, ValueChanged<String> onChanged);

Widget ruleRow(ZnetPalette palette, String rule, VoidCallback? onDelete) =>
    Container(
      margin: const EdgeInsets.only(bottom: 4),
      padding: const EdgeInsets.fromLTRB(8, 2, 2, 2),
      decoration: BoxDecoration(
        color: palette.surfaceHover,
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: palette.border),
      ),
      child: Row(
        children: [
          Expanded(
            child: Text(
              rule,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: monoStyle(fontSize: 11, color: palette.textPrimary),
            ),
          ),
          if (hasProcessRule(rule))
            Builder(
              builder: (context) => PlatformScope.mobile(context)
                  ? const Chip(label: Text('移动端不兼容'))
                  : const SizedBox.shrink(),
            ),
          IconButton(
            tooltip: '删除规则',
            padding: EdgeInsets.zero,
            constraints: const BoxConstraints(minWidth: 26, minHeight: 26),
            iconSize: 14,
            onPressed: onDelete,
            icon: const Icon(Icons.close_rounded),
          ),
        ],
      ),
    );

class RuleEntry extends StatelessWidget {
  const RuleEntry({
    super.key,
    required this.typeKey,
    required this.inputKey,
    required this.addKey,
    required this.controller,
    required this.type,
    required this.onTypeChanged,
    required this.onAdd,
  });

  final Key typeKey;
  final Key inputKey;
  final Key addKey;
  final TextEditingController controller;
  final String type;
  final ValueChanged<String> onTypeChanged;
  final VoidCallback? onAdd;

  @override
  Widget build(BuildContext context) => Row(
    children: [
      Flexible(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 138),
          child: DropdownButtonFormField<String>(
            key: typeKey,
            isExpanded: true,
            initialValue: type,
            items: [
              for (final option in const [
                'DOMAIN-SUFFIX',
                'DOMAIN',
                'IP-CIDR',
                'PROCESS-PATH',
                'PROCESS-NAME',
                'GEOIP',
              ])
                if (!PlatformScope.mobile(context) || !hasProcessRule(option))
                  DropdownMenuItem(
                    value: option,
                    child: Text(
                      option,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 11),
                    ),
                  ),
            ],
            onChanged: onAdd == null
                ? null
                : (value) {
                    if (value != null) onTypeChanged(value);
                  },
          ),
        ),
      ),
      const SizedBox(width: 8),
      Expanded(
        flex: 2,
        child: TextField(
          key: inputKey,
          controller: controller,
          enabled: onAdd != null,
          decoration: const InputDecoration(hintText: 'example.com'),
          onSubmitted: (_) => onAdd?.call(),
        ),
      ),
      const SizedBox(width: 4),
      IconButton(
        key: addKey,
        tooltip: '添加规则',
        onPressed: onAdd,
        icon: const Icon(Icons.add_rounded, size: 18),
      ),
    ],
  );
}

void addRule(
  TextEditingController controller,
  StateSetter update,
  List<String> rules,
  String type,
) {
  final value = controller.text.trim();
  if (value.isEmpty) return;
  update(() {
    rules.add(value.contains(',') ? value : '$type,$value');
    controller.clear();
  });
}
