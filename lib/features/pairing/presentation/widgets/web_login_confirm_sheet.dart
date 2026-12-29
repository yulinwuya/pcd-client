import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/weblogin_payload.dart';

typedef AuthorizeWebKeyCallback = Future<DeviceKeyRecord> Function({
  required String keyLabel,
  required String ed25519PubB64,
  required String scope,
  required String ttlMode,
});

/// Shows an Apple-style confirmation bottom sheet for authorizing a scanned
/// browser login QR code (`pcd://weblogin/v1`).
///
/// Defaults strictly to least privilege:
/// - `ttl_mode`: `'single'` (单次有效)
/// - `scope`: `'web_upload'` (仅上传至 /Inbox)
Future<DeviceKeyRecord?> showWebLoginConfirmSheet(
  BuildContext context, {
  required WebLoginPayload payload,
  required AuthorizeWebKeyCallback onAuthorize,
  DateTime? now,
}) {
  return showModalBottomSheet<DeviceKeyRecord>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => _WebLoginConfirmSheet(
      payload: payload,
      onAuthorize: onAuthorize,
      initialLabel: formatDefaultWebKeyLabel(now ?? DateTime.now()),
    ),
  );
}

class _WebLoginConfirmSheet extends StatefulWidget {
  const _WebLoginConfirmSheet({
    required this.payload,
    required this.onAuthorize,
    required this.initialLabel,
  });

  final WebLoginPayload payload;
  final AuthorizeWebKeyCallback onAuthorize;
  final String initialLabel;

  @override
  State<_WebLoginConfirmSheet> createState() => _WebLoginConfirmSheetState();
}

class _WebLoginConfirmSheetState extends State<_WebLoginConfirmSheet> {
  late final TextEditingController _labelCtrl =
      TextEditingController(text: widget.initialLabel);
  String _ttlMode = kSingleKeyTtlMode;
  String _scope = kWebUploadKeyScope;
  bool _submitting = false;
  String? _error;

  @override
  void dispose() {
    _labelCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final label = _labelCtrl.text.trim();
    if (label.isEmpty) {
      setState(() => _error = '请填写设备备注名称');
      return;
    }
    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      // QR carries 43-char unpadded Base64URL; POST /drive/v1/keys requires
      // 44-char standard padded Base64 for the exact 32-byte Ed25519 key.
      final rec = await widget.onAuthorize(
        keyLabel: label,
        ed25519PubB64: widget.payload.ed25519PubStandardB64,
        scope: _scope,
        ttlMode: _ttlMode,
      );
      if (!mounted) return;
      Navigator.of(context).pop(rec);
    } on FormatException catch (err) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = err.message;
      });
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = '授权失败：$err';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final bottomInset = MediaQuery.viewInsetsOf(context).bottom;
    final shortSpki = widget.payload.serverSpkiSha256.substring(0, 12);

    return PopScope<Object?>(
      canPop: !_submitting,
      child: Padding(
        padding: EdgeInsets.fromLTRB(20, 4, 20, 20 + bottomInset),
        child: SingleChildScrollView(
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      Container(
                        width: 40,
                        height: 40,
                        decoration: BoxDecoration(
                          color: ApplePalette.accent(context)
                              .withValues(alpha: 0.12),
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Icon(
                          Icons.computer_rounded,
                          color: ApplePalette.accent(context),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              '确认授权登录网页',
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              '已核验服务器指纹：$shortSpki…',
                              style: theme.textTheme.labelSmall?.copyWith(
                                fontFamily: 'monospace',
                                color: ApplePalette.green,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 18),
                  TextField(
                    key: const Key('web_login_label_field'),
                    controller: _labelCtrl,
                    enabled: !_submitting,
                    textInputAction: TextInputAction.done,
                    decoration: const InputDecoration(
                      labelText: '设备备注名',
                      hintText: '例如：网页端 (21:30)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    '有效期限',
                    style: theme.textTheme.labelLarge?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 8),
                  _OptionCard(
                    optionKey: const Key('web_login_ttl_single'),
                    selected: _ttlMode == kSingleKeyTtlMode,
                    enabled: !_submitting,
                    title: '单次有效',
                    description: '关闭浏览器或空闲超时自动失效，最长 12 小时',
                    onTap: () => setState(() => _ttlMode = kSingleKeyTtlMode),
                  ),
                  const SizedBox(height: 8),
                  _OptionCard(
                    optionKey: const Key('web_login_ttl_persistent'),
                    selected: _ttlMode == kPersistentKeyTtlMode,
                    enabled: !_submitting,
                    title: '长期有效',
                    description: '在此浏览器保持登录，可随时在网页退出或在手机吊销',
                    onTap: () =>
                        setState(() => _ttlMode = kPersistentKeyTtlMode),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    '访问权限',
                    style: theme.textTheme.labelLarge?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 8),
                  _OptionCard(
                    optionKey: const Key('web_login_scope_upload'),
                    selected: _scope == kWebUploadKeyScope,
                    enabled: !_submitting,
                    title: '仅上传至 /Inbox',
                    description: '盲投模式，不可查看、下载或覆盖网盘原有文件',
                    onTap: () => setState(() => _scope = kWebUploadKeyScope),
                  ),
                  const SizedBox(height: 8),
                  _OptionCard(
                    optionKey: const Key('web_login_scope_rw'),
                    selected: _scope == kWebRwKeyScope,
                    enabled: !_submitting,
                    title: '读写文件管理',
                    description:
                        '可浏览、预览、上传、下载、移动与删除网盘文件（不含密钥与外链管理）',
                    onTap: () => setState(() => _scope = kWebRwKeyScope),
                  ),
                  if (_error != null) ...<Widget>[
                    const SizedBox(height: 12),
                    Text(
                      _error!,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.error,
                      ),
                    ),
                  ],
                  const SizedBox(height: 20),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: OutlinedButton(
                          key: const Key('cancel_web_login_button'),
                          onPressed: _submitting
                              ? null
                              : () => Navigator.of(context).pop(null),
                          child: const Text('取消'),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        flex: 2,
                        child: FilledButton(
                          key: const Key('confirm_web_login_button'),
                          onPressed: _submitting ? null : _submit,
                          child: _submitting
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : const Text('确认授权登录'),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _OptionCard extends StatelessWidget {
  const _OptionCard({
    required this.optionKey,
    required this.selected,
    required this.enabled,
    required this.title,
    required this.description,
    required this.onTap,
  });

  final Key optionKey;
  final bool selected;
  final bool enabled;
  final String title;
  final String description;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final accent = ApplePalette.accent(context);
    final borderColor = selected
        ? accent
        : theme.colorScheme.outlineVariant.withValues(alpha: 0.7);
    final fillColor = selected
        ? accent.withValues(alpha: 0.08)
        : theme.colorScheme.surfaceContainerLowest;

    return Semantics(
      inMutuallyExclusiveGroup: true,
      selected: selected,
      button: true,
      enabled: enabled,
      child: Material(
        color: fillColor,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: borderColor, width: selected ? 1.5 : 1),
        ),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          key: optionKey,
          onTap: enabled ? onTap : null,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Padding(
                  padding: const EdgeInsets.only(top: 1),
                  child: Icon(
                    selected
                        ? Icons.radio_button_checked_rounded
                        : Icons.radio_button_unchecked_rounded,
                    size: 20,
                    color: selected
                        ? accent
                        : ApplePalette.secondaryText(context),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        title,
                        style: theme.textTheme.bodyMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        description,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: ApplePalette.secondaryText(context),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
