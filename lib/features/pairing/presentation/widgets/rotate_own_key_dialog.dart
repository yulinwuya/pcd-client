import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/pairing_payload.dart';

/// Shared 5-step atomic key rotation dialog (verifies passcode and re-seals envelope when protected).
Future<DeviceKeyRotationResult?> showRotateOwnKeyDialog(
  BuildContext context,
  WidgetRef ref, {
  String? suggestedLabel,
}) async {
  final keyState = ref.read(authKeyControllerProvider).value;
  final gateway = ref.read(driveGatewayAdapterProvider);
  if (keyState == null || keyState.isLocked || keyState.pqcBundle == null || !gateway.routeSnapshot.isConnected) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: const Text('请先解锁并建立安全连接后再更换本机密钥'),
      backgroundColor: Theme.of(context).colorScheme.error,
    ));
    return null;
  }
  final fallback = suggestedLabel?.trim().isNotEmpty == true
      ? suggestedLabel!.trim()
      : (gateway.currentPrincipal?.keyLabel.trim().isNotEmpty == true
          ? gateway.currentPrincipal!.keyLabel.trim()
          : await ref.read(deviceLabelProvider).getDeviceLabel());
  if (!context.mounted) return null;
  return showDialog<DeviceKeyRotationResult?>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _RotateOwnKeyDialog(initialLabel: fallback, isPasscodeProtected: keyState.isPasscodeProtected),
  );
}

class _RotateOwnKeyDialog extends ConsumerStatefulWidget {
  const _RotateOwnKeyDialog({required this.initialLabel, required this.isPasscodeProtected});
  final String initialLabel;
  final bool isPasscodeProtected;
  @override
  ConsumerState<_RotateOwnKeyDialog> createState() => _RotateOwnKeyDialogState();
}

class _RotateOwnKeyDialogState extends ConsumerState<_RotateOwnKeyDialog> {
  late final _labelCtrl = TextEditingController(text: widget.initialLabel);
  final _pwdCtrl = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _labelCtrl.dispose();
    _pwdCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final label = _labelCtrl.text.trim();
    final pwd = widget.isPasscodeProtected ? _pwdCtrl.text : null;
    if (label.isEmpty || isTempHandshakeKeyLabel(label)) {
      return setState(() => _error = '请输入有效的设备备注（不能使用「$kTempHandshakeLabelPrefix」前缀）');
    }
    if (widget.isPasscodeProtected && (pwd == null || pwd.isEmpty)) {
      return setState(() => _error = '请输入当前打开密码');
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final authCtrl = ref.read(authKeyControllerProvider.notifier);
    try {
      if (widget.isPasscodeProtected) {
        final err = await authCtrl.verifyPasscodeForRotation(pwd!);
        if (err != null) {
          if (mounted) {
            setState(() {
              _busy = false;
              _error = err;
            });
          }
          return;
        }
      }
      final oldId = ref.read(authKeyControllerProvider).value?.pqcBundle?.keyId ?? '';
      final res = await ref.read(driveGatewayAdapterProvider).rotateOwnDeviceKey(
            keyLabel: label,
            persistNewBundle: (b) => authCtrl.commitRotatedPqcBundle(
              newBundle: b,
              expectedOldKeyId: oldId.isEmpty ? null : oldId,
              currentPasscode: pwd,
            ),
          );
      if (mounted) Navigator.of(context).pop(res);
    } on Object catch (err) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = '更换本机密钥失败（原密钥已完整保留）：$err';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return AlertDialog(
      title: const Text('主动更换本机密钥'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                widget.isPasscodeProtected
                    ? '先在服务端登记新密钥并握手验通，再用当前打开密码重封保存，确认无误后自动作废旧密钥。'
                    : '先在服务端登记新密钥并握手验通，原子更新本机密钥后自动作废旧密钥。',
                style: theme.textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('rotate_own_key_label_field'),
                controller: _labelCtrl,
                enabled: !_busy,
                decoration: const InputDecoration(labelText: '设备备注名称', hintText: '例如：My-Phone', border: OutlineInputBorder()),
              ),
              if (widget.isPasscodeProtected) ...<Widget>[
                const SizedBox(height: 12),
                TextField(
                  key: const Key('rotate_own_key_passcode_field'),
                  controller: _pwdCtrl,
                  enabled: !_busy,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: '当前打开密码（验证并重封新密钥）', border: OutlineInputBorder()),
                ),
              ],
              if (_error != null) ...<Widget>[
                const SizedBox(height: 10),
                Text(_error!, style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.error)),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(onPressed: _busy ? null : () => Navigator.of(context).pop(null), child: const Text('取消')),
        FilledButton(
          key: const Key('confirm_rotate_own_key_button'),
          onPressed: _busy ? null : _submit,
          child: _busy
              ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
              : const Text('立即更换'),
        ),
      ],
    );
  }
}
