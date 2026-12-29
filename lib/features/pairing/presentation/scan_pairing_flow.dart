import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pairing/application/device_pairing_service.dart';
import 'package:sftp_cloud_drive/features/pairing/data/device_security_bridge.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/pairing_payload.dart';

/// Launches offline QR scanning (with masked paste fallback) and runs
/// bridge-burning permanent key onboarding on an isolated temporary gateway.
Future<DeviceKeyRotationResult?> startScanPairingFlow(
  BuildContext context,
  WidgetRef ref, {
  bool pasteOnly = false,
  void Function(DeviceKeyRotationResult result)? onCommitted,
}) async {
  String? rawUri;
  if (!pasteOnly) {
    final out = await ref.read(deviceSecurityBridgeProvider).scanQrCode();
    if (!context.mounted || out.status == QrScanStatus.cancelled) return null;
    rawUri = out.status == QrScanStatus.scanned
        ? out.value
        : await showDialog<String?>(
            context: context,
            builder: (_) => _PastePairingUriDialog(
              notice: out.status == QrScanStatus.unavailable ? '当前设备不支持相机扫码，请粘贴配对链接完成接入。' : null,
            ),
          );
  } else {
    rawUri = await showDialog<String?>(context: context, builder: (_) => const _PastePairingUriDialog());
  }
  if (rawUri == null || rawUri.trim().isEmpty || !context.mounted) return null;

  final keyState = ref.read(authKeyControllerProvider).value;
  final isProtected = keyState?.isPasscodeProtected ?? false;
  final hasExisting = keyState?.hasAnyKey ?? false;
  final realLabel = await ref.read(deviceLabelProvider).tryGetDeviceLabel() ?? '';
  if (!context.mounted) return null;

  var deviceLabel = realLabel;
  String? passcode;
  if (hasExisting || isProtected || realLabel.isEmpty) {
    final c = await showDialog<({String label, String? passcode})?>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _ConfirmPairingDetailsDialog(
        initialLabel: realLabel,
        requirePasscode: isProtected,
        warnReplacingExisting: hasExisting,
      ),
    );
    if (c == null || !context.mounted) return null;
    deviceLabel = c.label;
    passcode = c.passcode;
  }

  return showDialog<DeviceKeyRotationResult?>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _PairingProgressDialog(
      rawUri: rawUri!,
      deviceLabel: deviceLabel,
      currentPasscode: passcode,
      expectedOldKeyId: keyState?.pqcBundle?.keyId,
      expectedOldIdentityId: keyState?.pqcBundle?.keyId ?? keyState?.identity?.fingerprintSha256,
      requireNoExistingPqcKey: !(keyState?.hasPqcKey ?? false),
      onCommitted: onCommitted,
    ),
  );
}

class _PastePairingUriDialog extends ConsumerStatefulWidget {
  const _PastePairingUriDialog({this.notice});
  final String? notice;
  @override
  ConsumerState<_PastePairingUriDialog> createState() => _PastePairingUriDialogState();
}

class _PastePairingUriDialogState extends ConsumerState<_PastePairingUriDialog> {
  final _ctrl = TextEditingController();
  late final _screenSecurity = ref.read(screenSecurityServiceProvider);
  Future<void>? _acquireFuture;
  bool _obscure = true;
  String? _err;

  @override
  void initState() {
    super.initState();
    _acquireFuture = _screenSecurity.acquire();
  }

  @override
  void dispose() {
    _ctrl..clear()..dispose();
    unawaited((_acquireFuture ?? Future<void>.value()).whenComplete(_screenSecurity.release));
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: const Text('粘贴配对链接'),
        content: SizedBox(
          width: 440,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              if (widget.notice != null) ...<Widget>[
                Text(widget.notice!, style: Theme.of(context).textTheme.bodySmall),
                const SizedBox(height: 10),
              ],
              TextField(
                key: const Key('paste_pairing_uri_field'),
                controller: _ctrl,
                obscureText: _obscure,
                enableSuggestions: false,
                autocorrect: false,
                maxLines: 1,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                decoration: InputDecoration(
                  labelText: '配对链接（以 pcd://pair/v1? 开头）',
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    tooltip: _obscure ? '显示链接' : '隐藏链接',
                    onPressed: () => setState(() => _obscure = !_obscure),
                    icon: Icon(_obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined),
                  ),
                ),
              ),
              const SizedBox(height: 6),
              Text('已开启防截屏保护，默认隐藏一次性凭证内容。', style: Theme.of(context).textTheme.labelSmall),
              if (_err != null) ...<Widget>[
                const SizedBox(height: 8),
                Text(_err!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
              ],
            ],
          ),
        ),
        actions: <Widget>[
          TextButton(onPressed: () => Navigator.of(context).pop(null), child: const Text('取消')),
          FilledButton(
            key: const Key('submit_paste_pairing_uri_button'),
            onPressed: () {
              final text = _ctrl.text.trim();
              if (!text.startsWith('pcd://pair/v1?')) {
                setState(() => _err = '请粘贴以 pcd://pair/v1? 开头的完整配对链接');
                return;
              }
              _ctrl.clear();
              Navigator.of(context).pop(text);
            },
            child: const Text('开始接入'),
          ),
        ],
      );
}

class _ConfirmPairingDetailsDialog extends StatefulWidget {
  const _ConfirmPairingDetailsDialog({
    required this.initialLabel,
    required this.requirePasscode,
    required this.warnReplacingExisting,
  });
  final String initialLabel;
  final bool requirePasscode;
  final bool warnReplacingExisting;
  @override
  State<_ConfirmPairingDetailsDialog> createState() => _ConfirmPairingDetailsDialogState();
}

class _ConfirmPairingDetailsDialogState extends State<_ConfirmPairingDetailsDialog> {
  late final _labelCtrl = TextEditingController(text: widget.initialLabel);
  final _pwdCtrl = TextEditingController();
  String? _error;

  @override
  void dispose() {
    _labelCtrl.dispose();
    _pwdCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final errColor = Theme.of(context).colorScheme.error;
    return AlertDialog(
      title: Text(widget.warnReplacingExisting ? '确认替换当前设备凭证' : '确认新设备信息'),
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (widget.warnReplacingExisting) ...<Widget>[
              Text('当前设备已存在网盘密钥与服务端配置，继续操作将替换本机密钥并切换至二维码对应的服务端。',
                  key: const Key('confirm_replace_existing_warning'),
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(color: errColor)),
              const SizedBox(height: 12),
            ],
            TextField(
              key: const Key('confirm_pairing_label_field'),
              controller: _labelCtrl,
              decoration: const InputDecoration(labelText: '本机设备备注名称', hintText: '例如：iPad-Pro', border: OutlineInputBorder()),
            ),
            if (widget.requirePasscode) ...<Widget>[
              const SizedBox(height: 12),
              TextField(
                key: const Key('confirm_pairing_passcode_field'),
                controller: _pwdCtrl,
                obscureText: true,
                decoration: const InputDecoration(labelText: '当前打开密码（用于加密保存新密钥）', border: OutlineInputBorder()),
              ),
            ],
            if (_error != null) ...<Widget>[const SizedBox(height: 8), Text(_error!, style: TextStyle(color: errColor))],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(onPressed: () => Navigator.of(context).pop(null), child: const Text('取消')),
        FilledButton(
          onPressed: () {
            final label = _labelCtrl.text.trim();
            if (label.isEmpty || isTempHandshakeKeyLabel(label)) {
              setState(() => _error = '请输入有效的设备备注（不能以「$kTempHandshakeLabelPrefix」开头）');
            } else if (widget.requirePasscode && _pwdCtrl.text.isEmpty) {
              setState(() => _error = '请输入当前打开密码');
            } else {
              Navigator.of(context).pop((label: label, passcode: widget.requirePasscode ? _pwdCtrl.text : null));
            }
          },
          child: Text(widget.warnReplacingExisting ? '确认替换并接入' : '接入并换钥'),
        ),
      ],
    );
  }
}

class _PairingProgressDialog extends ConsumerStatefulWidget {
  const _PairingProgressDialog({
    required this.rawUri,
    required this.deviceLabel,
    this.currentPasscode,
    this.expectedOldKeyId,
    this.expectedOldIdentityId,
    required this.requireNoExistingPqcKey,
    this.onCommitted,
  });
  final String rawUri, deviceLabel;
  final String? currentPasscode, expectedOldKeyId, expectedOldIdentityId;
  final bool requireNoExistingPqcKey;
  final void Function(DeviceKeyRotationResult result)? onCommitted;
  @override
  ConsumerState<_PairingProgressDialog> createState() => _PairingProgressDialogState();
}

class _PairingProgressDialogState extends ConsumerState<_PairingProgressDialog> {
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_execute());
  }

  Future<void> _execute() async {
    final onCommittedCb = widget.onCommitted;
    final deriver = ref.read(pqcKeyDeriverProvider);
    final tempFactory = ref.read(pqcTempGatewayFactoryProvider);
    if (deriver == null || tempFactory == null) {
      if (mounted) setState(() => _error = '当前运行环境无法创建独立临时配对通道，已中止接入');
      return;
    }
    try {
      final authCtrl = ref.read(authKeyControllerProvider.notifier);
      if (widget.currentPasscode != null) {
        final verifyErr = await authCtrl.verifyPasscodeForRotation(widget.currentPasscode!);
        if (verifyErr != null) {
          if (mounted) setState(() => _error = verifyErr);
          return;
        }
      }
      var popped = false;
      final res = await pairNewDeviceFromUri(
        rawUri: widget.rawUri,
        deviceLabel: widget.deviceLabel,
        gateway: ref.read(driveGatewayAdapterProvider),
        tempGatewayFactory: tempFactory,
        authKeys: authCtrl,
        settingsCtrl: ref.read(settingsControllerProvider.notifier),
        keyDeriver: deriver,
        proxyMode: ref.read(settingsControllerProvider).value?.networkProxyMode ?? NetworkProxyMode.bypassVpnForLan,
        currentPasscodeIfProtected: widget.currentPasscode,
        expectedOldKeyId: widget.expectedOldKeyId,
        expectedOldIdentityId: widget.expectedOldIdentityId,
        requireNoExistingPqcKey: widget.requireNoExistingPqcKey,
        onCommitted: (rotation) {
          if (mounted && !popped) {
            popped = true;
            Navigator.of(context).pop(rotation);
          }
          onCommittedCb?.call(rotation);
        },
      );
      if (mounted && !popped) Navigator.of(context).pop(res);
    } on Object catch (err) {
      if (!mounted) return;
      final raw = err.toString();
      setState(() => _error = (raw.contains('401') || raw.contains('AUTH_REJECTED') || raw.contains('HTTP_401'))
          ? '配对二维码已失效或已被使用，请在已授权设备上重新生成'
          : '配对接入失败：$raw');
    }
  }

  @override
  Widget build(BuildContext context) => PopScope<Object?>(
        canPop: _error != null,
        child: AlertDialog(
          title: Text(_error == null ? '正在安全接入网盘' : '接入失败'),
          content: _error == null
              ? const Row(children: <Widget>[
                  CircularProgressIndicator(),
                  SizedBox(width: 16),
                  Expanded(child: Text('正在校验服务端身份、生成本机独立正式密钥并销毁临时凭证…')),
                ])
              : Text(_error!),
          actions: _error == null
              ? null
              : <Widget>[FilledButton(onPressed: () => Navigator.of(context).pop(null), child: const Text('关闭'))],
        ),
      );
}
