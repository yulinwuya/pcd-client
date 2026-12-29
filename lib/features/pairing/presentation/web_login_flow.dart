import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pairing/data/device_security_bridge.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/weblogin_payload.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/web_login_confirm_sheet.dart';

/// Message displayed when a scanned web-login QR carries a different server SPKI fingerprint.
const String kWebLoginSpkiMismatchMessage = '二维码对应的服务器指纹与当前网盘不匹配，已拦截授权';

/// Launches offline QR scanning (with paste fallback for camera-less devices),
/// verifies the scanned server SPKI fingerprint locally against the active
/// connected server, and presents the authorization bottom sheet.
Future<DeviceKeyRecord?> startWebLoginFlow(
  BuildContext context,
  WidgetRef ref, {
  bool pasteOnly = false,
  DateTime? now,
}) async {
  final gateway = ref.read(driveGatewayAdapterProvider);
  if (!gateway.routeSnapshot.isConnected || gateway.activeChannel == null) {
    if (context.mounted) {
      await _showBlockedDialog(context, '未连接服务端，请先连接网盘后再扫码登录网页。');
    }
    return null;
  }

  String? rawUri;
  if (!pasteOnly) {
    final out = await ref.read(deviceSecurityBridgeProvider).scanQrCode(
          title: '扫码登录网页',
          hint: '将取景框对准电脑网页上的登录二维码',
          pasteButtonText: '改为粘贴登录链接',
        );
    if (!context.mounted || out.status == QrScanStatus.cancelled) return null;
    rawUri = out.status == QrScanStatus.scanned
        ? out.value
        : await showDialog<String?>(
            context: context,
            builder: (_) => _PasteWebLoginUriDialog(
              notice: out.status == QrScanStatus.unavailable
                  ? '当前设备不支持相机扫码，请粘贴网页登录链接。'
                  : null,
            ),
          );
  } else {
    rawUri = await showDialog<String?>(
      context: context,
      builder: (_) => const _PasteWebLoginUriDialog(),
    );
  }
  if (rawUri == null || rawUri.isEmpty || !context.mounted) return null;

  final WebLoginPayload payload;
  try {
    payload = WebLoginPayload.parseUri(rawUri);
  } on FormatException catch (err) {
    if (context.mounted) {
      await _showBlockedDialog(context, err.message);
    }
    return null;
  }

  // Re-read the LIVE active channel right after async scan/paste before showing
  // the confirmation sheet, and re-verify again immediately before submission.
  final postScanGateway = ref.read(driveGatewayAdapterProvider);
  final postScanChannel = postScanGateway.activeChannel;
  if (!postScanGateway.routeSnapshot.isConnected || postScanChannel == null) {
    if (context.mounted) {
      await _showBlockedDialog(context, '连接已断开或通道不可用，请重新连接网盘后再授权。');
    }
    return null;
  }
  if (!payload.matchesServerSpki(postScanChannel.verifiedSpkiSha256)) {
    if (context.mounted) {
      await _showBlockedDialog(context, kWebLoginSpkiMismatchMessage);
    }
    return null;
  }

  if (!context.mounted) return null;
  return showWebLoginConfirmSheet(
    context,
    payload: payload,
    now: now,
    onAuthorize: ({
      required String keyLabel,
      required String ed25519PubB64,
      required String scope,
      required String ttlMode,
    }) async {
      final liveGateway = ref.read(driveGatewayAdapterProvider);
      final liveChannel = liveGateway.activeChannel;
      if (!liveGateway.routeSnapshot.isConnected || liveChannel == null) {
        throw StateError('当前连接已断开，请重新连接后再授权');
      }
      if (!payload.matchesServerSpki(liveChannel.verifiedSpkiSha256)) {
        throw StateError(kWebLoginSpkiMismatchMessage);
      }
      return liveGateway.addWebKey(
        keyLabel: keyLabel,
        ed25519PubB64: ed25519PubB64,
        scope: scope,
        ttlMode: ttlMode,
      );
    },
  );
}

Future<void> _showBlockedDialog(BuildContext context, String message) {
  return showDialog<void>(
    context: context,
    builder: (ctx) => AlertDialog(
      key: const Key('web_login_blocked_dialog'),
      title: const Text('已拦截网页登录授权'),
      content: Text(message),
      actions: <Widget>[
        FilledButton(
          key: const Key('web_login_blocked_ok_button'),
          onPressed: () => Navigator.of(ctx).pop(),
          child: const Text('知道了'),
        ),
      ],
    ),
  );
}

class _PasteWebLoginUriDialog extends StatefulWidget {
  const _PasteWebLoginUriDialog({this.notice});

  final String? notice;

  @override
  State<_PasteWebLoginUriDialog> createState() =>
      _PasteWebLoginUriDialogState();
}

class _PasteWebLoginUriDialogState extends State<_PasteWebLoginUriDialog> {
  final TextEditingController _ctrl = TextEditingController();
  String? _error;

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('粘贴网页登录链接'),
      content: SizedBox(
        width: 440,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (widget.notice != null) ...<Widget>[
              Text(
                widget.notice!,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 10),
            ],
            TextField(
              key: const Key('paste_web_login_uri_field'),
              controller: _ctrl,
              enableSuggestions: false,
              autocorrect: false,
              maxLines: 3,
              minLines: 1,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              decoration: const InputDecoration(
                labelText: '网页登录链接（以 pcd://weblogin/v1? 开头）',
                border: OutlineInputBorder(),
              ),
            ),
            if (_error != null) ...<Widget>[
              const SizedBox(height: 8),
              Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ],
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(null),
          child: const Text('取消'),
        ),
        FilledButton(
          key: const Key('submit_paste_web_login_uri_button'),
          onPressed: () {
            final text = _ctrl.text.trim();
            if (!text.startsWith(kWebLoginUriPrefix)) {
              setState(() => _error = '请粘贴以 pcd://weblogin/v1? 开头的完整登录链接');
              return;
            }
            Navigator.of(context).pop(text);
          },
          child: const Text('继续'),
        ),
      ],
    );
  }
}
