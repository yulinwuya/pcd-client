import 'package:flutter/services.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';

enum QrScanStatus { scanned, pasteFallback, cancelled, unavailable }

final class QrScanOutcome {
  const QrScanOutcome._({required this.status, this.value});
  const QrScanOutcome.scanned(String value) : this._(status: QrScanStatus.scanned, value: value);
  const QrScanOutcome.pasteFallback() : this._(status: QrScanStatus.pasteFallback);
  const QrScanOutcome.cancelled() : this._(status: QrScanStatus.cancelled);
  const QrScanOutcome.unavailable() : this._(status: QrScanStatus.unavailable);
  final QrScanStatus status;
  final String? value;
}

/// Platform facade for Android `FLAG_SECURE`, offline QR scan, and sensitive clipboard writes.
abstract interface class DeviceSecurityBridge {
  Future<void> setFlagSecure(bool enabled);
  Future<QrScanOutcome> scanQrCode({
    String? title,
    String? hint,
    String? pasteButtonText,
  });
  Future<void> copySensitiveText(String text, {String label = 'pairing_link'});
}

final class MethodChannelDeviceSecurityBridge implements DeviceSecurityBridge {
  MethodChannelDeviceSecurityBridge({MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(AppDefaults.deviceSecurityChannelName);
  final MethodChannel _channel;

  @override
  Future<void> setFlagSecure(bool enabled) async {
    try {
      await _channel.invokeMethod<void>('setFlagSecure', enabled);
    } on MissingPluginException {
      // Non-Android host or widget test.
    }
  }

  @override
  Future<QrScanOutcome> scanQrCode({
    String? title,
    String? hint,
    String? pasteButtonText,
  }) async {
    try {
      final args = <String, String>{
        'title': ?title,
        'hint': ?hint,
        'pasteButtonText': ?pasteButtonText,
      };
      final res = args.isEmpty
          ? await _channel.invokeMapMethod<String, dynamic>('scanQrCode')
          : await _channel.invokeMapMethod<String, dynamic>('scanQrCode', args);
      return switch (res?['status'] as String?) {
        'ok' when res?['value'] is String && (res!['value'] as String).isNotEmpty =>
          QrScanOutcome.scanned(res['value'] as String),
        'paste' => const QrScanOutcome.pasteFallback(),
        _ => const QrScanOutcome.cancelled(),
      };
    } on MissingPluginException {
      return const QrScanOutcome.unavailable();
    } on PlatformException {
      return const QrScanOutcome.unavailable();
    }
  }

  @override
  Future<void> copySensitiveText(String text, {String label = 'pairing_link'}) async {
    try {
      await _channel.invokeMethod<void>('copySensitiveText', <String, String>{'text': text, 'label': label});
    } on MissingPluginException {
      await Clipboard.setData(ClipboardData(text: text));
    }
  }
}

/// Reference-counted wrapper so overlapping secure dialogs never clear `FLAG_SECURE` early.
final class ScreenSecurityService {
  ScreenSecurityService(this._bridge);
  final DeviceSecurityBridge _bridge;
  int _lockCount = 0;

  bool get isSecureActive => _lockCount > 0;

  Future<void> acquire() async {
    if (++_lockCount == 1) await _bridge.setFlagSecure(true);
  }

  Future<void> release() async {
    if (_lockCount > 0 && --_lockCount == 0) await _bridge.setFlagSecure(false);
  }
}
