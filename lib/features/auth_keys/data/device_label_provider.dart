import 'dart:io';

import 'package:device_info_plus/device_info_plus.dart';

import 'package:sftp_cloud_drive/core/utils/byte_format.dart';

/// Reads a sanitized device label for public key comments and registration
/// metadata without fabricating a synthetic placeholder on failure.
final class DeviceLabelProvider {
  DeviceLabelProvider({DeviceInfoPlugin? deviceInfo})
      : _deviceInfo = deviceInfo ?? DeviceInfoPlugin();

  final DeviceInfoPlugin _deviceInfo;

  /// Returns the real sanitized device label, or `null` when unavailable.
  Future<String?> tryGetDeviceLabel() async {
    try {
      if (Platform.isAndroid) {
        final info = await _deviceInfo.androidInfo;
        final combined = '${info.manufacturer}-${info.model}';
        final cleaned = sanitizeDeviceLabel(combined);
        return cleaned.isEmpty ? null : cleaned;
      }
      final cleaned = sanitizeDeviceLabel(Platform.localHostname);
      return cleaned.isEmpty ? null : cleaned;
    } on Object {
      return null;
    }
  }

  /// Returns the real sanitized device label, or empty string when unavailable
  /// (never fabricates a synthetic placeholder like `unknown` or `android-device`).
  Future<String> getDeviceLabel() async {
    final label = await tryGetDeviceLabel();
    return (label != null && label.isNotEmpty) ? label : '';
  }
}
