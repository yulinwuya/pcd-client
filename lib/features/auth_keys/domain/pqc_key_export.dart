import 'dart:convert';

import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';

export 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';

String _requireNonEmptyLabel(String keyLabel) {
  final trimmed = keyLabel.trim();
  if (trimmed.isEmpty) {
    throw ArgumentError.value(keyLabel, 'keyLabel', '设备备注不能为空');
  }
  return trimmed;
}

/// Formats ONLY public fields of [bundle] as JSON for registration via SSH CLI
/// or the in-app **设备密钥** panel. Throws when [keyLabel] is empty rather
/// than fabricating a fake device name.
String formatDevicePublicBundleJson(
  DevicePqcKeyBundle bundle, {
  required String keyLabel,
}) {
  final label = _requireNonEmptyLabel(keyLabel);
  const encoder = JsonEncoder.withIndent('  ');
  return encoder.convert(<String, String>{
    'key_id': bundle.keyId,
    'key_label': label,
    'ed25519_pub': bundle.ed25519PubB64,
    'mldsa65_pub': bundle.mldsa65PubB64,
  });
}

String _shellSingleQuote(String value) => "'${value.replaceAll("'", "'\\''")}'";

/// Builds a copy-ready `pcd-server key add` command containing only public keys.
String formatPcdServerKeyAddCommand(
  DevicePqcKeyBundle bundle, {
  required String keyLabel,
  String stateDir = '/var/lib/pcd',
}) {
  final label = _requireNonEmptyLabel(keyLabel);
  return 'pcd-server key add '
      '--state-dir ${_shellSingleQuote(stateDir)} '
      '--label ${_shellSingleQuote(label)} '
      '--ed25519-pub ${_shellSingleQuote(bundle.ed25519PubB64)} '
      '--mldsa65-pub ${_shellSingleQuote(bundle.mldsa65PubB64)}';
}

/// Parses a standard public key bundle JSON object strictly, REQUIRING
/// `key_id`, exact byte lengths, and exact SHA-256 derivation match.
({String keyId, String? keyLabel, String ed25519PubB64, String mldsa65PubB64})?
    tryParseDevicePublicBundleJson(String raw) {
  final Object? decoded;
  try {
    decoded = jsonDecode(raw.trim());
  } on FormatException {
    return null;
  }
  if (decoded is! Map<String, dynamic>) return null;
  final edRaw = decoded['ed25519_pub'];
  final mlRaw = decoded['mldsa65_pub'];
  final labelRaw = decoded['key_label'];
  final keyIdRaw = decoded['key_id'];
  if (edRaw is! String || mlRaw is! String || keyIdRaw is! String) {
    return null;
  }
  if (labelRaw != null && labelRaw is! String) return null;
  if (!verifyDeviceKeyIdMatchesPubs(
    declaredKeyId: keyIdRaw,
    ed25519PubB64: edRaw,
    mldsa65PubB64: mlRaw,
  )) {
    return null;
  }
  return (
    keyId: keyIdRaw,
    keyLabel: labelRaw as String?,
    ed25519PubB64: edRaw.trim(),
    mldsa65PubB64: mlRaw.trim(),
  );
}
