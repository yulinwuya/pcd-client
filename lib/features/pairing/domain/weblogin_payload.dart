import 'dart:convert';
import 'dart:typed_data';

import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';

const String kWebLoginUriPrefix = 'pcd://weblogin/v1?';
const String kDefaultWebKeyLabelPrefix = '网页端';
final RegExp _kB64Url43 = RegExp(r'^[A-Za-z0-9_-]{43}$');

/// Formats the default editable label for a newly authorized web session.
String formatDefaultWebKeyLabel(DateTime localTime) {
  final hh = localTime.hour.toString().padLeft(2, '0');
  final mm = localTime.minute.toString().padLeft(2, '0');
  return '$kDefaultWebKeyLabelPrefix ($hh:$mm)';
}

/// Parsed `pcd://weblogin/v1?k=<b64url32>&s=<spki64>` QR payload.
final class WebLoginPayload {
  WebLoginPayload({
    required Uint8List ed25519PubBytes,
    required this.serverSpkiSha256,
  }) : _ed25519PubBytes = Uint8List.fromList(ed25519PubBytes) {
    if (_ed25519PubBytes.length != kEd25519PubKeyBytes) {
      throw const FormatException('网页登录公钥长度非法（必须恰好 32 字节）');
    }
    if (!kHex64Pattern.hasMatch(serverSpkiSha256)) {
      throw const FormatException('网页登录服务器指纹格式非法（必须为 64 位小写 hex）');
    }
  }

  final Uint8List _ed25519PubBytes;
  final String serverSpkiSha256;

  /// Defensive copy of the raw 32-byte Ed25519 public key.
  Uint8List get ed25519PubBytes => Uint8List.fromList(_ed25519PubBytes);

  /// Standard padded 44-character Base64 required by `POST /drive/v1/keys`.
  String get ed25519PubStandardB64 => base64Encode(_ed25519PubBytes);

  /// Unpadded 43-character Base64URL representation matching QR parameter `k`.
  String get ed25519PubBase64UrlNoPad =>
      base64Url.encode(_ed25519PubBytes).replaceAll('=', '');

  /// Canonical `"PCD-WEBKEY-V1\x00"` derived key ID (32 lowercase hex chars).
  String get keyId => computeWebKeyId(ed25519PubRaw: _ed25519PubBytes);

  /// Verifies the QR server SPKI fingerprint against [currentServerSpkiSha256]
  /// in constant time (after lowercase normalization).
  bool matchesServerSpki(String currentServerSpkiSha256) =>
      constantTimeEqualsHex64(serverSpkiSha256, currentServerSpkiSha256);

  static String encodeUri({
    required Uint8List ed25519Pub32,
    required String serverSpkiSha256,
  }) {
    if (ed25519Pub32.length != kEd25519PubKeyBytes) {
      throw const FormatException('网页登录公钥长度非法（必须恰好 32 字节）');
    }
    final normSpki = normalizeHex64Fingerprint(serverSpkiSha256);
    if (normSpki == null) {
      throw const FormatException('服务器 SPKI 指纹须为 64 位小写 hex');
    }
    final k = base64Url.encode(ed25519Pub32).replaceAll('=', '');
    return '${kWebLoginUriPrefix}k=$k&s=$normSpki';
  }

  static WebLoginPayload parseUri(String rawUri) {
    if (rawUri.isEmpty ||
        rawUri.contains('#') ||
        rawUri.codeUnits.any((u) => u <= 0x20 || u == 0x7f)) {
      throw const FormatException('不是有效的网页登录二维码（包含非法字符或空内容）');
    }
    if (rawUri.startsWith('pcd://pair/v1?')) {
      throw const FormatException('这是设备配对二维码，请改用「扫码添加设备」功能');
    }
    if (!rawUri.startsWith(kWebLoginUriPrefix)) {
      throw const FormatException('不是有效的网页登录二维码（需要 pcd://weblogin/v1 格式）');
    }
    final parsedUri = Uri.tryParse(rawUri);
    if (parsedUri == null ||
        parsedUri.scheme != 'pcd' ||
        parsedUri.host != 'weblogin' ||
        parsedUri.path != '/v1' ||
        parsedUri.hasFragment ||
        parsedUri.hasPort ||
        parsedUri.userInfo.isNotEmpty) {
      throw const FormatException('网页登录二维码地址结构非法');
    }
    final queryPart = rawUri.substring(kWebLoginUriPrefix.length);
    if (queryPart.isEmpty) {
      throw const FormatException('网页登录二维码缺少必要参数');
    }
    final params = <String, String>{};
    final keyOrder = <String>[];
    for (final pair in queryPart.split('&')) {
      final eq = pair.indexOf('=');
      if (eq <= 0 || pair.indexOf('=', eq + 1) != -1) {
        throw const FormatException('网页登录二维码参数格式非法');
      }
      final key = pair.substring(0, eq);
      final value = pair.substring(eq + 1);
      if (key != 'k' && key != 's') {
        throw FormatException('网页登录二维码包含未知参数：$key');
      }
      if (params.containsKey(key)) {
        throw FormatException('网页登录二维码包含重复参数：$key');
      }
      params[key] = value;
      keyOrder.add(key);
    }
    final rawK = params['k'];
    final rawS = params['s'];
    if (rawK == null || rawS == null) {
      throw const FormatException('网页登录二维码缺少必要参数 k 或 s');
    }
    if (keyOrder.length != 2 || keyOrder[0] != 'k' || keyOrder[1] != 's') {
      throw const FormatException('网页登录二维码参数顺序非法（须为 k 在前、s 在后）');
    }
    if (!_kB64Url43.hasMatch(rawK)) {
      throw const FormatException('网页登录公钥编码非法（须为 43 位无填充 Base64URL）');
    }
    if (!kHex64Pattern.hasMatch(rawS)) {
      throw const FormatException('网页登录服务器指纹非法（须为 64 位小写 hex）');
    }
    final Uint8List pubBytes;
    try {
      pubBytes = base64Url.decode('$rawK=');
    } on FormatException {
      throw const FormatException('网页登录公钥解码失败');
    }
    if (pubBytes.length != kEd25519PubKeyBytes ||
        base64Url.encode(pubBytes).replaceAll('=', '') != rawK) {
      throw const FormatException('网页登录公钥长度或规范编码校验失败');
    }
    return WebLoginPayload(
      ed25519PubBytes: pubBytes,
      serverSpkiSha256: rawS,
    );
  }
}
