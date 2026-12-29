import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';

const String kTempHandshakeLabelPrefix = '临时握手';
const int kPairingTempSeedBytes = 64;
final RegExp _kB64Url86 = RegExp(r'^[A-Za-z0-9_-]{86}$');

String formatTempHandshakeLabel(DateTime localTime) =>
    '$kTempHandshakeLabelPrefix（${localTime.hour.toString().padLeft(2, '0')}:${localTime.minute.toString().padLeft(2, '0')}）';

bool isTempHandshakeKeyLabel(String keyLabel) =>
    keyLabel.startsWith(kTempHandshakeLabelPrefix);

/// Parsed `pcd://pair/v1` payload holding zeroizable mutable seed bytes.
/// Note: Dart's managed heap cannot guarantee erasure of transient immutable `String` copies.
final class PairingPayload {
  PairingPayload({
    required this.wanEndpoint,
    required this.lanEndpoints,
    required this.serverSpkiSha256,
    required this.serverMldsa65Sha256,
    required this.ed25519SeedBytes,
    required this.mldsa65SeedBytes,
  }) {
    if (ed25519SeedBytes.length != 32 || mldsa65SeedBytes.length != 32) {
      zeroize();
      throw const FormatException('配对临时种子长度非法（必须恰好 64 字节）');
    }
  }

  final String wanEndpoint;
  final List<String> lanEndpoints;
  final String serverSpkiSha256;
  final String serverMldsa65Sha256;
  final Uint8List ed25519SeedBytes;
  final Uint8List mldsa65SeedBytes;
  bool _zeroized = false;

  bool get isZeroized => _zeroized;

  void zeroize() {
    ed25519SeedBytes.fillRange(0, ed25519SeedBytes.length, 0);
    mldsa65SeedBytes.fillRange(0, mldsa65SeedBytes.length, 0);
    _zeroized = true;
  }

  String encodeEd25519SeedB64() =>
      _zeroized ? throw StateError('PairingPayload seeds already zeroized') : base64Encode(ed25519SeedBytes);
  String encodeMldsa65SeedB64() =>
      _zeroized ? throw StateError('PairingPayload seeds already zeroized') : base64Encode(mldsa65SeedBytes);

  static String encodeUri({
    required String wanEndpoint,
    required List<String> lanEndpoints,
    required String serverSpkiSha256,
    required String serverMldsa65Sha256,
    required Uint8List ed25519Seed32,
    required Uint8List mldsa65Seed32,
    @visibleForTesting bool allowLoopbackForTesting = false,
  }) {
    final normSpki = serverSpkiSha256.trim().toLowerCase();
    final normMldsa = serverMldsa65Sha256.trim().toLowerCase();
    if (!kHex64Pattern.hasMatch(normSpki) || !kHex64Pattern.hasMatch(normMldsa)) {
      throw const FormatException('服务端 SPKI 与 ML-DSA-65 指纹均须为 64 位小写 hex');
    }
    if (ed25519Seed32.length != 32 || mldsa65Seed32.length != 32) {
      throw const FormatException('临时双种子必须分别为 32 字节（合计 64 字节）');
    }
    var normWan = '';
    if (wanEndpoint.trim().isNotEmpty) {
      final parsed = EndpointAddress.tryParse(wanEndpoint.trim());
      if (parsed == null || (!allowLoopbackForTesting && parsed.isLoopbackOrUnspecified)) {
        throw const FormatException('外网引导地址格式非法');
      }
      normWan = parsed.toAddressString();
    }
    final seen = <String>{};
    final validLan = <String>[];
    for (final raw in lanEndpoints) {
      final parsed = EndpointAddress.tryParse(raw.trim());
      if (parsed == null || !(parsed.isRfc1918Ipv4 || (allowLoopbackForTesting && parsed.isLoopbackOrUnspecified))) {
        continue;
      }
      final fmt = parsed.toAddressString();
      if (seen.add(fmt.toLowerCase())) validLan.add(fmt);
    }
    if (normWan.isEmpty && validLan.isEmpty) {
      throw const FormatException('配对二维码至少需要一个外网引导地址或局域网地址');
    }
    final combined = Uint8List(kPairingTempSeedBytes);
    try {
      combined..setRange(0, 32, ed25519Seed32)..setRange(32, 64, mldsa65Seed32);
      final k = base64Url.encode(combined).replaceAll('=', '');
      return 'pcd://pair/v1?w=${Uri.encodeComponent(normWan)}&l=${Uri.encodeComponent(validLan.join(','))}&s=$normSpki&m=$normMldsa&k=$k';
    } finally {
      combined.fillRange(0, combined.length, 0);
    }
  }

  static PairingPayload parseUri(
    String rawUri, {
    @visibleForTesting bool allowLoopbackForTesting = false,
  }) {
    final trimmed = rawUri.trim();
    if (!trimmed.startsWith('pcd://pair/v1?') || trimmed.contains('#') ||
        trimmed.codeUnits.any((u) => u <= 0x20 || u == 0x7f)) {
      throw const FormatException('不是有效的私有云盘配对链接（需要干净的 pcd://pair/v1 格式）');
    }
    final queryPart = trimmed.substring('pcd://pair/v1?'.length);
    if (queryPart.isEmpty) throw const FormatException('配对链接缺少必要参数');
    final params = <String, String>{};
    for (final pair in queryPart.split('&')) {
      final eq = pair.indexOf('=');
      if (eq <= 0 || pair.indexOf('=', eq + 1) != -1) {
        throw const FormatException('配对链接参数格式非法');
      }
      final String key, value;
      try {
        key = Uri.decodeComponent(pair.substring(0, eq));
        value = Uri.decodeComponent(pair.substring(eq + 1));
      } on ArgumentError {
        throw const FormatException('配对链接参数百分号编码非法');
      }
      if (!const <String>{'w', 'l', 's', 'm', 'k'}.contains(key) || params.containsKey(key)) {
        throw FormatException('配对链接参数未知或重复：$key');
      }
      params[key] = value;
    }
    final rawS = params['s'], rawM = params['m'], rawK = params['k'];
    if (rawS == null || rawM == null || rawK == null ||
        !kHex64Pattern.hasMatch(rawS) || !kHex64Pattern.hasMatch(rawM)) {
      throw const FormatException('配对链接缺少或包含非法的 64 位小写 hex 指纹字段');
    }
    if (!_kB64Url86.hasMatch(rawK)) {
      throw const FormatException('配对链接临时种子编码格式非法（须为 64 字节无填充 Base64URL）');
    }
    final Uint8List combined;
    try {
      combined = base64Url.decode('$rawK==');
    } on FormatException {
      throw const FormatException('配对链接临时种子解码失败');
    }
    try {
      if (combined.length != kPairingTempSeedBytes ||
          base64Url.encode(combined).replaceAll('=', '') != rawK) {
        throw const FormatException('配对链接临时种子长度或规范编码校验失败');
      }
      final rawW = params['w'] ?? '', rawL = params['l'] ?? '';
      var normW = '';
      if (rawW.isNotEmpty) {
        final ep = EndpointAddress.tryParse(rawW);
        if (ep == null || (!allowLoopbackForTesting && ep.isLoopbackOrUnspecified)) {
          throw const FormatException('配对链接中的外网引导地址无效');
        }
        normW = ep.toAddressString();
      }
      final lanList = <String>[], seen = <String>{};
      for (final piece in rawL.split(',')) {
        if (piece.isEmpty) continue;
        final ep = EndpointAddress.tryParse(piece);
        if (ep == null || !(ep.isRfc1918Ipv4 || (allowLoopbackForTesting && ep.isLoopbackOrUnspecified))) {
          throw FormatException('配对链接中的局域网地址无效：$piece');
        }
        final fmt = ep.toAddressString();
        if (seen.add(fmt.toLowerCase())) lanList.add(fmt);
      }
      if (normW.isEmpty && lanList.isEmpty) {
        throw const FormatException('配对链接至少需要包含一个有效的外网或局域网地址');
      }
      return PairingPayload(
        wanEndpoint: normW,
        lanEndpoints: List<String>.unmodifiable(lanList),
        serverSpkiSha256: rawS,
        serverMldsa65Sha256: rawM,
        ed25519SeedBytes: Uint8List(32)..setRange(0, 32, combined, 0),
        mldsa65SeedBytes: Uint8List(32)..setRange(0, 32, combined, 32),
      );
    } finally {
      combined.fillRange(0, combined.length, 0);
    }
  }
}
