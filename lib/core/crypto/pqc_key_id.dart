import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Wire constants for authorized key kinds, scopes, and TTL modes.
const String kAppPqcKeyKind = 'app_pqc';
const String kWebEd25519KeyKind = 'web_ed25519';
const String kAppFullKeyScope = 'app_full';
const String kWebUploadKeyScope = 'web_upload';
const String kWebRwKeyScope = 'web_rw';
const String kPersistentKeyTtlMode = 'persistent';
const String kSingleKeyTtlMode = 'single';

/// Exact raw byte lengths required by the wire contract for device public keys.
const int kEd25519PubKeyBytes = 32;
const int kMldsa65PubKeyBytes = 1952;

final RegExp kHex64Pattern = RegExp(r'^[0-9a-f]{64}$');
final RegExp kHex32Pattern = RegExp(r'^[0-9a-f]{32}$');
final RegExp _strictStdB64Pattern = RegExp(r'^[A-Za-z0-9+/]+={0,2}$');

/// Normalizes a 64-char hex SHA-256 fingerprint to lowercase, or returns `null`.
String? normalizeHex64Fingerprint(String raw) {
  final cleaned = raw.trim().toLowerCase();
  return kHex64Pattern.hasMatch(cleaned) ? cleaned : null;
}

/// Constant-time byte comparison for fixed-length secrets or fingerprints.
bool constantTimeEqualsBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Validates and compares two 64-char hex SHA-256 fingerprints in constant time.
bool constantTimeEqualsHex64(String a, String b) {
  final normA = normalizeHex64Fingerprint(a);
  final normB = normalizeHex64Fingerprint(b);
  if (normA == null || normB == null) return false;
  return constantTimeEqualsBytes(normA.codeUnits, normB.codeUnits);
}

/// Strictly decodes standard padded Base64 and checks exact byte length.
Uint8List? decodeStrictBase64WithLength(String raw, int expectedBytes) {
  final cleaned = raw.trim();
  if (cleaned.isEmpty ||
      cleaned.length % 4 != 0 ||
      !_strictStdB64Pattern.hasMatch(cleaned)) {
    return null;
  }
  try {
    final decoded = base64Decode(cleaned);
    if (decoded.length != expectedBytes) return null;
    if (base64Encode(decoded) != cleaned) return null;
    return decoded;
  } on FormatException {
    return null;
  }
}

/// Computes canonical `key_id` matching `wire_protocol_v1.md` §2.1:
/// `hex_lower(SHA256("PCD-KEY-V1\x00" || ed25519_pub_32 || mldsa65_pub_1952)[0:16])`.
String computeDeviceKeyIdFromPubs({
  required Uint8List ed25519PubRaw,
  required Uint8List mldsa65PubRaw,
}) {
  if (ed25519PubRaw.length != kEd25519PubKeyBytes ||
      mldsa65PubRaw.length != kMldsa65PubKeyBytes) {
    throw ArgumentError('Invalid raw public key lengths');
  }
  final prefix = utf8.encode('PCD-KEY-V1\x00');
  final input =
      Uint8List(prefix.length + ed25519PubRaw.length + mldsa65PubRaw.length)
        ..setRange(0, prefix.length, prefix)
        ..setRange(prefix.length, prefix.length + ed25519PubRaw.length, ed25519PubRaw)
        ..setRange(
          prefix.length + ed25519PubRaw.length,
          prefix.length + ed25519PubRaw.length + mldsa65PubRaw.length,
          mldsa65PubRaw,
        );
  return sha256.convert(input).toString().substring(0, 32);
}

/// Computes canonical web key `key_id`:
/// `hex_lower(SHA256("PCD-WEBKEY-V1\x00" || ed25519_pub_32)[0:16])`.
String computeWebKeyId({required Uint8List ed25519PubRaw}) {
  if (ed25519PubRaw.length != kEd25519PubKeyBytes) {
    throw ArgumentError('Invalid raw Ed25519 public key length');
  }
  final prefix = utf8.encode('PCD-WEBKEY-V1\x00');
  final input = Uint8List(prefix.length + ed25519PubRaw.length)
    ..setRange(0, prefix.length, prefix)
    ..setRange(prefix.length, prefix.length + ed25519PubRaw.length, ed25519PubRaw);
  return sha256.convert(input).toString().substring(0, 32);
}

/// Validates Base64-encoded `(ed25519PubB64, mldsa65PubB64)` lengths and checks
/// [declaredKeyId] strictly matches the canonical SHA-256 derivation.
bool verifyDeviceKeyIdMatchesPubs({
  required String declaredKeyId,
  required String ed25519PubB64,
  required String mldsa65PubB64,
}) {
  if (!kHex32Pattern.hasMatch(declaredKeyId)) return false;
  final edBytes = decodeStrictBase64WithLength(ed25519PubB64, kEd25519PubKeyBytes);
  final mlBytes = decodeStrictBase64WithLength(mldsa65PubB64, kMldsa65PubKeyBytes);
  if (edBytes == null || mlBytes == null) return false;
  return computeDeviceKeyIdFromPubs(
        ed25519PubRaw: edBytes,
        mldsa65PubRaw: mlBytes,
      ) ==
      declaredKeyId;
}

/// Validates Base64-encoded `ed25519PubB64` (32 bytes, strict standard padded Base64)
/// and checks [declaredKeyId] matches `"PCD-WEBKEY-V1\x00"` derivation.
bool verifyWebKeyIdMatchesPub({
  required String declaredKeyId,
  required String ed25519PubB64,
}) {
  if (!kHex32Pattern.hasMatch(declaredKeyId)) return false;
  final edBytes = decodeStrictBase64WithLength(ed25519PubB64, kEd25519PubKeyBytes);
  if (edBytes == null) return false;
  return computeWebKeyId(ed25519PubRaw: edBytes) == declaredKeyId;
}
