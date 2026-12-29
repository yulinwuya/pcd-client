import 'dart:convert';
import 'dart:isolate';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/utils/constant_time.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';

/// Maximum PBKDF2 iterations accepted from a stored envelope to prevent DoS.
const int maxPasscodePbkdf2Iterations = 600000;

/// Cryptographic AEAD envelope wrapping the client Ed25519 private key PEM.
///
/// Without the correct passcode passing AES-GCM authentication, no code can
/// reconstruct [ClientEd25519Identity] in memory.
@immutable
final class PasscodeKeyEnvelope {
  const PasscodeKeyEnvelope({
    required this.version,
    required this.kdf,
    required this.iterations,
    required this.cipher,
    required this.saltBase64,
    required this.nonceBase64,
    required this.cipherTextBase64,
    required this.macBase64,
    required this.publicKeyLine,
    required this.fingerprintSha256,
    required this.comment,
  });

  final int version;
  final String kdf;
  final int iterations;
  final String cipher;
  final String saltBase64;
  final String nonceBase64;
  final String cipherTextBase64;
  final String macBase64;

  /// Non-secret metadata allowing display/recognition without decrypting the key.
  final String publicKeyLine;
  final String fingerprintSha256;
  final String comment;

  String toJsonString() {
    return jsonEncode(<String, Object>{
      'version': version,
      'kdf': kdf,
      'iterations': iterations,
      'cipher': cipher,
      'saltBase64': saltBase64,
      'nonceBase64': nonceBase64,
      'cipherTextBase64': cipherTextBase64,
      'macBase64': macBase64,
      'publicKeyLine': publicKeyLine,
      'fingerprintSha256': fingerprintSha256,
      'comment': comment,
    });
  }

  static PasscodeKeyEnvelope parseJson(String raw) {
    final Object? decoded;
    try {
      decoded = jsonDecode(raw);
    } on FormatException catch (err) {
      throw AppLockStorageException('加密私钥信封 JSON 格式损坏', cause: err);
    }
    if (decoded is! Map<String, dynamic>) {
      throw const AppLockStorageException('加密私钥信封结构非法');
    }
    final version = decoded['version'];
    final kdf = decoded['kdf'];
    final iterations = decoded['iterations'];
    final cipher = decoded['cipher'];
    final saltBase64 = decoded['saltBase64'];
    final nonceBase64 = decoded['nonceBase64'];
    final cipherTextBase64 = decoded['cipherTextBase64'];
    final macBase64 = decoded['macBase64'];
    final publicKeyLine = decoded['publicKeyLine'];
    final fingerprintSha256 = decoded['fingerprintSha256'];
    final comment = decoded['comment'];

    if (version != 1 ||
        kdf != 'pbkdf2-hmac-sha256' ||
        iterations is! int ||
        iterations < 10000 ||
        iterations > maxPasscodePbkdf2Iterations ||
        cipher != 'aes-256-gcm' ||
        saltBase64 is! String ||
        saltBase64.isEmpty ||
        nonceBase64 is! String ||
        nonceBase64.isEmpty ||
        cipherTextBase64 is! String ||
        cipherTextBase64.isEmpty ||
        macBase64 is! String ||
        macBase64.isEmpty ||
        publicKeyLine is! String ||
        fingerprintSha256 is! String ||
        fingerprintSha256.isEmpty ||
        comment is! String) {
      throw const AppLockStorageException('加密私钥信封参数缺失或超出安全范围');
    }

    return PasscodeKeyEnvelope(
      version: version as int,
      kdf: kdf as String,
      iterations: iterations,
      cipher: cipher as String,
      saltBase64: saltBase64,
      nonceBase64: nonceBase64,
      cipherTextBase64: cipherTextBase64,
      macBase64: macBase64,
      publicKeyLine: publicKeyLine,
      fingerprintSha256: fingerprintSha256,
      comment: comment,
    );
  }
}

Future<Uint8List> _deriveKekInIsolate(
  Uint8List passcodeBytes,
  Uint8List salt,
  int iterations,
) async {
  try {
    final kdf = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: iterations,
      bits: 256,
    );
    final key = await kdf.deriveKey(
      secretKey: SecretKey(passcodeBytes),
      nonce: salt,
    );
    final raw = await key.extractBytes();
    return Uint8List.fromList(raw);
  } finally {
    passcodeBytes.fillRange(0, passcodeBytes.length, 0);
  }
}

/// Seals and unseals [ClientEd25519Identity] private keys using a user-chosen
/// opening passcode. Runs PBKDF2 derivation in a background isolate and zeros
/// temporary plaintext buffers in `finally`.
final class PasscodeKeyEnvelopeService {
  const PasscodeKeyEnvelopeService({
    this.iterations = AppDefaults.appLockPbkdf2Iterations,
    this.saltLengthBytes = 16,
    this.nonceLengthBytes = 12,
    this._keyService = const Ed25519KeyService(),
  });

  final int iterations;
  final int saltLengthBytes;
  final int nonceLengthBytes;
  final Ed25519KeyService _keyService;

  /// Encrypts [identity.privateKeyPem] with [passcode] into a [PasscodeKeyEnvelope].
  Future<PasscodeKeyEnvelope> sealPrivateKey({
    required ClientEd25519Identity identity,
    required String passcode,
  }) async {
    if (passcode.length < AppDefaults.appLockMinLength) {
      throw const AppLockStorageException(
        '打开密码长度不能少于 ${AppDefaults.appLockMinLength} 位',
      );
    }
    if (iterations < 10000 || iterations > maxPasscodePbkdf2Iterations) {
      throw const AppLockStorageException('密钥派生参数超出安全范围');
    }

    final salt = _randomBytes(saltLengthBytes);
    final nonce = _randomBytes(nonceLengthBytes);
    final passcodeBytes = Uint8List.fromList(utf8.encode(passcode));
    final pemBytes = Uint8List.fromList(utf8.encode(identity.privateKeyPem));
    Uint8List? kekBytes;

    try {
      final saltCopy = Uint8List.fromList(salt);
      final iterCount = iterations;
      final derived = await Isolate.run(
        () => _deriveKekInIsolate(passcodeBytes, saltCopy, iterCount),
      );
      kekBytes = derived;
      final aad = _buildAad(identity.fingerprintSha256);
      final box = await AesGcm.with256bits().encrypt(
        pemBytes,
        secretKey: SecretKey(derived),
        nonce: nonce,
        aad: aad,
      );

      return PasscodeKeyEnvelope(
        version: 1,
        kdf: 'pbkdf2-hmac-sha256',
        iterations: iterations,
        cipher: 'aes-256-gcm',
        saltBase64: base64Encode(salt),
        nonceBase64: base64Encode(nonce),
        cipherTextBase64: base64Encode(box.cipherText),
        macBase64: base64Encode(box.mac.bytes),
        publicKeyLine: identity.openSshPublicKeyLine,
        fingerprintSha256: identity.fingerprintSha256,
        comment: identity.comment,
      );
    } finally {
      passcodeBytes.fillRange(0, passcodeBytes.length, 0);
      pemBytes.fillRange(0, pemBytes.length, 0);
      kekBytes?.fillRange(0, kekBytes.length, 0);
    }
  }

  /// Decrypts and verifies [envelope] with [passcode].
  ///
  /// Returns `null` when [passcode] is wrong, the envelope is tampered, or the
  /// AEAD tag/AAD/parameters fail verification so callers can apply cooldown
  /// without stalling the unlock button.
  Future<ClientEd25519Identity?> unsealPrivateKey({
    required PasscodeKeyEnvelope envelope,
    required String passcode,
  }) async {
    if (passcode.isEmpty) return null;
    if (envelope.version != 1 ||
        envelope.kdf != 'pbkdf2-hmac-sha256' ||
        envelope.cipher != 'aes-256-gcm' ||
        envelope.iterations < 10000 ||
        envelope.iterations > maxPasscodePbkdf2Iterations) {
      return null;
    }

    final Uint8List salt;
    final Uint8List nonce;
    final Uint8List cipherText;
    final Uint8List macBytes;
    try {
      salt = Uint8List.fromList(base64Decode(envelope.saltBase64));
      nonce = Uint8List.fromList(base64Decode(envelope.nonceBase64));
      cipherText = Uint8List.fromList(base64Decode(envelope.cipherTextBase64));
      macBytes = Uint8List.fromList(base64Decode(envelope.macBase64));
    } on FormatException {
      return null;
    } on ArgumentError {
      return null;
    }
    if (salt.isEmpty ||
        nonce.length != 12 ||
        cipherText.isEmpty ||
        macBytes.length != 16) {
      return null;
    }

    final passcodeBytes = Uint8List.fromList(utf8.encode(passcode));
    Uint8List? kekBytes;
    Uint8List? plainBytes;

    try {
      final saltCopy = Uint8List.fromList(salt);
      final iterCount = envelope.iterations;
      final derived = await Isolate.run(
        () => _deriveKekInIsolate(passcodeBytes, saltCopy, iterCount),
      );
      kekBytes = derived;
      final decryptedList = await AesGcm.with256bits().decrypt(
        SecretBox(cipherText, nonce: nonce, mac: Mac(macBytes)),
        secretKey: SecretKey(derived),
        aad: _buildAad(envelope.fingerprintSha256),
      );
      if (decryptedList is Uint8List) {
        plainBytes = decryptedList;
      } else {
        plainBytes = Uint8List.fromList(decryptedList);
      }

      final pem = utf8.decode(plainBytes, allowMalformed: false);
      final identity = await _keyService.importOpenSshPrivateKeyPem(
        pem,
        fallbackDeviceLabel: envelope.comment,
      );
      if (!constantTimeEqualsString(
        identity.fingerprintSha256,
        envelope.fingerprintSha256,
      )) {
        return null;
      }
      return identity;
    } on SecretBoxAuthenticationError {
      return null;
    } on FormatException {
      return null;
    } on ArgumentError {
      return null;
    } on Object {
      return null;
    } finally {
      passcodeBytes.fillRange(0, passcodeBytes.length, 0);
      kekBytes?.fillRange(0, kekBytes.length, 0);
      plainBytes?.fillRange(0, plainBytes.length, 0);
    }
  }

  static List<int> _buildAad(String fingerprintSha256) {
    return utf8.encode('sftp_cloud_drive:ed25519_envelope:v1:$fingerprintSha256');
  }

  /// Seals a v1.2 dual-key PQC bundle JSON (containing Ed25519 + ML-DSA-65 seeds)
  /// with PBKDF2-HMAC-SHA256 + AES-256-GCM in a background isolate.
  Future<PasscodeKeyEnvelope> sealPqcBundle({
    required String keyId,
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
    required String ed25519PubB64,
    required String mldsa65PubB64,
    required String deviceLabel,
    required String passcode,
  }) async {
    if (passcode.length < AppDefaults.appLockMinLength) {
      throw const AppLockStorageException(
        '打开密码长度不能少于 ${AppDefaults.appLockMinLength} 位',
      );
    }
    if (iterations < 10000 || iterations > maxPasscodePbkdf2Iterations) {
      throw const AppLockStorageException('密钥派生参数超出安全范围');
    }
    final salt = _randomBytes(saltLengthBytes);
    final nonce = _randomBytes(nonceLengthBytes);
    final passcodeBytes = Uint8List.fromList(utf8.encode(passcode));
    final secretPayload = jsonEncode(<String, String>{
      'schema': 'pcd_pqc_bundle_v1',
      'key_id': keyId,
      'ed25519_seed_b64': ed25519SeedB64,
      'mldsa65_seed_b64': mldsa65SeedB64,
      'ed25519_pub_b64': ed25519PubB64,
      'mldsa65_pub_b64': mldsa65PubB64,
    });
    final plainBytes = Uint8List.fromList(utf8.encode(secretPayload));
    Uint8List? kekBytes;
    try {
      final saltCopy = Uint8List.fromList(salt);
      final iterCount = iterations;
      final derived = await Isolate.run(
        () => _deriveKekInIsolate(passcodeBytes, saltCopy, iterCount),
      );
      kekBytes = derived;
      final aad = utf8.encode('sftp_cloud_drive:pqc_envelope:v1:$keyId');
      final box = await AesGcm.with256bits().encrypt(
        plainBytes,
        secretKey: SecretKey(derived),
        nonce: nonce,
        aad: aad,
      );
      return PasscodeKeyEnvelope(
        version: 1,
        kdf: 'pbkdf2-hmac-sha256',
        iterations: iterations,
        cipher: 'aes-256-gcm',
        saltBase64: base64Encode(salt),
        nonceBase64: base64Encode(nonce),
        cipherTextBase64: base64Encode(box.cipherText),
        macBase64: base64Encode(box.mac.bytes),
        publicKeyLine: '$ed25519PubB64:$mldsa65PubB64',
        fingerprintSha256: keyId,
        comment: deviceLabel,
      );
    } finally {
      passcodeBytes.fillRange(0, passcodeBytes.length, 0);
      plainBytes.fillRange(0, plainBytes.length, 0);
      kekBytes?.fillRange(0, kekBytes.length, 0);
    }
  }

  /// Unseals a v1.2 dual-key PQC bundle envelope, verifies seed/pubkey lengths,
  /// and optionally cross-checks derived `(key_id, ed25519_pub, mldsa65_pub)`
  /// via [bundleDeriver] (e.g. `PcdPqcFfi.deriveDeviceKeys`) in constant time.
  Future<({
    String keyId,
    String ed25519SeedB64,
    String mldsa65SeedB64,
    String ed25519PubB64,
    String mldsa65PubB64,
  })?> unsealPqcBundle({
    required PasscodeKeyEnvelope envelope,
    required String passcode,
    ({String keyId, String ed25519PubB64, String mldsa65PubB64}) Function({
      required String ed25519SeedB64,
      required String mldsa65SeedB64,
    })? bundleDeriver,
  }) async {
    if (passcode.isEmpty ||
        envelope.version != 1 ||
        envelope.kdf != 'pbkdf2-hmac-sha256' ||
        envelope.cipher != 'aes-256-gcm' ||
        envelope.iterations < 10000 ||
        envelope.iterations > maxPasscodePbkdf2Iterations) {
      return null;
    }
    final Uint8List salt;
    final Uint8List nonce;
    final Uint8List cipherText;
    final Uint8List macBytes;
    try {
      salt = Uint8List.fromList(base64Decode(envelope.saltBase64));
      nonce = Uint8List.fromList(base64Decode(envelope.nonceBase64));
      cipherText = Uint8List.fromList(base64Decode(envelope.cipherTextBase64));
      macBytes = Uint8List.fromList(base64Decode(envelope.macBase64));
    } on Object {
      return null;
    }
    if (salt.isEmpty || nonce.length != 12 || cipherText.isEmpty || macBytes.length != 16) {
      return null;
    }
    final passcodeBytes = Uint8List.fromList(utf8.encode(passcode));
    Uint8List? kekBytes;
    Uint8List? plainBytes;
    try {
      final saltCopy = Uint8List.fromList(salt);
      final iterCount = envelope.iterations;
      final derived = await Isolate.run(
        () => _deriveKekInIsolate(passcodeBytes, saltCopy, iterCount),
      );
      kekBytes = derived;
      final aad = utf8.encode(
        'sftp_cloud_drive:pqc_envelope:v1:${envelope.fingerprintSha256}',
      );
      final decrypted = await AesGcm.with256bits().decrypt(
        SecretBox(cipherText, nonce: nonce, mac: Mac(macBytes)),
        secretKey: SecretKey(derived),
        aad: aad,
      );
      plainBytes =
          decrypted is Uint8List ? decrypted : Uint8List.fromList(decrypted);
      final map = jsonDecode(utf8.decode(plainBytes, allowMalformed: false))
          as Map<String, dynamic>;
      final keyId = map['key_id'];
      final edSeed = map['ed25519_seed_b64'];
      final mlSeed = map['mldsa65_seed_b64'];
      final edPub = map['ed25519_pub_b64'];
      final mlPub = map['mldsa65_pub_b64'];
      if (map['schema'] != 'pcd_pqc_bundle_v1' ||
          keyId is! String ||
          edSeed is! String ||
          mlSeed is! String ||
          edPub is! String ||
          mlPub is! String) {
        return null;
      }
      if (!constantTimeEqualsString(keyId, envelope.fingerprintSha256)) {
        return null;
      }
      // Unconditionally verify decoded seed and public-key byte lengths.
      if (base64Decode(edSeed).length != 32 ||
          base64Decode(mlSeed).length != 32 ||
          base64Decode(edPub).length != 32 ||
          base64Decode(mlPub).length != 1952) {
        return null;
      }
      if (bundleDeriver != null) {
        final check = bundleDeriver(
          ed25519SeedB64: edSeed,
          mldsa65SeedB64: mlSeed,
        );
        if (!constantTimeEqualsString(check.keyId, keyId) ||
            !constantTimeEqualsString(check.ed25519PubB64, edPub) ||
            !constantTimeEqualsString(check.mldsa65PubB64, mlPub)) {
          return null;
        }
      }
      return (
        keyId: keyId,
        ed25519SeedB64: edSeed,
        mldsa65SeedB64: mlSeed,
        ed25519PubB64: edPub,
        mldsa65PubB64: mlPub,
      );
    } on Object {
      return null;
    } finally {
      passcodeBytes.fillRange(0, passcodeBytes.length, 0);
      kekBytes?.fillRange(0, kekBytes.length, 0);
      plainBytes?.fillRange(0, plainBytes.length, 0);
    }
  }

  static Uint8List _randomBytes(int length) {
    final rng = Random.secure();
    final bytes = Uint8List(length);
    for (var i = 0; i < length; i++) {
      bytes[i] = rng.nextInt(256);
    }
    return bytes;
  }
}
