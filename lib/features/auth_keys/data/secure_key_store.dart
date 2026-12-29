import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';

/// Secure persistence boundary for the client Ed25519 private key PEM and its
/// optional passcode-encrypted AEAD envelope (`PBKDF2-HMAC-SHA256` + `AES-256-GCM`).
///
/// Compatibility invariant (v1.0.0 -> v1.1.0):
/// - `storageNamespace: 'sftp_cloud_drive_keys'`, cipher algorithms,
///   `resetOnError: false`, and plaintext key `'client.ed25519.openssh_pem'`
///   are frozen verbatim.
/// - When the user sets an opening passcode, the private key is sealed into
///   `'client.ed25519.passcode_envelope_v1'` and the plaintext key is deleted.
/// - Never calls `storage.deleteAll()`.
abstract interface class SecureKeyStore {
  Future<String?> readPrivateKeyPem();
  Future<void> writePrivateKeyPem(String pem);
  Future<void> deletePrivateKeyPem();

  Future<String?> readPasscodeEnvelopeJson();
  Future<void> writePasscodeEnvelopeJson(String envelopeJson);
  Future<void> deletePasscodeEnvelope();

  // Additive v1.2 PQC dual-key & server pin slots (optional default impls for
  // backward compatibility with legacy test doubles).
  Future<String?> readPqcBundleJson() async => null;
  Future<void> writePqcBundleJson(String bundleJson) async {}
  Future<void> deletePqcBundleJson() async {}

  Future<String?> readPqcEd25519SeedB64() async => null;
  Future<void> writePqcEd25519SeedB64(String seedB64) async {}
  Future<void> deletePqcEd25519SeedB64() async {}

  Future<String?> readPqcMldsa65SeedB64() async => null;
  Future<void> writePqcMldsa65SeedB64(String seedB64) async {}
  Future<void> deletePqcMldsa65SeedB64() async {}

  Future<String?> readPqcPasscodeEnvelopeJson() async => null;
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {}
  Future<void> deletePqcPasscodeEnvelope() async {}

  Future<String?> readAuthDualEnvelopeJson() async => null;
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {}
  Future<void> deleteAuthDualEnvelopeJson() async {}

  Future<String?> readServerPqcMldsa65Pin({String? serverSpkiSha256}) async => null;
  Future<void> writeServerPqcMldsa65Pin(
    String hex64, {
    String? serverSpkiSha256,
  }) async {}
}

final class FlutterSecureKeyStore implements SecureKeyStore {
  FlutterSecureKeyStore({FlutterSecureStorage? storage})
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(
                resetOnError: false,
                migrateOnAlgorithmChange: true,
                keyCipherAlgorithm:
                    KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding,
                storageCipherAlgorithm: StorageCipherAlgorithm.AES_GCM_NoPadding,
                storageNamespace: 'sftp_cloud_drive_keys',
              ),
            );

  static const String privateKeyStorageKey = 'client.ed25519.openssh_pem';
  static const String passcodeEnvelopeStorageKey =
      'client.ed25519.passcode_envelope_v1';
  static const String pqcBundleStorageKey = 'client.pqc.bundle_v1';
  static const String pqcEd25519SeedStorageKey = 'client.pqc.ed25519_seed_b64';
  static const String pqcMldsa65SeedStorageKey = 'client.pqc.mldsa65_seed_b64';
  static const String pqcPasscodeEnvelopeStorageKey =
      'client.pqc.bundle_envelope_v1';
  static const String authDualEnvelopeStorageKey =
      'client.auth.dual_envelope_v1';
  static const String serverPqcMldsa65PinStorageKey =
      'server.pqc.mldsa65_sha256';

  final FlutterSecureStorage _storage;

  @override
  Future<String?> readPrivateKeyPem() async {
    try {
      final value = await _storage.read(key: privateKeyStorageKey);
      if (value == null || value.trim().isEmpty) {
        return null;
      }
      return value;
    } on Object catch (err) {
      throw KeyStorageException('无法从 Android Keystore 读取私钥，请检查设备锁屏状态或手动恢复', cause: err);
    }
  }

  @override
  Future<void> writePrivateKeyPem(String pem) async {
    try {
      await _storage.write(key: privateKeyStorageKey, value: pem);
    } on Object catch (err) {
      throw KeyStorageException('写入 Android Keystore 失败', cause: err);
    }
  }

  @override
  Future<void> deletePrivateKeyPem() async {
    try {
      await _storage.delete(key: privateKeyStorageKey);
    } on Object catch (err) {
      throw KeyStorageException('从 Android Keystore 删除私钥失败', cause: err);
    }
  }

  @override
  Future<String?> readPasscodeEnvelopeJson() async {
    try {
      final value = await _storage.read(key: passcodeEnvelopeStorageKey);
      if (value == null) {
        return null;
      }
      if (value.trim().isEmpty) {
        throw const AppLockStorageException(
          '加密私钥信封内容为空或已损坏，已阻止回退读取旧密钥',
        );
      }
      return value;
    } on AppLockStorageException {
      rethrow;
    } on Object catch (err) {
      throw AppLockStorageException(
        '无法从 Android Keystore 读取加密私钥信封，已阻止绕过解锁',
        cause: err,
      );
    }
  }

  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {
    try {
      await _storage.write(key: passcodeEnvelopeStorageKey, value: envelopeJson);
    } on Object catch (err) {
      throw AppLockStorageException('写入加密私钥信封失败', cause: err);
    }
  }

  @override
  Future<void> deletePasscodeEnvelope() async {
    try {
      await _storage.delete(key: passcodeEnvelopeStorageKey);
    } on Object catch (err) {
      throw AppLockStorageException('删除加密私钥信封失败', cause: err);
    }
  }

  @override
  Future<String?> readPqcEd25519SeedB64() async {
    try {
      final value = await _storage.read(key: pqcEd25519SeedStorageKey);
      return (value == null || value.trim().isEmpty) ? null : value.trim();
    } on Object catch (err) {
      throw KeyStorageException('无法从 Android Keystore 读取 Ed25519 种子', cause: err);
    }
  }

  @override
  Future<void> writePqcEd25519SeedB64(String seedB64) async {
    try {
      await _storage.write(key: pqcEd25519SeedStorageKey, value: seedB64.trim());
    } on Object catch (err) {
      throw KeyStorageException('写入 Ed25519 种子失败', cause: err);
    }
  }

  @override
  Future<void> deletePqcEd25519SeedB64() async {
    try {
      await _storage.delete(key: pqcEd25519SeedStorageKey);
    } on Object catch (err) {
      throw KeyStorageException('删除 Ed25519 种子失败', cause: err);
    }
  }

  @override
  Future<String?> readPqcMldsa65SeedB64() async {
    try {
      final value = await _storage.read(key: pqcMldsa65SeedStorageKey);
      return (value == null || value.trim().isEmpty) ? null : value.trim();
    } on Object catch (err) {
      throw KeyStorageException('无法从 Android Keystore 读取 ML-DSA-65 种子', cause: err);
    }
  }

  @override
  Future<void> writePqcMldsa65SeedB64(String seedB64) async {
    try {
      await _storage.write(key: pqcMldsa65SeedStorageKey, value: seedB64.trim());
    } on Object catch (err) {
      throw KeyStorageException('写入 ML-DSA-65 种子失败', cause: err);
    }
  }

  @override
  Future<void> deletePqcMldsa65SeedB64() async {
    try {
      await _storage.delete(key: pqcMldsa65SeedStorageKey);
    } on Object catch (err) {
      throw KeyStorageException('删除 ML-DSA-65 种子失败', cause: err);
    }
  }

  @override
  Future<String?> readPqcBundleJson() async {
    try {
      final value = await _storage.read(key: pqcBundleStorageKey);
      if (value == null) return null;
      if (value.trim().isEmpty) {
        throw const KeyStorageException('抗量子双密钥原子记录为空或已损坏');
      }
      return value;
    } on KeyStorageException {
      rethrow;
    } on Object catch (err) {
      throw KeyStorageException('无法读取抗量子双密钥原子记录', cause: err);
    }
  }

  @override
  Future<void> writePqcBundleJson(String bundleJson) async {
    try {
      await _storage.write(key: pqcBundleStorageKey, value: bundleJson);
    } on Object catch (err) {
      throw KeyStorageException('写入抗量子双密钥原子记录失败', cause: err);
    }
  }

  @override
  Future<void> deletePqcBundleJson() async {
    try {
      await _storage.delete(key: pqcBundleStorageKey);
    } on Object catch (err) {
      throw KeyStorageException('删除抗量子双密钥原子记录失败', cause: err);
    }
  }

  @override
  Future<String?> readPqcPasscodeEnvelopeJson() async {
    try {
      final value = await _storage.read(key: pqcPasscodeEnvelopeStorageKey);
      if (value == null) return null;
      if (value.trim().isEmpty) {
        throw const AppLockStorageException(
          '抗量子密钥加密信封内容为空或已损坏，已阻止回退读取明文种子',
        );
      }
      return value;
    } on AppLockStorageException {
      rethrow;
    } on Object catch (err) {
      throw AppLockStorageException(
        '无法从 Android Keystore 读取抗量子加密信封，已阻止绕过解锁',
        cause: err,
      );
    }
  }

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    try {
      await _storage.write(
        key: pqcPasscodeEnvelopeStorageKey,
        value: envelopeJson,
      );
    } on Object catch (err) {
      throw AppLockStorageException('写入抗量子密钥加密信封失败', cause: err);
    }
  }

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    try {
      await _storage.delete(key: pqcPasscodeEnvelopeStorageKey);
    } on Object catch (err) {
      throw AppLockStorageException('删除抗量子密钥加密信封失败', cause: err);
    }
  }

  @override
  Future<String?> readAuthDualEnvelopeJson() async {
    try {
      final value = await _storage.read(key: authDualEnvelopeStorageKey);
      if (value == null) return null;
      if (value.trim().isEmpty) {
        throw const AppLockStorageException('双轨加密信封原子记录为空或已损坏');
      }
      return value;
    } on AppLockStorageException {
      rethrow;
    } on Object catch (err) {
      throw AppLockStorageException('无法读取双轨加密信封原子记录', cause: err);
    }
  }

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {
    try {
      await _storage.write(
        key: authDualEnvelopeStorageKey,
        value: envelopeJson,
      );
    } on Object catch (err) {
      throw AppLockStorageException('写入双轨加密信封原子记录失败', cause: err);
    }
  }

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {
    try {
      await _storage.delete(key: authDualEnvelopeStorageKey);
    } on Object catch (err) {
      throw AppLockStorageException('删除双轨加密信封原子记录失败', cause: err);
    }
  }

  String _serverPinKeyForSpki(String? serverSpkiSha256) {
    final norm = serverSpkiSha256?.trim().toLowerCase() ?? '';
    if (norm.isEmpty) return serverPqcMldsa65PinStorageKey;
    return '$serverPqcMldsa65PinStorageKey.$norm';
  }

  @override
  Future<String?> readServerPqcMldsa65Pin({String? serverSpkiSha256}) async {
    try {
      final key = _serverPinKeyForSpki(serverSpkiSha256);
      final value = await _storage.read(key: key);
      if (value == null) return null;
      final trimmed = value.trim().toLowerCase();
      if (trimmed.isEmpty) {
        // Fail closed: an existing blank pin record indicates storage
        // corruption and must never silently downgrade back to TOFU.
        throw const KeyStorageException('服务端抗量子指纹钉扎记录为空或已损坏，已拒绝回退至首次信任');
      }
      return trimmed;
    } on KeyStorageException {
      rethrow;
    } on Object catch (err) {
      throw KeyStorageException('无法读取服务端抗量子指纹钉扎记录', cause: err);
    }
  }

  @override
  Future<void> writeServerPqcMldsa65Pin(
    String hex64, {
    String? serverSpkiSha256,
  }) async {
    try {
      final key = _serverPinKeyForSpki(serverSpkiSha256);
      await _storage.write(
        key: key,
        value: hex64.trim().toLowerCase(),
      );
    } on Object catch (err) {
      throw KeyStorageException('写入服务端抗量子指纹钉扎记录失败', cause: err);
    }
  }
}
