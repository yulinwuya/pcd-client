import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/data/device_label_provider.dart';
import 'package:sftp_cloud_drive/features/auth_keys/data/secure_key_store.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pqc_core/data/pcd_pqc_ffi.dart';

typedef PqcKeyGeneratorFn = DevicePqcKeyBundle Function();
typedef PqcKeyDeriverFn = ({
  String keyId,
  String ed25519PubB64,
  String mldsa65PubB64,
}) Function({
  required String ed25519SeedB64,
  required String mldsa65SeedB64,
});

final Provider<Ed25519KeyService> ed25519KeyServiceProvider =
    Provider<Ed25519KeyService>((ref) => const Ed25519KeyService());

final Provider<SecureKeyStore> secureKeyStoreProvider =
    Provider<SecureKeyStore>((ref) => FlutterSecureKeyStore());

final Provider<DeviceLabelProvider> deviceLabelProvider =
    Provider<DeviceLabelProvider>((ref) => DeviceLabelProvider());

final Provider<PasscodeKeyEnvelopeService> passcodeEnvelopeServiceProvider =
    Provider<PasscodeKeyEnvelopeService>(
  (ref) => PasscodeKeyEnvelopeService(
    keyService: ref.watch(ed25519KeyServiceProvider),
  ),
);

final Provider<PqcKeyGeneratorFn?> pqcKeyGeneratorProvider =
    Provider<PqcKeyGeneratorFn?>((ref) {
  try {
    final ffi = PcdPqcFfi();
    return ffi.generateDeviceKeys;
  } on Object {
    return null;
  }
});

final Provider<PqcKeyDeriverFn?> pqcKeyDeriverProvider =
    Provider<PqcKeyDeriverFn?>((ref) {
  try {
    final ffi = PcdPqcFfi();
    return ({
      required String ed25519SeedB64,
      required String mldsa65SeedB64,
    }) =>
        ffi.deriveDeviceKeys(
          ed25519SeedB64: ed25519SeedB64,
          mldsa65SeedB64: mldsa65SeedB64,
        );
  } on Object {
    return null;
  }
});

final Provider<DateTime Function()> appLockClockProvider =
    Provider<DateTime Function()>((ref) => DateTime.now);

/// Unified lifecycle state for device keys (v1.2 dual-key PQC bundle and
/// backward-compatible v1.0/v1.1 OpenSSH Ed25519 identity) and optional
/// passcode-encrypted AEAD envelopes.
///
/// Security invariant: when [isLocked] is `true`, BOTH [identity] and
/// [pqcBundle] are strictly `null` so no decrypted private key material stays
/// in controller state.
@immutable
final class AuthKeyState {
  const AuthKeyState({
    this.identity,
    this.envelope,
    this.pqcBundle,
    this.pqcEnvelope,
    this.failedAttempts = 0,
    this.cooldownUntil,
  });

  final ClientEd25519Identity? identity;
  final PasscodeKeyEnvelope? envelope;
  final DevicePqcKeyBundle? pqcBundle;
  final PasscodeKeyEnvelope? pqcEnvelope;
  final int failedAttempts;
  final DateTime? cooldownUntil;

  bool get isPasscodeProtected => envelope != null || pqcEnvelope != null;
  bool get isLocked =>
      (envelope != null && identity == null) ||
      (pqcEnvelope != null && pqcBundle == null);
  bool get hasAnyKey =>
      identity != null ||
      envelope != null ||
      pqcBundle != null ||
      pqcEnvelope != null;
  bool get hasPqcKey => pqcBundle != null || pqcEnvelope != null;
  String? get knownFingerprint =>
      identity?.fingerprintSha256 ?? envelope?.fingerprintSha256;
  String? get knownPqcKeyId =>
      pqcBundle?.keyId ?? pqcEnvelope?.fingerprintSha256;

  Duration remainingCooldown(DateTime now) {
    final until = cooldownUntil;
    if (until == null) return Duration.zero;
    final diff = until.difference(now);
    return diff.isNegative ? Duration.zero : diff;
  }

  AuthKeyState copyWith({
    ClientEd25519Identity? identity,
    bool clearIdentity = false,
    PasscodeKeyEnvelope? envelope,
    bool clearEnvelope = false,
    DevicePqcKeyBundle? pqcBundle,
    bool clearPqcBundle = false,
    PasscodeKeyEnvelope? pqcEnvelope,
    bool clearPqcEnvelope = false,
    int? failedAttempts,
    DateTime? cooldownUntil,
    bool clearCooldown = false,
  }) {
    return AuthKeyState(
      identity: clearIdentity ? null : (identity ?? this.identity),
      envelope: clearEnvelope ? null : (envelope ?? this.envelope),
      pqcBundle: clearPqcBundle ? null : (pqcBundle ?? this.pqcBundle),
      pqcEnvelope: clearPqcEnvelope ? null : (pqcEnvelope ?? this.pqcEnvelope),
      failedAttempts: failedAttempts ?? this.failedAttempts,
      cooldownUntil: clearCooldown ? null : (cooldownUntil ?? this.cooldownUntil),
    );
  }
}

final AsyncNotifierProvider<AuthKeyController, AuthKeyState>
    authKeyControllerProvider =
    AsyncNotifierProvider<AuthKeyController, AuthKeyState>(
  AuthKeyController.new,
);

/// Manages both v1.2 dual-key PQC bundles (`Ed25519` + `ML-DSA-65`) and
/// legacy v1.0/v1.1 OpenSSH Ed25519 identities with serialized, generation-
/// guarded, rollback-safe transactions across dual Keystore slots.
final class AuthKeyController extends AsyncNotifier<AuthKeyState> {
  DateTime? _pausedAt;
  int _securityGeneration = 0;
  int _unlockInFlightCount = 0;
  int _protectInFlightCount = 0;
  String? _inPlaceRotatedKeyId;
  bool _pendingRelockOnProtectCommit = false;
  Future<void> _serial = Future<void>.value();

  /// True only while an in-place `rotateOwnDeviceKey` flow commits [newKeyId].
  bool isInPlaceRotatedKey(String newKeyId) =>
      _inPlaceRotatedKeyId != null &&
      _inPlaceRotatedKeyId == newKeyId.trim().toLowerCase();

  void clearInPlaceRotatedKey([String? newKeyId]) {
    if (newKeyId == null || isInPlaceRotatedKey(newKeyId)) {
      _inPlaceRotatedKeyId = null;
    }
  }

  Future<T> _runSerialized<T>(Future<T> Function() action) {
    final prev = _serial;
    final completer = Completer<void>();
    _serial = completer.future;
    return prev.then((_) => action()).whenComplete(completer.complete);
  }

  AuthKeyState _requireReadyUnlocked(String actionName) {
    final current = state.value;
    if (current == null) {
      throw AppLockStorageException('密钥状态尚未就绪，拒绝执行$actionName');
    }
    if (current.isLocked) {
      throw AppLockStorageException('应用已锁定，请先解锁后再执行$actionName');
    }
    return current;
  }

  @override
  Future<AuthKeyState> build() async {
    final store = ref.watch(secureKeyStoreProvider);
    final keyService = ref.watch(ed25519KeyServiceProvider);

    // 0. Check atomic dual-envelope commit pointer first.
    ClientEd25519Identity? legacyIdentity;
    PasscodeKeyEnvelope? legacyEnvelope;
    DevicePqcKeyBundle? pqcBundle;
    PasscodeKeyEnvelope? pqcEnvelope;

    final dualJson = await store.readAuthDualEnvelopeJson();
    if (dualJson != null) {
      final Object? decoded;
      try {
        decoded = jsonDecode(dualJson);
      } on FormatException catch (err) {
        throw AppLockStorageException('双轨加密信封原子记录 JSON 损坏，已拒绝回退加载', cause: err);
      }
      if (decoded is Map<String, dynamic> &&
          decoded['recovery_required'] == true) {
        throw const AppLockStorageException(
          '上次关闭打开密码回滚异常，已阻止自动加载明文密钥以保持锁定保护',
        );
      }
      final legRaw = decoded is Map<String, dynamic> ? decoded['legacy'] : null;
      final pqcRaw = decoded is Map<String, dynamic> ? decoded['pqc'] : null;
      if (decoded is! Map<String, dynamic> ||
          (legRaw != null && legRaw is! String) ||
          (pqcRaw != null && pqcRaw is! String) ||
          (legRaw == null && pqcRaw == null)) {
        throw const AppLockStorageException('双轨加密信封原子记录字段缺失或类型异常');
      }
      if (legRaw is String) {
        legacyEnvelope = PasscodeKeyEnvelope.parseJson(legRaw);
      }
      if (pqcRaw is String) {
        pqcEnvelope = PasscodeKeyEnvelope.parseJson(pqcRaw);
      }
      // Only delete plaintext slots for tracks CONFIRMED present in WAL.
      if (legacyEnvelope != null) {
        try {
          await store.deletePrivateKeyPem();
        } on Object {
          // Best-effort recovery cleanup.
        }
      }
      if (pqcEnvelope != null) {
        try {
          await store.deletePqcBundleJson();
        } on Object {
          // Best-effort recovery cleanup.
        }
        try {
          await store.deletePqcEd25519SeedB64();
        } on Object {
          // Best-effort recovery cleanup.
        }
        try {
          await store.deletePqcMldsa65SeedB64();
        } on Object {
          // Best-effort recovery cleanup.
        }
      }
      return AuthKeyState(
        envelope: legacyEnvelope,
        pqcEnvelope: pqcEnvelope,
      );
    }

    // 1. Load legacy v1.0/v1.1 Ed25519 key or envelope untouched.
    final envelopeJson = await store.readPasscodeEnvelopeJson();
    if (envelopeJson != null) {
      legacyEnvelope = PasscodeKeyEnvelope.parseJson(envelopeJson);
      try {
        await store.deletePrivateKeyPem();
      } on Object {
        // Best-effort cleanup of stale plaintext duplicate after crash recovery.
      }
    } else {
      final savedPem = await store.readPrivateKeyPem();
      if (savedPem != null) {
        final label = await ref.read(deviceLabelProvider).getDeviceLabel();
        try {
          legacyIdentity = await keyService.importOpenSshPrivateKeyPem(
            savedPem,
            fallbackDeviceLabel: label,
          );
        } on Object catch (err) {
          throw KeyStorageException('已保存的私钥校验失败或已损坏，请手动重新导入或重置', cause: err);
        }
      }
    }

    // 2. Load v1.2 PQC dual-key bundle or encrypted envelope (fail-closed).
    final pqcEnvelopeJson = await store.readPqcPasscodeEnvelopeJson();
    if (pqcEnvelopeJson != null) {
      pqcEnvelope = PasscodeKeyEnvelope.parseJson(pqcEnvelopeJson);
      // Clean each stale plaintext slot independently so one failure
      // cannot skip deleting another slot.
      try {
        await store.deletePqcBundleJson();
      } on Object {
        // Best-effort cleanup on recovery.
      }
      try {
        await store.deletePqcEd25519SeedB64();
      } on Object {
        // Best-effort cleanup on recovery.
      }
      try {
        await store.deletePqcMldsa65SeedB64();
      } on Object {
        // Best-effort cleanup on recovery.
      }
    } else {
      final bundleJson = await store.readPqcBundleJson();
      String? edSeed;
      String? mlSeed;
      if (bundleJson != null) {
        final Object? decoded;
        try {
          decoded = jsonDecode(bundleJson);
        } on FormatException catch (err) {
          throw KeyStorageException('抗量子双密钥原子记录 JSON 损坏，已拒绝加载', cause: err);
        }
        if (decoded is! Map<String, dynamic> ||
            decoded['ed25519_seed_b64'] is! String ||
            decoded['mldsa65_seed_b64'] is! String) {
          throw const KeyStorageException('抗量子双密钥原子记录字段缺失或类型异常');
        }
        edSeed = decoded['ed25519_seed_b64'] as String;
        mlSeed = decoded['mldsa65_seed_b64'] as String;
        // Best-effort cleanup of superseded 2-slot legacy records.
        try {
          await store.deletePqcEd25519SeedB64();
        } on Object {
          // Best-effort cleanup.
        }
        try {
          await store.deletePqcMldsa65SeedB64();
        } on Object {
          // Best-effort cleanup.
        }
      } else {
        edSeed = await store.readPqcEd25519SeedB64();
        mlSeed = await store.readPqcMldsa65SeedB64();
        if ((edSeed == null) != (mlSeed == null)) {
          throw const KeyStorageException('抗量子双密钥存储不完整，请重新生成或重置密钥');
        }
      }
      if (edSeed != null && mlSeed != null) {
        // Fail-closed: refuse mixed state where legacy key is passcode-
        // encrypted while PQC seeds sit in plaintext.
        if (legacyEnvelope != null) {
          throw const AppLockStorageException(
            '检测到旧版密钥已加密而抗量子种子未加密的混合状态，已阻止不完整解锁，请重置密钥后重新绑定',
          );
        }
        if (base64Decode(edSeed).length != 32 ||
            base64Decode(mlSeed).length != 32) {
          throw const KeyStorageException('抗量子双密钥种子长度异常，已拒绝加载');
        }
        final deriver = ref.read(pqcKeyDeriverProvider);
        if (deriver == null) {
          throw const KeyStorageException('当前环境未加载抗量子核心，无法派生本机公钥');
        }
        final derived = deriver(
          ed25519SeedB64: edSeed,
          mldsa65SeedB64: mlSeed,
        );
        pqcBundle = DevicePqcKeyBundle(
          keyId: derived.keyId,
          ed25519SeedB64: edSeed,
          ed25519PubB64: derived.ed25519PubB64,
          mldsa65SeedB64: mlSeed,
          mldsa65PubB64: derived.mldsa65PubB64,
        );
      }
    }

    // Refuse unexpected mixed state where PQC is encrypted while legacy PEM is plaintext.
    if (pqcEnvelope != null && legacyEnvelope == null && legacyIdentity != null) {
      throw const AppLockStorageException(
        '检测到抗量子密钥已加密而旧版私钥未加密的混合状态，请重置密钥或重新配置',
      );
    }

    final hasAnyEnvelope = legacyEnvelope != null || pqcEnvelope != null;
    return AuthKeyState(
      identity: hasAnyEnvelope ? null : legacyIdentity,
      envelope: legacyEnvelope,
      pqcBundle: hasAnyEnvelope ? null : pqcBundle,
      pqcEnvelope: pqcEnvelope,
    );
  }

  /// Generates and stores a new v1.2 dual-key PQC bundle.
  ///
  /// - Refuses when locked.
  /// - When passcode protection is active, requires [currentPasscode],
  ///   verifies it locally without mutating state, seals the new bundle into a
  ///   fresh envelope FIRST, and never persists plaintext seeds.
  /// - When unencrypted, rolls back the first seed if writing the
  ///   second seed fails so mixed old/new seeds can never be persisted.
  Future<DevicePqcKeyBundle> generateAndSavePqcBundle({
    String? currentPasscode,
  }) {
    final myGen = _securityGeneration;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
      }
      final current = _requireReadyUnlocked('生成抗量子双密钥');
      final generator = ref.read(pqcKeyGeneratorProvider);
        if (generator == null) {
          throw const PqcCoreException(
            errorCode: 'CORE_UNAVAILABLE',
            message: '当前运行环境未加载安全密钥引擎，无法生成抗量子双密钥',
          );
        }
        final store = ref.read(secureKeyStoreProvider);

        if (current.isPasscodeProtected) {
          if (currentPasscode == null || currentPasscode.isEmpty) {
            throw const AppLockStorageException(
              '当前已开启打开密码，生成或更换抗量子双密钥前必须验证原打开密码',
            );
          }
          final verified = await _verifyPasscodeWithCooldown(
            current,
            currentPasscode,
            myGen: myGen,
          );
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (!verified.ok) {
            throw AppLockStorageException(verified.error ?? '原打开密码错误');
          }
          final bundle = generator();
          final label = await ref.read(deviceLabelProvider).getDeviceLabel();
          final nextPqcEnv = await ref.read(passcodeEnvelopeServiceProvider).sealPqcBundle(
                keyId: bundle.keyId,
                ed25519SeedB64: bundle.ed25519SeedB64,
                mldsa65SeedB64: bundle.mldsa65SeedB64,
                ed25519PubB64: bundle.ed25519PubB64,
                mldsa65PubB64: bundle.mldsa65PubB64,
                deviceLabel: label,
                passcode: currentPasscode,
              );
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          final prevPqcEnvJson = current.pqcEnvelope?.toJsonString();
          final prevDualEnvJson = await store.readAuthDualEnvelopeJson();
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          try {
            if (current.envelope != null || prevDualEnvJson != null) {
              await store.writeAuthDualEnvelopeJson(
                jsonEncode(<String, String?>{
                  'version': '1',
                  'legacy': current.envelope?.toJsonString(),
                  'pqc': nextPqcEnv.toJsonString(),
                }),
              );
            }
            if (myGen != _securityGeneration) {
              throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
            }
            await store.writePqcPasscodeEnvelopeJson(nextPqcEnv.toJsonString());
            if (myGen != _securityGeneration) {
              throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
            }
            await _deletePlaintextPqcSeedsStrict(store, expectedGen: myGen);
            if (myGen != _securityGeneration) {
              throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
            }
          } on Object {
            if (prevDualEnvJson != null) {
              await store.writeAuthDualEnvelopeJson(prevDualEnvJson);
            } else {
              await store.deleteAuthDualEnvelopeJson();
            }
            if (prevPqcEnvJson != null) {
              await store.writePqcPasscodeEnvelopeJson(prevPqcEnvJson);
            } else {
              await store.deletePqcPasscodeEnvelope();
            }
            rethrow;
          }
          state = AsyncData<AuthKeyState>(
            AuthKeyState(
              identity: current.identity,
              envelope: current.envelope,
              pqcBundle: bundle,
              pqcEnvelope: nextPqcEnv,
            ),
          );
          return bundle;
        }

        final bundle = generator();
        final prevBundleJson = await store.readPqcBundleJson();
        final nextBundleJson = jsonEncode(<String, String>{
          'version': '1',
          'ed25519_seed_b64': bundle.ed25519SeedB64,
          'mldsa65_seed_b64': bundle.mldsa65SeedB64,
        });
        if (myGen != _securityGeneration) {
          throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
        }
        await store.writePqcBundleJson(nextBundleJson);
        if (myGen != _securityGeneration) {
          if (prevBundleJson != null) {
            await store.writePqcBundleJson(prevBundleJson);
          } else {
            await store.deletePqcBundleJson();
          }
          throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
        }
        // Best-effort removal of superseded 2-slot legacy records BEFORE final
        // generation check so no await separates check from state publish.
        try {
          await store.deletePqcEd25519SeedB64();
        } on Object {
          // Best-effort cleanup.
        }
        try {
          await store.deletePqcMldsa65SeedB64();
        } on Object {
          // Best-effort cleanup.
        }
        if (myGen != _securityGeneration) {
          if (prevBundleJson != null) {
            await store.writePqcBundleJson(prevBundleJson);
          } else {
            await store.deletePqcBundleJson();
          }
          throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
        }
        _pausedAt = null;
        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: current.identity,
            pqcBundle: bundle,
          ),
        );
        return bundle;
      });
  }

  Future<String?> verifyPasscodeForRotation(String currentPasscode) {
    final myGen = _securityGeneration;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) return '操作期间应用已锁定或身份已变更';
      final current = _requireReadyUnlocked('更换本机密钥');
      if (!current.isPasscodeProtected) return null;
      if (currentPasscode.isEmpty) return '请输入当前打开密码';
      final v = await _verifyPasscodeWithCooldown(current, currentPasscode, myGen: myGen);
      return v.ok ? null : (v.error ?? '当前打开密码错误');
    });
  }

  /// Atomically commits a verified [newBundle] into `SecureKeyStore` (re-seals
  /// passcode envelope when protected; never calls `deleteAll()` or downgrades).
  Future<void> commitRotatedPqcBundle({
    required DevicePqcKeyBundle newBundle,
    String? expectedOldKeyId,
    bool requireNoExistingPqcKey = false,
    String? currentPasscode,
  }) {
    final myGen = _securityGeneration;
    void checkGen() {
      if (myGen != _securityGeneration) throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
    }
    return _runSerialized(() async {
      checkGen();
      final current = _requireReadyUnlocked('写入新本机密钥');
      if (requireNoExistingPqcKey && current.hasPqcKey) throw const AppLockStorageException('操作期间已写入其他本机密钥，已中止覆盖');
      if (expectedOldKeyId != null && expectedOldKeyId.isNotEmpty &&
          current.pqcBundle?.keyId.toLowerCase() != expectedOldKeyId.toLowerCase()) {
        throw const AppLockStorageException('当前本机密钥状态已变化，已中止覆盖写入');
      }
      final store = ref.read(secureKeyStoreProvider);
      if (current.isPasscodeProtected) {
        if (currentPasscode == null || currentPasscode.isEmpty) {
          throw const AppLockStorageException('当前已启用打开密码，换钥必须验证当前打开密码并重封加密信封');
        }
        final verified = await _verifyPasscodeWithCooldown(current, currentPasscode, myGen: myGen);
        checkGen();
        if (!verified.ok) throw AppLockStorageException(verified.error ?? '当前打开密码错误');
        final nextEnv = await ref.read(passcodeEnvelopeServiceProvider).sealPqcBundle(
          keyId: newBundle.keyId, ed25519SeedB64: newBundle.ed25519SeedB64, mldsa65SeedB64: newBundle.mldsa65SeedB64,
          ed25519PubB64: newBundle.ed25519PubB64, mldsa65PubB64: newBundle.mldsa65PubB64,
          deviceLabel: await ref.read(deviceLabelProvider).getDeviceLabel(), passcode: currentPasscode,
        );
        checkGen();
        final prevPqc = current.pqcEnvelope?.toJsonString();
        final prevDual = await store.readAuthDualEnvelopeJson();
        checkGen();
        final useDual = current.envelope != null || prevDual != null;
        final nextPqc = nextEnv.toJsonString();
        try {
          if (useDual) {
            await store.writeAuthDualEnvelopeJson(jsonEncode(<String, String?>{
              'version': '1', 'legacy': current.envelope?.toJsonString(), 'pqc': nextPqc,
            }));
            checkGen();
          }
          await store.writePqcPasscodeEnvelopeJson(nextPqc);
          checkGen();
          await _deletePlaintextPqcSeedsStrict(store, expectedGen: myGen);
          checkGen();
        } on Object catch (cause) {
          var ok = true;
          try {
            if (useDual) await (prevDual != null ? store.writeAuthDualEnvelopeJson(prevDual) : store.deleteAuthDualEnvelopeJson());
            await (prevPqc != null ? store.writePqcPasscodeEnvelopeJson(prevPqc) : store.deletePqcPasscodeEnvelope());
            ok = (useDual ? await store.readAuthDualEnvelopeJson() : await store.readPqcPasscodeEnvelopeJson()) == (useDual ? prevDual : prevPqc);
          } on Object { ok = false; }
          if (!ok) throw KeyStorageException('本机密钥写入状态不确定（LOCAL_KEY_UNCERTAIN），已保留服务端新密钥以防自锁', cause: cause);
          rethrow;
        }
        _inPlaceRotatedKeyId = newBundle.keyId.trim().toLowerCase();
        state = AsyncData<AuthKeyState>(AuthKeyState(
          identity: current.identity, envelope: current.envelope, pqcBundle: newBundle, pqcEnvelope: nextEnv,
        ));
        return;
      }
      final prevBundle = await store.readPqcBundleJson();
      checkGen();
      try {
        await store.writePqcBundleJson(jsonEncode(<String, String>{
          'version': '1', 'ed25519_seed_b64': newBundle.ed25519SeedB64, 'mldsa65_seed_b64': newBundle.mldsa65SeedB64,
        }));
      } on Object catch (err) {
        String? observed;
        try { observed = await store.readPqcBundleJson(); } on Object {
          throw KeyStorageException('本机密钥写入状态不确定（LOCAL_KEY_UNCERTAIN），已保留服务端新密钥以防自锁', cause: err);
        }
        if (observed != prevBundle) throw KeyStorageException('本机密钥写入状态不确定（LOCAL_KEY_UNCERTAIN），已保留服务端新密钥以防自锁', cause: err);
        rethrow;
      }
      await store.deletePqcEd25519SeedB64().catchError((_) {});
      await store.deletePqcMldsa65SeedB64().catchError((_) {});
      if (myGen != _securityGeneration) {
        throw const AppLockStorageException('操作期间应用已锁定（LOCAL_KEY_UNCERTAIN），已保留服务端新密钥以防自锁');
      }
      _pausedAt = null;
      _inPlaceRotatedKeyId = newBundle.keyId.trim().toLowerCase();
      state = AsyncData<AuthKeyState>(AuthKeyState(identity: current.identity, pqcBundle: newBundle));
    });
  }

  /// Generates a legacy Ed25519 OpenSSH key pair in unencrypted Keystore storage
  /// (used only by legacy migration paths; refuses when locked).
  Future<ClientEd25519Identity> generateAndSave() {
    final myGen = _securityGeneration;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
      }
      final current = _requireReadyUnlocked('生成旧版密钥');
      if (current.isPasscodeProtected && current.pqcEnvelope != null) {
        throw const AppLockStorageException('当前受打开密码保护，请先解锁或验证密码后再更换密钥');
      }
      final store = ref.read(secureKeyStoreProvider);
        final keyService = ref.read(ed25519KeyServiceProvider);
        final label = await ref.read(deviceLabelProvider).getDeviceLabel();
        final identity = await keyService.generateIdentity(deviceLabel: label);
        await store.deletePasscodeEnvelope();
        await store.writePrivateKeyPem(identity.privateKeyPem);
        if (myGen != _securityGeneration) {
          throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
        }
        _pausedAt = null;
        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: identity,
            pqcBundle: current.pqcBundle,
            pqcEnvelope: current.pqcEnvelope,
          ),
        );
        return identity;
      });
  }

  /// Imports a legacy OpenSSH Ed25519 private key (refuses when locked).
  Future<ClientEd25519Identity> importAndSave(String rawPem) {
    final myGen = _securityGeneration;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
      }
      final current = _requireReadyUnlocked('导入旧版私钥');
      if (current.isPasscodeProtected && current.pqcEnvelope != null) {
        throw const AppLockStorageException('当前受打开密码保护，请先解锁或验证密码后再导入密钥');
      }
      final store = ref.read(secureKeyStoreProvider);
        final keyService = ref.read(ed25519KeyServiceProvider);
        final label = await ref.read(deviceLabelProvider).getDeviceLabel();
        final identity = await keyService.importOpenSshPrivateKeyPem(
          rawPem,
          fallbackDeviceLabel: label,
        );
        await store.deletePasscodeEnvelope();
        await store.writePrivateKeyPem(identity.privateKeyPem);
        if (myGen != _securityGeneration) {
          throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
        }
        _pausedAt = null;
        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: identity,
            pqcBundle: current.pqcBundle,
            pqcEnvelope: current.pqcEnvelope,
          ),
        );
        return identity;
      });
  }

  /// Destroys all plaintext and encrypted key entries when replacing a forgotten
  /// passcode. Strictly deletes plaintext keys FIRST, then envelopes (Door 7).
  Future<void> replaceKeyAndClearPasscode() {
    _securityGeneration++;
    _pausedAt = null;
    return _runSerialized(() async {
      final store = ref.read(secureKeyStoreProvider);
      await store.deletePrivateKeyPem();
      await store.deletePqcEd25519SeedB64();
      await store.deletePqcMldsa65SeedB64();
      await store.deletePqcBundleJson();
      await store.deleteAuthDualEnvelopeJson();
      await store.deletePasscodeEnvelope();
      await store.deletePqcPasscodeEnvelope();
      _pausedAt = null;
      state = const AsyncData<AuthKeyState>(AuthKeyState());
    });
  }

  Future<void> _deletePlaintextPqcSeedsStrict(
    SecureKeyStore store, {
    int? expectedGen,
  }) async {
    void checkGen() {
      if (expectedGen != null && expectedGen != _securityGeneration) {
        throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
      }
    }

    Object? firstErr;
    try {
      checkGen();
      await store.deletePqcBundleJson();
    } on Object catch (err) {
      if (expectedGen != null && expectedGen != _securityGeneration) rethrow;
      firstErr = err;
    }
    try {
      checkGen();
      await store.deletePqcEd25519SeedB64();
    } on Object catch (err) {
      if (expectedGen != null && expectedGen != _securityGeneration) rethrow;
      firstErr ??= err;
    }
    try {
      checkGen();
      await store.deletePqcMldsa65SeedB64();
    } on Object catch (err) {
      if (expectedGen != null && expectedGen != _securityGeneration) rethrow;
      firstErr ??= err;
    }
    if (firstErr != null) {
      throw AppLockStorageException('清理明文抗量子种子失败，请重试或重置密钥', cause: firstErr);
    }
  }

  /// Encrypts ALL active device key(s) with [passcode] transactionally (writes
  /// all envelopes first with rollback on failure, then deletes plaintext keys).
  Future<String?> enablePasscodeLock(String passcode) {
    final myGen = _securityGeneration;
    _protectInFlightCount++;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        return '操作期间应用已锁定或身份已变更';
      }
      final current = state.value;
      if (current == null) {
        return '密钥状态尚未就绪';
      }
      if (current.isLocked) {
        return '应用已锁定，请先解锁';
      }
      if (current.isPasscodeProtected) {
        return '当前已开启打开密码，如需修改请使用更换打开密码';
      }
      final identity = current.identity;
      final pqcBundle = current.pqcBundle;
      if (identity == null && pqcBundle == null) {
        return '请先解锁或生成本机密钥后再设置打开密码';
      }
      if (passcode.length < AppDefaults.appLockMinLength) {
        return '打开密码长度不能少于 ${AppDefaults.appLockMinLength} 位';
      }

      final envelopeService = ref.read(passcodeEnvelopeServiceProvider);
        final store = ref.read(secureKeyStoreProvider);

        PasscodeKeyEnvelope? nextLegacyEnv;
        PasscodeKeyEnvelope? nextPqcEnv;
        if (identity != null) {
          nextLegacyEnv = await envelopeService.sealPrivateKey(
            identity: identity,
            passcode: passcode,
          );
        }
        if (pqcBundle != null) {
          final label = await ref.read(deviceLabelProvider).getDeviceLabel();
          nextPqcEnv = await envelopeService.sealPqcBundle(
            keyId: pqcBundle.keyId,
            ed25519SeedB64: pqcBundle.ed25519SeedB64,
            mldsa65SeedB64: pqcBundle.mldsa65SeedB64,
            ed25519PubB64: pqcBundle.ed25519PubB64,
            mldsa65PubB64: pqcBundle.mldsa65PubB64,
            deviceLabel: label,
            passcode: passcode,
          );
        }
        if (myGen != _securityGeneration) {
          return '操作期间应用已锁定或身份已变更';
        }

        // Snapshot prior plaintext slots so any failure or mid-commit lock can
        // restore the exact previous unprotected state cleanly.
        final prevLegacyPem = identity?.privateKeyPem;
        final prevBundleJson = await store.readPqcBundleJson();
        final prevEdSeed = await store.readPqcEd25519SeedB64();
        final prevMlSeed = await store.readPqcMldsa65SeedB64();
        if (myGen != _securityGeneration) {
          return '操作期间应用已锁定或身份已变更';
        }

        // Write atomic dual-envelope commit pointer FIRST when both tracks
        // exist so a SIGKILL between individual slot writes can never leave an
        // unrecoverable mixed state.
        var wroteDual = false;
        var wroteLegacy = false;
        var wrotePqc = false;
        var deletedLegacyPem = false;
        try {
          if (nextLegacyEnv != null && nextPqcEnv != null) {
            await store.writeAuthDualEnvelopeJson(
              jsonEncode(<String, String>{
                'version': '1',
                'legacy': nextLegacyEnv.toJsonString(),
                'pqc': nextPqcEnv.toJsonString(),
              }),
            );
            wroteDual = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (nextLegacyEnv != null) {
            await store.writePasscodeEnvelopeJson(nextLegacyEnv.toJsonString());
            wroteLegacy = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (nextPqcEnv != null) {
            await store.writePqcPasscodeEnvelopeJson(nextPqcEnv.toJsonString());
            wrotePqc = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (nextLegacyEnv != null) {
            await store.deletePrivateKeyPem();
            deletedLegacyPem = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (nextPqcEnv != null) {
            await _deletePlaintextPqcSeedsStrict(store, expectedGen: myGen);
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
        } on Object catch (err) {
          if (deletedLegacyPem && prevLegacyPem != null) {
            await store.writePrivateKeyPem(prevLegacyPem);
          }
          if (nextPqcEnv != null) {
            if (prevBundleJson != null) {
              await store.writePqcBundleJson(prevBundleJson);
            }
            if (prevEdSeed != null) {
              await store.writePqcEd25519SeedB64(prevEdSeed);
            }
            if (prevMlSeed != null) {
              await store.writePqcMldsa65SeedB64(prevMlSeed);
            }
          }
          if (wrotePqc) {
            await store.deletePqcPasscodeEnvelope();
          }
          if (wroteLegacy) {
            await store.deletePasscodeEnvelope();
          }
          if (wroteDual) {
            await store.deleteAuthDualEnvelopeJson();
          }
          if (err is AppLockStorageException && myGen != _securityGeneration) {
            return '操作期间应用已锁定或身份已变更';
          }
          rethrow;
        }

        // Honor any background relock timeout that elapsed before this protect
        // transaction finished committing.
        final shouldRelockNow = _pendingRelockOnProtectCommit;
        _pendingRelockOnProtectCommit = false;
        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: shouldRelockNow ? null : identity,
            envelope: nextLegacyEnv,
            pqcBundle: shouldRelockNow ? null : pqcBundle,
            pqcEnvelope: nextPqcEnv,
          ),
        );
        if (shouldRelockNow) {
          _securityGeneration++;
          _pausedAt = null;
        }
        return null;
      }).whenComplete(() {
        _protectInFlightCount--;
        if (_protectInFlightCount == 0 &&
            !(state.value?.isPasscodeProtected ?? false)) {
          _pendingRelockOnProtectCommit = false;
        }
      });
  }

  Future<({
    bool ok,
    bool coreUnavailable,
    String? error,
    ClientEd25519Identity? identity,
    DevicePqcKeyBundle? pqcBundle,
  })> _verifyPasscodeLocally(AuthKeyState current, String passcode) async {
    final envelopeService = ref.read(passcodeEnvelopeServiceProvider);
    ClientEd25519Identity? decryptedLegacy = current.identity;
    DevicePqcKeyBundle? decryptedPqc = current.pqcBundle;

    // Require native deriver BEFORE decrypting PQC envelope so key
    // provenance verification is never silently skipped.
    PqcKeyDeriverFn? deriver;
    if (current.pqcEnvelope != null) {
      deriver = ref.read(pqcKeyDeriverProvider);
      if (deriver == null) {
        return (
          ok: false,
          coreUnavailable: true,
          error: '当前运行环境未加载安全密钥引擎，无法核验抗量子密钥一致性',
          identity: null,
          pqcBundle: null,
        );
      }
    }

    if (current.envelope != null) {
      decryptedLegacy = await envelopeService.unsealPrivateKey(
        envelope: current.envelope!,
        passcode: passcode,
      );
      if (decryptedLegacy == null) {
        return (
          ok: false,
          coreUnavailable: false,
          error: '打开密码错误',
          identity: null,
          pqcBundle: null,
        );
      }
    }
    if (current.pqcEnvelope != null) {
      final unsealed = await envelopeService.unsealPqcBundle(
        envelope: current.pqcEnvelope!,
        passcode: passcode,
        bundleDeriver: deriver,
      );
      if (unsealed == null) {
        return (
          ok: false,
          coreUnavailable: false,
          error: '打开密码错误',
          identity: null,
          pqcBundle: null,
        );
      }
      decryptedPqc = DevicePqcKeyBundle(
        keyId: unsealed.keyId,
        ed25519SeedB64: unsealed.ed25519SeedB64,
        ed25519PubB64: unsealed.ed25519PubB64,
        mldsa65SeedB64: unsealed.mldsa65SeedB64,
        mldsa65PubB64: unsealed.mldsa65PubB64,
      );
    }

    return (
      ok: true,
      coreUnavailable: false,
      error: null,
      identity: decryptedLegacy,
      pqcBundle: decryptedPqc,
    );
  }

  /// Shared cooldown-enforced passcode verification so unlock, change,
  /// disable, and protected key rotation share brute-force limits.
  Future<({
    bool ok,
    bool coreUnavailable,
    String? error,
    ClientEd25519Identity? identity,
    DevicePqcKeyBundle? pqcBundle,
  })> _verifyPasscodeWithCooldown(
    AuthKeyState current,
    String passcode, {
    required int myGen,
    bool clearKeysOnFailure = false,
  }) async {
    final now = ref.read(appLockClockProvider)();
    final remaining = current.remainingCooldown(now);
    if (remaining > Duration.zero) {
      final secs = (remaining.inMilliseconds / 1000).ceil();
      return (
        ok: false,
        coreUnavailable: false,
        error: '输错次数过多，请等待 $secs 秒后重试',
        identity: null,
        pqcBundle: null,
      );
    }

    final verified = await _verifyPasscodeLocally(current, passcode);
    if (myGen != _securityGeneration) {
      return (
        ok: false,
        coreUnavailable: false,
        error: '操作期间应用已锁定或身份已变更',
        identity: null,
        pqcBundle: null,
      );
    }
    if (verified.coreUnavailable || verified.ok) {
      return verified;
    }

    final latest = state.value ?? current;
    final nextFailures = latest.failedAttempts + 1;
    if (nextFailures >= AppDefaults.appLockMaxFailedAttempts) {
      final until = now.add(AppDefaults.appLockCooldown);
      state = AsyncData<AuthKeyState>(
        latest.copyWith(
          clearIdentity: clearKeysOnFailure,
          clearPqcBundle: clearKeysOnFailure,
          failedAttempts: nextFailures,
          cooldownUntil: until,
        ),
      );
      return (
        ok: false,
        coreUnavailable: false,
        error:
            '连续输错 $nextFailures 次，请等待 ${AppDefaults.appLockCooldown.inSeconds} 秒后重试',
        identity: null,
        pqcBundle: null,
      );
    }

    state = AsyncData<AuthKeyState>(
      latest.copyWith(
        clearIdentity: clearKeysOnFailure,
        clearPqcBundle: clearKeysOnFailure,
        failedAttempts: nextFailures,
      ),
    );
    final leftBeforeLockout =
        AppDefaults.appLockMaxFailedAttempts - nextFailures;
    return (
      ok: false,
      coreUnavailable: false,
      error:
          '打开密码错误（再错 $leftBeforeLockout 次将冷却 ${AppDefaults.appLockCooldown.inSeconds} 秒）',
      identity: null,
      pqcBundle: null,
    );
  }

  /// Decrypts stored AEAD envelope(s) into memory using [passcode], enforcing
  /// brute-force cooldown and generation guards against concurrent lock/reset.
  Future<({bool unlocked, String? error})> unlockWithPasscode(
    String passcode,
  ) {
    final myGen = _securityGeneration;
    _unlockInFlightCount++;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        return (unlocked: false, error: '解锁期间状态已变更，请重试');
      }
      final current = state.value;
      if (current == null) {
        return (unlocked: false, error: '密钥状态尚未就绪');
      }
      if (!current.isPasscodeProtected) {
        return (unlocked: true, error: null);
      }

      final verified = await _verifyPasscodeWithCooldown(
        current,
        passcode,
        myGen: myGen,
        clearKeysOnFailure: true,
      );
      if (myGen != _securityGeneration) {
        return (unlocked: false, error: '解锁期间状态已变更，请重试');
      }
      if (verified.ok) {
        // Do NOT clear `_pausedAt`: if the app moved to background while
        // decrypting, `onAppResumed()` must still enforce the relock timeout.
        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: verified.identity,
            envelope: current.envelope,
            pqcBundle: verified.pqcBundle,
            pqcEnvelope: current.pqcEnvelope,
          ),
        );
        return (unlocked: true, error: null);
      }
      return (unlocked: false, error: verified.error ?? '打开密码错误');
    }).whenComplete(() {
      _unlockInFlightCount--;
    });
  }

  /// Verifies [currentPasscode] locally and atomically re-seals ALL envelopes
  /// under [newPasscode] with rollback of prior envelopes on write failure.
  Future<String?> changePasscodeLock({
    required String currentPasscode,
    required String newPasscode,
  }) {
    final myGen = _securityGeneration;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        return '操作期间应用已锁定或身份已变更';
      }
      final current = state.value;
      if (current == null || !current.isPasscodeProtected) {
        return '当前尚未启用打开密码';
      }
      if (newPasscode.length < AppDefaults.appLockMinLength) {
        return '新打开密码长度不能少于 ${AppDefaults.appLockMinLength} 位';
      }

      final verified = await _verifyPasscodeWithCooldown(
        current,
        currentPasscode,
        myGen: myGen,
      );
        if (myGen != _securityGeneration) {
          return '操作期间应用已锁定或身份已变更';
        }
        if (!verified.ok) {
          return verified.error ?? '原打开密码错误';
        }
        final legacyIdentity = verified.identity;
        final pqcBundle = verified.pqcBundle;
        if (legacyIdentity == null && pqcBundle == null) {
          return '私钥解密失败';
        }

        final envelopeService = ref.read(passcodeEnvelopeServiceProvider);
        final store = ref.read(secureKeyStoreProvider);
        final prevLegacyJson = current.envelope?.toJsonString();
        final prevPqcJson = current.pqcEnvelope?.toJsonString();

        PasscodeKeyEnvelope? updatedLegacyEnv;
        PasscodeKeyEnvelope? updatedPqcEnv;
        if (legacyIdentity != null) {
          updatedLegacyEnv = await envelopeService.sealPrivateKey(
            identity: legacyIdentity,
            passcode: newPasscode,
          );
        }
        if (pqcBundle != null) {
          final label = await ref.read(deviceLabelProvider).getDeviceLabel();
          updatedPqcEnv = await envelopeService.sealPqcBundle(
            keyId: pqcBundle.keyId,
            ed25519SeedB64: pqcBundle.ed25519SeedB64,
            mldsa65SeedB64: pqcBundle.mldsa65SeedB64,
            ed25519PubB64: pqcBundle.ed25519PubB64,
            mldsa65PubB64: pqcBundle.mldsa65PubB64,
            deviceLabel: label,
            passcode: newPasscode,
          );
        }
        if (myGen != _securityGeneration) {
          return '操作期间应用已锁定或身份已变更';
        }

        final prevDualJson = await store.readAuthDualEnvelopeJson();
        if (myGen != _securityGeneration) {
          return '操作期间应用已锁定或身份已变更';
        }
        var wroteDual = false;
        var wroteLegacy = false;
        var wrotePqc = false;
        try {
          if (prevDualJson != null ||
              (updatedLegacyEnv != null && updatedPqcEnv != null)) {
            await store.writeAuthDualEnvelopeJson(
              jsonEncode(<String, String?>{
                'version': '1',
                'legacy': updatedLegacyEnv?.toJsonString(),
                'pqc': updatedPqcEnv?.toJsonString(),
              }),
            );
            wroteDual = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (updatedLegacyEnv != null) {
            await store.writePasscodeEnvelopeJson(updatedLegacyEnv.toJsonString());
            wroteLegacy = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (updatedPqcEnv != null) {
            await store.writePqcPasscodeEnvelopeJson(updatedPqcEnv.toJsonString());
            wrotePqc = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
        } on Object catch (err) {
          // Restore individual mirrors FIRST and dual atomic pointer LAST so
          // a SIGKILL during rollback never exposes split-password mirrors.
          if (wroteLegacy && prevLegacyJson != null) {
            await store.writePasscodeEnvelopeJson(prevLegacyJson);
          }
          if (wrotePqc && prevPqcJson != null) {
            await store.writePqcPasscodeEnvelopeJson(prevPqcJson);
          }
          if (wroteDual) {
            if (prevDualJson != null) {
              await store.writeAuthDualEnvelopeJson(prevDualJson);
            } else {
              await store.deleteAuthDualEnvelopeJson();
            }
          }
          if (err is AppLockStorageException && myGen != _securityGeneration) {
            return '操作期间应用已锁定或身份已变更';
          }
          rethrow;
        }

        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: legacyIdentity,
            envelope: updatedLegacyEnv,
            pqcBundle: pqcBundle,
            pqcEnvelope: updatedPqcEnv,
          ),
        );
        return null;
      });
  }

  /// Verifies [currentPasscode] locally, restores ALL plaintext keys first
  /// (with rollback on failure), and only then deletes envelopes.
  Future<String?> disablePasscodeLock(String currentPasscode) {
    final myGen = _securityGeneration;
    return _runSerialized(() async {
      if (myGen != _securityGeneration) {
        return '操作期间应用已锁定或身份已变更';
      }
      final current = state.value;
      if (current == null || !current.isPasscodeProtected) {
        return null;
      }

      final verified = await _verifyPasscodeWithCooldown(
        current,
        currentPasscode,
        myGen: myGen,
      );
        if (myGen != _securityGeneration) {
          return '操作期间应用已锁定或身份已变更';
        }
        if (!verified.ok) {
          return verified.error ?? '原打开密码错误';
        }
        final legacyIdentity = verified.identity;
        final pqcBundle = verified.pqcBundle;
        if (legacyIdentity == null && pqcBundle == null) {
          return '私钥解密失败';
        }

        final store = ref.read(secureKeyStoreProvider);
        final prevDualJson = await store.readAuthDualEnvelopeJson();
        final prevLegacyJson = current.envelope?.toJsonString();
        final prevPqcJson = current.pqcEnvelope?.toJsonString();
        var wrotePem = false;
        var wroteBundle = false;
        var deletedDualEnv = false;
        var deletedLegacyEnv = false;
        var deletedPqcEnv = false;
        final effectiveDualJson = prevDualJson ??
            ((current.envelope != null || current.pqcEnvelope != null)
                ? jsonEncode(<String, String?>{
                    'version': '1',
                    'legacy': current.envelope?.toJsonString(),
                    'pqc': current.pqcEnvelope?.toJsonString(),
                  })
                : null);

        try {
          if (legacyIdentity != null) {
            if (myGen != _securityGeneration) {
              return '操作期间应用已锁定或身份已变更';
            }
            await store.writePrivateKeyPem(legacyIdentity.privateKeyPem);
            wrotePem = true;
          }
          if (pqcBundle != null) {
            if (myGen != _securityGeneration) {
              throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
            }
            await store.writePqcBundleJson(
              jsonEncode(<String, String>{
                'version': '1',
                'ed25519_seed_b64': pqcBundle.ed25519SeedB64,
                'mldsa65_seed_b64': pqcBundle.mldsa65SeedB64,
              }),
            );
            wroteBundle = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          // Write-ahead commit pointer for BOTH single- and dual-envelope
          // teardown so cold restart stays locked if any mirror delete fails.
          if (prevDualJson == null && effectiveDualJson != null) {
            await store.writeAuthDualEnvelopeJson(effectiveDualJson);
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (current.envelope != null) {
            await store.deletePasscodeEnvelope();
            deletedLegacyEnv = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          if (current.pqcEnvelope != null) {
            await store.deletePqcPasscodeEnvelope();
            deletedPqcEnv = true;
          }
          try {
            await store.deletePqcEd25519SeedB64();
          } on Object {
            // Best-effort cleanup.
          }
          try {
            await store.deletePqcMldsa65SeedB64();
          } on Object {
            // Best-effort cleanup.
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
          // Delete atomic dual-envelope commit pointer VERY LAST after both
          // individual mirrors are already removed.
          if (effectiveDualJson != null) {
            await store.deleteAuthDualEnvelopeJson();
            deletedDualEnv = true;
          }
          if (myGen != _securityGeneration) {
            throw const AppLockStorageException('操作期间应用已锁定或身份已变更');
          }
        } on Object catch (err) {
          // Restore envelopes, then verify ACTUAL persisted storage (never
          // trusting in-memory envelope objects) before deleting plaintext.
          Object? restoreError;

          if (deletedDualEnv && effectiveDualJson != null) {
            try {
              await store.writeAuthDualEnvelopeJson(effectiveDualJson);
            } on Object catch (e) {
              restoreError ??= e;
            }
          }
          if (deletedPqcEnv && prevPqcJson != null) {
            try {
              await store.writePqcPasscodeEnvelopeJson(prevPqcJson);
            } on Object catch (e) {
              restoreError ??= e;
            }
          }
          if (deletedLegacyEnv && prevLegacyJson != null) {
            try {
              await store.writePasscodeEnvelopeJson(prevLegacyJson);
            } on Object catch (e) {
              restoreError ??= e;
            }
          }

          bool hasValidDualLegacy = false;
          bool hasValidDualPqc = false;
          bool hasAnyValidDual = false;
          bool hasValidDiskPqc = false;
          bool hasValidDiskLegacy = false;
          try {
            final d = await store.readAuthDualEnvelopeJson();
            if (d != null && d.trim().isNotEmpty) {
              final decoded = jsonDecode(d);
              if (decoded is Map<String, dynamic>) {
                final legRaw = decoded['legacy'];
                final pqcRaw = decoded['pqc'];
                if (legRaw is String) {
                  try {
                    PasscodeKeyEnvelope.parseJson(legRaw);
                    hasValidDualLegacy = true;
                    hasAnyValidDual = true;
                  } on Object {
                    hasValidDualLegacy = false;
                  }
                }
                if (pqcRaw is String) {
                  try {
                    PasscodeKeyEnvelope.parseJson(pqcRaw);
                    hasValidDualPqc = true;
                    hasAnyValidDual = true;
                  } on Object {
                    hasValidDualPqc = false;
                  }
                }
              }
            }
          } on Object {
            hasValidDualLegacy = false;
            hasValidDualPqc = false;
            hasAnyValidDual = false;
          }
          try {
            final p = await store.readPqcPasscodeEnvelopeJson();
            if (p != null && p.trim().isNotEmpty) {
              PasscodeKeyEnvelope.parseJson(p);
              hasValidDiskPqc = true;
            }
          } on Object {
            hasValidDiskPqc = false;
          }
          try {
            final l = await store.readPasscodeEnvelopeJson();
            if (l != null && l.trim().isNotEmpty) {
              PasscodeKeyEnvelope.parseJson(l);
              hasValidDiskLegacy = true;
            }
          } on Object {
            hasValidDiskLegacy = false;
          }

          final safeToPurgePqc =
              hasValidDualPqc || hasValidDiskPqc || pqcBundle == null;
          final safeToPurgeLegacy =
              hasValidDualLegacy || hasValidDiskLegacy || legacyIdentity == null;
          if (wroteBundle && safeToPurgePqc) {
            try {
              await store.deletePqcBundleJson();
            } on Object {
              // Best-effort purge after confirmed persisted envelope.
            }
          }
          if (wrotePem && safeToPurgeLegacy) {
            try {
              await store.deletePrivateKeyPem();
            } on Object {
              // Best-effort purge after confirmed persisted envelope.
            }
          }
          if ((!safeToPurgePqc || !safeToPurgeLegacy) && !hasAnyValidDual) {
            try {
              await store.writeAuthDualEnvelopeJson(
                jsonEncode(<String, Object>{
                  'version': '1',
                  'recovery_required': true,
                }),
              );
            } on Object {
              // Preserve surviving plaintext copy even if lock marker write fails.
            }
          }
          if (restoreError != null && (!safeToPurgePqc || !safeToPurgeLegacy)) {
            throw AppLockStorageException(
              '加密信封恢复失败，已保留本地密钥副本以防永久丢失',
              cause: restoreError,
            );
          }
          if (!safeToPurgePqc || !safeToPurgeLegacy) {
            throw const AppLockStorageException(
              '持久化加密信封缺失或损坏，已保留本地密钥副本以防永久丢失',
            );
          }
          if (err is AppLockStorageException && myGen != _securityGeneration) {
            return '操作期间应用已锁定或身份已变更';
          }
          rethrow;
        }

        _pausedAt = null;
        state = AsyncData<AuthKeyState>(
          AuthKeyState(
            identity: legacyIdentity,
            pqcBundle: pqcBundle,
          ),
        );
        return null;
      });
  }

  /// Drops decrypted in-memory private key material immediately and advances
  /// [_securityGeneration] synchronously so late async ops (including an
  /// in-flight unlock started while locked) cannot restore keys.
  void lockNow() {
    final current = state.value;
    if (current == null || !current.isPasscodeProtected) {
      return;
    }
    _securityGeneration++;
    _pausedAt = null;
    _pendingRelockOnProtectCommit = false;
    if (!current.isLocked) {
      state = AsyncData<AuthKeyState>(
        current.copyWith(clearIdentity: true, clearPqcBundle: true),
      );
    }
  }

  void onAppPaused() {
    final current = state.value;
    if (current == null) {
      return;
    }
    if (!current.isPasscodeProtected && _protectInFlightCount == 0) {
      return;
    }
    if (current.isLocked && _unlockInFlightCount == 0) {
      return;
    }
    _pausedAt ??= ref.read(appLockClockProvider)();
  }

  void onAppResumed() {
    final pausedAt = _pausedAt;
    _pausedAt = null;
    if (pausedAt == null) return;
    final current = state.value;
    if (current == null) {
      return;
    }
    final protectInFlight = _protectInFlightCount > 0;
    if (!current.isPasscodeProtected && !protectInFlight) {
      return;
    }
    if (current.isLocked && _unlockInFlightCount == 0 && !protectInFlight) {
      return;
    }
    final settingsAsync = ref.read(settingsControllerProvider);
    final policy = (settingsAsync.hasError || settingsAsync.value == null)
        ? AppLockRelockPolicy.afterOneMinuteInBackground
        : settingsAsync.value!.appLockRelockPolicy;
    if (policy != AppLockRelockPolicy.afterOneMinuteInBackground) return;
    final now = ref.read(appLockClockProvider)();
    if (now.difference(pausedAt) >= AppDefaults.appLockBackgroundRelockDuration) {
      if (protectInFlight && !current.isPasscodeProtected) {
        _pendingRelockOnProtectCommit = true;
        return;
      }
      _securityGeneration++;
      if (!current.isLocked) {
        state = AsyncData<AuthKeyState>(
          current.copyWith(clearIdentity: true, clearPqcBundle: true),
        );
      }
    }
  }
}
