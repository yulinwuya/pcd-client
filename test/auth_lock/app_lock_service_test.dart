import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/data/secure_key_store.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/in_memory_key_store.dart';

final class _OrderedRecordingKeyStore implements SecureKeyStore {
  final List<String> ops = <String>[];
  String? pem;
  String? envelope;
  String? _pqcEdSeed;
  String? _pqcMlSeed;
  String? _pqcEnvJson;
  final Map<String, String> _serverMldsaPins = <String, String>{};

  @override
  Future<void> deletePasscodeEnvelope() async {
    ops.add('deleteEnvelope');
    envelope = null;
  }

  @override
  Future<void> deletePrivateKeyPem() async {
    ops.add('deletePem');
    pem = null;
  }

  @override
  Future<String?> readPasscodeEnvelopeJson() async => envelope;

  @override
  Future<String?> readPrivateKeyPem() async => pem;

  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {
    ops.add('writeEnvelope');
    envelope = envelopeJson;
  }

  @override
  Future<void> writePrivateKeyPem(String newPem) async {
    ops.add('writePem');
    pem = newPem;
  }

  @override
  Future<String?> readAuthDualEnvelopeJson() async => null;

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {}

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {}

  @override
  Future<String?> readPqcBundleJson() async => null;

  @override
  Future<void> writePqcBundleJson(String bundleJson) async {}

  @override
  Future<void> deletePqcBundleJson() async {}

  @override
  Future<String?> readPqcEd25519SeedB64() async => _pqcEdSeed;

  @override
  Future<void> writePqcEd25519SeedB64(String seedB64) async {
    _pqcEdSeed = seedB64;
  }

  @override
  Future<void> deletePqcEd25519SeedB64() async {
    _pqcEdSeed = null;
  }

  @override
  Future<String?> readPqcMldsa65SeedB64() async => _pqcMlSeed;

  @override
  Future<void> writePqcMldsa65SeedB64(String seedB64) async {
    _pqcMlSeed = seedB64;
  }

  @override
  Future<void> deletePqcMldsa65SeedB64() async {
    _pqcMlSeed = null;
  }

  @override
  Future<String?> readPqcPasscodeEnvelopeJson() async => _pqcEnvJson;

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    _pqcEnvJson = envelopeJson;
  }

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    _pqcEnvJson = null;
  }

  @override
  Future<String?> readServerPqcMldsa65Pin({String? serverSpkiSha256}) async {
    final k = (serverSpkiSha256 ?? '').trim().toLowerCase();
    return _serverMldsaPins[k];
  }

  @override
  Future<void> writeServerPqcMldsa65Pin(
    String hex64, {
    String? serverSpkiSha256,
  }) async {
    final k = (serverSpkiSha256 ?? '').trim().toLowerCase();
    _serverMldsaPins[k] = hex64.trim().toLowerCase();
  }
}

void main() {
  late ClientEd25519Identity identity;

  setUpAll(() async {
    identity = await const Ed25519KeyService().generateIdentity(
      deviceLabel: 'envelope-test',
    );
  });

  group('PasscodeKeyEnvelopeService (Isolate PBKDF2 + AES-256-GCM)', () {
    test(
      'default 120000-iteration AEAD envelope seals Ed25519 key in Isolate and rejects wrong passcode, tampered tag, or excessive iterations',
      () async {
        const service = PasscodeKeyEnvelopeService();
        final env1 = await service.sealPrivateKey(
          identity: identity,
          passcode: 'Secret#2026',
        );
        expect(env1.version, 1);
        expect(env1.kdf, 'pbkdf2-hmac-sha256');
        expect(env1.iterations, 120000);
        expect(env1.cipher, 'aes-256-gcm');
        expect(base64Decode(env1.saltBase64).length, 16);
        expect(base64Decode(env1.nonceBase64).length, 12);

        final jsonStr = env1.toJsonString();
        expect(jsonStr, isNot(contains('Secret#2026')));
        expect(jsonStr, isNot(contains('BEGIN OPENSSH PRIVATE KEY')));
        expect(env1.fingerprintSha256, identity.fingerprintSha256);

        final decrypted = await service.unsealPrivateKey(
          envelope: PasscodeKeyEnvelope.parseJson(jsonStr),
          passcode: 'Secret#2026',
        );
        expect(decrypted, isNotNull);
        expect(decrypted!.fingerprintSha256, identity.fingerprintSha256);
        expect(decrypted.privateKeyPem, identity.privateKeyPem);

        expect(
          await service.unsealPrivateKey(envelope: env1, passcode: 'Secret#2027'),
          isNull,
        );

        final tamperedMac = base64Decode(env1.macBase64);
        tamperedMac[0] ^= 0xff;
        final tampered = PasscodeKeyEnvelope(
          version: env1.version,
          kdf: env1.kdf,
          iterations: env1.iterations,
          cipher: env1.cipher,
          saltBase64: env1.saltBase64,
          nonceBase64: env1.nonceBase64,
          cipherTextBase64: env1.cipherTextBase64,
          macBase64: base64Encode(tamperedMac),
          publicKeyLine: env1.publicKeyLine,
          fingerprintSha256: env1.fingerprintSha256,
          comment: env1.comment,
        );
        expect(
          await service.unsealPrivateKey(
            envelope: tampered,
            passcode: 'Secret#2026',
          ),
          isNull,
        );

        // Tampered excessive iteration count (>600000) must fail closed.
        final excessiveMap = jsonDecode(jsonStr) as Map<String, dynamic>;
        excessiveMap['iterations'] = 900000;
        expect(
          () => PasscodeKeyEnvelope.parseJson(jsonEncode(excessiveMap)),
          throwsA(isA<AppLockStorageException>()),
        );
        final badIterEnv = PasscodeKeyEnvelope(
          version: env1.version,
          kdf: env1.kdf,
          iterations: 900000,
          cipher: env1.cipher,
          saltBase64: env1.saltBase64,
          nonceBase64: env1.nonceBase64,
          cipherTextBase64: env1.cipherTextBase64,
          macBase64: env1.macBase64,
          publicKeyLine: env1.publicKeyLine,
          fingerprintSha256: env1.fingerprintSha256,
          comment: env1.comment,
        );
        expect(
          await service.unsealPrivateKey(
            envelope: badIterEnv,
            passcode: 'Secret#2026',
          ),
          isNull,
        );

        // Tampered base64 must return null cleanly without throwing.
        final badBase64Env = PasscodeKeyEnvelope(
          version: env1.version,
          kdf: env1.kdf,
          iterations: env1.iterations,
          cipher: env1.cipher,
          saltBase64: '!!!invalid-base64!!!',
          nonceBase64: env1.nonceBase64,
          cipherTextBase64: env1.cipherTextBase64,
          macBase64: env1.macBase64,
          publicKeyLine: env1.publicKeyLine,
          fingerprintSha256: env1.fingerprintSha256,
          comment: env1.comment,
        );
        expect(
          await service.unsealPrivateKey(
            envelope: badBase64Env,
            passcode: 'Secret#2026',
          ),
          isNull,
        );
      },
      timeout: const Timeout(Duration(seconds: 60)),
    );
  });

  group('AuthKeyController AEAD envelope lifecycle', () {
    const fastEnvelopeService = PasscodeKeyEnvelopeService(iterations: 10000);
    late DateTime now;
    late InMemorySecureKeyStore store;
    late ProviderContainer container;

    setUp(() async {
      now = DateTime.utc(2026, 12, 27, 1, 0, 0);
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      store = InMemorySecureKeyStore(identity.privateKeyPem);
      container = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          secureKeyStoreProvider.overrideWithValue(store),
          passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
          appLockClockProvider.overrideWithValue(() => now),
          settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        ],
      );
    });

    tearDown(() => container.dispose());

    test('change passcode keeps key fingerprint; delete passcode restores exact original key; replace key drops old passcode', () async {
      final initial = await container.read(authKeyControllerProvider.future);
      expect(initial.identity?.fingerprintSha256, identity.fingerprintSha256);
      expect(initial.isPasscodeProtected, isFalse);

      final ctrl = container.read(authKeyControllerProvider.notifier);
      expect(await ctrl.enablePasscodeLock('12'), isNotNull);
      expect(await ctrl.enablePasscodeLock('2468'), isNull);

      expect(store.rawPem, isNull);
      expect(store.rawEnvelopeJson, isNotNull);

      ctrl.lockNow();
      expect(container.read(authKeyControllerProvider).requireValue.isLocked, isTrue);
      expect(container.read(authKeyControllerProvider).requireValue.identity, isNull);

      final restartContainer = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          secureKeyStoreProvider.overrideWithValue(store),
          passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
          appLockClockProvider.overrideWithValue(() => now),
        ],
      );
      addTearDown(restartContainer.dispose);
      final afterRestart =
          await restartContainer.read(authKeyControllerProvider.future);
      expect(afterRestart.isLocked, isTrue);
      expect(afterRestart.identity, isNull);

      final restartCtrl = restartContainer.read(authKeyControllerProvider.notifier);
      expect((await restartCtrl.unlockWithPasscode('wrong')).unlocked, isFalse);
      expect((await restartCtrl.unlockWithPasscode('2468')).unlocked, isTrue);

      final prevEnvelope = store.rawEnvelopeJson;
      expect(
        await restartCtrl.changePasscodeLock(currentPasscode: 'wrong', newPasscode: '9999'),
        isNotNull,
      );
      expect(
        await restartCtrl.changePasscodeLock(currentPasscode: '2468', newPasscode: '9999'),
        isNull,
      );
      expect(store.rawEnvelopeJson, isNot(equals(prevEnvelope)));
      expect(store.rawPem, isNull);
      expect(
        restartContainer.read(authKeyControllerProvider).requireValue.identity?.fingerprintSha256,
        identity.fingerprintSha256,
      );

      expect(await restartCtrl.disablePasscodeLock('2468'), isNotNull);
      expect(await restartCtrl.disablePasscodeLock('9999'), isNull);
      expect(store.rawEnvelopeJson, isNull);
      expect(store.rawPem, equals(identity.privateKeyPem));
      expect(
        restartContainer.read(authKeyControllerProvider).requireValue.identity?.fingerprintSha256,
        identity.fingerprintSha256,
      );
      expect(
        restartContainer.read(authKeyControllerProvider).requireValue.isPasscodeProtected,
        isFalse,
      );

      expect(await restartCtrl.enablePasscodeLock('7777'), isNull);
      expect(store.rawEnvelopeJson, isNotNull);
      final newKey = await restartCtrl.generateAndSave();
      expect(newKey.fingerprintSha256, isNot(equals(identity.fingerprintSha256)));
      expect(store.rawEnvelopeJson, isNull);
      expect(store.rawPem, equals(newKey.privateKeyPem));
    });

    test('generateAndSave and importAndSave delete old envelope BEFORE writing new plaintext PEM', () async {
      final ordered = _OrderedRecordingKeyStore();
      final orderContainer = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          secureKeyStoreProvider.overrideWithValue(ordered),
          passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        ],
      );
      addTearDown(orderContainer.dispose);
      await orderContainer.read(authKeyControllerProvider.future);
      final ctrl = orderContainer.read(authKeyControllerProvider.notifier);

      await ctrl.generateAndSave();
      expect(ordered.ops, <String>['deleteEnvelope', 'writePem']);

      ordered.ops.clear();
      await ctrl.importAndSave(identity.privateKeyPem);
      expect(ordered.ops, <String>['deleteEnvelope', 'writePem']);
    });

    test('enforces 15s cooldown, full Android inactive->hidden->paused->(+65s)->hidden->inactive->resumed relock, crash recovery, and fail-closed error', () async {
      final ctrl = container.read(authKeyControllerProvider.notifier);
      await container.read(authKeyControllerProvider.future);
      await ctrl.enablePasscodeLock('open1234');
      ctrl.lockNow();

      for (var i = 0; i < 4; i++) {
        final res = await ctrl.unlockWithPasscode('bad-$i');
        expect(res.unlocked, isFalse);
        expect(res.error, contains('再错'));
      }
      final fifth = await ctrl.unlockWithPasscode('bad-4');
      expect(fifth.unlocked, isFalse);
      expect(fifth.error, contains('15 秒'));

      final duringCooldown = await ctrl.unlockWithPasscode('open1234');
      expect(duringCooldown.unlocked, isFalse);
      expect(duringCooldown.error, contains('等待'));

      now = now.add(const Duration(seconds: 16));
      final afterCooldown = await ctrl.unlockWithPasscode('open1234');
      expect(afterCooldown.unlocked, isTrue);

      await container
          .read(settingsControllerProvider.notifier)
          .setAppLockRelockPolicy(AppLockRelockPolicy.afterOneMinuteInBackground);

      // Short background (<60s) with full Android transition sequence keeps unlocked.
      ctrl.onAppPaused(); // inactive
      now = now.add(const Duration(seconds: 1));
      ctrl.onAppPaused(); // hidden
      now = now.add(const Duration(seconds: 1));
      ctrl.onAppPaused(); // paused
      now = now.add(const Duration(seconds: 25));
      ctrl.onAppPaused(); // hidden on return
      now = now.add(const Duration(seconds: 1));
      ctrl.onAppPaused(); // inactive on return
      ctrl.onAppResumed();
      expect(container.read(authKeyControllerProvider).requireValue.identity, isNotNull);

      // Full Android sequence over 65 seconds MUST trigger relock!
      ctrl.onAppPaused(); // inactive
      ctrl.onAppPaused(); // hidden
      ctrl.onAppPaused(); // paused
      now = now.add(const Duration(seconds: 65));
      ctrl.onAppPaused(); // hidden on return (must NOT overwrite _pausedAt!)
      ctrl.onAppPaused(); // inactive on return (must NOT overwrite _pausedAt!)
      ctrl.onAppResumed();
      expect(container.read(authKeyControllerProvider).requireValue.isLocked, isTrue);
      expect(container.read(authKeyControllerProvider).requireValue.identity, isNull);

      // Crash recovery: both envelope & plaintext exist -> envelope wins & plaintext wiped.
      final crashStore = InMemorySecureKeyStore(
        identity.privateKeyPem,
        store.rawEnvelopeJson,
      );
      final crashContainer = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          secureKeyStoreProvider.overrideWithValue(crashStore),
          passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        ],
      );
      addTearDown(crashContainer.dispose);
      final crashState = await crashContainer.read(authKeyControllerProvider.future);
      expect(crashState.isLocked, isTrue);
      expect(crashState.identity, isNull);
      expect(crashStore.rawPem, isNull);

      // Corrupt JSON envelope fails closed (never falls back to plaintext PEM).
      final corruptStore = InMemorySecureKeyStore(
        identity.privateKeyPem,
        '{corrupt',
      );
      final corruptContainer = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          secureKeyStoreProvider.overrideWithValue(corruptStore),
          passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        ],
      );
      addTearDown(corruptContainer.dispose);
      await expectLater(
        corruptContainer.read(authKeyControllerProvider.future),
        throwsA(isA<AppLockStorageException>()),
      );

      // Fail-closed storage read error.
      final badStore = InMemorySecureKeyStore()
        ..readEnvelopeError = const AppLockStorageException('keystore unavailable');
      final errContainer = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          secureKeyStoreProvider.overrideWithValue(badStore),
          passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        ],
      );
      addTearDown(errContainer.dispose);
      await expectLater(
        errContainer.read(authKeyControllerProvider.future),
        throwsA(isA<AppLockStorageException>()),
      );
    });
  });
}
