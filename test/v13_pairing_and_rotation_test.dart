import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/app/cloud_drive_app.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/auth_keys/presentation/key_setup_wizard_page.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/drive_page.dart';
import 'package:sftp_cloud_drive/features/pairing/application/device_pairing_service.dart';
import 'package:sftp_cloud_drive/features/pairing/data/device_security_bridge.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/pairing_payload.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/pair_device_sheet.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/pairing_qr_view.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/rotate_own_key_dialog.dart';
import 'package:sftp_cloud_drive/features/preview/application/preview_providers.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/settings/presentation/settings_page.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_task.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/fake_drive_gateway_adapter.dart';
import 'support/in_memory_key_store.dart';

final class _FakeSecurityBridge implements DeviceSecurityBridge {
  final List<bool> flagCalls = <bool>[];
  final List<String> copiedTexts = <String>[];
  QrScanOutcome nextScanOutcome = const QrScanOutcome.cancelled();

  @override
  Future<void> setFlagSecure(bool enabled) async {
    flagCalls.add(enabled);
  }

  @override
  Future<QrScanOutcome> scanQrCode({
    String? title,
    String? hint,
    String? pasteButtonText,
  }) async =>
      nextScanOutcome;

  @override
  Future<void> copySensitiveText(
    String text, {
    String label = 'pairing_link',
  }) async {
    copiedTexts.add(text);
  }
}

final class _ConnectedFakeGateway extends FakeDriveGatewayAdapter {
  _ConnectedFakeGateway({
    super.principal,
    super.deviceKeys,
    String? spki,
  }) : _spki = spki ?? ('a' * 64);

  String _spki;

  set activeSpki(String value) => _spki = value;

  @override
  PinnedPqChannel? get activeChannel => PinnedPqChannel(
        endpoint: 'frp.example.com:8443',
        routeKind: PqRouteKind.wanFrp,
        verifiedSpkiSha256: _spki,
        serverMldsa65Sha256: 'b' * 64,
        negotiatedKexGroup: 'X25519MLKEM768',
        negotiatedKexGroupId: 0x11ec,
        protocolVersion: 'TLSv1_3',
        serverMldsaVerified: true,
        sessionHandle: 1,
      );
}

DevicePqcKeyBundle _makeSyntheticBundle(int seed) {
  final edSeed = List<int>.filled(32, seed);
  final edPub = List<int>.filled(32, seed + 1);
  final mlSeed = List<int>.filled(32, seed + 2);
  final mlPub = List<int>.filled(kMldsa65PubKeyBytes, seed + 3);
  final kid = sha256
      .convert(<int>[...utf8.encode('PCD-KEY-V1\x00'), ...edPub, ...mlPub])
      .toString()
      .substring(0, 32);
  return DevicePqcKeyBundle(
    keyId: kid,
    ed25519SeedB64: base64Encode(edSeed),
    ed25519PubB64: base64Encode(edPub),
    mldsa65SeedB64: base64Encode(mlSeed),
    mldsa65PubB64: base64Encode(mlPub),
  );
}

({String keyId, String ed25519PubB64, String mldsa65PubB64}) _syntheticDeriver({
  required String ed25519SeedB64,
  required String mldsa65SeedB64,
}) {
  final edSeed = base64Decode(ed25519SeedB64);
  final edPub = edSeed.map((b) => (b + 1) & 0xff).toList();
  final mlSeed = base64Decode(mldsa65SeedB64);
  final mlPub = List<int>.filled(kMldsa65PubKeyBytes, (mlSeed.first + 1) & 0xff);
  final kid = sha256
      .convert(<int>[...utf8.encode('PCD-KEY-V1\x00'), ...edPub, ...mlPub])
      .toString()
      .substring(0, 32);
  return (
    keyId: kid,
    ed25519PubB64: base64Encode(edPub),
    mldsa65PubB64: base64Encode(mlPub),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('PairingPayload & LAN endpoint filtering', () {
    test('round-trips valid pcd://pair/v1 URI and zeroes raw seeds', () {
      final ed = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));
      final ml = Uint8List.fromList(List<int>.generate(32, (i) => i + 101));
      final spki = 'a' * 64;
      final mldsa = 'b' * 64;

      final uri = PairingPayload.encodeUri(
        wanEndpoint: 'frp.example.com:8443',
        lanEndpoints: const <String>[
          '192.168.1.88:8443',
          '10.0.0.5:8443',
          '127.0.0.1:8443',
          '8.8.8.8:8443',
          'bad.example.com:8443',
        ],
        serverSpkiSha256: spki,
        serverMldsa65Sha256: mldsa,
        ed25519Seed32: ed,
        mldsa65Seed32: ml,
      );
      expect(uri, startsWith('pcd://pair/v1?'));
      expect(uri.length, lessThan(360));

      final parsed = PairingPayload.parseUri(uri);
      expect(parsed.wanEndpoint, 'frp.example.com:8443');
      expect(
        parsed.lanEndpoints,
        equals(const <String>['192.168.1.88:8443', '10.0.0.5:8443']),
      );
      expect(parsed.serverSpkiSha256, spki);
      expect(parsed.serverMldsa65Sha256, mldsa);
      expect(parsed.ed25519SeedBytes, equals(ed));
      expect(parsed.mldsa65SeedBytes, equals(ml));

      parsed.zeroize();
      expect(parsed.isZeroized, isTrue);
      expect(parsed.ed25519SeedBytes.every((b) => b == 0), isTrue);
      expect(parsed.mldsa65SeedBytes.every((b) => b == 0), isTrue);
      expect(() => parsed.encodeEd25519SeedB64(), throwsStateError);
    });

    test('rejects malformed, wrong-length, public-LAN, duplicate, and fragment URIs', () {
      final goodK = base64Url.encode(List<int>.filled(64, 7)).replaceAll('=', '');
      final s = 'c' * 64;
      final m = 'd' * 64;
      final badUris = <String>[
        'https://pair/v1?w=frp.test:8443&l=&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=&l=&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=8.8.8.8:8443&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=169.254.1.2:8443&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=&l=[fd00::1]:8443&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=127.0.0.1:8443&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=&s=${'c' * 63}&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=&s=${'C' * 64}&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=&s=$s&m=$m&k=${goodK.substring(0, 80)}',
        'pcd://pair/v1?w=frp.test:8443&l=&s=$s&m=$m&k=$goodK==',
        'pcd://pair/v1?w=frp.test:8443&l=&s=$s&m=$m&k=$goodK#frag',
        'pcd://pair/v1?w=frp.test:8443&w=other:8443&l=&s=$s&m=$m&k=$goodK',
        'pcd://pair/v1?w=frp.test:8443&l=&s=$s&m=$m&k=$goodK&extra=1',
        'pcd://pair/v1?w=frp%ZZ.test:8443&l=&s=$s&m=$m&k=$goodK',
      ];
      for (final uri in badUris) {
        expect(
          () => PairingPayload.parseUri(uri),
          throwsA(isA<FormatException>()),
          reason: 'Should reject: $uri',
        );
      }

      // Server discovery filter strictly allows RFC 1918 IPv4 only.
      expect(
        EndpointAddress.filterPrivateLanEndpoints(const <String>[
          '192.168.1.6:8443',
          '10.0.10.10:8443',
          '172.16.0.9:8443',
          '192.168.1.6:8443',
          '169.254.1.2:8443',
          '[fc00::1]:8443',
          '[fe80::1]:8443',
          '127.0.0.1:8443',
          '0.0.0.0:8443',
          '8.8.8.8:8443',
          'nas.example.com:8443',
          '192.168.1.6:0',
          '192.168.1.6:70000',
        ]),
        equals(const <String>[
          '192.168.1.6:8443',
          '10.0.10.10:8443',
          '172.16.0.9:8443',
        ]),
      );

      final label = formatTempHandshakeLabel(DateTime(2026, 12, 29, 9, 5));
      expect(label, '临时握手（09:05）');
      expect(isTempHandshakeKeyLabel(label), isTrue);
      expect(isTempHandshakeKeyLabel('Pixel-9'), isFalse);
    });
  });

  group('Widget & controller tests for v1.3.0 features', () {
    testWidgets('PairDeviceSheet acquires/releases FLAG_SECURE, shows completion on poll, and deletes temp key on dismiss', (tester) async {
      final secBridge = _FakeSecurityBridge();
      final self = _makeSyntheticBundle(0x10);
      final joined = _makeSyntheticBundle(0x40);
      final gateway = _ConnectedFakeGateway(
        principal: AuthPrincipal(
          keyId: self.keyId,
          keyLabel: 'phone-a',
          spkiVerified: true,
          sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
        ),
        deviceKeys: <DeviceKeyRecord>[
          DeviceKeyRecord(
            keyId: self.keyId,
            keyLabel: 'phone-a',
            ed25519PubB64: self.ed25519PubB64,
            mldsa65PubB64: self.mldsa65PubB64,
            createdUnixMs: 1798450000000,
          ),
        ],
      );
      gateway.advertisedLanEndpoints = const <String>['192.168.1.90:8443'];
      addTearDown(gateway.dispose);
      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyPqcWanEndpoint: 'frp.example.com:8443',
        SettingsRepository.keyPqcServerSpkiSha256: 'a' * 64,
        SettingsRepository.keyPqcServerMldsa65Sha256: 'b' * 64,
        SettingsRepository.keyOnboardingCompleted: true,
      });

      final temp = _makeSyntheticBundle(0x20);
      final container = ProviderContainer(
        overrides: [
          driveGatewayAdapterProvider.overrideWithValue(gateway),
          deviceSecurityBridgeProvider.overrideWithValue(secBridge),
          pqcKeyGeneratorProvider.overrideWithValue(() => temp),
        ],
      );
      addTearDown(container.dispose);
      await container.read(settingsControllerProvider.future);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            home: Builder(
              builder: (ctx) => Scaffold(
                body: ElevatedButton(
                  onPressed: () => showPairDeviceSheet(ctx),
                  child: const Text('打开亮码'),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('打开亮码'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      await tester.pump(const Duration(milliseconds: 50));

      expect(secBridge.flagCalls, contains(true));
      expect(find.byType(PairingQrView), findsOneWidget);
      expect(
        gateway.deviceKeys.any((k) => k.keyLabel.startsWith('临时握手（')),
        isTrue,
      );

      // Copy link uses sensitive clipboard channel.
      await tester.tap(find.byKey(const Key('copy_pairing_link_button')));
      await tester.pump();
      expect(secBridge.copiedTexts.single, startsWith('pcd://pair/v1?'));

      // Adding iPad-B while temp_key_id is still present MUST NOT
      // prematurely complete pairing or revoke B's temporary session!
      gateway.deviceKeys.add(
        DeviceKeyRecord(
          keyId: joined.keyId,
          keyLabel: 'iPad-B',
          ed25519PubB64: joined.ed25519PubB64,
          mldsa65PubB64: joined.mldsa65PubB64,
          createdUnixMs: DateTime.now().millisecondsSinceEpoch,
        ),
      );
      await tester.pump(const Duration(milliseconds: 1600));
      await tester.pump();
      expect(find.byType(PairingQrView), findsOneWidget);
      expect(gateway.deletedKeyIds, isNot(contains(temp.keyId)));

      // Once B finishes committing and removes temp_key_id, A detects completion.
      gateway.deviceKeys.removeWhere((k) => k.keyId == temp.keyId);
      await tester.pump(const Duration(milliseconds: 1600));
      await tester.pump();

      expect(find.textContaining('iPad-B'), findsOneWidget);
      expect(gateway.deletedKeyIds, contains(temp.keyId));
      expect(secBridge.flagCalls.last, isFalse);

      await tester.tap(find.byKey(const Key('close_pair_device_dialog_button')));
      await tester.pumpAndSettle();

      // Test manual dismiss immediately deletes temp key.
      final temp2 = _makeSyntheticBundle(0x30);
      final container2 = ProviderContainer(
        overrides: [
          driveGatewayAdapterProvider.overrideWithValue(gateway),
          deviceSecurityBridgeProvider.overrideWithValue(secBridge),
          pqcKeyGeneratorProvider.overrideWithValue(() => temp2),
        ],
      );
      addTearDown(container2.dispose);
      await container2.read(settingsControllerProvider.future);
      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container2,
          child: MaterialApp(
            home: Builder(
              builder: (ctx) => Scaffold(
                body: ElevatedButton(
                  onPressed: () => showPairDeviceSheet(ctx),
                  child: const Text('打开亮码2'),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('打开亮码2'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      await tester.pump(const Duration(milliseconds: 50));
      expect(gateway.deviceKeys.any((k) => k.keyId == temp2.keyId), isTrue);

      await tester.tap(find.byKey(const Key('close_pair_device_dialog_button')));
      await tester.pumpAndSettle();
      expect(gateway.deletedKeyIds, contains(temp2.keyId));
      expect(secBridge.flagCalls.last, isFalse);
    });

    testWidgets('RotateOwnKeyDialog keeps passcode envelope intact (zero plaintext downgrade) and supports unencrypted rotation', (tester) async {
      final storeProtected = InMemorySecureKeyStore();
      const envSvc = PasscodeKeyEnvelopeService(iterations: 10000);
      final alignedOldSeedEd = List<int>.filled(32, 0x10);
      final alignedOldSeedMl = List<int>.filled(32, 0x12);
      final alignedOldDerived = _syntheticDeriver(
        ed25519SeedB64: base64Encode(alignedOldSeedEd),
        mldsa65SeedB64: base64Encode(alignedOldSeedMl),
      );
      final alignedOld = DevicePqcKeyBundle(
        keyId: alignedOldDerived.keyId,
        ed25519SeedB64: base64Encode(alignedOldSeedEd),
        ed25519PubB64: alignedOldDerived.ed25519PubB64,
        mldsa65SeedB64: base64Encode(alignedOldSeedMl),
        mldsa65PubB64: alignedOldDerived.mldsa65PubB64,
      );
      final alignedNewSeedEd = List<int>.filled(32, 0x70);
      final alignedNewSeedMl = List<int>.filled(32, 0x72);
      final alignedNewDerived = _syntheticDeriver(
        ed25519SeedB64: base64Encode(alignedNewSeedEd),
        mldsa65SeedB64: base64Encode(alignedNewSeedMl),
      );
      final alignedNew = DevicePqcKeyBundle(
        keyId: alignedNewDerived.keyId,
        ed25519SeedB64: base64Encode(alignedNewSeedEd),
        ed25519PubB64: alignedNewDerived.ed25519PubB64,
        mldsa65SeedB64: base64Encode(alignedNewSeedMl),
        mldsa65PubB64: alignedNewDerived.mldsa65PubB64,
      );
      final gwProtected = FakeDriveGatewayAdapter(
        principal: AuthPrincipal(
          keyId: alignedOld.keyId,
          keyLabel: 'phone-a',
          spkiVerified: true,
          sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
        ),
        deviceKeys: <DeviceKeyRecord>[
          DeviceKeyRecord(
            keyId: alignedOld.keyId,
            keyLabel: 'phone-a',
            ed25519PubB64: alignedOld.ed25519PubB64,
            mldsa65PubB64: alignedOld.mldsa65PubB64,
            createdUnixMs: 1798450000000,
          ),
        ],
      );
      gwProtected.nextRotatedBundleFactory = () => alignedNew;
      addTearDown(gwProtected.dispose);

      final container = ProviderContainer(
        overrides: [
          secureKeyStoreProvider.overrideWithValue(storeProtected),
          passcodeEnvelopeServiceProvider.overrideWithValue(envSvc),
          pqcKeyDeriverProvider.overrideWithValue(_syntheticDeriver),
          driveGatewayAdapterProvider.overrideWithValue(gwProtected),
        ],
      );
      addTearDown(container.dispose);

      await tester.runAsync(() async {
        final sealedAligned = await envSvc.sealPqcBundle(
          keyId: alignedOld.keyId,
          ed25519SeedB64: alignedOld.ed25519SeedB64,
          mldsa65SeedB64: alignedOld.mldsa65SeedB64,
          ed25519PubB64: alignedOld.ed25519PubB64,
          mldsa65PubB64: alignedOld.mldsa65PubB64,
          deviceLabel: 'phone-a',
          passcode: '654321',
        );
        await storeProtected.writePqcPasscodeEnvelopeJson(sealedAligned.toJsonString());
        await container.read(authKeyControllerProvider.future);
        final unlocked = await container
            .read(authKeyControllerProvider.notifier)
            .unlockWithPasscode('654321');
        expect(unlocked.unlocked, isTrue);
      });

      DeviceKeyRotationResult? dialogResult;
      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            home: Consumer(
              builder: (ctx, ref, _) => Scaffold(
                body: ElevatedButton(
                  onPressed: () async {
                    dialogResult = await showRotateOwnKeyDialog(
                      ctx,
                      ref,
                      suggestedLabel: 'phone-a',
                    );
                  },
                  child: const Text('换钥'),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('换钥'));
      await tester.pumpAndSettle();

      // Wrong passcode rejected BEFORE touching server!
      await tester.enterText(
        find.byKey(const Key('rotate_own_key_passcode_field')),
        '000000',
      );
      await tester.tap(find.byKey(const Key('confirm_rotate_own_key_button')));
      for (var i = 0; i < 40; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 50)),
        );
        await tester.pump();
        if (find.textContaining('密码错误').evaluate().isNotEmpty) break;
      }
      await tester.pumpAndSettle();
      expect(gwProtected.rotateKeyCalls, 0);
      expect(find.textContaining('密码错误'), findsOneWidget);

      // Right passcode rotates & re-seals envelope (ZERO plaintext written!).
      await tester.enterText(
        find.byKey(const Key('rotate_own_key_passcode_field')),
        '654321',
      );
      await tester.tap(find.byKey(const Key('confirm_rotate_own_key_button')));
      for (var i = 0; i < 80; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 50)),
        );
        await tester.pump();
        if (dialogResult != null) break;
      }
      await tester.pumpAndSettle();

      expect(dialogResult, isNotNull);
      expect(dialogResult!.newBundle.keyId, alignedNew.keyId);
      expect(await storeProtected.readPqcBundleJson(), isNull);
      expect(await storeProtected.readPqcPasscodeEnvelopeJson(), isNotNull);
      final storedEnv = PasscodeKeyEnvelope.parseJson(
        (await storeProtected.readPqcPasscodeEnvelopeJson())!,
      );
      expect(storedEnv.fingerprintSha256, alignedNew.keyId);
      expect(container.read(authKeyControllerProvider).value!.isPasscodeProtected, isTrue);

      // Lock & re-unlock with existing passcode MUST decrypt the NEW key cleanly!
      container.read(authKeyControllerProvider.notifier).lockNow();
      expect(container.read(authKeyControllerProvider).value!.isLocked, isTrue);
      await tester.runAsync(() async {
        final reUnlock = await container
            .read(authKeyControllerProvider.notifier)
            .unlockWithPasscode('654321');
        expect(reUnlock.unlocked, isTrue);
      });
      expect(
        container.read(authKeyControllerProvider).value!.pqcBundle?.keyId,
        alignedNew.keyId,
      );

      // Case B: Unencrypted device rotates seamlessly with zero passcode prompt.
      final storePlain = InMemorySecureKeyStore();
      await storePlain.writePqcBundleJson(
        jsonEncode(<String, String>{
          'version': '1',
          'ed25519_seed_b64': alignedOld.ed25519SeedB64,
          'mldsa65_seed_b64': alignedOld.mldsa65SeedB64,
        }),
      );
      final containerPlain = ProviderContainer(
        overrides: [
          secureKeyStoreProvider.overrideWithValue(storePlain),
          pqcKeyDeriverProvider.overrideWithValue(_syntheticDeriver),
          driveGatewayAdapterProvider.overrideWithValue(gwProtected),
        ],
      );
      addTearDown(containerPlain.dispose);
      await containerPlain.read(authKeyControllerProvider.future);
      await containerPlain.read(authKeyControllerProvider.notifier).commitRotatedPqcBundle(
            newBundle: alignedNew,
            expectedOldKeyId: alignedOld.keyId,
          );
      expect(await storePlain.readPqcBundleJson(), contains(alignedNew.ed25519SeedB64));
      expect(
        containerPlain.read(authKeyControllerProvider).value!.pqcBundle?.keyId,
        alignedNew.keyId,
      );
    });

    test('ThumbnailLoader enforces source ETag binding, artifact digest verification, no 500 fallback, and ephemeral weak thumbs', () async {
      final tmp = await Directory.systemTemp.createTemp('pcd_v13_thumb_');
      addTearDown(() => tmp.delete(recursive: true));
      final cache = DiskLruPreviewCache(cacheDirectory: tmp);
      final gateway = FakeDriveGatewayAdapter();
      addTearDown(gateway.dispose);

      // 15 MiB photo exceeding 4 MiB WAN relay cap still loads via 25 KB JPEG thumbnail
      // when server returns canonical 5-tuple `v1thumb-<dev>-<ino>-<size>-<mtime>-<ctime>-w480-q72` (`a46ec99`)!
      final fakeJpegBytes = Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4]);
      gateway.thumbnailResults['/photos/big.jpg'] = GatewayThumbnailResult(
        bytes: fakeJpegBytes,
        strongEtag: '"v1thumb-1-100-15728640-1700000000-1700000000-w480-q72"',
        snapshotReliable: true,
      );
      const bigPhoto = RemoteFileEntry(
        name: 'big.jpg',
        fullPath: '/photos/big.jpg',
        isDirectory: false,
        sizeBytes: 15 * 1024 * 1024,
        strongEtag: '"v1-1-100-15728640-1700000000-1700000000"',
        snapshotReliable: true,
      );
      final loader = ThumbnailLoader(
        cacheLoader: () async => cache,
        gateway: gateway,
        isRelayRoute: () => true,
      );
      final res = await loader.loadImageThumbnail(bigPhoto, identityKey: 'id1');
      expect(res.status, ThumbnailStatus.loaded);
      expect(gateway.fetchedThumbnailPaths, contains('/photos/big.jpg'));
      expect(await res.file!.readAsBytes(), equals(fakeJpegBytes));

      // Cross-end contract lock (`a46ec99`): malformed non-5-tuple, mismatched `-w`/`-q`,
      // and legacy `v1-` thumbnail ETags MUST all reject cleanly; signed negative timestamps pass.
      expect(
        matchesThumbnailStrongEtag(
          sourceEtag: '"v1-big"',
          thumbEtag: '"v1thumb-big-w480-q72"',
          maxPx: 480,
          quality: 72,
        ),
        isFalse,
      );
      expect(
        matchesThumbnailStrongEtag(
          sourceEtag: '"v1-1-2-100--12345--67890"',
          thumbEtag: '"v1thumb-1-2-100--12345--67890-w480-q72"',
          maxPx: 480,
          quality: 72,
        ),
        isTrue,
      );
      expect(
        matchesThumbnailStrongEtag(
          sourceEtag: '"v1-1-2-100-300-400"',
          thumbEtag: '"v1thumb-1-2-100-300-400-w480-q72"',
          maxPx: 480,
          quality: 72,
        ),
        isTrue,
      );
      expect(
        matchesThumbnailStrongEtag(
          sourceEtag: '"v1-1-2-100-300-400"',
          thumbEtag: '"v1thumb-1-2-100-300-400-w128-q40"',
          maxPx: 64,
          quality: 10,
        ),
        isTrue,
      );
      expect(
        matchesThumbnailStrongEtag(
          sourceEtag: '"v1-1-2-100-300-400"',
          thumbEtag: '"v1-1-2-100-300-400"',
          maxPx: 480,
          quality: 72,
        ),
        isFalse,
      );
      expect(
        matchesThumbnailStrongEtag(
          sourceEtag: '"v1-1-2-100-300-400"',
          thumbEtag: '"v1thumb-1-2-100-300-400-w240-q72"',
          maxPx: 480,
          quality: 72,
        ),
        isFalse,
      );

      // Tampering single-file `<cacheKey>.<sha256>` evicts & re-fetches,
      // and legacy orphan `.meta` sidecars are deleted on init (no `.meta` files written).
      final tampered = Uint8List.fromList(<int>[0xFF, 0xD8, 0x00, 0x00]);
      await res.file!.writeAsBytes(tampered, flush: true);
      final resAfterTamper =
          await loader.loadImageThumbnail(bigPhoto, identityKey: 'id1');
      expect(resAfterTamper.status, ThumbnailStatus.loaded);
      expect(await resAfterTamper.file!.readAsBytes(), equals(fakeJpegBytes));
      final orphanMeta = File('${tmp.path}/legacy_orphan.meta');
      await orphanMeta.writeAsString('deadbeef');
      final freshCache = DiskLruPreviewCache(cacheDirectory: tmp);
      await freshCache.init();
      expect(await orphanMeta.exists(), isFalse);
      final metaFiles = tmp
          .listSync()
          .where((e) => e.path.endsWith('.meta'))
          .toList();
      expect(metaFiles, isEmpty);

      // Strong entry missing ETag MUST fail closed!
      const missingEtagStrong = RemoteFileEntry(
        name: 'noetag.jpg',
        fullPath: '/photos/noetag.jpg',
        isDirectory: false,
        sizeBytes: 1000,
        snapshotReliable: true,
      );
      expect(
        (await loader.loadImageThumbnail(missingEtagStrong, identityKey: 'id1'))
            .status,
        ThumbnailStatus.unavailable,
      );

      // Mismatched ETag between directory listing and thumbnail MUST reject!
      gateway.thumbnailResults['/photos/race.jpg'] = GatewayThumbnailResult(
        bytes: fakeJpegBytes,
        strongEtag: '"v1thumb-1-100-1000-1700000001-1700000001-w480-q72"',
        snapshotReliable: true,
      );
      const racePhoto = RemoteFileEntry(
        name: 'race.jpg',
        fullPath: '/photos/race.jpg',
        isDirectory: false,
        sizeBytes: 1000,
        strongEtag: '"v1-1-100-1000-1700000000-1700000000"',
        snapshotReliable: true,
      );
      expect(
        (await loader.loadImageThumbnail(racePhoto, identityKey: 'id1')).status,
        ThumbnailStatus.unavailable,
      );

      // Fallback lineage: 415 fallback MUST reject if remote strong ETag
      // drifted from listing entry even when no source SHA-256 was declared!
      gateway.files['/photos/drift.png'] = Uint8List.fromList(List<int>.filled(64, 7));
      gateway.thumbnailErrorStatuses['/photos/drift.png'] = 415;
      const driftedEntry = RemoteFileEntry(
        name: 'drift.png',
        fullPath: '/photos/drift.png',
        isDirectory: false,
        sizeBytes: 64,
        strongEtag: '"v1-1-100-64-1699999999-1699999999"',
        snapshotReliable: true,
      );
      expect(
        (await loader.loadImageThumbnail(driftedEntry, identityKey: 'id1')).status,
        ThumbnailStatus.unavailable,
      );

      // Missing size / weak snapshot writes to ephemeral dir, NOT source DiskLruPreviewCache.
      final cacheCountBeforeWeak = cache.entryCount;
      gateway.thumbnailResults['/photos/weak.jpg'] = GatewayThumbnailResult(
        bytes: fakeJpegBytes,
        snapshotReliable: false,
      );
      const weakPhoto = RemoteFileEntry(
        name: 'weak.jpg',
        fullPath: '/photos/weak.jpg',
        isDirectory: false,
        sizeBytes: null,
        snapshotReliable: false,
      );
      final weakRes = await loader.loadImageThumbnail(weakPhoto, identityKey: 'id1');
      expect(weakRes.status, ThumbnailStatus.loaded);
      expect(cache.entryCount, cacheCountBeforeWeak);
      expect(weakRes.file!.parent.path, isNot(cache.directory.path));

      // HTTP 500 MUST return unavailable WITHOUT falling back to full-file download!
      gateway.files['/photos/err500.jpg'] = Uint8List.fromList(List<int>.filled(100, 9));
      gateway.thumbnailErrorStatuses['/photos/err500.jpg'] = 500;
      const err500Photo = RemoteFileEntry(
        name: 'err500.jpg',
        fullPath: '/photos/err500.jpg',
        isDirectory: false,
        sizeBytes: 100,
        strongEtag: '"v1-1-100-100-1700000000-1700000000"',
        snapshotReliable: true,
      );
      final err500Res =
          await loader.loadImageThumbnail(err500Photo, identityKey: 'id1');
      expect(err500Res.status, ThumbnailStatus.unavailable);
      expect(cache.entryCount, cacheCountBeforeWeak);

      // HTTP 415 falls back gracefully (oversized on WAN relay returns oversized instead of OOM).
      gateway.thumbnailErrorStatuses['/photos/huge.heic'] = 415;
      const hugeHeic = RemoteFileEntry(
        name: 'huge.heic',
        fullPath: '/photos/huge.heic',
        isDirectory: false,
        sizeBytes: 15 * 1024 * 1024,
        strongEtag: '"v1-1-100-15728640-1700000000-1700000000"',
        snapshotReliable: true,
      );
      final resHeic = await loader.loadImageThumbnail(hugeHeic, identityKey: 'id1');
      expect(resHeic.status, ThumbnailStatus.oversized);
      loader.dispose();
    });

    testWidgets('Grid card preview viewport occupies 78%-82%+ of card height', (tester) async {
      final tmp = await tester.runAsync(
        () => Directory.systemTemp.createTemp('pcd_v13_grid_'),
      );
      addTearDown(() => tmp?.deleteSync(recursive: true));
      final cache = DiskLruPreviewCache(cacheDirectory: tmp!);
      final gateway = FakeDriveGatewayAdapter();
      addTearDown(gateway.dispose);

      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyViewMode: DriveViewMode.grid.name,
        SettingsRepository.keyPqcServerSpkiSha256: 'a' * 64,
        SettingsRepository.keyOnboardingCompleted: true,
      });
      gateway.files['/doc.pdf'] = Uint8List.fromList(List<int>.filled(64, 1));
      final container = ProviderContainer(
        overrides: [
          driveGatewayAdapterProvider.overrideWithValue(gateway),
          imagePreviewCacheProvider.overrideWith((_) async => cache),
        ],
      );
      addTearDown(container.dispose);
      await container.read(settingsControllerProvider.future);
      await container.read(driveControllerProvider.notifier).refresh();

      tester.view.physicalSize = const Size(412, 915);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            home: DrivePage(onReconnect: () {}),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final viewportBox = tester.getSize(find.byKey(const Key('grid_preview_viewport_/doc.pdf')));
      final cardFinder = find.ancestor(
        of: find.byKey(const Key('grid_preview_viewport_/doc.pdf')),
        matching: find.byType(InkWell),
      ).first;
      final cardBox = tester.getSize(cardFinder);
      final ratio = viewportBox.height / cardBox.height;
      expect(ratio, greaterThanOrEqualTo(0.78));
      expect(ratio, lessThanOrEqualTo(0.82));
      expect(viewportBox.width, closeTo(cardBox.width, 2.0));
    });

    testWidgets('Tiered Android system back: drawer -> settings/keys/shares returns to drive /a/b -> /a -> / -> canPop', (tester) async {
      final store = InMemorySecureKeyStore();
      final seedEd = base64Encode(List<int>.filled(32, 0x10));
      final seedMl = base64Encode(List<int>.filled(32, 0x12));
      await store.writePqcBundleJson(
        jsonEncode(<String, String>{
          'version': '1',
          'ed25519_seed_b64': seedEd,
          'mldsa65_seed_b64': seedMl,
        }),
      );
      final gateway = FakeDriveGatewayAdapter(
        directories: <String>{'/', '/a', '/a/b'},
      );
      addTearDown(gateway.dispose);
      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyPqcServerSpkiSha256: 'a' * 64,
        SettingsRepository.keyOnboardingCompleted: true,
      });

      final container = ProviderContainer(
        overrides: [
          secureKeyStoreProvider.overrideWithValue(store),
          pqcKeyDeriverProvider.overrideWithValue(_syntheticDeriver),
          driveGatewayAdapterProvider.overrideWithValue(gateway),
        ],
      );
      addTearDown(container.dispose);

      tester.view.physicalSize = const Size(412, 915);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
            home: CloudDriveRootShell(
              autoConnectOnReady: false,
              enableShareIntentListener: false,
              enableConnectivityMonitor: false,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await container.read(driveControllerProvider.notifier).navigateTo('/a/b');
      await tester.pumpAndSettle();
      expect(container.read(driveControllerProvider).currentPath, '/a/b');

      PopScope<Object?> findShellPopScope() => tester.widget<PopScope<Object?>>(
            find.byKey(const Key('root_shell_pop_scope')),
          );

      // Drawer open -> canPop is false; back closes drawer first without changing path.
      await tester.tap(find.byTooltip('展开侧边栏').first);
      await tester.pumpAndSettle();
      expect(findShellPopScope().canPop, isFalse);
      findShellPopScope().onPopInvokedWithResult!(false, null);
      await tester.pumpAndSettle();
      expect(container.read(driveControllerProvider).currentPath, '/a/b');

      // Re-open drawer and navigate to Settings tab (index 4).
      await tester.tap(find.byTooltip('展开侧边栏').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('设置').last);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('save_connection_settings_button')), findsOneWidget);

      // On Settings tab, canPop must be false; back returns to Drive tab preserving /a/b!
      expect(findShellPopScope().canPop, isFalse);
      findShellPopScope().onPopInvokedWithResult!(false, null);
      await tester.pumpAndSettle();
      expect(container.read(driveControllerProvider).currentPath, '/a/b');

      // Back from /a/b -> /a (canPop still false).
      expect(findShellPopScope().canPop, isFalse);
      findShellPopScope().onPopInvokedWithResult!(false, null);
      await tester.pumpAndSettle();
      expect(container.read(driveControllerProvider).currentPath, '/a');

      // Back from /a -> / (canPop still false).
      expect(findShellPopScope().canPop, isFalse);
      findShellPopScope().onPopInvokedWithResult!(false, null);
      await tester.pumpAndSettle();
      expect(container.read(driveControllerProvider).currentPath, '/');

      // At Drive root with drawers closed, canPop MUST now be true!
      expect(findShellPopScope().canPop, isTrue);
    });

    testWidgets('tablet leaving Drive tab closes hidden inspector so single back returns to Drive /a/b', (tester) async {
      final store = InMemorySecureKeyStore();
      await store.writePqcBundleJson(
        jsonEncode(<String, String>{
          'version': '1',
          'ed25519_seed_b64': base64Encode(List<int>.filled(32, 0x10)),
          'mldsa65_seed_b64': base64Encode(List<int>.filled(32, 0x12)),
        }),
      );
      final gateway = FakeDriveGatewayAdapter(
        directories: <String>{'/', '/a', '/a/b'},
      );
      addTearDown(gateway.dispose);
      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyPqcServerSpkiSha256: 'a' * 64,
        SettingsRepository.keyOnboardingCompleted: true,
      });

      final container = ProviderContainer(
        overrides: [
          secureKeyStoreProvider.overrideWithValue(store),
          pqcKeyDeriverProvider.overrideWithValue(_syntheticDeriver),
          driveGatewayAdapterProvider.overrideWithValue(gateway),
        ],
      );
      addTearDown(container.dispose);

      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
            home: CloudDriveRootShell(
              autoConnectOnReady: false,
              enableShareIntentListener: false,
              enableConnectivityMonitor: false,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await container.read(driveControllerProvider.notifier).navigateTo('/a/b');
      container.read(driveControllerProvider.notifier).setInspectorVisible(true);
      await tester.pumpAndSettle();

      // Expand sidebar on tablet and switch to Settings tab (index 4).
      await tester.tap(find.byTooltip('展开侧边栏').first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('设置').last);
      await tester.pumpAndSettle();
      // Switching away from Drive closes the hidden inspector automatically.
      expect(container.read(driveControllerProvider).isInspectorVisible, isFalse);

      PopScope<Object?> findShellPopScope() => tester.widget<PopScope<Object?>>(
            find.byKey(const Key('root_shell_pop_scope')),
          );

      // ONE single back press from Settings returns straight to Drive /a/b!
      expect(find.byKey(const Key('save_connection_settings_button')), findsOneWidget);
      findShellPopScope().onPopInvokedWithResult!(false, null);
      await tester.pumpAndSettle();
      expect(container.read(driveControllerProvider).currentPath, '/a/b');
      expect(find.byKey(const Key('save_connection_settings_button')), findsNothing);
    });

    testWidgets('SettingsPage shows synced LAN endpoints, Wizard shows scan/paste entry, and manual entries survive DHCP refresh', (tester) async {
      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyCachedLanEndpoints: <String>['nas.lan:8443'],
        SettingsRepository.keyPqcWanEndpoint: 'frp.example.com:8443',
        SettingsRepository.keyPqcServerSpkiSha256: 'a' * 64,
        SettingsRepository.keyOnboardingCompleted: true,
      });
      final gateway = FakeDriveGatewayAdapter();
      addTearDown(gateway.dispose);
      final container = ProviderContainer(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
      );
      addTearDown(container.dispose);
      await container.read(settingsControllerProvider.future);
      await container
          .read(settingsControllerProvider.notifier)
          .mergeVerifiedLanEndpoints(const <String>['192.168.1.50:8443', 'nas.lan:8443']);
      expect(
        container.read(settingsControllerProvider).requireValue.cachedLanEndpoints,
        equals(const <String>['nas.lan:8443', '192.168.1.50:8443']),
      );
      // DHCP change on server: stale 192.168.1.50:8443 MUST be replaced by 192.168.1.28:8443
      // while manual entry nas.lan:8443 stays untouched!
      await container
          .read(settingsControllerProvider.notifier)
          .mergeVerifiedLanEndpoints(const <String>['192.168.1.28:8443']);
      final merged = container.read(settingsControllerProvider).requireValue.cachedLanEndpoints;
      expect(merged, equals(const <String>['nas.lan:8443', '192.168.1.28:8443']));

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            home: SettingsPage(onIdentityChangedReconnect: () {}),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('nas.lan:8443'), findsOneWidget);
      expect(find.text('192.168.1.28:8443'), findsOneWidget);
      expect(find.text('192.168.1.50:8443'), findsNothing);
      expect(find.byKey(const Key('settings_scan_pair_button')), findsOneWidget);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            home: KeySetupWizardPage(
              initialSettings: const SftpSettings(),
              onCompleted: () {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('wizard_scan_pair_button')), findsOneWidget);
      expect(find.byKey(const Key('wizard_paste_pair_button')), findsOneWidget);
    });

    test('savePairingConfig prioritizes QR IPs over 16 manual entries and restorePairingConfig restores legacy FRP', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyFrpEndpoint: 'legacy-frp.example.com:6000',
        SettingsRepository.keyCachedLanEndpoints: List<String>.generate(
          16,
          (i) => 'manual-$i.lan:8443',
        ),
        SettingsRepository.keySyncedLanEndpoints: const <String>[],
        SettingsRepository.keyPqcServerSpkiSha256: '1' * 64,
        SettingsRepository.keyPqcServerMldsa65Sha256: '2' * 64,
        SettingsRepository.keyOnboardingCompleted: true,
      });
      final container = ProviderContainer();
      addTearDown(container.dispose);
      await container.read(settingsControllerProvider.future);
      final ctrl = container.read(settingsControllerProvider.notifier);

      final prev = await ctrl.savePairingConfig(
        wanEndpoint: 'new.example.com:8443',
        qrLanEndpoints: const <String>['192.168.1.66:8443'],
        serverSpkiSha256: '3' * 64,
        serverMldsa65Sha256: '4' * 64,
        expectedNewKeyId: 'c' * 32,
        proxyMode: NetworkProxyMode.bypassVpnForLan,
      );
      expect(
        ctrl.isPairedTransitionMatching(
          spkiSha256: '3' * 64,
          mldsa65Sha256: '4' * 64,
          keyId: 'c' * 32,
        ),
        isTrue,
      );
      final afterCommit = container.read(settingsControllerProvider).requireValue;
      expect(afterCommit.cachedLanEndpoints, contains('192.168.1.66:8443'));
      expect(afterCommit.cachedLanEndpoints.length, 16);

      await ctrl.restorePairingConfig(prev.prevSettings, prev.prevSynced);
      final restored = container.read(settingsControllerProvider).requireValue;
      expect(restored.pqcServerSpkiSha256, '1' * 64);
      expect(restored.hasExplicitPqcWan, isFalse);
      expect(restored.effectiveWanEndpoint, 'legacy-frp.example.com:6000');
    });

    test('tx lock release & fail-closed tempGatewayFactory & cross-server temp DELETE guard', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final spki = 'a' * 64;
      final gw = _ConnectedFakeGateway(spki: spki);
      addTearDown(gw.dispose);

      // Coordinator refuses cross-server DELETE when active SPKI changed.
      final coord = PairingTempKeyCoordinator(
        gateway: gw,
        keyGenerator: () => DevicePqcKeyBundle(
          keyId: '1' * 32,
          ed25519SeedB64: base64Encode(List<int>.filled(32, 0x44)),
          ed25519PubB64: base64Encode(List<int>.filled(32, 0x45)),
          mldsa65SeedB64: base64Encode(List<int>.filled(32, 0x46)),
          mldsa65PubB64: base64Encode(List<int>.filled(kMldsa65PubKeyBytes, 0x47)),
        ),
      );
      await coord.prepareSession(currentSettings: const SftpSettings());
      gw.activeSpki = 'b' * 64;
      expect(await coord.destroyTempKeyIdempotent(), isFalse);
      expect(gw.deletedKeyIds, isEmpty);
      gw.activeSpki = spki;
      expect(await coord.destroyTempKeyIdempotent(), isTrue);

      // Malformed QR URI MUST release pairing transaction lock!
      final container = ProviderContainer();
      addTearDown(container.dispose);
      await container.read(settingsControllerProvider.future);
      final settingsCtrl = container.read(settingsControllerProvider.notifier);
      final authCtrl = container.read(authKeyControllerProvider.notifier);
      await expectLater(
        pairNewDeviceFromUri(
          rawUri: 'not-a-pairing-uri',
          deviceLabel: 'phone-b',
          gateway: gw,
          tempGatewayFactory: () => FakeDriveGatewayAdapter(),
          authKeys: authCtrl,
          settingsCtrl: settingsCtrl,
          keyDeriver: _syntheticDeriver,
        ),
        throwsA(isA<FormatException>()),
      );
      expect(settingsCtrl.tryAcquirePairingTransaction(), isTrue);
      settingsCtrl.releasePairingTransaction();

      // Null tempGatewayFactory MUST fail closed in production mode.
      await expectLater(
        pairNewDeviceFromUri(
          rawUri: 'pcd://pair/v1?w=frp.example.com:8443&l=&s=$spki&m=${'b' * 64}&k=${base64Url.encode(List<int>.filled(64, 1)).replaceAll('=', '')}',
          deviceLabel: 'phone-b',
          gateway: gw,
          tempGatewayFactory: null,
          authKeys: authCtrl,
          settingsCtrl: settingsCtrl,
          keyDeriver: _syntheticDeriver,
        ),
        throwsStateError,
      );
      expect(gw.connectWithTempCalls, 0);
      expect(gw.lockAndZeroizeCalls, 0);
    });

    test('TransferController rebinds paused task identity after same-server rotation', () async {
      final gw = FakeDriveGatewayAdapter(
        initialSnapshot: const GatewayRouteSnapshot(
          state: GatewayConnectionState.wanFrp,
          epoch: 1,
          activeEndpoint: 'frp.example.com:8443',
          identityKey: 'spkiA|oldKey',
          negotiatedKexGroup: 'X25519MLKEM768',
          spkiVerified: true,
          serverMldsaVerified: true,
        ),
      );
      addTearDown(gw.dispose);
      final container = ProviderContainer(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(transferControllerProvider.notifier);
      final tmp = await Directory.systemTemp.createTemp('pcd_v13_xfer_');
      addTearDown(() => tmp.delete(recursive: true));
      final uploadSrc = File('${tmp.path}/sample.bin');
      await uploadSrc.writeAsBytes(List<int>.filled(32, 5), flush: true);
      gw.uploadDelay = const Duration(milliseconds: 250);

      await ctrl.enqueueUpload(
        localPath: uploadSrc.path,
        targetRemoteDir: '/',
        expectedIdentityKey: 'spkiA|oldKey',
      );
      final taskId = container.read(transferControllerProvider).single.id;
      ctrl.pauseTask(taskId);
      for (var i = 0; i < 40; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
        if (container.read(transferControllerProvider).single.status ==
            TransferStatus.paused) {
          break;
        }
      }
      expect(
        container.read(transferControllerProvider).single.status,
        TransferStatus.paused,
      );
      gw.uploadDelay = Duration.zero;

      // Rotate identity on same server: paused task must rebind cleanly.
      gw.emitSnapshot(
        const GatewayRouteSnapshot(
          state: GatewayConnectionState.wanFrp,
          epoch: 2,
          activeEndpoint: 'frp.example.com:8443',
          identityKey: 'spkiA|newKey',
          negotiatedKexGroup: 'X25519MLKEM768',
          spkiVerified: true,
          serverMldsaVerified: true,
        ),
      );
      ctrl.rebindRotatedIdentity(
        oldIdentityKey: 'spkiA|oldKey',
        newIdentityKey: 'spkiA|newKey',
      );
      expect(
        container.read(transferControllerProvider).single.identityKey,
        'spkiA|newKey',
      );
      ctrl.retryOrResumeTask(taskId);
      for (var i = 0; i < 40; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
        final status = container.read(transferControllerProvider).single.status;
        if (status == TransferStatus.completed || status == TransferStatus.failed) {
          break;
        }
      }
      expect(
        container.read(transferControllerProvider).single.status,
        TransferStatus.completed,
      );
    });
  });
}
