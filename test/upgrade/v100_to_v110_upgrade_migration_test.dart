import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/app/cloud_drive_app.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/auth_keys/presentation/app_lock_gate.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/in_memory_key_store.dart';

DevicePqcKeyBundle _makeBundle(int seedByte) {
  final edSeed = Uint8List.fromList(List<int>.filled(32, seedByte));
  final mlSeed = Uint8List.fromList(List<int>.filled(32, seedByte + 1));
  final edPub = Uint8List.fromList(List<int>.filled(32, seedByte + 2));
  final mlPub = Uint8List.fromList(List<int>.filled(kMldsa65PubKeyBytes, seedByte + 3));
  return DevicePqcKeyBundle(
    keyId: seedByte.toRadixString(16).padLeft(2, '0') * 16,
    ed25519SeedB64: base64Encode(edSeed),
    ed25519PubB64: base64Encode(edPub),
    mldsa65SeedB64: base64Encode(mlSeed),
    mldsa65PubB64: base64Encode(mlPub),
  );
}

void main() {
  const fastEnvelopeService = PasscodeKeyEnvelopeService(iterations: 10000);
  late ClientEd25519Identity v100Identity;
  late ClientEd25519Identity lockedIdentity;
  late ClientEd25519Identity missingFlagIdentity;
  late String lockedEnvelopeJson;

  setUpAll(() async {
    const keySvc = Ed25519KeyService();
    v100Identity = await keySvc.generateIdentity(deviceLabel: 'legacy-phone');
    lockedIdentity = await keySvc.generateIdentity(deviceLabel: 'locked-phone');
    missingFlagIdentity =
        await keySvc.generateIdentity(deviceLabel: 'upgrade-missing-flag');
    final env = await fastEnvelopeService.sealPrivateKey(
      identity: lockedIdentity,
      passcode: 'keep5678',
    );
    lockedEnvelopeJson = env.toJsonString();
  });

  testWidgets('v1.0.0/v1.1.0 -> v1.2.0 upgrade preserves Ed25519 key, FRP/LAN endpoints, and all 9 base keys without wizard', (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    SharedPreferences.setMockInitialValues(<String, Object>{
      'sftp.username': 'junlin',
      'sftp.bootstrap_endpoint': 'frp.home.example:7022',
      'sftp.host_key_fingerprint': 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      'drive.show_hidden_files': false,
      'drive.view_mode': 'list',
      'drive.sort_field': 'modifiedTime',
      'drive.sort_ascending': false,
      'discovery.cached_lan_endpoints': <String>['192.168.1.6:2022', '10.0.8.20:2022', 'nas.lan:8443'],
      'app.onboarding_completed': true,
      'app.theme_mode': 'dark',
    });
    final prefs = await SharedPreferences.getInstance();
    final keyStore = InMemorySecureKeyStore(v100Identity.privateKeyPem);
    final gateway = FakeDriveGatewayAdapter(
      directories: <String>{'/', '/Archive'},
      files: <String, Uint8List>{'/memo.txt': Uint8List.fromList('kept'.codeUnits)},
    );
    addTearDown(gateway.dispose);

    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(keyStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        driveGatewayAdapterProvider.overrideWithValue(gateway),
      ],
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: MaterialApp(
          builder: (_, child) => AppLockGate(child: child ?? const SizedBox.shrink()),
          home: const CloudDriveRootShell(
            autoConnectOnReady: true,
            enableShareIntentListener: false,
            enableConnectivityMonitor: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('密钥与连接初始化'), findsNothing);
    expect(container.read(driveControllerProvider).currentPath, '/');

    final keyState = await container.read(authKeyControllerProvider.future);
    expect(keyState.identity?.fingerprintSha256, v100Identity.fingerprintSha256);
    expect(keyState.isPasscodeProtected, isFalse);

    final settings = await container.read(settingsControllerProvider.future);
    expect(settings.username, 'junlin');
    expect(settings.frpEndpoint, 'frp.home.example:7022');
    expect(
      settings.expectedHostKeyFingerprint,
      'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    );
    expect(settings.viewMode, DriveViewMode.list);
    expect(settings.sortField, DriveSortField.modifiedTime);
    expect(settings.sortAscending, isFalse);
    expect(
      settings.cachedLanEndpoints,
      <String>['192.168.1.6:2022', '10.0.8.20:2022', 'nas.lan:8443'],
    );
    expect(settings.networkProxyMode, NetworkProxyMode.bypassVpnForLan);
    expect(settings.themeMode, AppThemeMode.dark);
  });

  testWidgets('upgrade with passcode lock allows replacing key and wizard generates PQC bundle while preserving 2nd LAN endpoint', (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    SharedPreferences.setMockInitialValues(<String, Object>{
      'sftp.username': 'junlin',
      'sftp.bootstrap_endpoint': '192.168.1.6:2022',
      'discovery.cached_lan_endpoints': <String>['192.168.1.6:2022', '10.0.8.6:2022'],
      'app.onboarding_completed': true,
    });
    final prefs = await SharedPreferences.getInstance();
    final keyStore = InMemorySecureKeyStore(null, lockedEnvelopeJson);
    final bundle = _makeBundle(0x22);
    final gateway = FakeDriveGatewayAdapter(
      principal: AuthPrincipal(
        keyId: bundle.keyId,
        keyLabel: 'upgrade-test',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      directories: <String>{'/', '/SecretDocs'},
    );
    addTearDown(gateway.dispose);

    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(keyStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        driveGatewayAdapterProvider.overrideWithValue(gateway),
        pqcKeyGeneratorProvider.overrideWithValue(() => bundle),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: bundle.keyId,
            ed25519PubB64: bundle.ed25519PubB64,
            mldsa65PubB64: bundle.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: MaterialApp(
          builder: (_, child) => AppLockGate(child: child ?? const SizedBox.shrink()),
          home: const CloudDriveRootShell(
            autoConnectOnReady: true,
            enableShareIntentListener: false,
            enableConnectivityMonitor: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('应用已锁定'), findsOneWidget);
    expect(container.read(authKeyControllerProvider).requireValue.identity, isNull);
    expect(find.text('SecretDocs'), findsNothing);

    await tester.tap(find.byKey(const Key('replace_key_clear_passcode_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('销毁旧密钥并更换'));
    await tester.pumpAndSettle();

    expect(keyStore.rawEnvelopeJson, isNull);
    expect(keyStore.rawPem, isNull);
    expect(find.text('密钥与连接初始化'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('wizard_spki_field')),
      'a' * 64,
    );
    await tester.tap(find.byKey(const Key('wizard_generate_pqc_button')));
    await tester.pumpAndSettle();
    expect(find.text('本机密钥已安全就绪'), findsOneWidget);
    expect(find.text('复制公钥 JSON'), findsOneWidget);
    expect(find.text('复制 SSH 登记命令'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.byKey(const Key('wizard_complete_button')),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(find.byKey(const Key('wizard_complete_button')));
    await tester.pumpAndSettle();

    expect(find.text('SecretDocs'), findsOneWidget);
    expect(
      container.read(settingsControllerProvider).requireValue.cachedLanEndpoints,
      <String>['192.168.1.6:2022', '10.0.8.6:2022'],
    );
  });

  testWidgets('upgrade missing app.onboarding_completed still skips wizard when valid key exists', (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    SharedPreferences.setMockInitialValues(<String, Object>{
      'sftp.username': 'junlin',
      'sftp.bootstrap_endpoint': '192.168.1.6:2022',
      'discovery.cached_lan_endpoints': <String>['192.168.1.6:2022'],
    });
    final prefs = await SharedPreferences.getInstance();
    final gateway = FakeDriveGatewayAdapter(
      directories: <String>{'/', '/KeepMe'},
    );
    addTearDown(gateway.dispose);

    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(
          InMemorySecureKeyStore(missingFlagIdentity.privateKeyPem),
        ),
        passcodeEnvelopeServiceProvider.overrideWithValue(fastEnvelopeService),
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        driveGatewayAdapterProvider.overrideWithValue(gateway),
      ],
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: MaterialApp(
          builder: (_, child) => AppLockGate(child: child ?? const SizedBox.shrink()),
          home: const CloudDriveRootShell(
            autoConnectOnReady: true,
            enableShareIntentListener: false,
            enableConnectivityMonitor: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('密钥与连接初始化'), findsNothing);
    expect(prefs.getBool(SettingsRepository.keyOnboardingCompleted), isTrue);
    expect(
      container.read(settingsControllerProvider).requireValue.cachedLanEndpoints,
      <String>['192.168.1.6:2022'],
    );
  });
}
