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
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/file_inspector_panel.dart';
import 'package:sftp_cloud_drive/features/settings/presentation/settings_page.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/in_memory_key_store.dart';

const _fastEnvelopeService = PasscodeKeyEnvelopeService(iterations: 10000);

DevicePqcKeyBundle _testPqcBundle(int seedByte) {
  return DevicePqcKeyBundle(
    keyId: seedByte.toRadixString(16).padLeft(2, '0') * 16,
    ed25519SeedB64: base64Encode(List<int>.filled(32, seedByte)),
    ed25519PubB64: base64Encode(List<int>.filled(32, seedByte + 1)),
    mldsa65SeedB64: base64Encode(List<int>.filled(32, seedByte + 2)),
    mldsa65PubB64: base64Encode(List<int>.filled(kMldsa65PubKeyBytes, seedByte + 3)),
  );
}

Future<ProviderContainer> _createTestContainer({
  required ClientEd25519Identity? identity,
  required FakeDriveGatewayAdapter gateway,
  bool showHiddenFiles = false,
  bool onboardingCompleted = true,
  String? passcodeEnvelopeJson,
  String? pqcPasscodeEnvelopeJson,
  DevicePqcKeyBundle? seedPqcBundle,
  String spki = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
}) async {
  SharedPreferences.setMockInitialValues(<String, Object>{
    SettingsRepository.keyShowHiddenFiles: showHiddenFiles,
    SettingsRepository.keyOnboardingCompleted: onboardingCompleted,
    if (onboardingCompleted) ...<String, Object>{
      SettingsRepository.keyCachedLanEndpoints: <String>['192.168.1.6:8443'],
      SettingsRepository.keyPqcServerSpkiSha256: spki,
    },
  });
  final prefs = await SharedPreferences.getInstance();
  final store = InMemorySecureKeyStore(
    passcodeEnvelopeJson == null ? identity?.privateKeyPem : null,
    passcodeEnvelopeJson,
  );
  final pqc = seedPqcBundle ?? _testPqcBundle(0x31);
  if (pqcPasscodeEnvelopeJson != null) {
    await store.writePqcPasscodeEnvelopeJson(pqcPasscodeEnvelopeJson);
  } else if (passcodeEnvelopeJson == null && identity != null) {
    await store.writePqcEd25519SeedB64(pqc.ed25519SeedB64);
    await store.writePqcMldsa65SeedB64(pqc.mldsa65SeedB64);
  }

  return ProviderContainer(
    retry: (_, _) => null,
    overrides: [
      secureKeyStoreProvider.overrideWithValue(store),
      passcodeEnvelopeServiceProvider.overrideWithValue(_fastEnvelopeService),
      settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
      driveGatewayAdapterProvider.overrideWithValue(gateway),
      pqcKeyGeneratorProvider.overrideWithValue(() => pqc),
      pqcKeyDeriverProvider.overrideWithValue(
        ({required ed25519SeedB64, required mldsa65SeedB64}) => (
          keyId: pqc.keyId,
          ed25519PubB64: pqc.ed25519PubB64,
          mldsa65PubB64: pqc.mldsa65PubB64,
        ),
      ),
    ],
  );
}

void main() {
  late ClientEd25519Identity identity;
  late String unlockedEnvelopeJson;
  late String unlockedPqcEnvelopeJson;
  late FakeDriveGatewayAdapter gateway;

  setUpAll(() async {
    identity = await const Ed25519KeyService().generateIdentity(
      deviceLabel: 'widget-test',
    );
    final env = await _fastEnvelopeService.sealPrivateKey(
      identity: identity,
      passcode: 'unlock99',
    );
    unlockedEnvelopeJson = env.toJsonString();
    final pqc = _testPqcBundle(0x31);
    final pqcEnv = await _fastEnvelopeService.sealPqcBundle(
      keyId: pqc.keyId,
      ed25519SeedB64: pqc.ed25519SeedB64,
      mldsa65SeedB64: pqc.mldsa65SeedB64,
      ed25519PubB64: pqc.ed25519PubB64,
      mldsa65PubB64: pqc.mldsa65PubB64,
      deviceLabel: 'widget-test',
      passcode: 'unlock99',
    );
    unlockedPqcEnvelopeJson = pqcEnv.toJsonString();
  });

  setUp(() {
    final pqc = _testPqcBundle(0x31);
    const spki =
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    gateway = FakeDriveGatewayAdapter(
      principal: AuthPrincipal(
        keyId: pqc.keyId,
        keyLabel: 'widget-test',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      initialSnapshot: GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: '$spki|${pqc.keyId}',
        negotiatedKexGroup: 'X25519MLKEM768',
        spkiVerified: true,
        serverMldsaVerified: true,
        fsStrongSnapshot: true,
      ),
      directories: <String>{'/', '/Documents'},
      files: <String, Uint8List>{
        '/.hidden_meta': Uint8List.fromList('{} '.codeUnits),
        '/notes.md': Uint8List.fromList('# Hello world'.codeUnits),
      },
    );
  });

  tearDown(() async {
    await gateway.dispose();
  });

  testWidgets('hides dotfiles by default and reveals them when showHiddenFiles is enabled', (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createTestContainer(
      identity: identity,
      gateway: gateway,
      showHiddenFiles: false,
      onboardingCompleted: true,
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
          home: CloudDriveRootShell(
            autoConnectOnReady: true,
            enableShareIntentListener: false,
            enableConnectivityMonitor: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Documents'), findsOneWidget);
    expect(find.text('notes.md'), findsOneWidget);
    expect(find.text('.hidden_meta'), findsNothing);

    await container
        .read(settingsControllerProvider.notifier)
        .setShowHiddenFiles(true);
    await tester.pumpAndSettle();

    expect(find.text('.hidden_meta'), findsOneWidget);
  });

  testWidgets('CloudDriveApp switches MaterialApp.themeMode live between system, light, and dark', (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createTestContainer(
      identity: identity,
      gateway: gateway,
      onboardingCompleted: true,
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const CloudDriveApp(),
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));

    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.system,
    );

    await container
        .read(settingsControllerProvider.notifier)
        .setThemeMode(AppThemeMode.light);
    await tester.pump(const Duration(milliseconds: 100));
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.light,
    );

    await container
        .read(settingsControllerProvider.notifier)
        .setThemeMode(AppThemeMode.dark);
    await tester.pump(const Duration(milliseconds: 100));
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.dark,
    );

    await container
        .read(settingsControllerProvider.notifier)
        .setThemeMode(AppThemeMode.system);
    await tester.pump(const Duration(milliseconds: 100));
    expect(
      tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
      ThemeMode.system,
    );
  });

  testWidgets('sidebar and inspector default collapsed, inspector open keeps single-tap preview, settings drop username and jargon', (tester) async {
    final container = await _createTestContainer(
      identity: identity,
      gateway: gateway,
      onboardingCompleted: true,
    );
    addTearDown(container.dispose);

    tester.view.physicalSize = const Size(400, 840);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
          home: CloudDriveRootShell(
            autoConnectOnReady: true,
            enableShareIntentListener: false,
            enableConnectivityMonitor: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byType(NavigationBar), findsNothing);
    expect(find.byType(NavigationRail), findsNothing);
    expect(find.byKey(const Key('mobile_transfers_shortcut')), findsOneWidget);
    _assertNoSshPasswordFields(tester);

    await tester.tap(find.byKey(const Key('sidebar_toggle_button')));
    await tester.pumpAndSettle();
    expect(find.byType(Drawer), findsOneWidget);
    await tester.tap(find.byTooltip('收起侧边栏'));
    await tester.pumpAndSettle();

    tester.view.physicalSize = const Size(960, 640);
    await tester.pumpAndSettle();

    expect(find.byType(NavigationRail), findsNothing);
    expect(find.byType(FileInspectorPanel), findsNothing);
    expect(container.read(driveControllerProvider).isInspectorVisible, isFalse);
    expect(find.text('局域网直连'), findsOneWidget);

    await tester.tap(find.byKey(const Key('inspector_toggle_button')));
    await tester.pumpAndSettle();
    expect(find.byType(FileInspectorPanel), findsOneWidget);

    await tester.tap(find.text('notes.md').first);
    await tester.pumpAndSettle();
    expect(find.text('Hello world'), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('inspector_close_button')));
    await tester.pumpAndSettle();
    expect(find.byType(FileInspectorPanel), findsNothing);

    await tester.tap(find.byKey(const Key('sidebar_toggle_button')));
    await tester.pumpAndSettle();
    expect(find.byType(NavigationRail), findsOneWidget);

    await tester.tap(find.text('设置'));
    await tester.pumpAndSettle();
    _assertNoSshPasswordFields(tester);

    expect(find.byKey(const Key('sftp_username_field')), findsNothing);
    expect(find.byKey(const Key('theme_mode_segmented_button')), findsOneWidget);
    expect(find.textContaining('NET_CAPABILITY_NOT_VPN'), findsNothing);
    expect(find.textContaining('PBKDF2'), findsNothing);
    expect(find.textContaining('AES-256-GCM'), findsNothing);
    expect(find.textContaining('.sftp_endpoints.json'), findsNothing);

    final settingsScroll = find
        .descendant(
          of: find.byType(SettingsPage),
          matching: find.byType(Scrollable),
        )
        .first;
    await tester.scrollUntilVisible(
      find.byKey(const Key('lan_cache_add_field')),
      200,
      scrollable: settingsScroll,
    );
    await tester.enterText(
      find.byKey(const Key('lan_cache_add_field')),
      'nas.lan:8443',
    );
    await tester.ensureVisible(find.byKey(const Key('lan_cache_add_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('lan_cache_add_button')));
    await tester.pumpAndSettle();
    expect(
      container.read(settingsControllerProvider).requireValue.cachedLanEndpoints,
      contains('nas.lan:8443'),
    );

    await tester.scrollUntilVisible(
      find.text('设置打开密码'),
      200,
      scrollable: settingsScroll,
    );
    expect(find.text('设置打开密码'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.byKey(const Key('settings_copy_bundle_json_button')),
      200,
      scrollable: settingsScroll,
    );
    expect(find.byKey(const Key('settings_copy_cli_button')), findsOneWidget);

    await tester.tap(find.byTooltip('收起侧边栏').first);
    await tester.pumpAndSettle();
    expect(find.byType(NavigationRail), findsNothing);
  });

  testWidgets('AppLockGate in MaterialApp.builder masks & pops secondary preview route and calls lockAndZeroize', (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createTestContainer(
      identity: identity,
      gateway: gateway,
      onboardingCompleted: true,
      passcodeEnvelopeJson: unlockedEnvelopeJson,
      pqcPasscodeEnvelopeJson: unlockedPqcEnvelopeJson,
    );
    addTearDown(container.dispose);
    final navKey = container.read(rootNavigatorKeyProvider);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: MaterialApp(
          navigatorKey: navKey,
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

    await tester.enterText(
      find.byKey(const Key('app_lock_password_field')),
      'wrong',
    );
    await tester.tap(find.text('解锁并进入云盘'));
    for (var i = 0; i < 40; i++) {
      await tester.pump(const Duration(milliseconds: 20));
      if (find.textContaining('打开密码错误').evaluate().isNotEmpty) break;
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 25)));
    }
    await tester.pumpAndSettle();
    expect(find.text('应用已锁定'), findsOneWidget);
    expect(find.textContaining('打开密码错误'), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('app_lock_password_field')),
      'unlock99',
    );
    await tester.tap(find.text('解锁并进入云盘'));
    for (var i = 0; i < 40; i++) {
      await tester.pump(const Duration(milliseconds: 20));
      if (find.text('应用已锁定').evaluate().isEmpty) break;
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 25)));
    }
    await tester.pumpAndSettle();
    expect(find.text('应用已锁定'), findsNothing);
    expect(find.text('Documents'), findsOneWidget);

    await tester.tap(find.text('notes.md').first);
    await tester.pumpAndSettle();
    expect(find.text('Hello world'), findsOneWidget);

    final zeroizeBefore = gateway.lockAndZeroizeCalls;
    container.read(authKeyControllerProvider.notifier).lockNow();
    await tester.pumpAndSettle();

    expect(find.text('应用已锁定'), findsOneWidget);
    expect(find.text('Hello world'), findsNothing);
    expect(navKey.currentState?.canPop(), isFalse);
    expect(gateway.lockAndZeroizeCalls, greaterThan(zeroizeBefore));
  });

  testWidgets('first-launch wizard generates PQC dual keys, drops username field, and stays open until completed', (tester) async {
    tester.view.physicalSize = const Size(420, 920);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createTestContainer(
      identity: null,
      gateway: gateway,
      onboardingCompleted: false,
    );
    addTearDown(container.dispose);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
          home: CloudDriveRootShell(
            autoConnectOnReady: true,
            enableShareIntentListener: false,
            enableConnectivityMonitor: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('密钥与连接初始化'), findsOneWidget);
    expect(find.text('服务端用户名'), findsNothing);
    expect(find.byKey(const Key('wizard_lan_field')), findsOneWidget);
    expect(find.byKey(const Key('wizard_wan_field')), findsOneWidget);
    expect(find.byKey(const Key('wizard_spki_field')), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('wizard_lan_field')),
      '10.0.8.8:8443',
    );
    await tester.enterText(
      find.byKey(const Key('wizard_spki_field')),
      'b' * 64,
    );
    await tester.tap(find.byKey(const Key('wizard_generate_pqc_button')));
    await tester.pumpAndSettle();

    expect(find.text('本机密钥已安全就绪'), findsOneWidget);
    expect(find.byKey(const Key('wizard_copy_bundle_json_button')), findsOneWidget);
    expect(find.byKey(const Key('wizard_copy_cli_button')), findsOneWidget);
    await tester.scrollUntilVisible(
      find.byKey(const Key('wizard_complete_button')),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    _assertNoSshPasswordFields(tester);

    await tester.ensureVisible(find.byKey(const Key('wizard_complete_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('wizard_complete_button')));
    await tester.pumpAndSettle();

    expect(find.text('Documents'), findsOneWidget);
    expect(
      container.read(settingsControllerProvider).value?.onboardingCompleted,
      isTrue,
    );
    expect(
      container.read(settingsControllerProvider).value?.pqcServerSpkiSha256,
      'b' * 64,
    );
  });
}

void _assertNoSshPasswordFields(WidgetTester tester) {
  final textFields = tester.widgetList<TextField>(find.byType(TextField));
  for (final tf in textFields) {
    if (tf.key == const Key('app_lock_password_field')) {
      continue;
    }
    expect(
      tf.obscureText,
      isFalse,
      reason: 'Remote/connection password fields are strictly forbidden',
    );
    final label = (tf.decoration?.labelText ?? '').toLowerCase();
    final hint = (tf.decoration?.hintText ?? '').toLowerCase();
    expect(label.contains('ssh'), isFalse);
    expect(label.contains('密码'), isFalse);
    expect(label.contains('password'), isFalse);
    expect(hint.contains('密码'), isFalse);
    expect(hint.contains('password'), isFalse);
  }
}
