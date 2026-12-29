import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/app/cloud_drive_app.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/directory_picker_dialog.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/file_inspector_panel.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/in_memory_key_store.dart';

const _fastEnvelopeService = PasscodeKeyEnvelopeService(iterations: 10000);
const _testSpki =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

DevicePqcKeyBundle _testPqcBundle(int seedByte) {
  return DevicePqcKeyBundle(
    keyId: seedByte.toRadixString(16).padLeft(2, '0') * 16,
    ed25519SeedB64: base64Encode(List<int>.filled(32, seedByte)),
    ed25519PubB64: base64Encode(List<int>.filled(32, seedByte + 1)),
    mldsa65SeedB64: base64Encode(List<int>.filled(32, seedByte + 2)),
    mldsa65PubB64:
        base64Encode(List<int>.filled(kMldsa65PubKeyBytes, seedByte + 3)),
  );
}

final class _FaultyGateway extends FakeDriveGatewayAdapter {
  _FaultyGateway({
    super.initialSnapshot,
    super.principal,
    super.files,
    super.directories,
  });

  Object? listDirectoryError;
  List<GatewayFileEntry>? overrideListEntries;
  final Map<String, Object> renameErrors = <String, Object>{};

  @override
  Future<List<GatewayFileEntry>> listDirectory(String path) async {
    final err = listDirectoryError;
    if (err != null) {
      throw err;
    }
    final override = overrideListEntries;
    if (override != null) {
      listDirectoryCalls.add(path.isEmpty ? '/' : path);
      return override;
    }
    return super.listDirectory(path);
  }

  @override
  Future<void> renameEntry(String fromPath, String toPath) async {
    final err = renameErrors[fromPath];
    if (err != null) {
      renameCalls.add((fromPath: fromPath, toPath: toPath));
      throw err;
    }
    await super.renameEntry(fromPath, toPath);
  }
}

Future<ProviderContainer> _createContainer({
  required ClientEd25519Identity identity,
  required FakeDriveGatewayAdapter gateway,
  DriveViewMode viewMode = DriveViewMode.list,
}) async {
  SharedPreferences.setMockInitialValues(<String, Object>{
    SettingsRepository.keyOnboardingCompleted: true,
    SettingsRepository.keyCachedLanEndpoints: <String>['drive.example.test:8443'],
    SettingsRepository.keyPqcServerSpkiSha256: _testSpki,
    SettingsRepository.keyViewMode: viewMode.name,
  });
  final prefs = await SharedPreferences.getInstance();
  final store = InMemorySecureKeyStore(identity.privateKeyPem);
  final pqc = _testPqcBundle(0x52);
  await store.writePqcEd25519SeedB64(pqc.ed25519SeedB64);
  await store.writePqcMldsa65SeedB64(pqc.mldsa65SeedB64);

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

FakeDriveGatewayAdapter _buildGateway({
  Map<String, Uint8List>? files,
  Set<String>? directories,
}) {
  final pqc = _testPqcBundle(0x52);
  return FakeDriveGatewayAdapter(
    principal: AuthPrincipal(
      keyId: pqc.keyId,
      keyLabel: 'batch-move-test',
      spkiVerified: true,
      sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
    ),
    initialSnapshot: GatewayRouteSnapshot(
      state: GatewayConnectionState.lanDirect,
      epoch: 1,
      activeEndpoint: 'drive.example.test:8443',
      identityKey: '$_testSpki|${pqc.keyId}',
      negotiatedKexGroup: 'X25519MLKEM768',
      spkiVerified: true,
      serverMldsaVerified: true,
      fsStrongSnapshot: true,
    ),
    directories: directories ?? <String>{'/', '/archive', '/folder_a', '/folder_a/sub'},
    files: files ??
        <String, Uint8List>{
          '/alpha.txt': Uint8List.fromList(utf8.encode('alpha')),
          '/beta.txt': Uint8List.fromList(utf8.encode('beta')),
          '/folder_a/inside.txt': Uint8List.fromList(utf8.encode('inside')),
        },
  );
}

void main() {
  late ClientEd25519Identity identity;

  setUpAll(() async {
    identity = await const Ed25519KeyService().generateIdentity(
      deviceLabel: 'batch-move-test',
    );
  });

  testWidgets(
      'batch moves 2 files and 1 folder, blocks entering selected folder, refreshes once, and exits selection mode',
      (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final gateway = _buildGateway();
    addTearDown(gateway.dispose);
    final container = await _createContainer(identity: identity, gateway: gateway);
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

    await tester.longPress(find.text('alpha.txt'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('beta.txt'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('folder_a'));
    await tester.pumpAndSettle();

    expect(container.read(driveControllerProvider).selectedPaths, hasLength(3));

    gateway.listDirectoryCalls.clear();
    gateway.renameCalls.clear();

    await tester.tap(find.byKey(const Key('selection_batch_move_button')));
    await tester.pumpAndSettle();

    expect(find.text('移动已选 3 项到'), findsOneWidget);

    final dialog = find.byType(DirectoryPickerDialog);
    final blockedFolderTile = find.descendant(
      of: dialog,
      matching: find.widgetWithText(ListTile, 'folder_a'),
    );
    expect(tester.widget<ListTile>(blockedFolderTile).enabled, isFalse);

    await tester.tap(blockedFolderTile, warnIfMissed: false);
    await tester.pumpAndSettle();
    expect(find.descendant(of: dialog, matching: find.text('/')), findsOneWidget);
    expect(
      find.descendant(of: dialog, matching: find.text('/folder_a')),
      findsNothing,
    );

    await tester.tap(
      find.descendant(of: dialog, matching: find.text('archive')),
    );
    await tester.pumpAndSettle();
    gateway.listDirectoryCalls.clear();
    gateway.renameCalls.clear();
    await tester.tap(
      find.descendant(
        of: dialog,
        matching: find.widgetWithText(FilledButton, '移动到此处'),
      ),
    );
    await tester.pumpAndSettle();

    expect(gateway.renameCalls, hasLength(3));
    expect(gateway.files.containsKey('/archive/alpha.txt'), isTrue);
    expect(gateway.files.containsKey('/archive/beta.txt'), isTrue);
    expect(gateway.directories.contains('/archive/folder_a'), isTrue);
    expect(gateway.directories.contains('/archive/folder_a/sub'), isTrue);
    expect(gateway.files.containsKey('/archive/folder_a/inside.txt'), isTrue);
    expect(gateway.files.containsKey('/alpha.txt'), isFalse);
    expect(gateway.files.containsKey('/beta.txt'), isFalse);
    expect(gateway.directories.contains('/folder_a'), isFalse);

    // One target conflict pre-check plus one root directory refresh.
    expect(gateway.listDirectoryCalls, equals(<String>['/archive', '/']));
    expect(container.read(driveControllerProvider).selectedPaths, isEmpty);
    expect(container.read(driveControllerProvider).isSelectionMode, isFalse);
    expect(find.text('已将 3 项移动到 /archive'), findsOneWidget);
  });

  testWidgets(
      'skips name conflict without silent overwrite and keeps conflicting item selected',
      (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final existingArchiveBytes = Uint8List.fromList(utf8.encode('archive-orig'));
    final sourceConflictBytes = Uint8List.fromList(utf8.encode('source-new'));
    final gateway = _buildGateway(
      files: <String, Uint8List>{
        '/alpha.txt': sourceConflictBytes,
        '/beta.txt': Uint8List.fromList(utf8.encode('beta')),
        '/archive/alpha.txt': existingArchiveBytes,
      },
      directories: <String>{'/', '/archive'},
    );
    addTearDown(gateway.dispose);
    final container = await _createContainer(identity: identity, gateway: gateway);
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

    await tester.longPress(find.text('alpha.txt'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('beta.txt'));
    await tester.pumpAndSettle();

    gateway.listDirectoryCalls.clear();
    gateway.renameCalls.clear();

    await tester.tap(find.byKey(const Key('selection_batch_move_button')));
    await tester.pumpAndSettle();
    final dialog = find.byType(DirectoryPickerDialog);
    await tester.tap(find.descendant(of: dialog, matching: find.text('archive')));
    await tester.pumpAndSettle();
    gateway.listDirectoryCalls.clear();
    gateway.renameCalls.clear();
    await tester.tap(
      find.descendant(
        of: dialog,
        matching: find.widgetWithText(FilledButton, '移动到此处'),
      ),
    );
    await tester.pumpAndSettle();

    expect(gateway.files['/archive/alpha.txt'], existingArchiveBytes);
    expect(gateway.files['/alpha.txt'], sourceConflictBytes);
    expect(gateway.files.containsKey('/archive/beta.txt'), isTrue);
    expect(gateway.files.containsKey('/beta.txt'), isFalse);
    expect(gateway.renameCalls, hasLength(1));
    expect(gateway.listDirectoryCalls, equals(<String>['/archive', '/']));

    expect(
      container.read(driveControllerProvider).selectedPaths,
      equals(<String>{'/alpha.txt'}),
    );
    expect(find.textContaining('已移动 1 项，1 项未移动'), findsOneWidget);
    expect(find.textContaining('目标目录已存在同名项「alpha.txt」'), findsOneWidget);
  });

  testWidgets(
      'cancelling directory picker performs zero renames and preserves selection',
      (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final gateway = _buildGateway();
    addTearDown(gateway.dispose);
    final container = await _createContainer(identity: identity, gateway: gateway);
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

    await tester.longPress(find.text('alpha.txt'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('beta.txt'));
    await tester.pumpAndSettle();

    gateway.renameCalls.clear();
    await tester.tap(find.byKey(const Key('selection_batch_move_button')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byType(DirectoryPickerDialog),
        matching: find.widgetWithText(TextButton, '取消'),
      ),
    );
    await tester.pumpAndSettle();

    expect(gateway.renameCalls, isEmpty);
    expect(
      container.read(driveControllerProvider).selectedPaths,
      equals(<String>{'/alpha.txt', '/beta.txt'}),
    );
  });

  testWidgets(
      'single-entry move works via three-dot menu and tablet inspector panel',
      (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final gateway = _buildGateway();
    addTearDown(gateway.dispose);
    final container = await _createContainer(identity: identity, gateway: gateway);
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

    // 1. Move alpha.txt via row three-dot menu.
    final alphaTile = find.widgetWithText(ListTile, 'alpha.txt');
    await tester.tap(
      find.descendant(of: alphaTile, matching: find.byType(PopupMenuButton<String>)),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('移动'));
    await tester.pumpAndSettle();
    expect(find.text('移动「alpha.txt」到'), findsOneWidget);
    final menuDialog = find.byType(DirectoryPickerDialog);
    await tester.tap(
      find.descendant(of: menuDialog, matching: find.text('archive')),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: menuDialog,
        matching: find.widgetWithText(FilledButton, '移动到此处'),
      ),
    );
    await tester.pumpAndSettle();
    expect(gateway.files.containsKey('/archive/alpha.txt'), isTrue);
    expect(gateway.files.containsKey('/alpha.txt'), isFalse);

    // 2. Move beta.txt via tablet right inspector panel and confirm inspector clears.
    final betaEntry = container
        .read(driveControllerProvider)
        .entries
        .firstWhere((e) => e.name == 'beta.txt');
    container.read(driveControllerProvider.notifier).inspectAndShow(betaEntry);
    await tester.pumpAndSettle();

    final inspectorScroll = find
        .descendant(
          of: find.byType(FileInspectorPanel),
          matching: find.byType(Scrollable),
        )
        .first;
    final inspectorMoveBtn = find.descendant(
      of: find.byType(FileInspectorPanel),
      matching: find.text('移动'),
    );
    await tester.scrollUntilVisible(
      inspectorMoveBtn,
      150,
      scrollable: inspectorScroll,
    );
    await tester.ensureVisible(inspectorMoveBtn);
    await tester.pumpAndSettle();
    await tester.tap(inspectorMoveBtn);
    await tester.pumpAndSettle();
    expect(find.text('移动「beta.txt」到'), findsOneWidget);
    final inspectorDialog = find.byType(DirectoryPickerDialog);
    await tester.tap(
      find.descendant(of: inspectorDialog, matching: find.text('archive')),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: inspectorDialog,
        matching: find.widgetWithText(FilledButton, '移动到此处'),
      ),
    );
    await tester.pumpAndSettle();

    expect(gateway.files.containsKey('/archive/beta.txt'), isTrue);
    expect(gateway.files.containsKey('/beta.txt'), isFalse);
    expect(container.read(driveControllerProvider).inspectorPath, isNull);
  });

  testWidgets(
      'DirectoryPickerDialog disables confirm button when current path is excluded',
      (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: DirectoryPickerDialog(
            title: '移动文件夹',
            initialPath: '/folder_a/sub',
            excludedDirectoryPaths: const <String>{'/folder_a'},
            loadDirectory: (_) async => const <RemoteFileEntry>[],
            confirmLabel: '移动到此处',
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('不可移动到所选文件夹自身或其子目录'), findsOneWidget);
    final confirmBtn = tester.widget<FilledButton>(
      find.widgetWithText(FilledButton, '移动到此处'),
    );
    expect(confirmBtn.onPressed, isNull);
  });

  test('DriveController.moveEntries guards loops, same-dir skip, prefix siblings, target list failure, and partial rename failure',
      () async {
    final pqc = _testPqcBundle(0x52);
    final gateway = _FaultyGateway(
      principal: AuthPrincipal(
        keyId: pqc.keyId,
        keyLabel: 'unit-test',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      initialSnapshot: GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: 'drive.example.test:8443',
        identityKey: '$_testSpki|${pqc.keyId}',
        negotiatedKexGroup: 'X25519MLKEM768',
        spkiVerified: true,
        serverMldsaVerified: true,
        fsStrongSnapshot: true,
      ),
      directories: <String>{'/', '/folder_a', '/folder_a/sub', '/folder_a_copy', '/archive'},
      files: <String, Uint8List>{
        '/a.txt': Uint8List.fromList(utf8.encode('a')),
        '/b.txt': Uint8List.fromList(utf8.encode('b')),
      },
    );
    addTearDown(gateway.dispose);
    final container = await _createContainer(identity: identity, gateway: gateway);
    addTearDown(container.dispose);

    final ctrl = container.read(driveControllerProvider.notifier);
    await ctrl.navigateTo('/');

    const folderA = RemoteFileEntry(
      name: 'folder_a',
      fullPath: '/folder_a',
      isDirectory: true,
      sizeBytes: null,
    );
    const fileA = RemoteFileEntry(
      name: 'a.txt',
      fullPath: '/a.txt',
      isDirectory: false,
      sizeBytes: 1,
    );
    const fileB = RemoteFileEntry(
      name: 'b.txt',
      fullPath: '/b.txt',
      isDirectory: false,
      sizeBytes: 1,
    );

    // 1. Root, exact self, and descendant moves rejected without rename.
    const rootEntry = RemoteFileEntry(
      name: '/',
      fullPath: '/',
      isDirectory: true,
      sizeBytes: null,
    );
    final rootRes = await ctrl.moveEntries(const <RemoteFileEntry>[rootEntry], '/archive');
    expect(rootRes.hasFailures, isTrue);
    expect(rootRes.movedCount, 0);
    expect(rootRes.failedDetails.single, contains('不能将「/」移动到自身或其子目录'));
    expect(gateway.renameCalls, isEmpty);

    ctrl.toggleSelection('/folder_a');
    final exactSelfRes = await ctrl.moveEntries(const <RemoteFileEntry>[folderA], '/folder_a');
    expect(exactSelfRes.hasFailures, isTrue);
    expect(exactSelfRes.movedCount, 0);
    expect(exactSelfRes.failedDetails.single, contains('不能将「folder_a」移动到自身或其子目录'));
    expect(gateway.renameCalls, isEmpty);

    final selfRes = await ctrl.moveEntries(const <RemoteFileEntry>[folderA], '/folder_a/sub');
    expect(selfRes.hasFailures, isTrue);
    expect(selfRes.movedCount, 0);
    expect(selfRes.failedDetails.single, contains('不能将「folder_a」移动到自身或其子目录'));
    expect(gateway.renameCalls, isEmpty);
    expect(container.read(driveControllerProvider).selectedPaths, equals(<String>{'/folder_a'}));

    // 2. Sibling folder sharing prefix (/folder_a_copy) is allowed.
    final siblingRes = await ctrl.moveEntries(const <RemoteFileEntry>[folderA], '/folder_a_copy');
    expect(siblingRes.hasFailures, isFalse);
    expect(siblingRes.movedCount, 1);
    expect(gateway.directories.contains('/folder_a_copy/folder_a'), isTrue);

    // 3. Same-directory move skips without rename or refresh and clears only submitted selection.
    ctrl.toggleSelection('/a.txt');
    ctrl.toggleSelection('/b.txt');
    gateway.listDirectoryCalls.clear();
    gateway.renameCalls.clear();
    final sameRes = await ctrl.moveEntries(const <RemoteFileEntry>[fileA], '/');
    expect(sameRes.hasFailures, isFalse);
    expect(sameRes.movedCount, 0);
    expect(sameRes.skippedSameDirCount, 1);
    expect(gateway.listDirectoryCalls, isEmpty);
    expect(gateway.renameCalls, isEmpty);
    expect(container.read(driveControllerProvider).selectedPaths, equals(<String>{'/b.txt'}));
    ctrl.clearSelection();

    // 4. Target directory listDirectory error and malformed entry metadata fail closed.
    ctrl.toggleSelection('/a.txt');
    gateway.listDirectoryError = StateError('network down');
    final listErrRes = await ctrl.moveEntries(const <RemoteFileEntry>[fileA], '/archive');
    expect(listErrRes.hasFailures, isTrue);
    expect(listErrRes.movedCount, 0);
    expect(gateway.renameCalls, isEmpty);
    expect(container.read(driveControllerProvider).selectedPaths, equals(<String>{'/a.txt'}));
    gateway.listDirectoryError = null;

    gateway.overrideListEntries = const <GatewayFileEntry>[
      GatewayFileEntry(
        name: 'mismatch.txt',
        relPath: '/archive/other.txt',
        isDir: false,
        sizeBytes: 1,
      ),
    ];
    final badMetaRes = await ctrl.moveEntries(const <RemoteFileEntry>[fileA], '/archive');
    expect(badMetaRes.hasFailures, isTrue);
    expect(badMetaRes.movedCount, 0);
    expect(gateway.renameCalls, isEmpty);
    gateway.overrideListEntries = null;

    // 5. Partial rename failure moves healthy entry (deduping normalized duplicates), refreshes once, keeps failed item selected.
    ctrl.toggleSelection('/b.txt');
    gateway.listDirectoryCalls.clear();
    gateway.renameCalls.clear();
    gateway.renameErrors['/a.txt'] = StateError('permission denied');
    const dupFileB = RemoteFileEntry(
      name: 'b.txt',
      fullPath: '/./b.txt',
      isDirectory: false,
      sizeBytes: 1,
    );
    final partialRes = await ctrl.moveEntries(
      const <RemoteFileEntry>[fileA, fileB, dupFileB],
      '/archive',
    );
    expect(partialRes.movedCount, 1);
    expect(partialRes.hasFailures, isTrue);
    expect(gateway.files.containsKey('/archive/b.txt'), isTrue);
    expect(gateway.files.containsKey('/a.txt'), isTrue);
    expect(gateway.listDirectoryCalls, equals(<String>['/archive', '/']));
    expect(container.read(driveControllerProvider).selectedPaths, equals(<String>{'/a.txt'}));

    // 6. IdentityChangedException during rename is rethrown immediately without attempting later items.
    gateway.renameCalls.clear();
    gateway.renameErrors['/a.txt'] = const IdentityChangedException();
    await expectLater(
      ctrl.moveEntries(const <RemoteFileEntry>[fileA], '/archive'),
      throwsA(isA<IdentityChangedException>()),
    );
    expect(gateway.renameCalls, hasLength(1));
  });
}
