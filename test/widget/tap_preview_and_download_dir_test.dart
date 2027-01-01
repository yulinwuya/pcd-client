import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/app/cloud_drive_app.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/file_inspector_panel.dart';
import 'package:sftp_cloud_drive/features/preview/application/preview_providers.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/image_gallery_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/text_preview_page.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/data/download_directory_bridge.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_task.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/in_memory_key_store.dart';

const _fastEnvelopeService = PasscodeKeyEnvelopeService(iterations: 10000);

final class _FakeDownloadDirectoryBridge implements DownloadDirectoryBridge {
  DownloadDestination? nextDestination;
  int pickCalls = 0;
  Object? exportError;
  final List<String> releasedTreeUris = <String>[];

  @override
  Future<DownloadDestination?> pickDirectory({String? initialTreeUri}) async {
    pickCalls++;
    return nextDestination;
  }

  @override
  Future<({String exportedUri, String fileName, String displayName})>
      exportFileToTree({
    required String exportId,
    required String sourcePath,
    required String treeUri,
    required String fileName,
    String? mimeType,
  }) async {
    final err = exportError;
    if (err != null) throw err;
    throw UnimplementedError('SAF export runs on Android native channel');
  }

  @override
  Future<void> cancelExport(String exportId) async {}

  @override
  Future<void> releaseTreeUri(String treeUri) async {
    releasedTreeUris.add(treeUri);
  }
}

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

final Uint8List _onePixelPng = base64Decode(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
);

Future<void> _waitForFinishedTasks(
  WidgetTester tester,
  ProviderContainer container,
  int expectedCount,
) async {
  for (var i = 0; i < 40; i++) {
    await tester.pump(const Duration(milliseconds: 50));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 25)),
    );
    final tasks = container.read(transferControllerProvider);
    if (tasks.length == expectedCount && tasks.every((t) => t.isFinished)) {
      await tester.pumpAndSettle();
      return;
    }
  }
  await tester.pump();
  final snacks = find.byType(SnackBar);
  if (snacks.evaluate().isNotEmpty) {
    final texts = find.descendant(of: snacks, matching: find.byType(Text));
    final msgs = texts
        .evaluate()
        .map((e) => (e.widget as Text).data ?? '')
        .toList();
    // ignore: avoid_print
    print('DEBUG_SNACKBAR: $msgs');
  }
}

Future<ProviderContainer> _createContainer({
  required ClientEd25519Identity identity,
  required FakeDriveGatewayAdapter gateway,
  required _FakeDownloadDirectoryBridge dirBridge,
  required DiskLruPreviewCache previewCache,
  DriveViewMode viewMode = DriveViewMode.grid,
}) async {
  const spki =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  SharedPreferences.setMockInitialValues(<String, Object>{
    SettingsRepository.keyOnboardingCompleted: true,
    SettingsRepository.keyCachedLanEndpoints: <String>['192.168.1.6:8443'],
    SettingsRepository.keyPqcServerSpkiSha256: spki,
    SettingsRepository.keyViewMode: viewMode.name,
  });
  final prefs = await SharedPreferences.getInstance();
  final store = InMemorySecureKeyStore(identity.privateKeyPem);
  final pqc = _testPqcBundle(0x41);
  await store.writePqcEd25519SeedB64(pqc.ed25519SeedB64);
  await store.writePqcMldsa65SeedB64(pqc.mldsa65SeedB64);

  return ProviderContainer(
    retry: (_, _) => null,
    overrides: [
      secureKeyStoreProvider.overrideWithValue(store),
      passcodeEnvelopeServiceProvider.overrideWithValue(_fastEnvelopeService),
      settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
      driveGatewayAdapterProvider.overrideWithValue(gateway),
      downloadDirectoryBridgeProvider.overrideWithValue(dirBridge),
      imagePreviewCacheProvider.overrideWith((ref) async => previewCache),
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
  late FakeDriveGatewayAdapter gateway;
  late _FakeDownloadDirectoryBridge dirBridge;
  late Uint8List apkBytes;
  late Directory customDownloadDir;
  late Directory previewCacheDir;
  late DiskLruPreviewCache previewCache;

  setUpAll(() async {
    identity = await const Ed25519KeyService().generateIdentity(
      deviceLabel: 'ux-test',
    );
  });

  setUp(() async {
    final pqc = _testPqcBundle(0x41);
    const spki =
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    apkBytes = Uint8List.fromList(utf8.encode('PK-fake-apk-payload-v1.3.0'));
    customDownloadDir =
        Directory.systemTemp.createTempSync('pcd_custom_dl_test_');
    previewCacheDir =
        Directory.systemTemp.createTempSync('pcd_preview_cache_test_');
    previewCache = DiskLruPreviewCache(cacheDirectory: previewCacheDir);
    await previewCache.init();
    dirBridge = _FakeDownloadDirectoryBridge();
    gateway = FakeDriveGatewayAdapter(
      principal: AuthPrincipal(
        keyId: pqc.keyId,
        keyLabel: 'ux-test',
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
      directories: <String>{'/'},
      files: <String, Uint8List>{
        '/app.apk': apkBytes,
        '/notes.md': Uint8List.fromList(utf8.encode('# Previewable note')),
        '/photo.png': _onePixelPng,
      },
    );
  });

  tearDown(() async {
    await gateway.dispose();
    if (customDownloadDir.existsSync()) {
      customDownloadDir.deleteSync(recursive: true);
    }
    if (previewCacheDir.existsSync()) {
      previewCacheDir.deleteSync(recursive: true);
    }
  });

  testWidgets(
      'tapping unsupported .apk opens inspector without downloading and respects directory picker cancel/confirm',
      (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createContainer(
      identity: identity,
      gateway: gateway,
      dirBridge: dirBridge,
      previewCache: previewCache,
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

    // 1. Single-tap on .apk opens detail bottom sheet instead of auto-downloading.
    await tester.tap(find.text('app.apk').first);
    await tester.pumpAndSettle();

    expect(container.read(transferControllerProvider), isEmpty);
    expect(find.byType(FileInspectorPanel), findsOneWidget);
    expect(find.text('在线预览'), findsNothing);
    expect(find.text('当前文件格式暂不支持在线预览'), findsOneWidget);
    final primaryBtn = find.descendant(
      of: find.byType(FileInspectorPanel),
      matching: find.widgetWithText(FilledButton, '下载到本地'),
    );
    expect(primaryBtn, findsOneWidget);

    // 2. Cancelling directory picker leaves transfer queue empty.
    dirBridge.nextDestination = null;
    await tester.tap(primaryBtn);
    await tester.pumpAndSettle();
    expect(dirBridge.pickCalls, 1);
    expect(container.read(transferControllerProvider), isEmpty);

    // 3. Choosing a target directory downloads the file there with exact bytes.
    await tester.tap(find.text('app.apk').first);
    await tester.pumpAndSettle();
    dirBridge.nextDestination = DownloadDestination(
      uriOrPath: customDownloadDir.path,
      displayName: 'APK',
    );
    await tester.tap(
      find.descendant(
        of: find.byType(FileInspectorPanel),
        matching: find.widgetWithText(FilledButton, '下载到本地'),
      ),
    );
    await _waitForFinishedTasks(tester, container, 1);

    expect(dirBridge.pickCalls, 2);
    final task = container.read(transferControllerProvider).single;
    expect(task.status, TransferStatus.completed);
    final savedFile = File(p.join(customDownloadDir.path, 'app.apk'));
    expect(task.localPath, savedFile.path);
    expect(savedFile.existsSync(), isTrue);
    expect(savedFile.readAsBytesSync(), apkBytes);

    // 4. Existing file at destination is preserved (deduplicated to app (1).apk).
    await tester.tap(find.text('app.apk').first);
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byType(FileInspectorPanel),
        matching: find.widgetWithText(FilledButton, '下载到本地'),
      ),
    );
    await _waitForFinishedTasks(tester, container, 2);
    final dedupFile = File(p.join(customDownloadDir.path, 'app (1).apk'));
    expect(dedupFile.existsSync(), isTrue);
    expect(dedupFile.readAsBytesSync(), apkBytes);
  });

  testWidgets(
      'tablet tapping .apk expands right inspector; tapping .png and .md still opens preview pages directly',
      (tester) async {
    tester.view.physicalSize = const Size(960, 640);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createContainer(
      identity: identity,
      gateway: gateway,
      dirBridge: dirBridge,
      previewCache: previewCache,
      viewMode: DriveViewMode.list,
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

    await tester.tap(find.text('app.apk').first);
    await tester.pumpAndSettle();
    expect(container.read(transferControllerProvider), isEmpty);
    expect(find.byType(FileInspectorPanel), findsOneWidget);
    expect(find.text('在线预览'), findsNothing);
    expect(find.text('当前文件格式暂不支持在线预览'), findsOneWidget);

    await tester.tap(find.text('notes.md').first);
    await tester.pumpAndSettle();
    expect(find.byType(TextPreviewPage), findsOneWidget);
    await tester.pageBack();
    await tester.pumpAndSettle();

    await tester.tap(find.text('photo.png').first);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(ImageGalleryPage), findsOneWidget);
  });

  testWidgets(
      'batch download prompts for directory once and saves selected files into that folder',
      (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final container = await _createContainer(
      identity: identity,
      gateway: gateway,
      dirBridge: dirBridge,
      previewCache: previewCache,
      viewMode: DriveViewMode.list,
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

    await tester.longPress(find.text('app.apk').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('notes.md').first);
    await tester.pumpAndSettle();

    dirBridge.nextDestination = DownloadDestination(
      uriOrPath: customDownloadDir.path,
      displayName: 'BatchDir',
    );
    await tester.tap(find.byTooltip('批量下载'));
    await _waitForFinishedTasks(tester, container, 2);

    expect(dirBridge.pickCalls, 1);
    final tasks = container.read(transferControllerProvider);
    expect(tasks, hasLength(2));
    expect(tasks.every((t) => t.status == TransferStatus.completed), isTrue);
    expect(File(p.join(customDownloadDir.path, 'app.apk')).existsSync(), isTrue);
    expect(File(p.join(customDownloadDir.path, 'notes.md')).existsSync(), isTrue);
  });

  test('SAF EXPORT_CANCELLED maps to TransferStatus.cancelled instead of failed',
      () async {
    dirBridge.exportError = PlatformException(
      code: 'EXPORT_CANCELLED',
      message: 'Export cancelled',
    );
    final container = await _createContainer(
      identity: identity,
      gateway: gateway,
      dirBridge: dirBridge,
      previewCache: previewCache,
    );
    addTearDown(container.dispose);

    final entry = RemoteFileEntry(
      name: 'app.apk',
      fullPath: '/app.apk',
      isDirectory: false,
      sizeBytes: apkBytes.length,
    );
    await container.read(transferControllerProvider.notifier).enqueueDownload(
          entry,
          destination: const DownloadDestination(
            uriOrPath: 'content://com.android.externalstorage.documents/tree/primary%3ADownload',
            displayName: 'Download',
            isSafTree: true,
          ),
        );
    final deadline = DateTime.now().add(const Duration(seconds: 5));
    while (DateTime.now().isBefore(deadline)) {
      final tasks = container.read(transferControllerProvider);
      if (tasks.isNotEmpty && tasks.single.isFinished) break;
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(container.read(transferControllerProvider).single.status,
        TransferStatus.cancelled);
  });

  testWidgets(
      'switching default download tree keeps treeUri grant needed by failed SAF task',
      (tester) async {
    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    const treeX =
        'content://com.android.externalstorage.documents/tree/primary%3ADirX';
    const treeY =
        'content://com.android.externalstorage.documents/tree/primary%3ADirY';
    dirBridge.exportError = PlatformException(
      code: 'EXPORT_FAILED',
      message: 'temporary write failure',
    );
    final container = await _createContainer(
      identity: identity,
      gateway: gateway,
      dirBridge: dirBridge,
      previewCache: previewCache,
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

    final entry = RemoteFileEntry(
      name: 'app.apk',
      fullPath: '/app.apk',
      isDirectory: false,
      sizeBytes: apkBytes.length,
    );
    await tester.runAsync(() async {
      await container.read(settingsRepositoryProvider).saveLastDownloadTreeUri(treeX);
      await container.read(transferControllerProvider.notifier).enqueueDownload(
            entry,
            destination: const DownloadDestination(
              uriOrPath: treeX,
              displayName: 'DirX',
              isSafTree: true,
            ),
          );
    });
    await _waitForFinishedTasks(tester, container, 1);
    expect(container.read(transferControllerProvider).single.status,
        TransferStatus.failed);

    // Trigger another download selecting treeY; treeX must stay granted for retry.
    dirBridge.nextDestination = const DownloadDestination(
      uriOrPath: treeY,
      displayName: 'DirY',
      isSafTree: true,
    );
    await tester.tap(find.text('app.apk').first);
    await tester.pumpAndSettle();
    final primaryBtn = find.descendant(
      of: find.byType(FileInspectorPanel),
      matching: find.widgetWithText(FilledButton, '下载到本地'),
    );
    await tester.tap(primaryBtn);
    await _waitForFinishedTasks(tester, container, 2);
    expect(dirBridge.releasedTreeUris, isNot(contains(treeX)));
  });
}
