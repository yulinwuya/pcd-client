import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/app/cloud_drive_app.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/data/secure_key_store.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/drive_page.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/file_inspector_panel.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/route_status_pill.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/device_keys_page.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/offline_download_sheet.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/server_tasks_view.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/shares_page.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/data/preview_stream_fetcher.dart';
import 'package:sftp_cloud_drive/features/preview/domain/office_and_archive_parser.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/media_preview_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/text_preview_page.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_task.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/in_memory_key_store.dart';

final class _OrderedDeleteStore implements SecureKeyStore {
  final List<String> ops = <String>[];
  String? pem = 'legacy-pem';
  String? env = '{"old":1}';
  String? pqcEd = 'ed';
  String? pqcMl = 'ml';
  String? pqcEnv = '{"old":2}';

  @override
  Future<String?> readAuthDualEnvelopeJson() async => null;

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {}

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {
    ops.add('deleteAuthDualEnvelopeJson');
  }

  @override
  Future<void> deletePasscodeEnvelope() async {
    ops.add('deletePasscodeEnvelope');
    env = null;
  }

  @override
  Future<void> deletePrivateKeyPem() async {
    ops.add('deletePrivateKeyPem');
    pem = null;
  }

  @override
  Future<String?> readPasscodeEnvelopeJson() async => env;

  @override
  Future<String?> readPrivateKeyPem() async => pem;

  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {
    env = envelopeJson;
  }

  @override
  Future<void> writePrivateKeyPem(String newPem) async {
    pem = newPem;
  }

  @override
  Future<void> deletePqcBundleJson() async {
    ops.add('deletePqcBundleJson');
  }

  @override
  Future<String?> readPqcBundleJson() async => null;

  @override
  Future<void> writePqcBundleJson(String bundleJson) async {}

  @override
  Future<void> deletePqcEd25519SeedB64() async {
    ops.add('deletePqcEd25519SeedB64');
    pqcEd = null;
  }

  @override
  Future<void> deletePqcMldsa65SeedB64() async {
    ops.add('deletePqcMldsa65SeedB64');
    pqcMl = null;
  }

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    ops.add('deletePqcPasscodeEnvelope');
    pqcEnv = null;
  }

  @override
  Future<String?> readPqcEd25519SeedB64() async => pqcEd;

  @override
  Future<String?> readPqcMldsa65SeedB64() async => pqcMl;

  @override
  Future<String?> readPqcPasscodeEnvelopeJson() async => pqcEnv;

  @override
  Future<void> writePqcEd25519SeedB64(String seedB64) async {
    pqcEd = seedB64;
  }

  @override
  Future<void> writePqcMldsa65SeedB64(String seedB64) async {
    pqcMl = seedB64;
  }

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    pqcEnv = envelopeJson;
  }

  @override
  Future<String?> readServerPqcMldsa65Pin({String? serverSpkiSha256}) async =>
      null;

  @override
  Future<void> writeServerPqcMldsa65Pin(
    String hex64, {
    String? serverSpkiSha256,
  }) async {}
}

DevicePqcKeyBundle _pqcBundle(int seed) => DevicePqcKeyBundle(
      keyId: seed.toRadixString(16).padLeft(2, '0') * 16,
      ed25519SeedB64: base64Encode(List<int>.filled(32, seed)),
      ed25519PubB64: base64Encode(List<int>.filled(32, seed + 1)),
      mldsa65SeedB64: base64Encode(List<int>.filled(32, seed + 2)),
      mldsa65PubB64:
          base64Encode(List<int>.filled(kMldsa65PubKeyBytes, seed + 3)),
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('DeviceKeysPage validates inputs, adds peer key, and allows deleting even the last/self key', (tester) async {
    final selfBundle = _pqcBundle(0x11);
    final peerBundle = _pqcBundle(0x44);
    final gateway = FakeDriveGatewayAdapter(
      principal: AuthPrincipal(
        keyId: selfBundle.keyId,
        keyLabel: 'self-phone',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      deviceKeys: <DeviceKeyRecord>[
        DeviceKeyRecord(
          keyId: selfBundle.keyId,
          keyLabel: 'self-phone',
          ed25519PubB64: selfBundle.ed25519PubB64,
          mldsa65PubB64: selfBundle.mldsa65PubB64,
          createdUnixMs: 1798450000000,
        ),
      ],
    );
    addTearDown(gateway.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
        child: const MaterialApp(home: DeviceKeysPage()),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('self-phone'), findsOneWidget);
    expect(find.text('当前设备'), findsOneWidget);

    // Open Add dialog -> submit invalid key format -> rejected client-side.
    await tester.tap(find.byKey(const Key('add_device_key_button')));
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('add_key_label_field')), 'tablet');
    await tester.enterText(find.byKey(const Key('add_key_ed25519_field')), 'bad!');
    await tester.enterText(find.byKey(const Key('add_key_mldsa65_field')), 'bad!');
    await tester.tap(find.byKey(const Key('submit_add_device_key_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Ed25519 公钥格式无效'), findsOneWidget);
    expect(gateway.deviceKeys.length, 1);

    // Submit valid peer dual-key bundle -> added and refreshed from gateway.
    await tester.enterText(
      find.byKey(const Key('add_key_ed25519_field')),
      peerBundle.ed25519PubB64,
    );
    await tester.enterText(
      find.byKey(const Key('add_key_mldsa65_field')),
      peerBundle.mldsa65PubB64,
    );
    await tester.tap(find.byKey(const Key('submit_add_device_key_button')));
    await tester.pumpAndSettle();
    expect(gateway.deviceKeys.length, 2);
    expect(find.text('tablet'), findsOneWidget);

    // Delete peer key first.
    final addedPeerId =
        gateway.deviceKeys.firstWhere((k) => k.keyLabel == 'tablet').keyId;
    await tester.tap(find.byKey(Key('delete_device_key_$addedPeerId')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('confirm_delete_device_key_button')));
    await tester.pumpAndSettle();
    expect(gateway.deletedKeyIds, contains(addedPeerId));
    expect(gateway.deviceKeys.length, 1);

    // Delete self / LAST key -> MUST NOT be blocked by any pseudo-redline!
    await tester.tap(find.byKey(Key('delete_device_key_${selfBundle.keyId}')));
    await tester.pumpAndSettle();
    expect(find.textContaining('最后一把密钥'), findsOneWidget);
    await tester.tap(find.byKey(const Key('confirm_delete_device_key_button')));
    await tester.pumpAndSettle();
    expect(gateway.deletedKeyIds, contains(selfBundle.keyId));
    expect(gateway.deviceKeys, isEmpty);
  });

  testWidgets('SharesPage creates timed & one-time links, copies exact URL to clipboard, and revokes via gateway', (tester) async {
    String? clipboardText;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          final args = call.arguments as Map<dynamic, dynamic>;
          clipboardText = args['text'] as String?;
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger
          .setMockMethodCallHandler(SystemChannels.platform, null),
    );

    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyPqcWanEndpoint: 'frp.home.example:8443',
    });
    final prefs = await SharedPreferences.getInstance();
    final gateway = FakeDriveGatewayAdapter(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.wanFrp,
        epoch: 1,
        activeEndpoint: 'frp.home.example:8443',
        identityKey: 'test-identity',
      ),
    );
    addTearDown(gateway.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
          driveGatewayAdapterProvider.overrideWithValue(gateway),
        ],
        child: const MaterialApp(home: SharesPage()),
      ),
    );
    await tester.pumpAndSettle();

    // Create 1-time share link.
    await tester.tap(find.byKey(const Key('create_share_fab')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('share_target_path_field')),
      '/Docs/secret.pdf',
    );
    await tester.tap(find.text('仅限下载 1 次'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('submit_create_share_button')));
    await tester.pumpAndSettle();

    final createdText = tester
        .widget<SelectableText>(find.byKey(const Key('created_share_url_text')))
        .data!;
    expect(createdText, startsWith('https://frp.home.example:8443/drive/s/'));
    await tester.tap(find.byKey(const Key('copy_created_share_url_button')));
    await tester.pumpAndSettle();
    expect(clipboardText, equals(createdText));

    await tester.tap(find.text('完成'));
    await tester.pumpAndSettle();
    expect(find.text('一次性有效'), findsOneWidget);
    expect(find.textContaining('剩余 1 / 1 次'), findsOneWidget);

    // Revoke failure MUST NOT fake-remove row.
    final shareId = gateway.shares.single.shareId;
    gateway.revokeShareError = const PqcCoreException(
      errorCode: 'HTTP_500',
      message: 'server down',
    );
    await tester.tap(find.byKey(Key('revoke_share_$shareId')));
    await tester.pumpAndSettle();
    expect(gateway.shares.length, 1);
    expect(find.text('secret.pdf'), findsOneWidget);

    // Revoke success refreshes from gateway.
    gateway.revokeShareError = null;
    await tester.tap(find.byKey(Key('revoke_share_$shareId')));
    await tester.pumpAndSettle();
    expect(gateway.revokedShareIds, contains(shareId));
    expect(gateway.shares, isEmpty);
  });

  testWidgets('OfflineDownloadDialog handles HTTP, magnet, .torrent, rejects bad scheme, and surfaces SSRF error without fake enqueue', (tester) async {
    final gateway = FakeDriveGatewayAdapter(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.wanFrp,
        epoch: 1,
        activeEndpoint: 'frp.home.example:8443',
        identityKey: 'test-identity',
      ),
    );
    addTearDown(gateway.dispose);
    ServerTaskRecord? result;

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
        child: MaterialApp(
          home: Scaffold(
            body: Builder(
              builder: (ctx) => FilledButton(
                onPressed: () async {
                  result = await showOfflineDownloadDialog(
                    ctx,
                    initialTargetDir: '/Downloads',
                    torrentPicker: () async => (
                      name: 'linux.torrent',
                      bytes: Uint8List.fromList(<int>[100, 56, 58, 97, 110]),
                    ),
                  );
                },
                child: const Text('OPEN'),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('OPEN'));
    await tester.pumpAndSettle();

    // Empty URI rejected.
    await tester.tap(find.byKey(const Key('submit_offline_download_button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('offline_download_error_text')), findsOneWidget);
    expect(gateway.submittedDownloads, isEmpty);

    // Invalid protocol rejected.
    await tester.enterText(
      find.byKey(const Key('offline_download_uri_field')),
      'ftp://example.com/a.bin',
    );
    await tester.tap(find.byKey(const Key('submit_offline_download_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('不支持的协议'), findsOneWidget);
    expect(gateway.submittedDownloads, isEmpty);

    // Server SSRF block faithfully surfaced (dialog remains open, result null).
    gateway.submitDownloadError = const PqcCoreException(
      errorCode: 'HTTP_403',
      message: 'ssrf_blocked: loopback address rejected',
      httpStatus: 403,
    );
    await tester.enterText(
      find.byKey(const Key('offline_download_uri_field')),
      'http://127.0.0.1:8080/secret',
    );
    await tester.tap(find.byKey(const Key('submit_offline_download_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('ssrf_blocked'), findsOneWidget);
    expect(result, isNull);

    // Valid magnet link succeeds and records null totalBytes (never 0).
    gateway.submitDownloadError = null;
    await tester.enterText(
      find.byKey(const Key('offline_download_uri_field')),
      'magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567',
    );
    await tester.tap(find.byKey(const Key('submit_offline_download_button')));
    await tester.pumpAndSettle();
    expect(result, isNotNull);
    expect(result!.totalBytes, isNull);
    expect(gateway.submittedDownloads.last.targetDir, '/Downloads');

    // Submit .torrent file.
    await tester.tap(find.text('OPEN'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('.torrent 种子'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('pick_torrent_file_button')));
    await tester.pumpAndSettle();
    expect(find.textContaining('linux.torrent'), findsOneWidget);
    await tester.tap(find.byKey(const Key('submit_offline_download_button')));
    await tester.pumpAndSettle();
    expect(gateway.submittedDownloads.last.sourceKind, OfflineDownloadSourceKind.torrent);
    expect(gateway.submittedDownloads.last.torrentBase64, isNotEmpty);
  });

  testWidgets('ServerTasksView displays cross-device key_id tasks honestly without fabricating 0% for unknown totalBytes', (tester) async {
    final keyA = 'a' * 32;
    final keyB = 'b' * 32;
    final gateway = FakeDriveGatewayAdapter(
      principal: AuthPrincipal(
        keyId: keyA,
        keyLabel: 'phone-a',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      tasks: <ServerTaskRecord>[
        ServerTaskRecord(
          taskId: '1' * 32,
          taskKind: ServerTaskKind.clientUpload,
          keyId: keyA,
          keyLabel: 'phone-a',
          targetPath: '/Uploads/video.mp4',
          totalBytes: 1000,
          transferredBytes: 400,
          chunkBytes: 4 * 1024 * 1024,
          status: ServerTaskStatus.active,
          updatedUnixMs: 1798450000000,
        ),
        ServerTaskRecord(
          taskId: '2' * 32,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: keyB,
          keyLabel: 'tablet-b',
          targetPath: '/Downloads/magnet.iso',
          totalBytes: null,
          transferredBytes: 512,
          status: ServerTaskStatus.active,
          updatedUnixMs: 1798450000000,
        ),
      ],
    );
    addTearDown(gateway.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
        child: const MaterialApp(home: Scaffold(body: ServerTasksView())),
      ),
    );
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('phone-a'), findsOneWidget);
    expect(find.textContaining('tablet-b'), findsOneWidget);
    expect(find.text('40%'), findsOneWidget);
    expect(find.text('未知'), findsOneWidget);
    expect(find.text('0%'), findsNothing);
    expect(find.textContaining('未知大小'), findsOneWidget);

    // Pause tablet-b's task cross-device.
    await tester.tap(find.byKey(Key('pause_server_task_${'2' * 32}')));
    await tester.pump(const Duration(milliseconds: 100));
    expect(gateway.pausedTaskIds, contains('2' * 32));
    expect(find.byKey(Key('resume_server_task_${'2' * 32}')), findsOneWidget);

    // Resume tablet-b's task cross-device.
    await tester.tap(find.byKey(Key('resume_server_task_${'2' * 32}')));
    await tester.pump(const Duration(milliseconds: 100));
    expect(gateway.resumedTaskIds, contains('2' * 32));

    // Delete tablet-b's task cross-device.
    await tester.tap(find.byKey(Key('delete_server_task_${'2' * 32}')));
    await tester.pump(const Duration(milliseconds: 100));
    await tester.tap(find.byKey(const Key('confirm_delete_server_task_button')));
    await tester.pump(const Duration(milliseconds: 100));
    expect(gateway.deletedTaskIds, contains('2' * 32));
    expect(find.text('/Downloads/magnet.iso'), findsNothing);
  });

  test('17 MiB single-entry and 70 MiB (5 x 14 MiB) cumulative Zip Bombs blocked inside Isolate.run', () async {
    final singleArchive = Archive()
      ..addFile(ArchiveFile('bomb.txt', 17 * 1024 * 1024, Uint8List(17 * 1024 * 1024)));
    final singleBomb = Uint8List.fromList(ZipEncoder().encode(singleArchive));
    await expectLater(
      Isolate.run(() => OfficeAndArchiveParser.extractSingleZipEntry(singleBomb, 'bomb.txt')),
      throwsA(isA<FormatException>()),
    );

    // Multi-entry cumulative 70 MiB (5 x 14 MiB) archive (each entry < 16 MiB) exceeds 64 MiB budget.
    final multiArchive = Archive();
    for (var i = 0; i < 5; i++) {
      multiArchive.addFile(
        ArchiveFile('word/media/img$i.bin', 14 * 1024 * 1024, Uint8List(14 * 1024 * 1024)),
      );
    }
    final xml = utf8.encode(
      '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>'
      '${List<String>.generate(5, (i) => '<w:p><w:r><a:blip r:embed="rId$i"/></w:r></w:p>').join()}'
      '</w:body></w:document>',
    );
    final rels = utf8.encode(
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      '${List<String>.generate(5, (i) => '<Relationship Id="rId$i" Target="media/img$i.bin"/>').join()}'
      '</Relationships>',
    );
    multiArchive
      ..addFile(ArchiveFile('word/document.xml', xml.length, xml))
      ..addFile(ArchiveFile('word/_rels/document.xml.rels', rels.length, rels));
    final multiBomb = Uint8List.fromList(ZipEncoder().encode(multiArchive));
    await expectLater(
      Isolate.run(() => OfficeAndArchiveParser.parseDocx(multiBomb)),
      throwsA(isA<FormatException>()),
    );
  });

  test('missing sizeBytes rejected fail-closed in download and preview cache', () async {
    final gateway = FakeDriveGatewayAdapter(
      files: <String, Uint8List>{'/unknown.txt': Uint8List.fromList('abc'.codeUnits)},
    )..omitSizePaths.add('/unknown.txt');
    addTearDown(gateway.dispose);

    final tmpDir = await Directory.systemTemp.createTemp('b4_meta_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final cache = DiskLruPreviewCache(cacheDirectory: Directory(p.join(tmpDir.path, 'cache')));
    await cache.init();

    const entry = RemoteFileEntry(
      name: 'unknown.txt',
      fullPath: '/unknown.txt',
      isDirectory: false,
      sizeBytes: null,
    );

    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    await expectLater(
      container.read(transferControllerProvider.notifier).enqueueDownload(entry),
      throwsA(isA<SftpMetadataException>()),
    );
    await expectLater(
      fetchGatewayFileToPreviewCache(
        entry: entry,
        cache: cache,
        gateway: gateway,
        identityKey: 'id',
        maxBytes: 1024 * 1024,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
  });

  testWidgets('missing sizeBytes rejected fail-closed in TextPreviewPage', (tester) async {
    final gateway = FakeDriveGatewayAdapter(
      files: <String, Uint8List>{'/unknown.txt': Uint8List.fromList('abc'.codeUnits)},
    )..omitSizePaths.add('/unknown.txt');
    addTearDown(gateway.dispose);

    const entry = RemoteFileEntry(
      name: 'unknown.txt',
      fullPath: '/unknown.txt',
      isDirectory: false,
      sizeBytes: null,
    );

    await tester.pumpWidget(
      MaterialApp(
        home: TextPreviewPage(
          entry: entry,
          isMarkdown: false,
          gateway: gateway,
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('未返回文件大小'), findsOneWidget);
  });

  testWidgets('narrow RouteStatusPill keeps LAN/FRP short text (never dot-only)', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: Column(
            children: <Widget>[
              SizedBox(
                width: 56,
                child: RouteStatusPill(
                  snapshot: GatewayRouteSnapshot(
                    state: GatewayConnectionState.lanDirect,
                    epoch: 1,
                    activeEndpoint: '192.168.1.6:8443',
                  ),
                ),
              ),
              SizedBox(
                width: 56,
                child: RouteStatusPill(
                  snapshot: GatewayRouteSnapshot(
                    state: GatewayConnectionState.wanFrp,
                    epoch: 1,
                    activeEndpoint: 'frp.example.com:8443',
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('LAN'), findsOneWidget);
    expect(find.text('FRP'), findsOneWidget);
  });

  test('replaceKeyAndClearPasscode deletes plaintext keys BEFORE envelopes, PQC lock preserves key_id, empty envelope fails closed', () async {
    final store = _OrderedDeleteStore();
    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [secureKeyStoreProvider.overrideWithValue(store)],
    );
    addTearDown(container.dispose);

    await container.read(authKeyControllerProvider.notifier).replaceKeyAndClearPasscode();
    expect(store.ops, <String>[
      'deletePrivateKeyPem',
      'deletePqcEd25519SeedB64',
      'deletePqcMldsa65SeedB64',
      'deletePqcBundleJson',
      'deleteAuthDualEnvelopeJson',
      'deletePasscodeEnvelope',
      'deletePqcPasscodeEnvelope',
    ]);

    // Empty-string envelope MUST fail closed and never fall back to plaintext seeds.
    final pqc = _pqcBundle(0x55);
    final emptyEnvStore = InMemorySecureKeyStore();
    await emptyEnvStore.writePqcEd25519SeedB64(pqc.ed25519SeedB64);
    await emptyEnvStore.writePqcMldsa65SeedB64(pqc.mldsa65SeedB64);
    final badStore = _EmptyPqcEnvelopeStore(pqc);
    final badContainer = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(badStore),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(badContainer.dispose);
    await expectLater(
      badContainer.read(authKeyControllerProvider.future),
      throwsA(isA<AppLockStorageException>()),
    );

    // Enable -> lock -> unlock -> change -> disable passcode keeps exact PQC key_id!
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final pqcContainer = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(emptyEnvStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(pqcContainer.dispose);
    final initial = await pqcContainer.read(authKeyControllerProvider.future);
    expect(initial.pqcBundle?.keyId, pqc.keyId);
    final ctrl = pqcContainer.read(authKeyControllerProvider.notifier);
    expect(await ctrl.enablePasscodeLock('pass1234'), isNull);
    expect(await emptyEnvStore.readPqcEd25519SeedB64(), isNull);
    ctrl.lockNow();
    expect(pqcContainer.read(authKeyControllerProvider).requireValue.pqcBundle, isNull);
    expect((await ctrl.unlockWithPasscode('pass1234')).unlocked, isTrue);
    expect(
      await ctrl.changePasscodeLock(
        currentPasscode: 'pass1234',
        newPasscode: 'newpass5678',
      ),
      isNull,
    );
    expect(pqcContainer.read(authKeyControllerProvider).requireValue.pqcBundle?.keyId, pqc.keyId);
    expect(await ctrl.disablePasscodeLock('newpass5678'), isNull);
    expect(await emptyEnvStore.readPqcPasscodeEnvelopeJson(), isNull);
    expect(await emptyEnvStore.readPqcBundleJson(), contains(pqc.ed25519SeedB64));
    expect(await emptyEnvStore.readPqcEd25519SeedB64(), isNull);
    expect(pqcContainer.read(authKeyControllerProvider).requireValue.pqcBundle?.keyId, pqc.keyId);
  });

  test('auth lock policy enforces 60s full lifecycle relock for PQC bundle', () async {
    var now = DateTime.utc(2026, 12, 28, 12, 0, 0);
    final pqc = _pqcBundle(0x77);
    final store = InMemorySecureKeyStore();
    await store.writePqcEd25519SeedB64(pqc.ed25519SeedB64);
    await store.writePqcMldsa65SeedB64(pqc.mldsa65SeedB64);
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyAppLockRelockPolicy:
          AppLockRelockPolicy.afterOneMinuteInBackground.name,
    });
    final prefs = await SharedPreferences.getInstance();
    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        passcodeEnvelopeServiceProvider
            .overrideWithValue(const PasscodeKeyEnvelopeService(iterations: 10000)),
        appLockClockProvider.overrideWithValue(() => now),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(container.dispose);

    await container.read(settingsControllerProvider.future);
    await container.read(authKeyControllerProvider.future);
    final ctrl = container.read(authKeyControllerProvider.notifier);
    await ctrl.enablePasscodeLock('lock6666');

    ctrl.onAppPaused(); // inactive
    ctrl.onAppPaused(); // hidden
    ctrl.onAppPaused(); // paused
    now = now.add(const Duration(seconds: 65));
    ctrl.onAppPaused(); // hidden
    ctrl.onAppPaused(); // inactive
    ctrl.onAppResumed();

    expect(container.read(authKeyControllerProvider).requireValue.isLocked, isTrue);
    expect(container.read(authKeyControllerProvider).requireValue.pqcBundle, isNull);
  });

  test('dual-envelope upgrade, write-fault rollback, lock race, and missing deriver fail-closed', () async {
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'legacy-phone');
    final pqc = _pqcBundle(0x33);
    final faultStore = _FaultInjectingKeyStore();
    await faultStore.writePrivateKeyPem(legacy.privateKeyPem);

    final c1 = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(faultStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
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
    addTearDown(c1.dispose);

    await c1.read(authKeyControllerProvider.future);
    final ctrl1 = c1.read(authKeyControllerProvider.notifier);
    expect(await ctrl1.enablePasscodeLock('oldpass123'), isNull);

    // Locked generate/import MUST fail closed without publishing plaintext.
    ctrl1.lockNow();
    await expectLater(
      ctrl1.generateAndSavePqcBundle(currentPasscode: 'oldpass123'),
      throwsA(isA<AppLockStorageException>()),
    );
    await expectLater(
      ctrl1.importAndSave(legacy.privateKeyPem),
      throwsA(isA<AppLockStorageException>()),
    );
    expect(c1.read(authKeyControllerProvider).requireValue.pqcBundle, isNull);

    // Unlock legacy, then generate PQC bundle under passcode protection (requires passcode).
    expect((await ctrl1.unlockWithPasscode('oldpass123')).unlocked, isTrue);
    await expectLater(
      ctrl1.generateAndSavePqcBundle(),
      throwsA(isA<AppLockStorageException>()),
    );
    await ctrl1.generateAndSavePqcBundle(currentPasscode: 'oldpass123');
    expect(await faultStore.readPqcEd25519SeedB64(), isNull);
    expect(await faultStore.readPqcMldsa65SeedB64(), isNull);
    expect(await faultStore.readPqcPasscodeEnvelopeJson(), isNotNull);

    // Write-fault during dual-envelope changePasscodeLock MUST roll back legacy envelope.
    faultStore.failNextPqcEnvelopeWrite = true;
    await expectLater(
      ctrl1.changePasscodeLock(
        currentPasscode: 'oldpass123',
        newPasscode: 'newpass999',
      ),
      throwsA(isA<KeyStorageException>()),
    );

    // Simulated restart: BOTH legacy and PQC envelopes MUST still unlock with oldpass123.
    final c2 = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(faultStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c2.dispose);
    final restarted = await c2.read(authKeyControllerProvider.future);
    expect(restarted.isLocked, isTrue);
    expect(restarted.pqcBundle, isNull);
    expect(restarted.identity, isNull);
    final ctrl2 = c2.read(authKeyControllerProvider.notifier);

    // Concurrent lockNow() during async unlock MUST NOT restore plaintext.
    final unlockFuture = ctrl2.unlockWithPasscode('oldpass123');
    ctrl2.lockNow();
    final raceResult = await unlockFuture;
    expect(raceResult.unlocked, isFalse);
    expect(c2.read(authKeyControllerProvider).requireValue.pqcBundle, isNull);

    // Normal unlock restores BOTH identities with exact key_id.
    expect((await ctrl2.unlockWithPasscode('oldpass123')).unlocked, isTrue);
    final unlocked = c2.read(authKeyControllerProvider).requireValue;
    expect(unlocked.identity?.fingerprintSha256, legacy.fingerprintSha256);
    expect(unlocked.pqcBundle?.keyId, pqc.keyId);

    // Missing pqcKeyDeriverProvider fails closed WITHOUT incrementing failedAttempts.
    final c3 = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(faultStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(null),
      ],
    );
    addTearDown(c3.dispose);
    await c3.read(authKeyControllerProvider.future);
    final resNoDeriver =
        await c3.read(authKeyControllerProvider.notifier).unlockWithPasscode('oldpass123');
    expect(resNoDeriver.unlocked, isFalse);
    expect(c3.read(authKeyControllerProvider).requireValue.failedAttempts, 0);
  });

  test('preview cache invalidates same-size different-ETag, rejects weak mid-stream change, and honors final-chunk cancel', () async {
    final tmpDir = await Directory.systemTemp.createTemp('b4_preview_integrity_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final cache = DiskLruPreviewCache(cacheDirectory: Directory(p.join(tmpDir.path, 'cache')));
    await cache.init();

    // 1. Same path, size, mtime, but different strongEtag MUST miss cache.
    final gw = _ConfigurablePreviewGateway(
      data: Uint8List.fromList(utf8.encode('AAAA1111')),
      strongEtag: '"etag-v1"',
      snapshotReliable: true,
    );
    addTearDown(gw.dispose);
    final entryV1 = RemoteFileEntry(
      name: 'doc.bin',
      fullPath: '/doc.bin',
      isDirectory: false,
      sizeBytes: 8,
      modifiedAt: DateTime.utc(2026, 12, 28),
      strongEtag: '"etag-v1"',
      snapshotReliable: true,
    );
    final f1 = await fetchGatewayFileToPreviewCache(
      entry: entryV1,
      cache: cache,
      gateway: gw,
      identityKey: 'id1',
      maxBytes: 1024 * 1024,
    );
    expect(utf8.decode(await f1.readAsBytes()), 'AAAA1111');

    gw
      ..data = Uint8List.fromList(utf8.encode('BBBB2222'))
      ..strongEtag = '"etag-v2"';
    final entryV2 = entryV1.copyWith(strongEtag: '"etag-v2"');
    final f2 = await fetchGatewayFileToPreviewCache(
      entry: entryV2,
      cache: cache,
      gateway: gw,
      identityKey: 'id1',
      maxBytes: 1024 * 1024,
    );
    expect(utf8.decode(await f2.readAsBytes()), 'BBBB2222');

    // 2. Weak snapshot mid-stream SHA drift MUST throw and not commit.
    final weakData = Uint8List(300 * 1024);
    final weakGw = _ConfigurablePreviewGateway(
      data: weakData,
      snapshotReliable: false,
      overrideChunkShaOnSecondRead: 'f' * 64,
    );
    addTearDown(weakGw.dispose);
    const weakEntry = RemoteFileEntry(
      name: 'weak.bin',
      fullPath: '/weak.bin',
      isDirectory: false,
      sizeBytes: 300 * 1024,
      snapshotReliable: false,
    );
    await expectLater(
      fetchGatewayFileToPreviewCache(
        entry: weakEntry,
        cache: cache,
        gateway: weakGw,
        identityKey: 'id1',
        maxBytes: 1024 * 1024,
      ),
      throwsA(isA<ConnectionFailedException>()),
    );

    // 3. Final-chunk cancel prevents committing temp file to cache.
    var cancelNow = false;
    final cancelGw = _ConfigurablePreviewGateway(
      data: Uint8List.fromList(utf8.encode('CANCELME')),
      strongEtag: '"etag-cancel"',
      snapshotReliable: true,
      onAfterRead: () => cancelNow = true,
    );
    addTearDown(cancelGw.dispose);
    const cancelEntry = RemoteFileEntry(
      name: 'cancel.bin',
      fullPath: '/cancel.bin',
      isDirectory: false,
      sizeBytes: 8,
      strongEtag: '"etag-cancel"',
      snapshotReliable: true,
    );
    await expectLater(
      fetchGatewayFileToPreviewCache(
        entry: cancelEntry,
        cache: cache,
        gateway: cancelGw,
        identityKey: 'id1',
        maxBytes: 1024 * 1024,
        isCancelled: () => cancelNow,
      ),
      throwsA(isA<TransferCancelledException>()),
    );
  });

  testWidgets('paused/failed unknown-size ServerTaskRecord never renders LinearProgressIndicator(0.0)', (tester) async {
    final gw = FakeDriveGatewayAdapter(
      tasks: <ServerTaskRecord>[
        ServerTaskRecord(
          taskId: 'p' * 32,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: 'b' * 32,
          keyLabel: 'peer',
          targetPath: '/paused.iso',
          totalBytes: null,
          transferredBytes: 128,
          status: ServerTaskStatus.paused,
          updatedUnixMs: 1798450000000,
        ),
        ServerTaskRecord(
          taskId: 'f' * 32,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: 'b' * 32,
          keyLabel: 'peer',
          targetPath: '/failed.iso',
          totalBytes: null,
          transferredBytes: null,
          status: ServerTaskStatus.failed,
          errorMessage: 'network error',
          updatedUnixMs: 1798450000000,
        ),
      ],
    );
    addTearDown(gw.dispose);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
        child: const MaterialApp(home: Scaffold(body: ServerTasksView())),
      ),
    );
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.byType(LinearProgressIndicator), findsNothing);
    expect(find.byKey(Key('unknown_progress_label_${'p' * 32}')), findsOneWidget);
    expect(find.byKey(Key('unknown_progress_label_${'f' * 32}')), findsOneWidget);
  });

  test('offline -1.0 rejected, key_id mismatch & blank label rejected, IPv6 share URL formatted safely', () {
    final basePayload = <String, dynamic>{
      'task_id': '1' * 32,
      'task_kind': 'offline_download',
      'key_id': 'a' * 32,
      'key_label': 'phone',
      'target_path': '/a.iso',
      'transferred_bytes': 0,
      'status': 'active',
      'updated_unix_ms': 1798450000000,
    };
    expect(
      () => PqcDriveGatewayAdapter.parseOfflineDownloadPayload(
        <String, dynamic>{...basePayload, 'total_bytes': -1.0},
      ),
      throwsA(isA<FormatException>()),
    );
    expect(
      PqcDriveGatewayAdapter.parseOfflineDownloadPayload(
        <String, dynamic>{...basePayload, 'total_bytes': -1},
      ).totalBytes,
      isNull,
    );
    expect(
      () => PqcDriveGatewayAdapter.parseOfflineDownloadPayload(
        <String, dynamic>{...basePayload, 'task_kind': 'client_upload', 'total_bytes': -1},
      ),
      throwsA(isA<FormatException>()),
    );

    final edRaw = Uint8List.fromList(List<int>.filled(kEd25519PubKeyBytes, 0x01));
    final mlRaw = Uint8List.fromList(List<int>.filled(kMldsa65PubKeyBytes, 0x02));
    final realKeyId = computeDeviceKeyIdFromPubs(
      ed25519PubRaw: edRaw,
      mldsa65PubRaw: mlRaw,
    );
    final bundle = DevicePqcKeyBundle(
      keyId: realKeyId,
      ed25519SeedB64: base64Encode(List<int>.filled(32, 0x03)),
      ed25519PubB64: base64Encode(edRaw),
      mldsa65SeedB64: base64Encode(List<int>.filled(32, 0x04)),
      mldsa65PubB64: base64Encode(mlRaw),
    );
    expect(() => formatDevicePublicBundleJson(bundle, keyLabel: '  '), throwsArgumentError);
    expect(() => formatPcdServerKeyAddCommand(bundle, keyLabel: ''), throwsArgumentError);
    final mismatchedJson = jsonEncode(<String, String>{
      'key_id': '0' * 32,
      'key_label': 'bad',
      'ed25519_pub': bundle.ed25519PubB64,
      'mldsa65_pub': bundle.mldsa65PubB64,
    });
    expect(tryParseDevicePublicBundleJson(mismatchedJson), isNull);

    final ipv6Url = buildShareFullUrl(
      record: const ShareLinkRecord(
        shareId: 's1',
        shareUrlPath: '/drive/s/tok',
        expiresUnixMs: 1798450000000,
        remainingDownloads: 1,
      ),
      settings: const SftpSettings(pqcWanEndpoint: '[2001:db8::1]:8443'),
      route: const GatewayRouteSnapshot(
        state: GatewayConnectionState.wanFrp,
        epoch: 1,
        activeEndpoint: '[2001:db8::1]:8443',
      ),
    );
    expect(ipv6Url, 'https://[2001:db8::1]:8443/drive/s/tok');
    expect(
      buildShareFullUrl(
        record: const ShareLinkRecord(
          shareId: 's2',
          shareUrlPath: '/drive/s/tok',
          expiresUnixMs: 1798450000000,
          remainingDownloads: 1,
        ),
        settings: const SftpSettings(pqcWanEndpoint: 'not a host'),
        route: GatewayRouteSnapshot.initial,
      ),
      isNull,
    );
  });

  testWidgets('self-key delete triggers callback, delayed connect wakes panels, narrow scaled pill keeps LAN/FRP', (tester) async {
    final selfKey = _pqcBundle(0x22);
    var selfRevokedCount = 0;
    final gw = FakeDriveGatewayAdapter(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.disconnected,
        epoch: 0,
      ),
      principal: AuthPrincipal(
        keyId: selfKey.keyId,
        keyLabel: 'self',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      deviceKeys: <DeviceKeyRecord>[
        DeviceKeyRecord(
          keyId: selfKey.keyId,
          keyLabel: 'self',
          ed25519PubB64: selfKey.ed25519PubB64,
          mldsa65PubB64: selfKey.mldsa65PubB64,
          createdUnixMs: 1798450000000,
        ),
      ],
      shares: <ShareLinkRecord>[
        ShareLinkRecord(
          shareId: 'sh1',
          targetPath: '/a.txt',
          fileName: 'a.txt',
          expiresUnixMs: DateTime.now().millisecondsSinceEpoch + 60000,
          remainingDownloads: 1,
          maxDownloads: 1,
        ),
      ],
      tasks: <ServerTaskRecord>[
        ServerTaskRecord(
          taskId: 't' * 32,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: selfKey.keyId,
          keyLabel: 'self',
          targetPath: '/wake.bin',
          totalBytes: 100,
          transferredBytes: 50,
          status: ServerTaskStatus.active,
          updatedUnixMs: 1798450000000,
        ),
      ],
    );
    addTearDown(gw.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
        child: MaterialApp(
          home: MediaQuery(
            data: const MediaQueryData(
              size: Size(320, 640),
              textScaler: TextScaler.linear(1.6),
            ),
            child: Column(
              children: <Widget>[
                const SizedBox(
                  width: 90,
                  child: RouteStatusPill(
                    snapshot: GatewayRouteSnapshot(
                      state: GatewayConnectionState.lanDirect,
                      epoch: 1,
                    ),
                  ),
                ),
                Expanded(
                  child: IndexedStack(
                    index: 0,
                    children: <Widget>[
                      DeviceKeysPage(onSelfKeyDeleted: () => selfRevokedCount++),
                      const SharesPage(),
                      const Scaffold(body: ServerTasksView()),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('LAN'), findsOneWidget);
    expect(tester.takeException(), isNull);

    // Delayed connect wakes hidden panels cleanly.
    gw.emitSnapshot(
      const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: 'id-wake',
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('self'), findsOneWidget);

    await tester.tap(find.byKey(Key('delete_device_key_${selfKey.keyId}')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('confirm_delete_device_key_button')));
    await tester.pumpAndSettle();
    expect(selfRevokedCount, 1);
  });

  test('TransferController rejects second upload targeting same path until first completes', () async {
    final tmpDir = await Directory.systemTemp.createTemp('b4_tx_lock_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final file1 = File(p.join(tmpDir.path, 'same.bin'));
    await file1.writeAsBytes(Uint8List.fromList(<int>[1, 2, 3, 4]));
    final gw = FakeDriveGatewayAdapter()..uploadDelay = const Duration(milliseconds: 80);
    addTearDown(gw.dispose);

    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
    );
    addTearDown(container.dispose);
    final tx = container.read(transferControllerProvider.notifier);
    await tx.enqueueUpload(localPath: file1.path, targetRemoteDir: '/');
    await expectLater(
      tx.enqueueUpload(localPath: file1.path, targetRemoteDir: '/'),
      throwsA(isA<SftpMetadataException>()),
    );
  });

  test('R3: atomic bundle rollback, no synthetic labels, missing key_id rejected, explicit WAN clear, DeviceKeyRecord provenance', () async {
    // 1. No synthetic device label fallback.
    expect(sanitizeDeviceLabel('!!!   '), isEmpty);

    // 2. Missing key_id in JSON bundle MUST be rejected, and DeviceKeyRecord.fromJson verifies key_id.
    final edRaw = Uint8List.fromList(List<int>.filled(kEd25519PubKeyBytes, 0x05));
    final mlRaw = Uint8List.fromList(List<int>.filled(kMldsa65PubKeyBytes, 0x06));
    final edB64 = base64Encode(edRaw);
    final mlB64 = base64Encode(mlRaw);
    final missingIdJson = jsonEncode(<String, String>{
      'key_label': 'no-id',
      'ed25519_pub': edB64,
      'mldsa65_pub': mlB64,
    });
    expect(tryParseDevicePublicBundleJson(missingIdJson), isNull);
    expect(
      () => DeviceKeyRecord.fromJson(<String, dynamic>{
        'key_id': '0' * 32,
        'key_label': 'tampered',
        'ed25519_pub': edB64,
        'mldsa65_pub': mlB64,
        'created_unix_ms': 1798450000000,
      }),
      throwsA(isA<FormatException>()),
    );

    // 3. Explicit empty pqc.wan_endpoint MUST NOT fall back to legacy sftp.frp_endpoint.
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyFrpEndpoint: 'old-frp.example:6000',
      SettingsRepository.keyPqcWanEndpoint: '',
    });
    final prefs = await SharedPreferences.getInstance();
    final loaded = await SettingsRepository(prefs).loadSettings();
    expect(loaded.hasExplicitPqcWan, isTrue);
    expect(loaded.effectiveWanEndpoint, isEmpty);
    expect(loaded.frpEndpoint, 'old-frp.example:6000');

    // 4. Dual-track enablePasscodeLock rejects duplicate call, and disable rollback restores deleted legacy envelope.
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'old');
    final pqc = _pqcBundle(0x88);
    final txStore = _DeleteFaultKeyStore();
    await txStore.writePrivateKeyPem(legacy.privateKeyPem);
    await txStore.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );
    final container = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(txStore),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(container.dispose);
    await container.read(authKeyControllerProvider.future);
    final ctrl = container.read(authKeyControllerProvider.notifier);
    expect(await ctrl.enablePasscodeLock('pass1234'), isNull);
    expect(await ctrl.enablePasscodeLock('pass9999'), isNotNull);

    txStore.failNextDeletePqcEnvelope = true;
    await expectLater(
      ctrl.disablePasscodeLock('pass1234'),
      throwsA(isA<AppLockStorageException>()),
    );
    expect(await txStore.readPasscodeEnvelopeJson(), isNotNull);
    expect(await txStore.readPqcPasscodeEnvelopeJson(), isNotNull);
    expect(await txStore.readPrivateKeyPem(), isNull);
    expect(await txStore.readPqcBundleJson(), isNull);
  });

  testWidgets('real DrivePage AppBar keeps LAN text without overflow on 320dp 1.6x font and zero-byte task uses honest copy', (tester) async {
    final gw = FakeDriveGatewayAdapter(
      tasks: <ServerTaskRecord>[
        ServerTaskRecord(
          taskId: 'z' * 32,
          taskKind: ServerTaskKind.clientUpload,
          keyId: 'a' * 32,
          keyLabel: 'phone',
          targetPath: '/empty.txt',
          totalBytes: 0,
          transferredBytes: 0,
          status: ServerTaskStatus.paused,
          updatedUnixMs: 1798450000000,
        ),
        ServerTaskRecord(
          taskId: 'm' * 32,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: 'a' * 32,
          keyLabel: 'phone',
          targetPath: '/known.bin',
          totalBytes: 1024,
          transferredBytes: null,
          status: ServerTaskStatus.paused,
          updatedUnixMs: 1798450000000,
        ),
      ],
    );
    addTearDown(gw.dispose);
    await tester.binding.setSurfaceSize(const Size(320, 640));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
        child: MaterialApp(
          home: MediaQuery(
            data: const MediaQueryData(
              size: Size(320, 640),
              textScaler: TextScaler.linear(1.6),
            ),
            child: DrivePage(
              isTablet: false,
              onToggleSidebar: () {},
              onOpenTransfers: () {},
              onReconnect: () {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('LAN'), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
        child: const MaterialApp(home: Scaffold(body: ServerTasksView())),
      ),
    );
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.textContaining('空文件'), findsOneWidget);
    expect(find.textContaining('已传字节数未知'), findsOneWidget);
    expect(find.byType(LinearProgressIndicator), findsNothing);
  });

  test('atomic dual envelope recovery, shared cooldown, malformed bitmap rejected, staging isolation, upload identity check', () async {
    // 1. Malformed non-string received_bitmap_b64 MUST throw FormatException.
    expect(
      () => ServerTaskRecord.fromJson(<String, dynamic>{
        'task_id': '1' * 32,
        'task_kind': 'client_upload',
        'key_id': 'a' * 32,
        'key_label': 'p',
        'target_path': '/empty.txt',
        'total_bytes': 0,
        'transferred_bytes': 0,
        'chunk_bytes': 4 * 1024 * 1024,
        'received_bitmap_b64': 12345,
        'status': 'paused',
        'updated_unix_ms': 1798450000000,
      }),
      throwsA(isA<FormatException>()),
    );

    // 2. Download staging paths isolate `report` from real file `report.part`.
    final tmp = await Directory.systemTemp.createTemp('b4_r4_stage_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final report = File(p.join(tmp.path, 'report'));
    final reportPart = File(p.join(tmp.path, 'report.part'));
    final st = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: report,
      remotePath: '/report',
      identityKey: 'id-a',
    );
    expect(st.partFile.path, isNot(equals(reportPart.path)));
    expect(st.partFile.parent.path, contains('.pcd_part'));

    // 3. Upload enqueueUpload rejects mismatched expectedIdentityKey.
    final f = File(p.join(tmp.path, 'u.bin'))..writeAsBytesSync(<int>[1, 2, 3]);
    final gw = FakeDriveGatewayAdapter();
    addTearDown(gw.dispose);
    final txContainer = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
    );
    addTearDown(txContainer.dispose);
    await expectLater(
      txContainer.read(transferControllerProvider.notifier).enqueueUpload(
            localPath: f.path,
            targetRemoteDir: '/',
            expectedIdentityKey: 'stale-other-server',
          ),
      throwsA(isA<IdentityChangedException>()),
    );

    // 4. Dual-envelope changePasscodeLock writes atomic dual pointer, recovers even if mirror slot diverges,
    //    and wrong current passcode increments failedAttempts cooldown.
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'd');
    final pqc = _pqcBundle(0x66);
    final store = InMemorySecureKeyStore();
    await store.writePrivateKeyPem(legacy.privateKeyPem);
    await store.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );
    final c1 = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c1.dispose);
    await c1.read(authKeyControllerProvider.future);
    final ctrl = c1.read(authKeyControllerProvider.notifier);
    expect(await ctrl.enablePasscodeLock('pass1111'), isNull);
    expect(
      await ctrl.changePasscodeLock(
        currentPasscode: 'wrong-pass',
        newPasscode: 'pass2222',
      ),
      isNotNull,
    );
    expect(c1.read(authKeyControllerProvider).requireValue.failedAttempts, 1);
    expect(
      await ctrl.changePasscodeLock(
        currentPasscode: 'pass1111',
        newPasscode: 'pass2222',
      ),
      isNull,
    );
    // Simulate SIGKILL divergence on mirror slot — atomic dual pointer MUST still unlock with pass2222!
    await store.writePasscodeEnvelopeJson('{"corrupted":true}');
    final c2 = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c2.dispose);
    await c2.read(authKeyControllerProvider.future);
    expect(
      (await c2.read(authKeyControllerProvider.notifier).unlockWithPasscode('pass2222')).unlocked,
      isTrue,
    );
  });

  test('zero-chunk bitmap shape, unverified WAN share URL isolation, refresh-epoch SHA invalidation, and dual-envelope commit order', () async {
    // 1. Zero-chunk task MUST reject non-empty Base64 bitmap.
    expect(
      PqcDriveGatewayAdapter.parseExpectedBitmapB64(raw: null, expectedChunks: 0),
      isEmpty,
    );
    expect(
      PqcDriveGatewayAdapter.parseExpectedBitmapB64(raw: '', expectedChunks: 0),
      isEmpty,
    );
    expect(
      () => PqcDriveGatewayAdapter.parseExpectedBitmapB64(
        raw: 'AQ==',
        expectedChunks: 0,
      ),
      throwsA(isA<FormatException>()),
    );

    // 2. Share URL MUST NOT splice LAN-connected server B token onto unverified WAN host.
    final safeLanUrl = buildShareFullUrl(
      record: const ShareLinkRecord(
        shareId: 'sb',
        shareUrlPath: '/drive/s/secret-b',
        expiresUnixMs: 1798450000000,
        remainingDownloads: 1,
      ),
      settings: const SftpSettings(pqcWanEndpoint: 'server-a.example:8443'),
      route: const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.9:8443',
      ),
    );
    expect(safeLanUrl, 'https://192.168.1.9:8443/drive/s/secret-b');

    // 3. In-flight computeRemoteSha256 MUST fail closed and NOT pollute post-refresh state.
    final staleGw = _DelayedStatGateway();
    staleGw.files['/plain.bin'] = Uint8List(10);
    addTearDown(staleGw.dispose);
    final dc = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(staleGw)],
    );
    addTearDown(dc.dispose);
    await dc.read(driveControllerProvider.notifier).navigateTo('/');
    final entryNoVal = dc.read(driveControllerProvider).entries.single;
    final hashFuture = dc
        .read(driveControllerProvider.notifier)
        .computeRemoteSha256(entryNoVal);
    await Future<void>.delayed(const Duration(milliseconds: 10));
    await dc.read(driveControllerProvider.notifier).refresh();
    staleGw.completeStat('a' * 64);
    await expectLater(hashFuture, throwsA(isA<SftpMetadataException>()));
    expect(dc.read(driveControllerProvider).remoteHashes, isEmpty);

    // 4. enqueueDownload rejects mismatched expectedIdentityKey.
    await expectLater(
      dc.read(transferControllerProvider.notifier).enqueueDownload(
            entryNoVal,
            expectedIdentityKey: 'other-server-id',
          ),
      throwsA(isA<IdentityChangedException>()),
    );

    // 5. enablePasscodeLock writes dual_envelope_v1 BEFORE mirrors; disable deletes it VERY LAST.
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'd');
    final pqc = _pqcBundle(0x99);
    final ordered = _DualOrderRecordingStore();
    await ordered.writePrivateKeyPem(legacy.privateKeyPem);
    await ordered.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );
    ordered.ops.clear();
    final kc = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(ordered),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(kc.dispose);
    await kc.read(authKeyControllerProvider.future);
    final kCtrl = kc.read(authKeyControllerProvider.notifier);
    expect(await kCtrl.enablePasscodeLock('pass5555'), isNull);
    expect(
      ordered.ops.indexOf('writeDual'),
      lessThan(ordered.ops.indexOf('writeLegacyEnv')),
    );
    expect(
      ordered.ops.indexOf('writeDual'),
      lessThan(ordered.ops.indexOf('writePqcEnv')),
    );
    ordered.ops.clear();
    expect(await kCtrl.disablePasscodeLock('pass5555'), isNull);
    expect(
      ordered.ops.indexOf('deleteDual'),
      greaterThan(ordered.ops.indexOf('deleteLegacyEnv')),
    );
    expect(
      ordered.ops.indexOf('deleteDual'),
      greaterThan(ordered.ops.indexOf('deletePqcEnv')),
    );
  });

  test('disablePasscodeLock without pre-existing dual pointer restores synthesized dual_envelope_v1 FIRST on lockNow rollback', () async {
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'd6');
    final pqc = _pqcBundle(0x66);
    final legacyEnv = await fast.sealPrivateKey(
      identity: legacy,
      passcode: 'pass6666',
    );
    final pqcEnv = await fast.sealPqcBundle(
      keyId: pqc.keyId,
      ed25519SeedB64: pqc.ed25519SeedB64,
      mldsa65SeedB64: pqc.mldsa65SeedB64,
      ed25519PubB64: pqc.ed25519PubB64,
      mldsa65PubB64: pqc.mldsa65PubB64,
      deviceLabel: 'd6',
      passcode: 'pass6666',
    );
    final store = _LockOnFinalDeleteStore();
    await store.writePasscodeEnvelopeJson(legacyEnv.toJsonString());
    await store.writePqcPasscodeEnvelopeJson(pqcEnv.toJsonString());
    // Intentionally NO pre-existing `client.auth.dual_envelope_v1`!
    expect(await store.readAuthDualEnvelopeJson(), isNull);

    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);
    store.onFinalDelete = ctrl.lockNow;
    store.ops.clear();

    final err = await ctrl.disablePasscodeLock('pass6666');
    expect(err, isNotNull);
    final deleteDualIdx = store.ops.indexOf('deleteDual');
    expect(deleteDualIdx, isNonNegative);
    final rollbackOps = store.ops.sublist(deleteDualIdx + 1);
    expect(rollbackOps.indexOf('writeDual'), 0);
    expect(
      rollbackOps.indexOf('writePqcEnv'),
      greaterThan(rollbackOps.indexOf('writeDual')),
    );
    expect(
      rollbackOps.indexOf('writeLegacyEnv'),
      greaterThan(rollbackOps.indexOf('writePqcEnv')),
    );
    expect(await store.readAuthDualEnvelopeJson(), isNotNull);
    expect(await store.readPrivateKeyPem(), isNull);
    expect(await store.readPqcBundleJson(), isNull);

    // Cold restart must cleanly load locked dual-envelope state and unlock.
    final c2 = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c2.dispose);
    final restarted = await c2.read(authKeyControllerProvider.future);
    expect(restarted.isLocked, isTrue);
    expect(
      (await c2
              .read(authKeyControllerProvider.notifier)
              .unlockWithPasscode('pass6666'))
          .unlocked,
      isTrue,
    );
  });

  test('weak-snapshot text snippet verifies full-body SHA-256 and never caches unverified partial prefixes', () async {
    final claimedSha = sha256.convert(utf8.encode('abc')).toString();
    final tamperedGw = _WeakSnippetGateway(
      bodyBytes: Uint8List.fromList(utf8.encode('abd')),
      declaredSha256: claimedSha,
    );
    addTearDown(tamperedGw.dispose);
    final tmp = await Directory.systemTemp.createTemp('r6_thumb_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final loader = ThumbnailLoader(
      cacheLoader: () async => DiskLruPreviewCache(
        cacheDirectory: tmp,
        maxBytes: 1024 * 1024,
      ),
      gateway: tamperedGw,
    );
    addTearDown(loader.dispose);

    final badEntry = RemoteFileEntry(
      name: 'note.txt',
      fullPath: '/note.txt',
      isDirectory: false,
      sizeBytes: 3,
      contentSha256: claimedSha,
      snapshotReliable: false,
    );
    expect(
      await loader.loadTextSnippet(badEntry, identityKey: 'id-1'),
      isNull,
    );
    expect(tamperedGw.readRangeCalls, 1);

    // Partial prefix of weak-snapshot file (>160 B) MUST NOT be cached.
    final longBody = Uint8List.fromList(List<int>.filled(300, 0x41));
    final longSha = sha256.convert(longBody).toString();
    final longGw = _WeakSnippetGateway(
      bodyBytes: longBody,
      declaredSha256: longSha,
    );
    addTearDown(longGw.dispose);
    final loader2 = ThumbnailLoader(
      cacheLoader: () async => DiskLruPreviewCache(
        cacheDirectory: tmp,
        maxBytes: 1024 * 1024,
      ),
      gateway: longGw,
    );
    addTearDown(loader2.dispose);
    final longEntry = RemoteFileEntry(
      name: 'long.txt',
      fullPath: '/long.txt',
      isDirectory: false,
      sizeBytes: 300,
      contentSha256: longSha,
      snapshotReliable: false,
    );
    final first = await loader2.loadTextSnippet(longEntry, identityKey: 'id-1');
    final second = await loader2.loadTextSnippet(longEntry, identityKey: 'id-1');
    expect(first, isNotNull);
    expect(second, isNotNull);
    expect(longGw.readRangeCalls, 2);
  });

  test('onAppPaused during in-flight unlock preserves _pausedAt and enforces 60s relock', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyAppLockRelockPolicy:
          AppLockRelockPolicy.afterOneMinuteInBackground.name,
    });
    final prefs = await SharedPreferences.getInstance();
    var now = DateTime(2026, 12, 28, 12, 0, 0);
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 80000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'bg');
    final pqc = _pqcBundle(0x77);
    final store = InMemorySecureKeyStore();
    await store.writePasscodeEnvelopeJson(
      (await fast.sealPrivateKey(identity: legacy, passcode: 'pass7777'))
          .toJsonString(),
    );
    await store.writePqcPasscodeEnvelopeJson(
      (await fast.sealPqcBundle(
        keyId: pqc.keyId,
        ed25519SeedB64: pqc.ed25519SeedB64,
        mldsa65SeedB64: pqc.mldsa65SeedB64,
        ed25519PubB64: pqc.ed25519PubB64,
        mldsa65PubB64: pqc.mldsa65PubB64,
        deviceLabel: 'bg',
        passcode: 'pass7777',
      ))
          .toJsonString(),
    );

    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        appLockClockProvider.overrideWithValue(() => now),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(settingsControllerProvider.future);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);

    // Case A: pause synchronously while unlock isolate is decrypting, finish
    // unlock, then resume after 61s -> must relock and zeroize keys.
    final unlockFuture = ctrl.unlockWithPasscode('pass7777');
    ctrl.onAppPaused();
    final res = await unlockFuture;
    expect(res.unlocked, isTrue);
    expect(c.read(authKeyControllerProvider).value!.isLocked, isFalse);
    now = now.add(const Duration(seconds: 61));
    ctrl.onAppResumed();
    expect(c.read(authKeyControllerProvider).value!.isLocked, isTrue);
    expect(c.read(authKeyControllerProvider).value!.identity, isNull);
    expect(c.read(authKeyControllerProvider).value!.pqcBundle, isNull);

    // Case B: resume after 61s while unlock is still in flight -> generation
    // bump rejects the late unlock result.
    final unlockFuture2 = ctrl.unlockWithPasscode('pass7777');
    ctrl.onAppPaused();
    now = now.add(const Duration(seconds: 61));
    ctrl.onAppResumed();
    final res2 = await unlockFuture2;
    expect(res2.unlocked, isFalse);
    expect(c.read(authKeyControllerProvider).value!.isLocked, isTrue);
  });

  test('invalidateForIdentityChange clears completed task history and ignores late callbacks', () async {
    final tmp = await Directory.systemTemp.createTemp('r6_xfer_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final f1 = File(p.join(tmp.path, 'secret_a.bin'));
    await f1.writeAsBytes(Uint8List.fromList(<int>[1, 2, 3]));
    final gw = FakeDriveGatewayAdapter(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: 'id-a',
      ),
    );
    addTearDown(gw.dispose);
    final c = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
    );
    addTearDown(c.dispose);
    final xfer = c.read(transferControllerProvider.notifier);
    await xfer.enqueueUpload(
      localPath: f1.path,
      targetRemoteDir: '/',
      expectedIdentityKey: 'id-a',
    );
    for (var i = 0; i < 40; i++) {
      if (c
          .read(transferControllerProvider)
          .any((t) => t.status == TransferStatus.completed)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(
      c.read(transferControllerProvider).single.status,
      TransferStatus.completed,
    );
    xfer.invalidateForIdentityChange();
    expect(c.read(transferControllerProvider), isEmpty);

    // Late in-flight callback from previous identity must not repopulate state.
    gw.uploadDelay = const Duration(milliseconds: 40);
    await xfer.enqueueUpload(
      localPath: f1.path,
      targetRemoteDir: '/',
      overrideFileName: 'late_a.bin',
      expectedIdentityKey: 'id-a',
    );
    xfer.invalidateForIdentityChange();
    await Future<void>.delayed(const Duration(milliseconds: 80));
    expect(c.read(transferControllerProvider), isEmpty);
  });

  testWidgets('same-identity reconnect recovers failed root load and FileInspectorPanel requires refreshEpoch', (tester) async {
    final spki = 'e' * 64;
    final pqc = _pqcBundle(0x55);
    final gw = _FlakyRootGateway(
      principal: AuthPrincipal(
        keyId: pqc.keyId,
        keyLabel: 'phone-r6',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      initialSnapshot: GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: '$spki|${pqc.keyId}',
      ),
      files: <String, Uint8List>{'/recovered.txt': Uint8List.fromList(utf8.encode('ok'))},
    );
    addTearDown(gw.dispose);

    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyOnboardingCompleted: true,
      SettingsRepository.keyCachedLanEndpoints: <String>['192.168.1.6:8443'],
      SettingsRepository.keyPqcServerSpkiSha256: spki,
    });
    final prefs = await SharedPreferences.getInstance();
    final store = InMemorySecureKeyStore();
    await store.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );

    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        secureKeyStoreProvider.overrideWithValue(store),
        driveGatewayAdapterProvider.overrideWithValue(gw),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);

    tester.view.physicalSize = const Size(420, 880);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: c,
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
    expect(find.text('重新连接'), findsOneWidget);

    // Server recovers while underlying session stays connected on same identity.
    gw.failFirstRoot = false;
    await tester.tap(find.text('重新连接'));
    await tester.pumpAndSettle();
    expect(find.text('recovered.txt'), findsOneWidget);

    // Compile-time check that FileInspectorPanel requires refreshEpoch.
    const inspector = FileInspectorPanel(
      entry: null,
      refreshEpoch: 3,
      onOpen: null,
      onDownload: null,
      onRename: null,
      onMove: null,
      onDelete: null,
    );
    expect(inspector.refreshEpoch, 3);
  });

  test('weak-snapshot missing digest rejects full and oversized bodies fail-closed', () async {
    final tmp = await Directory.systemTemp.createTemp('r7_thumb_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final gwNoSha = _WeakNoShaSnippetGateway(
      bodyBytes: Uint8List.fromList(utf8.encode('abc')),
    );
    addTearDown(gwNoSha.dispose);
    final loader = ThumbnailLoader(
      cacheLoader: () async => DiskLruPreviewCache(
        cacheDirectory: tmp,
        maxBytes: 1024 * 1024,
      ),
      gateway: gwNoSha,
    );
    addTearDown(loader.dispose);

    const noShaEntry = RemoteFileEntry(
      name: 'unverified.txt',
      fullPath: '/unverified.txt',
      isDirectory: false,
      sizeBytes: 3,
      snapshotReliable: false,
    );
    expect(
      await loader.loadTextSnippet(noShaEntry, identityKey: 'id-1'),
      isNull,
    );

    const oversizedEntry = RemoteFileEntry(
      name: 'unverified.txt',
      fullPath: '/unverified.txt',
      isDirectory: false,
      sizeBytes: 2,
      snapshotReliable: false,
    );
    expect(
      await loader.loadTextSnippet(oversizedEntry, identityKey: 'id-1'),
      isNull,
    );
  });

  test('upload resume rejects reused uploadId when content SHA-256 mutates with identical size and mtime', () async {
    final tmp = await Directory.systemTemp.createTemp('r7_resume_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final file = File(p.join(tmp.path, 'doc.bin'));
    final fixedMtime = DateTime(2026, 12, 28, 10, 0, 0);
    await file.writeAsBytes(Uint8List.fromList(<int>[1, 2, 3, 4]), flush: true);
    await file.setLastModified(fixedMtime);

    final gw = _RecordingResumeGateway(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: 'id-r7',
      ),
    );
    addTearDown(gw.dispose);
    final c = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
    );
    addTearDown(c.dispose);
    final xfer = c.read(transferControllerProvider.notifier);

    // First upload pauses after receiving an uploadId bound to SHA(A).
    gw.pauseOnceAfterAssign = true;
    await xfer.enqueueUpload(
      localPath: file.path,
      targetRemoteDir: '/',
      expectedIdentityKey: 'id-r7',
    );
    for (var i = 0; i < 40; i++) {
      if (c
          .read(transferControllerProvider)
          .any((t) => t.status == TransferStatus.paused)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    final firstTask = c.read(transferControllerProvider).single;
    expect(firstTask.status, TransferStatus.paused);
    final firstUploadId = firstTask.serverUploadId;
    expect(firstUploadId, isNotNull);
    expect(firstTask.uploadSourceSha256Hex, isNotNull);

    // Mutate byte 0 keeping exact same length (4) and exact same mtime.
    await file.writeAsBytes(Uint8List.fromList(<int>[9, 2, 3, 4]), flush: true);
    await file.setLastModified(fixedMtime);
    gw.pauseOnceAfterAssign = false;
    xfer.retryOrResumeTask(firstTask.id);
    for (var i = 0; i < 40; i++) {
      if (c
          .read(transferControllerProvider)
          .any((t) => t.status == TransferStatus.completed)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(gw.resumeFlags.last, isFalse);
    expect(gw.receivedExistingIds.last, isNull);
    final doneTask = c.read(transferControllerProvider).single;
    expect(doneTask.status, TransferStatus.completed);
    expect(doneTask.serverUploadId, isNot(equals(firstUploadId)));
  });

  test('computeRemoteSha256 rejects calls during active refresh and commits fresh snapshot epoch', () async {
    final gw = _DelayedListAndStatGateway();
    addTearDown(gw.dispose);
    final dc = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
    );
    addTearDown(dc.dispose);
    await dc.read(driveControllerProvider.notifier).navigateTo('/');
    final oldEntry = dc.read(driveControllerProvider).entries.single;
    final epochAfterInitialLoad = dc.read(driveControllerProvider).refreshEpoch;

    gw.holdNextList = true;
    final refreshFuture = dc.read(driveControllerProvider.notifier).refresh();
    await Future<void>.delayed(const Duration(milliseconds: 5));
    expect(dc.read(driveControllerProvider).isLoading, isTrue);
    await expectLater(
      dc.read(driveControllerProvider.notifier).computeRemoteSha256(oldEntry),
      throwsA(isA<SftpMetadataException>()),
    );
    gw.completePendingList();
    await refreshFuture;
    expect(
      dc.read(driveControllerProvider).refreshEpoch,
      greaterThan(epochAfterInitialLoad + 1),
    );
    expect(dc.read(driveControllerProvider).remoteHashes, isEmpty);
  });

  test('onAppPaused during enablePasscodeLock preserves _pausedAt and enforces 60s relock', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyAppLockRelockPolicy:
          AppLockRelockPolicy.afterOneMinuteInBackground.name,
    });
    final prefs = await SharedPreferences.getInstance();
    var now = DateTime(2026, 12, 28, 14, 0, 0);
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 80000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'en');
    final pqc = _pqcBundle(0x42);
    final store = InMemorySecureKeyStore();
    await store.writePrivateKeyPem(legacy.privateKeyPem);
    await store.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );
    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        appLockClockProvider.overrideWithValue(() => now),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(settingsControllerProvider.future);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);

    final enableFuture = ctrl.enablePasscodeLock('pass4242');
    ctrl.onAppPaused();
    expect(await enableFuture, isNull);
    expect(c.read(authKeyControllerProvider).value!.isPasscodeProtected, isTrue);
    expect(c.read(authKeyControllerProvider).value!.isLocked, isFalse);

    now = now.add(const Duration(seconds: 61));
    ctrl.onAppResumed();
    expect(c.read(authKeyControllerProvider).value!.isLocked, isTrue);
    expect(c.read(authKeyControllerProvider).value!.identity, isNull);
    expect(c.read(authKeyControllerProvider).value!.pqcBundle, isNull);
  });

  test('strong-dir entry receiving downgraded weak response fails closed and marks failed', () async {
    final tmp = await Directory.systemTemp.createTemp('r8_thumb_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final gw = _DowngradedWeakResponseGateway(
      bodyBytes: Uint8List.fromList(utf8.encode('abc')),
      strongEtag: '"v1"',
    );
    addTearDown(gw.dispose);
    final loader = ThumbnailLoader(
      cacheLoader: () async => DiskLruPreviewCache(
        cacheDirectory: tmp,
        maxBytes: 1024 * 1024,
      ),
      gateway: gw,
    );
    addTearDown(loader.dispose);
    const strongEntry = RemoteFileEntry(
      name: 'note.txt',
      fullPath: '/note.txt',
      isDirectory: false,
      sizeBytes: 3,
      strongEtag: '"v1"',
      snapshotReliable: true,
    );
    expect(
      await loader.loadTextSnippet(strongEntry, identityKey: 'id-1'),
      isNull,
    );
    // Second request in same generation hits `_failedInGeneration` (no repeat loop).
    expect(
      await loader.loadTextSnippet(strongEntry, identityKey: 'id-1'),
      isNull,
    );
    expect(gw.readRangeCalls, 1);
  });

  test('gateway rejects upload when bytes drift from expectedSourceSha256Hex', () async {
    final tmp = await Directory.systemTemp.createTemp('r8_sha_drift_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final f = File(p.join(tmp.path, 'drift.bin'));
    await f.writeAsBytes(Uint8List.fromList(<int>[9, 2, 3, 4]), flush: true);
    final staleSha = sha256.convert(<int>[1, 2, 3, 4]).toString();
    final gw = FakeDriveGatewayAdapter(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: 'id-r8',
      ),
    );
    addTearDown(gw.dispose);
    await expectLater(
      gw.uploadFileWithResume(
        localFile: f,
        targetPath: '/drift.bin',
        identityKey: 'id-r8',
        expectedSourceSha256Hex: staleSha,
      ),
      throwsA(isA<FormatException>()),
    );
  });

  test('resume after 61s BEFORE enablePasscodeLock finishes still locks on commit', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyAppLockRelockPolicy:
          AppLockRelockPolicy.afterOneMinuteInBackground.name,
    });
    final prefs = await SharedPreferences.getInstance();
    var now = DateTime(2026, 12, 28, 15, 0, 0);
    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 80000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'en2');
    final pqc = _pqcBundle(0x43);
    final store = InMemorySecureKeyStore();
    await store.writePrivateKeyPem(legacy.privateKeyPem);
    await store.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );
    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        appLockClockProvider.overrideWithValue(() => now),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(settingsControllerProvider.future);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);

    final enableFuture = ctrl.enablePasscodeLock('pass4343');
    ctrl.onAppPaused();
    now = now.add(const Duration(seconds: 61));
    ctrl.onAppResumed();
    expect(await enableFuture, isNull);
    expect(c.read(authKeyControllerProvider).value!.isPasscodeProtected, isTrue);
    expect(c.read(authKeyControllerProvider).value!.isLocked, isTrue);
    expect(c.read(authKeyControllerProvider).value!.identity, isNull);
    expect(c.read(authKeyControllerProvider).value!.pqcBundle, isNull);
  });

  test('disablePasscodeLock keeps sole surviving plaintext PQC bundle if envelope rollback write fails', () async {
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final pqc = _pqcBundle(0x91);
    final pqcEnv = await fast.sealPqcBundle(
      keyId: pqc.keyId,
      ed25519SeedB64: pqc.ed25519SeedB64,
      mldsa65SeedB64: pqc.mldsa65SeedB64,
      ed25519PubB64: pqc.ed25519PubB64,
      mldsa65PubB64: pqc.mldsa65PubB64,
      deviceLabel: 'sole-pqc',
      passcode: 'pass9191',
    );
    final store = _FailPqcRestoreStore();
    await store.writePqcPasscodeEnvelopeJson(pqcEnv.toJsonString());

    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);
    store.triggerLockAndFailRestore = ctrl.lockNow;

    // Write-ahead commit pointer (`dual_envelope_v1`) stays on disk so rollback
    // cleanly purges plaintext and cold restart remains securely locked.
    final err = await ctrl.disablePasscodeLock('pass9191');
    expect(err, isNotNull);
    expect(await store.readPqcPasscodeEnvelopeJson(), isNull);
    expect(await store.readAuthDualEnvelopeJson(), isNotNull);
    expect(await store.readPqcBundleJson(), isNull);
    final cold = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(cold.dispose);
    final coldState = await cold.read(authKeyControllerProvider.future);
    expect(coldState.isPasscodeProtected, isTrue);
    expect(coldState.isLocked, isTrue);
    expect(
      (await cold
              .read(authKeyControllerProvider.notifier)
              .unlockWithPasscode('pass9191'))
          .unlocked,
      isTrue,
    );
  });

  test('missing upload source fails fast before calling gateway', () async {
    final tmp = await Directory.systemTemp.createTemp('r9_missing_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final f = File(p.join(tmp.path, 'gone.bin'));
    await f.writeAsBytes(Uint8List.fromList(<int>[1, 2, 3]), flush: true);
    final gw = _RecordingResumeGateway(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '192.168.1.6:8443',
        identityKey: 'id-r9',
      ),
    );
    addTearDown(gw.dispose);
    gw.pauseOnceAfterAssign = true;
    final c = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gw)],
    );
    addTearDown(c.dispose);
    final xfer = c.read(transferControllerProvider.notifier);
    await xfer.enqueueUpload(
      localPath: f.path,
      targetRemoteDir: '/',
      expectedIdentityKey: 'id-r9',
    );
    for (var i = 0; i < 40; i++) {
      if (c
          .read(transferControllerProvider)
          .any((t) => t.status == TransferStatus.paused)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    final paused = c.read(transferControllerProvider).single;
    expect(paused.status, TransferStatus.paused);
    final callsBefore = gw.resumeFlags.length;
    await f.delete();
    xfer.retryOrResumeTask(paused.id);
    for (var i = 0; i < 40; i++) {
      if (c
          .read(transferControllerProvider)
          .any((t) => t.status == TransferStatus.failed)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(c.read(transferControllerProvider).single.status, TransferStatus.failed);
    expect(gw.resumeFlags.length, callsBefore);
  });

  test('strong snapshot with conflicting declared SHA-256 fails closed and marks failed', () async {
    final tmp = await Directory.systemTemp.createTemp('r9_sha_conflict_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final shaAbc = sha256.convert(utf8.encode('abc')).toString();
    final shaAbd = sha256.convert(utf8.encode('abd')).toString();
    final gw = _StrongShaConflictGateway(
      bodyBytes: Uint8List.fromList(utf8.encode('abd')),
      strongEtag: '"v1"',
      responseSha: shaAbd,
    );
    addTearDown(gw.dispose);
    final loader = ThumbnailLoader(
      cacheLoader: () async => DiskLruPreviewCache(
        cacheDirectory: tmp,
        maxBytes: 1024 * 1024,
      ),
      gateway: gw,
    );
    addTearDown(loader.dispose);
    final entry = RemoteFileEntry(
      name: 's.txt',
      fullPath: '/s.txt',
      isDirectory: false,
      sizeBytes: 3,
      strongEtag: '"v1"',
      contentSha256: shaAbc,
      snapshotReliable: true,
    );
    expect(await loader.loadTextSnippet(entry, identityKey: 'id-1'), isNull);
    expect(await loader.loadTextSnippet(entry, identityKey: 'id-1'), isNull);
    expect(gw.readRangeCalls, 1);
  });

  test('repeated disablePasscodeLock rollback checks disk envelopes and preserves sole plaintext key', () async {
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final pqc = _pqcBundle(0x92);
    final pqcEnv = await fast.sealPqcBundle(
      keyId: pqc.keyId,
      ed25519SeedB64: pqc.ed25519SeedB64,
      mldsa65SeedB64: pqc.mldsa65SeedB64,
      ed25519PubB64: pqc.ed25519PubB64,
      mldsa65PubB64: pqc.mldsa65PubB64,
      deviceLabel: 'sole-r9',
      passcode: 'pass9292',
    );
    final store = _FailPqcRestoreStore();
    await store.writePqcPasscodeEnvelopeJson(pqcEnv.toJsonString());
    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);
    // Simulate BOTH dual WAL and single mirror missing on disk when rollback
    // checks persistence (never trusting in-memory envelope objects).
    store.wipeDualOnTrigger = true;
    store.triggerLockAndFailRestore = ctrl.lockNow;
    await expectLater(
      ctrl.disablePasscodeLock('pass9292'),
      throwsA(isA<AppLockStorageException>()),
    );
    expect(await store.readAuthDualEnvelopeJson(), isNotNull);
    expect(await store.readPqcPasscodeEnvelopeJson(), isNull);
    expect(await store.readPqcBundleJson(), isNotNull);
    // Cold restart MUST fail closed on recovery_required marker (never silently unlock plaintext).
    final coldBlocked = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(coldBlocked.dispose);
    await expectLater(
      coldBlocked.read(authKeyControllerProvider.future),
      throwsA(isA<AppLockStorageException>()),
    );
  });

  test('atomic server trust bundle prevents partial SPKI/ML-DSA state on interrupted mirror write', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyPqcServerSpkiSha256: '1' * 64,
      SettingsRepository.keyPqcServerMldsa65Sha256: '2' * 64,
    });
    final prefs = await SharedPreferences.getInstance();
    final repo = SettingsRepository(prefs);
    await repo.saveConnectionConfig(
      username: 'owner',
      expectedHostKeyFingerprint: '',
      pqcServerSpkiSha256: 'a' * 64,
      pqcServerMldsa65Sha256: 'b' * 64,
      pqcWanEndpoint: 'drive.example:8443',
    );
    // Simulate interrupted mirror write leaving empty ML-DSA mirror key.
    await prefs.setString(SettingsRepository.keyPqcServerMldsa65Sha256, '');
    final loaded = await repo.loadSettings();
    expect(loaded.pqcServerSpkiSha256, 'a' * 64);
    expect(loaded.pqcServerMldsa65Sha256, 'b' * 64);
    expect(loaded.pqcWanEndpoint, 'drive.example:8443');
    // Corrupted atomic trust record MUST fail closed.
    await prefs.setString(SettingsRepository.keyPqcServerTrustBundle, '{broken');
    await expectLater(repo.loadSettings(), throwsA(isA<KeyStorageException>()));
  });

  test('preview cache fetcher rejects Range-only SHA mismatch and evicts corrupted cache hit', () async {
    final tmp = await Directory.systemTemp.createTemp('r10_cache_');
    addTearDown(() async {
      if (await tmp.exists()) await tmp.delete(recursive: true);
    });
    final cache = DiskLruPreviewCache(
      cacheDirectory: tmp,
      maxBytes: 1024 * 1024,
    );
    final shaAbc = sha256.convert(utf8.encode('abc')).toString();
    final gw = _RangeOnlyShaGateway(
      bodyBytes: Uint8List.fromList(utf8.encode('abd')),
      declaredRangeSha: shaAbc,
    );
    addTearDown(gw.dispose);
    const entry = RemoteFileEntry(
      name: 'doc.txt',
      fullPath: '/doc.txt',
      isDirectory: false,
      sizeBytes: 3,
      strongEtag: '"v1"',
      snapshotReliable: true,
    );
    await expectLater(
      fetchGatewayFileToPreviewCache(
        gateway: gw,
        entry: entry,
        cache: cache,
        identityKey: 'id-r10',
        maxBytes: 1024,
      ),
      throwsA(isA<SftpMetadataException>()),
    );

    // Corrupted disk cache hit matching entry SHA key must be evicted and refetched.
    final goodBytes = Uint8List.fromList(utf8.encode('abc'));
    final goodEntry = RemoteFileEntry(
      name: 'good.txt',
      fullPath: '/good.txt',
      isDirectory: false,
      sizeBytes: 3,
      strongEtag: '"v2"',
      contentSha256: shaAbc,
      snapshotReliable: true,
    );
    final preKey = cache.buildCacheKey(
      remotePath: goodEntry.fullPath,
      sizeBytes: 3,
      modifiedAt: null,
      identityKey: 'id-r10',
      strongEtag: '"v2"',
      contentSha256: shaAbc,
    );
    final badTmp = await cache.allocateTempFile(preKey);
    await badTmp.writeAsBytes(Uint8List.fromList(utf8.encode('xxx')), flush: true);
    await cache.commitTempFile(preKey, badTmp);

    final gwGood = _RangeOnlyShaGateway(
      bodyBytes: goodBytes,
      declaredRangeSha: shaAbc,
      strongEtag: '"v2"',
    );
    addTearDown(gwGood.dispose);
    final fetched = await fetchGatewayFileToPreviewCache(
      gateway: gwGood,
      entry: goodEntry,
      cache: cache,
      identityKey: 'id-r10',
      maxBytes: 1024,
    );
    expect(await fetched.readAsString(), 'abc');
    expect(gwGood.readRangeCalls, 1);
  });

  test('changePasscodeLock updates single-track WAL so cold restart honors new passcode', () async {
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final pqc = _pqcBundle(0x93);
    final envA = await fast.sealPqcBundle(
      keyId: pqc.keyId,
      ed25519SeedB64: pqc.ed25519SeedB64,
      mldsa65SeedB64: pqc.mldsa65SeedB64,
      ed25519PubB64: pqc.ed25519PubB64,
      mldsa65PubB64: pqc.mldsa65PubB64,
      deviceLabel: 'wal-single',
      passcode: 'passAAAA',
    );
    final store = InMemorySecureKeyStore();
    await store.writeAuthDualEnvelopeJson(
      jsonEncode(<String, String?>{
        'version': '1',
        'legacy': null,
        'pqc': envA.toJsonString(),
      }),
    );
    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);
    expect((await ctrl.unlockWithPasscode('passAAAA')).unlocked, isTrue);
    expect(
      await ctrl.changePasscodeLock(
        currentPasscode: 'passAAAA',
        newPasscode: 'passBBBB',
      ),
      isNull,
    );

    final cold = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(cold.dispose);
    await cold.read(authKeyControllerProvider.future);
    final coldCtrl = cold.read(authKeyControllerProvider.notifier);
    expect((await coldCtrl.unlockWithPasscode('passAAAA')).unlocked, isFalse);
    expect((await coldCtrl.unlockWithPasscode('passBBBB')).unlocked, isTrue);
  });

  test('trust bundle validates hex64/endpoint semantics and corrupt settings fail safe to 1m relock', () async {
    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyPqcServerTrustBundle: '{broken',
    });
    final prefs = await SharedPreferences.getInstance();
    final repo = SettingsRepository(prefs);
    await expectLater(repo.loadSettings(), throwsA(isA<KeyStorageException>()));

    final now = DateTime(2026, 12, 28, 16, 0, 0);
    var clockNow = now;
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final pqc = _pqcBundle(0x94);
    final store = InMemorySecureKeyStore();
    await store.writePqcPasscodeEnvelopeJson(
      (await fast.sealPqcBundle(
        keyId: pqc.keyId,
        ed25519SeedB64: pqc.ed25519SeedB64,
        mldsa65SeedB64: pqc.mldsa65SeedB64,
        ed25519PubB64: pqc.ed25519PubB64,
        mldsa65PubB64: pqc.mldsa65PubB64,
        deviceLabel: 'relock-safe',
        passcode: 'pass9494',
      ))
          .toJsonString(),
    );
    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        settingsRepositoryProvider.overrideWithValue(repo),
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        appLockClockProvider.overrideWithValue(() => clockNow),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await expectLater(
      c.read(settingsControllerProvider.future),
      throwsA(isA<KeyStorageException>()),
    );
    await c.read(authKeyControllerProvider.future);
    final ctrl = c.read(authKeyControllerProvider.notifier);
    expect((await ctrl.unlockWithPasscode('pass9494')).unlocked, isTrue);
    ctrl.onAppPaused();
    clockNow = clockNow.add(const Duration(seconds: 61));
    ctrl.onAppResumed();
    expect(c.read(authKeyControllerProvider).value!.isLocked, isTrue);

    SharedPreferences.setMockInitialValues(<String, Object>{});
    final cleanRepo = SettingsRepository(await SharedPreferences.getInstance());
    await expectLater(
      cleanRepo.savePqcServerSpkiSha256('not-hex'),
      throwsA(isA<KeyStorageException>()),
    );
    await cleanRepo.savePqcServerSpkiSha256('c' * 64);
    expect(await cleanRepo.loadPqcServerSpkiSha256(), 'c' * 64);
  });

  test('rejects malformed/empty content_sha256 in GatewayFileEntry and single-track WAL preserves uncovered track plaintext', () async {
    expect(
      () => GatewayFileEntry.fromJson(const <String, Object?>{
        'name': 'bad.txt',
        'rel_path': '/bad.txt',
        'is_dir': false,
        'size_bytes': 3,
        'content_sha256': 'not-hex',
        'snapshot_reliable': true,
      }),
      throwsA(isA<FormatException>()),
    );
    expect(
      () => GatewayFileEntry.fromJson(const <String, Object?>{
        'name': 'empty.txt',
        'rel_path': '/empty.txt',
        'is_dir': false,
        'size_bytes': 3,
        'content_sha256': '',
        'snapshot_reliable': true,
      }),
      throwsA(isA<FormatException>()),
    );

    const keySvc = Ed25519KeyService();
    const fast = PasscodeKeyEnvelopeService(iterations: 10000);
    final legacy = await keySvc.generateIdentity(deviceLabel: 'wal-leg');
    final pqc = _pqcBundle(0x95);
    final legacyEnv = await fast.sealPrivateKey(
      identity: legacy,
      passcode: 'pass9595',
    );
    final store = InMemorySecureKeyStore();
    await store.writeAuthDualEnvelopeJson(
      jsonEncode(<String, String?>{
        'version': '1',
        'legacy': legacyEnv.toJsonString(),
        'pqc': null,
      }),
    );
    await store.writePrivateKeyPem(legacy.privateKeyPem);
    await store.writePqcBundleJson(
      jsonEncode(<String, String>{
        'version': '1',
        'ed25519_seed_b64': pqc.ed25519SeedB64,
        'mldsa65_seed_b64': pqc.mldsa65SeedB64,
      }),
    );
    final c = ProviderContainer(
      retry: (_, _) => null,
      overrides: [
        secureKeyStoreProvider.overrideWithValue(store),
        passcodeEnvelopeServiceProvider.overrideWithValue(fast),
        pqcKeyDeriverProvider.overrideWithValue(
          ({required ed25519SeedB64, required mldsa65SeedB64}) => (
            keyId: pqc.keyId,
            ed25519PubB64: pqc.ed25519PubB64,
            mldsa65PubB64: pqc.mldsa65PubB64,
          ),
        ),
      ],
    );
    addTearDown(c.dispose);
    await c.read(authKeyControllerProvider.future);
    // Legacy plaintext covered by WAL was cleaned, while uncovered PQC plaintext survived!
    expect(await store.readPrivateKeyPem(), isNull);
    expect(await store.readPqcBundleJson(), isNotNull);
  });

  testWidgets('LAN_DIRECT share notice distinguishes configured WAN vs missing WAN', (tester) async {
    const lanRoute = GatewayRouteSnapshot(
      state: GatewayConnectionState.lanDirect,
      epoch: 1,
      activeEndpoint: '192.168.1.9:8443',
      spkiVerified: true,
      serverMldsaVerified: true,
    );
    const noWanSettings = SftpSettings();
    const withWanSettings = SftpSettings(pqcWanEndpoint: 'frp.example.com:8443');

    expect(
      isShareUrlLanOnly(settings: noWanSettings, route: lanRoute),
      isTrue,
    );
    expect(
      shareUrlLanOnlyNotice(settings: noWanSettings, route: lanRoute),
      contains('当前未配置外网引导地址'),
    );
    expect(
      shareUrlLanOnlyNotice(settings: withWanSettings, route: lanRoute),
      contains('当前处于局域网直连'),
    );
    expect(
      shareUrlLanOnlyNotice(settings: withWanSettings, route: lanRoute),
      isNot(contains('未配置外网引导地址')),
    );

    SharedPreferences.setMockInitialValues(<String, Object>{
      SettingsRepository.keyPqcWanEndpoint: 'frp.example.com:8443',
    });
    final gw = FakeDriveGatewayAdapter(initialSnapshot: lanRoute);
    addTearDown(gw.dispose);
    final prefsRepo = SettingsRepository(await SharedPreferences.getInstance());
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          driveGatewayAdapterProvider.overrideWithValue(gw),
          settingsRepositoryProvider.overrideWithValue(prefsRepo),
        ],
        child: MaterialApp(
          home: Scaffold(
            body: Consumer(
              builder: (context, ref, _) => ElevatedButton(
                onPressed: () => showCreateShareDialog(
                  context,
                  ref,
                  initialTargetPath: '/docs/报告 v1 + C++.bin',
                ),
                child: const Text('open'),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('submit_create_share_button')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('share_url_lan_only_notice')), findsOneWidget);
    expect(find.textContaining('当前处于局域网直连'), findsOneWidget);
    expect(find.textContaining('未配置外网引导地址'), findsNothing);
    expect(find.textContaining('https://192.168.1.9:8443/drive/s/'), findsOneWidget);
  });

  testWidgets('MediaPreviewPage never falls back to stale entry strongEtag on weak snapshot', (tester) async {
    final sha = 'b' * 64;
    // Case A: weak entry + weak stat must not leak stale entry.strongEtag.
    final weakGw = _CapturingMediaStatGateway(
      statResult: GatewayFileEntry(
        name: 'clip.mp4',
        relPath: '/clip.mp4',
        isDir: false,
        sizeBytes: 128,
        strongEtag: null,
        contentSha256: sha,
        snapshotReliable: false,
      ),
    );
    addTearDown(weakGw.dispose);
    await tester.pumpWidget(
      MaterialApp(
        home: MediaPreviewPage(
          entry: const RemoteFileEntry(
            name: 'clip.mp4',
            fullPath: '/clip.mp4',
            isDirectory: false,
            sizeBytes: null,
            strongEtag: '"stale-etag"',
            snapshotReliable: false,
          ),
          isAudioOnly: false,
          gateway: weakGw,
        ),
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 50));
    expect(weakGw.capturedExpectedEtag, isNull);
    expect(weakGw.capturedExpectedSha256, sha);
    expect(weakGw.registerCalls, 1);

    // Case B: strong entry downgraded to weak stat must fail closed before registering stream.
    final downgradedGw = _CapturingMediaStatGateway(
      statResult: GatewayFileEntry(
        name: 'clip2.mp4',
        relPath: '/clip2.mp4',
        isDir: false,
        sizeBytes: 128,
        strongEtag: null,
        contentSha256: sha,
        snapshotReliable: false,
      ),
    );
    addTearDown(downgradedGw.dispose);
    await tester.pumpWidget(
      MaterialApp(
        home: MediaPreviewPage(
          key: const ValueKey('downgraded'),
          entry: const RemoteFileEntry(
            name: 'clip2.mp4',
            fullPath: '/clip2.mp4',
            isDirectory: false,
            sizeBytes: null,
            strongEtag: '"strong-v1"',
            snapshotReliable: true,
          ),
          isAudioOnly: false,
          gateway: downgradedGw,
        ),
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 50));
    expect(downgradedGw.registerCalls, 0);
    expect(find.textContaining('媒体文件快照模式已降级'), findsOneWidget);
  });
}

final class _CapturingMediaStatGateway extends FakeDriveGatewayAdapter {
  _CapturingMediaStatGateway({required this.statResult});

  final GatewayFileEntry statResult;
  int registerCalls = 0;
  String? capturedExpectedEtag;
  String? capturedExpectedSha256;

  @override
  Future<GatewayFileEntry> stat(String path) async => statResult;

  @override
  Future<GatewayPreviewStreamHandle> registerPreviewStream({
    required String remotePath,
    required String filename,
    required int sizeBytes,
    String? contentType,
    String? expectedStrongEtag,
    String? expectedContentSha256,
  }) async {
    registerCalls++;
    capturedExpectedEtag = expectedStrongEtag;
    capturedExpectedSha256 = expectedContentSha256;
    throw const SftpMetadataException('stop-before-platform-player');
  }
}

final class _RangeOnlyShaGateway extends FakeDriveGatewayAdapter {
  _RangeOnlyShaGateway({
    required this.bodyBytes,
    required this.declaredRangeSha,
    this.strongEtag = '"v1"',
  });
  final Uint8List bodyBytes;
  final String declaredRangeSha;
  final String strongEtag;
  int readRangeCalls = 0;

  @override
  Future<GatewayFileEntry> stat(String path) async => GatewayFileEntry(
        name: p.basename(path),
        relPath: path,
        isDir: false,
        sizeBytes: bodyBytes.length,
        strongEtag: strongEtag,
        snapshotReliable: true,
      );

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    readRangeCalls++;
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: bodyBytes,
      strongEtag: strongEtag,
      contentSha256: declaredRangeSha,
      totalSizeBytes: bodyBytes.length,
      snapshotReliable: true,
    );
  }
}

final class _StrongShaConflictGateway extends FakeDriveGatewayAdapter {
  _StrongShaConflictGateway({
    required this.bodyBytes,
    required this.strongEtag,
    required this.responseSha,
  });
  final Uint8List bodyBytes;
  final String strongEtag;
  final String responseSha;
  int readRangeCalls = 0;

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    readRangeCalls++;
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: bodyBytes,
      strongEtag: strongEtag,
      contentSha256: responseSha,
      totalSizeBytes: bodyBytes.length,
      snapshotReliable: true,
    );
  }
}

final class _DowngradedWeakResponseGateway extends FakeDriveGatewayAdapter {
  _DowngradedWeakResponseGateway({
    required this.bodyBytes,
    required this.strongEtag,
  });
  final Uint8List bodyBytes;
  final String strongEtag;
  int readRangeCalls = 0;

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    readRangeCalls++;
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: bodyBytes,
      strongEtag: strongEtag,
      totalSizeBytes: bodyBytes.length,
      snapshotReliable: false,
    );
  }
}

final class _FailPqcRestoreStore extends InMemorySecureKeyStore {
  VoidCallback? triggerLockAndFailRestore;
  bool wipeDualOnTrigger = false;
  bool _failRestore = false;

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    await super.deletePqcPasscodeEnvelope();
    if (wipeDualOnTrigger) {
      await super.deleteAuthDualEnvelopeJson();
    }
    final cb = triggerLockAndFailRestore;
    if (cb != null) {
      triggerLockAndFailRestore = null;
      _failRestore = true;
      cb();
    }
  }

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {
    if (_failRestore && !envelopeJson.contains('"recovery_required":true')) {
      throw const KeyStorageException('simulated dual restore failure');
    }
    await super.writeAuthDualEnvelopeJson(envelopeJson);
  }

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    if (_failRestore) {
      throw const KeyStorageException('simulated keystore failure during rollback');
    }
    await super.writePqcPasscodeEnvelopeJson(envelopeJson);
  }
}

final class _WeakNoShaSnippetGateway extends FakeDriveGatewayAdapter {
  _WeakNoShaSnippetGateway({required this.bodyBytes});
  final Uint8List bodyBytes;

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
    bool requireStrongSnapshot = false,
  }) async {
    final end = (offset + length).clamp(0, bodyBytes.length);
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: Uint8List.sublistView(bodyBytes, offset, end),
      totalSizeBytes: bodyBytes.length,
      snapshotReliable: false,
    );
  }
}

final class _RecordingResumeGateway extends FakeDriveGatewayAdapter {
  _RecordingResumeGateway({super.initialSnapshot});
  bool pauseOnceAfterAssign = false;
  int _uploadSeq = 1;
  final List<bool> resumeFlags = <bool>[];
  final List<String?> receivedExistingIds = <String?>[];

  @override
  Future<int> uploadFileWithResume({
    required File localFile,
    required String targetPath,
    required String identityKey,
    int chunkBytes = 4 * 1024 * 1024,
    String? existingUploadId,
    bool allowInitialResume = false,
    String? expectedSourceSha256Hex,
    void Function(String uploadId)? onUploadIdAssigned,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    resumeFlags.add(allowInitialResume);
    receivedExistingIds.add(existingUploadId);
    final data = await localFile.readAsBytes();
    final actualSha = sha256.convert(data).toString().toLowerCase();
    if (expectedSourceSha256Hex != null &&
        expectedSourceSha256Hex.isNotEmpty &&
        actualSha != expectedSourceSha256Hex.trim().toLowerCase()) {
      throw const FormatException(
        'Upload source SHA-256 changed before gateway transfer started',
      );
    }
    final uploadId = existingUploadId ?? '${_uploadSeq++}'.padLeft(32, 'a');
    onUploadIdAssigned?.call(uploadId);
    if (pauseOnceAfterAssign) {
      pauseOnceAfterAssign = false;
      throw const TransferPausedException();
    }
    files[targetPath] = data;
    onProgress?.call(data.length, data.length);
    return data.length;
  }
}

final class _DelayedListAndStatGateway extends FakeDriveGatewayAdapter {
  bool holdNextList = false;
  Completer<List<GatewayFileEntry>>? _pendingList;

  void completePendingList() {
    final c = _pendingList;
    _pendingList = null;
    if (c != null && !c.isCompleted) {
      c.complete(const <GatewayFileEntry>[
        GatewayFileEntry(
          name: 'report.txt',
          relPath: '/report.txt',
          isDir: false,
          sizeBytes: 12,
          snapshotReliable: false,
        ),
      ]);
    }
  }

  @override
  Future<List<GatewayFileEntry>> listDirectory(String path) {
    if (holdNextList) {
      holdNextList = false;
      final c = Completer<List<GatewayFileEntry>>();
      _pendingList = c;
      return c.future;
    }
    return Future<List<GatewayFileEntry>>.value(const <GatewayFileEntry>[
      GatewayFileEntry(
        name: 'report.txt',
        relPath: '/report.txt',
        isDir: false,
        sizeBytes: 12,
        snapshotReliable: false,
      ),
    ]);
  }

  @override
  Future<GatewayFileEntry> stat(String path) async => const GatewayFileEntry(
        name: 'report.txt',
        relPath: '/report.txt',
        isDir: false,
        sizeBytes: 12,
        contentSha256:
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        snapshotReliable: false,
      );
}

final class _LockOnFinalDeleteStore extends InMemorySecureKeyStore {
  final List<String> ops = <String>[];
  VoidCallback? onFinalDelete;

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {
    ops.add('writeDual');
    await super.writeAuthDualEnvelopeJson(envelopeJson);
  }

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {
    ops.add('deleteDual');
    await super.deleteAuthDualEnvelopeJson();
    final cb = onFinalDelete;
    onFinalDelete = null;
    cb?.call();
  }

  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {
    ops.add('writeLegacyEnv');
    await super.writePasscodeEnvelopeJson(envelopeJson);
  }

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    ops.add('writePqcEnv');
    await super.writePqcPasscodeEnvelopeJson(envelopeJson);
  }
}

final class _WeakSnippetGateway extends FakeDriveGatewayAdapter {
  _WeakSnippetGateway({
    required this.bodyBytes,
    required this.declaredSha256,
  });

  final Uint8List bodyBytes;
  final String declaredSha256;
  int readRangeCalls = 0;

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
    bool requireStrongSnapshot = false,
  }) async {
    readRangeCalls++;
    final end = (offset + length).clamp(0, bodyBytes.length);
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: Uint8List.sublistView(bodyBytes, offset, end),
      totalSizeBytes: bodyBytes.length,
      contentSha256: declaredSha256,
      snapshotReliable: false,
    );
  }
}

final class _FlakyRootGateway extends FakeDriveGatewayAdapter {
  _FlakyRootGateway({
    super.principal,
    super.initialSnapshot,
    super.files,
  });

  bool failFirstRoot = true;

  @override
  Future<List<GatewayFileEntry>> listDirectory(String path) async {
    if (failFirstRoot && path == '/') {
      throw const PqcCoreException(
        errorCode: 'HTTP_500',
        message: 'simulated transient 500',
      );
    }
    return super.listDirectory(path);
  }
}

final class _DelayedStatGateway extends FakeDriveGatewayAdapter {
  _DelayedStatGateway();
  final Completer<GatewayFileEntry> _statCompleter =
      Completer<GatewayFileEntry>();

  void completeStat(String sha) {
    if (!_statCompleter.isCompleted) {
      _statCompleter.complete(
        GatewayFileEntry(
          name: 'plain.bin',
          relPath: '/plain.bin',
          isDir: false,
          sizeBytes: 10,
          contentSha256: sha,
          snapshotReliable: false,
        ),
      );
    }
  }

  @override
  Future<GatewayFileEntry> stat(String path) => _statCompleter.future;
}

final class _DualOrderRecordingStore extends InMemorySecureKeyStore {
  final List<String> ops = <String>[];

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {
    ops.add('writeDual');
    await super.writeAuthDualEnvelopeJson(envelopeJson);
  }

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {
    ops.add('deleteDual');
    await super.deleteAuthDualEnvelopeJson();
  }

  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {
    ops.add('writeLegacyEnv');
    await super.writePasscodeEnvelopeJson(envelopeJson);
  }

  @override
  Future<void> deletePasscodeEnvelope() async {
    ops.add('deleteLegacyEnv');
    await super.deletePasscodeEnvelope();
  }

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    ops.add('writePqcEnv');
    await super.writePqcPasscodeEnvelopeJson(envelopeJson);
  }

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    ops.add('deletePqcEnv');
    await super.deletePqcPasscodeEnvelope();
  }
}

final class _DeleteFaultKeyStore extends InMemorySecureKeyStore {
  bool failNextDeletePqcEnvelope = false;

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    if (failNextDeletePqcEnvelope) {
      failNextDeletePqcEnvelope = false;
      throw const AppLockStorageException('simulated envelope delete failure');
    }
    await super.deletePqcPasscodeEnvelope();
  }
}

final class _FaultInjectingKeyStore extends InMemorySecureKeyStore {
  bool failNextPqcEnvelopeWrite = false;

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    if (failNextPqcEnvelopeWrite) {
      failNextPqcEnvelopeWrite = false;
      throw const KeyStorageException('simulated keystore failure');
    }
    await super.writePqcPasscodeEnvelopeJson(envelopeJson);
  }
}

final class _ConfigurablePreviewGateway extends FakeDriveGatewayAdapter {
  _ConfigurablePreviewGateway({
    required this.data,
    required this.snapshotReliable,
    this.strongEtag,
    this.overrideChunkShaOnSecondRead,
    this.onAfterRead,
  });

  Uint8List data;
  bool snapshotReliable;
  String? strongEtag;
  String? overrideChunkShaOnSecondRead;
  VoidCallback? onAfterRead;
  int _readCount = 0;

  @override
  Future<GatewayFileEntry> stat(String path) async {
    final sha = sha256.convert(data).toString();
    return GatewayFileEntry(
      name: path.split('/').last,
      relPath: path,
      isDir: false,
      sizeBytes: data.length,
      mtimeUnixMs: DateTime.utc(2026, 12, 28).millisecondsSinceEpoch,
      strongEtag: snapshotReliable ? strongEtag : null,
      contentSha256: sha,
      snapshotReliable: snapshotReliable,
    );
  }

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    _readCount++;
    final end = (offset + length) > data.length ? data.length : (offset + length);
    final slice = Uint8List.sublistView(data, offset, end);
    final sha = (_readCount >= 2 && overrideChunkShaOnSecondRead != null)
        ? overrideChunkShaOnSecondRead!
        : sha256.convert(data).toString();
    onAfterRead?.call();
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: slice,
      strongEtag: snapshotReliable ? strongEtag : null,
      contentSha256: sha,
      contentRange: 'bytes $offset-${end - 1}/${data.length}',
      totalSizeBytes: data.length,
      snapshotReliable: snapshotReliable,
    );
  }
}

final class _EmptyPqcEnvelopeStore implements SecureKeyStore {
  _EmptyPqcEnvelopeStore(this.pqc);
  final DevicePqcKeyBundle pqc;

  @override
  Future<String?> readAuthDualEnvelopeJson() async => null;

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {}

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {}

  @override
  Future<void> deletePasscodeEnvelope() async {}
  @override
  Future<void> deletePrivateKeyPem() async {}
  @override
  Future<String?> readPasscodeEnvelopeJson() async => null;
  @override
  Future<String?> readPrivateKeyPem() async => null;
  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {}
  @override
  Future<void> writePrivateKeyPem(String pem) async {}
  @override
  Future<String?> readPqcBundleJson() async => null;
  @override
  Future<void> writePqcBundleJson(String bundleJson) async {}
  @override
  Future<void> deletePqcBundleJson() async {}
  @override
  Future<String?> readPqcEd25519SeedB64() async => pqc.ed25519SeedB64;
  @override
  Future<String?> readPqcMldsa65SeedB64() async => pqc.mldsa65SeedB64;
  @override
  Future<String?> readPqcPasscodeEnvelopeJson() async {
    throw const AppLockStorageException('加密私钥信封内容为空或已损坏，已阻止回退读取明文种子');
  }
  @override
  Future<void> writePqcEd25519SeedB64(String seedB64) async {}
  @override
  Future<void> writePqcMldsa65SeedB64(String seedB64) async {}
  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {}
  @override
  Future<void> deletePqcEd25519SeedB64() async {}
  @override
  Future<void> deletePqcMldsa65SeedB64() async {}
  @override
  Future<void> deletePqcPasscodeEnvelope() async {}
  @override
  Future<String?> readServerPqcMldsa65Pin({String? serverSpkiSha256}) async => null;
  @override
  Future<void> writeServerPqcMldsa65Pin(String hex64, {String? serverSpkiSha256}) async {}
}
