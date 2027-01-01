import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/pqc_core/data/pcd_pqc_ffi.dart';

Future<Map<String, dynamic>> _ctrl(String ctrlAddr, String path, {String method = 'GET', List<int>? body}) async {
  final client = HttpClient();
  try {
    final uri = Uri.parse('http://$ctrlAddr$path');
    final req = await client.openUrl(method, uri);
    if (body != null) {
      req.headers.contentType = ContentType.json;
      req.add(body);
    }
    final res = await req.close();
    final text = await utf8.decoder.bind(res).join();
    return jsonDecode(text) as Map<String, dynamic>;
  } finally {
    client.close(force: true);
  }
}

void main() {
  final libPath = Platform.environment['PCD_PQC_CORE_LIB'];
  final harnessBin = Platform.environment['PCD_HARNESS_BIN'];
  final canRunNative = libPath != null &&
      libPath.isNotEmpty &&
      harnessBin != null &&
      harnessBin.isNotEmpty &&
      File(libPath).existsSync() &&
      File(harnessBin).existsSync();

  test(
    'PqcDriveGatewayAdapter full E2E over libpcd_pqc_core.so + Go 1.27 harness',
    () async {
      final proc = await Process.start(harnessBin!, const <String>[]);
      addTearDown(() {
        proc.stdin.close();
        proc.kill();
      });
      final readyLine = await proc.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first;
      final ready = jsonDecode(readyLine) as Map<String, dynamic>;
      final ctrl = ready['ctrl_addr'] as String;
      final pqcAddr = ready['pqc_addr'] as String;
      final pqcLanAddr = ready['pqc_lan_addr'] as String;
      final rogueAddr = ready['rogue_ca_addr'] as String;
      final x25519Addr = ready['x25519_addr'] as String;
      final spki = ready['server_spki_sha256'] as String;
      final mldsaPin = ready['server_mldsa65_sha256'] as String;

      final ffi = PcdPqcFfi(libraryPath: libPath);
      final devA = ffi.generateDeviceKeys();
      final devB = ffi.generateDeviceKeys();
      await _ctrl(
        ctrl,
        '/ctrl/seed_key',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, String>{
            'key_label': 'phone-a',
            'ed25519_pub': devA.ed25519PubB64,
            'mldsa65_pub': devA.mldsa65PubB64,
          }),
        ),
      );

      // Advertise rogue CA + classic-downgrade LAN candidates.
      await _ctrl(
        ctrl,
        '/ctrl/set_lan',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, Object>{
            'lan_endpoints': <String>[rogueAddr, x25519Addr],
          }),
        ),
      );

      String? savedTofuPin;
      final cachedLan = <String>[];
      final adapter = PqcDriveGatewayAdapter(
        ffi: ffi,
        keyBundleProvider: () async => devA,
        reconnectBackoff: const Duration(milliseconds: 20),
        allowLoopbackLanForTesting: true,
        onServerMldsaPinTofu: (spkiHex, pin) async => savedTofuPin = pin,
        onVerifiedLanEndpointsChanged: (eps) async {
          cachedLan
            ..clear()
            ..addAll(eps);
          return eps;
        },
      );
      addTearDown(adapter.dispose);

      // Baseline P0 fix: an existing blank persisted pin MUST fail closed
      // with SERVER_MLDSA_INVALID rather than downgrading back to TOFU.
      final blankPinAdapter = PqcDriveGatewayAdapter(
        ffi: ffi,
        keyBundleProvider: () async => devA,
        allowLoopbackLanForTesting: true,
        loadPersistedServerMldsaPin: (_) async => '   ',
      );
      addTearDown(blankPinAdapter.dispose);
      await expectLater(
        blankPinAdapter.connect(
          wanEndpoint: pqcAddr,
          serverSpkiSha256: spki,
          proxyMode: NetworkProxyMode.followSystemOrProxy,
        ),
        throwsA(
          isA<PqcCoreException>()
              .having((e) => e.errorCode, 'errorCode', 'SERVER_MLDSA_INVALID'),
        ),
      );

      // Regression: a failed explicit ML-DSA-65 pin must NOT poison
      // in-memory pin state across subsequent retries with the real pin.
      await expectLater(
        adapter.connect(
          wanEndpoint: pqcAddr,
          serverSpkiSha256: spki,
          expectedServerMldsa65Sha256: '0' * 64,
          proxyMode: NetworkProxyMode.followSystemOrProxy,
        ),
        throwsA(isA<PqcCoreException>()),
      );

      // Connect via WAN_FRP; rogue/downgrade LAN candidates MUST be blacklisted
      // and healthy WAN_FRP route MUST remain intact!
      final snap = await adapter.connect(
        wanEndpoint: pqcAddr,
        serverSpkiSha256: spki,
        expectedServerMldsa65Sha256: mldsaPin,
        proxyMode: NetworkProxyMode.followSystemOrProxy,
      );
      expect(snap.state, GatewayConnectionState.wanFrp);
      expect(snap.negotiatedKexGroup, 'X25519MLKEM768');
      expect(snap.spkiVerified, isTrue);
      expect(snap.serverMldsaVerified, isTrue);
      expect(savedTofuPin, mldsaPin);
      expect(cachedLan, isEmpty);
      expect(
        adapter.blacklistedEndpoints,
        containsAll(<String>[rogueAddr.toLowerCase(), x25519Addr.toLowerCase()]),
      );

      // Peer keys CRUD (/drive/v1/keys)
      final addedKey = await adapter.addDeviceKey(
        keyLabel: 'tablet-b',
        ed25519PubB64: devB.ed25519PubB64,
        mldsa65PubB64: devB.mldsa65PubB64,
      );
      expect(addedKey.keyId, devB.keyId);
      final keysList = await adapter.listDeviceKeys();
      expect(keysList.map((k) => k.keyId), containsAll(<String>[devA.keyId, devB.keyId]));
      await adapter.deleteDeviceKey(devB.keyId);
      expect((await adapter.listDeviceKeys()).map((k) => k.keyId), isNot(contains(devB.keyId)));

      // Share links CRUD (/drive/v1/shares) - GET list omits share_url_path just like real pcd_server
      final share = await adapter.createShare(
        targetPath: '/report.pdf',
        ttlSeconds: 3600,
        maxDownloads: 1,
      );
      expect(share.shareUrlPath, startsWith('/drive/s/'));
      final listedShares = await adapter.listShares();
      expect(listedShares.map((s) => s.shareId), contains(share.shareId));
      expect(listedShares.firstWhere((s) => s.shareId == share.shareId).shareUrlPath, isNull);
      await adapter.revokeShare(share.shareId);
      expect((await adapter.listShares()), isEmpty);

      // Offline download & unified tasks ledger (chunk_bytes: 0 on real pcd_server maps to null)
      final dlTask = await adapter.submitOfflineDownload(
        const OfflineDownloadRequest(
          sourceKind: OfflineDownloadSourceKind.uri,
          uri: 'https://example.com/archive.tar.gz',
          targetDir: '/downloads',
        ),
      );
      expect(dlTask.taskKind, ServerTaskKind.offlineDownload);
      expect(dlTask.chunkBytes, isNull);
      expect(dlTask.keyId, devA.keyId);
      expect((await adapter.listTasks()).map((t) => t.taskId), contains(dlTask.taskId));
      await adapter.pauseTask(dlTask.taskId);
      expect(
        (await adapter.listTasks()).firstWhere((t) => t.taskId == dlTask.taskId).status,
        ServerTaskStatus.paused,
      );
      await adapter.resumeTask(dlTask.taskId);
      await adapter.deleteTask(dlTask.taskId);
      expect(await adapter.listTasks(), isEmpty);

      // Runtime upload_id path-traversal guard (replaces tautological assert)
      await expectLater(
        adapter.uploadChunk(
          uploadId: '../shares/x',
          chunkIndex: 0,
          bytes: Uint8List(4),
          chunkSha256Hex: '0' * 64,
        ),
        throwsA(isA<FormatException>()),
      );

      // Chunked upload (9 MiB random entropy -> 3 chunks of 4 MiB) & download verification
      final tmp = await Directory.systemTemp.createTemp('pcd_gw_e2e_');
      addTearDown(() => tmp.delete(recursive: true));
      final rng = Random(20261228);
      final uploadBytes = Uint8List.fromList(
        List<int>.generate(9 * 1024 * 1024, (_) => rng.nextInt(256)),
      );
      final expectedSha = sha256.convert(uploadBytes).toString();
      final upFile = File(p.join(tmp.path, 'big.bin'));
      await upFile.writeAsBytes(uploadBytes, flush: true);

      String? assignedUploadId;
      await adapter.uploadFileWithResume(
        localFile: upFile,
        targetPath: '/big.bin',
        identityKey: snap.identityKey,
        onUploadIdAssigned: (id) => assignedUploadId = id,
      );
      expect(assignedUploadId, isNotNull);
      expect(RegExp(r'^[0-9a-f]{32}$').hasMatch(assignedUploadId!), isTrue);

      final dlFile = File(p.join(tmp.path, 'big_dl.bin'));
      final gotBytes = await adapter.downloadFileWithResume(
        remotePath: '/big.bin',
        targetFile: dlFile,
        identityKey: snap.identityKey,
      );
      expect(gotBytes, uploadBytes.length);
      expect(sha256.convert(await dlFile.readAsBytes()).toString(), expectedSha);

      // Strong ETag: stale .part metadata triggers restart from 0
      final replacement = Uint8List.fromList(
        List<int>.generate(512 * 1024, (_) => rng.nextInt(256)),
      );
      await _ctrl(ctrl, '/ctrl/put_file?path=%2Fswap.bin', method: 'POST', body: replacement);
      final swapTarget = File(p.join(tmp.path, 'swap.bin'));
      final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
        targetFile: swapTarget,
        remotePath: '/swap.bin',
        identityKey: snap.identityKey,
      );
      await staging.partFile.parent.create(recursive: true);
      await staging.partFile.writeAsBytes(Uint8List(128 * 1024), flush: true);
      await staging.metaFile.writeAsString(
        jsonEncode(<String, Object?>{
          'remote_path': '/swap.bin',
          'expected_size': replacement.length,
          'strong_etag': '"v1-stale-etag"',
          'snapshot_reliable': true,
          'identity_key': snap.identityKey,
        }),
        flush: true,
      );
      await adapter.downloadFileWithResume(
        remotePath: '/swap.bin',
        targetFile: swapTarget,
        identityKey: snap.identityKey,
      );
      expect(
        sha256.convert(await swapTarget.readAsBytes()).toString(),
        sha256.convert(replacement).toString(),
      );

      // Weak FS (X-Snapshot-Reliable: false + X-Content-SHA256)
      await _ctrl(ctrl, '/ctrl/set_fs_strong?strong=0');
      final weakTarget = File(p.join(tmp.path, 'weak_swap.bin'));
      await adapter.downloadFileWithResume(
        remotePath: '/swap.bin',
        targetFile: weakTarget,
        identityKey: snap.identityKey,
      );
      expect(
        sha256.convert(await weakTarget.readAsBytes()).toString(),
        sha256.convert(replacement).toString(),
      );
      await _ctrl(ctrl, '/ctrl/set_fs_strong?strong=1');

      // Chunked upload and resume on PqcDriveGatewayAdapter:
      // Real same-identity WAN_FRP -> LAN_DIRECT hot-swap + mid-transfer TCP drop auto-resume.
      final initialWanHandle = adapter.activeChannel!.sessionHandle;
      await _ctrl(
        ctrl,
        '/ctrl/set_lan',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, Object>{
            'lan_endpoints': <String>[pqcLanAddr],
          }),
        ),
      );
      final hsBytes = Uint8List.fromList(
        List<int>.generate(12 * 1024 * 1024, (_) => rng.nextInt(256)),
      );
      final hsExpectedSha = sha256.convert(hsBytes).toString();
      final hsUpFile = File(p.join(tmp.path, 'hotswap.bin'));
      await hsUpFile.writeAsBytes(hsBytes, flush: true);

      var upSwapTriggered = false;
      Future<GatewayRouteSnapshot>? swapFuture;
      String? hsUploadId;
      await adapter.uploadFileWithResume(
        localFile: hsUpFile,
        targetPath: '/hotswap.bin',
        identityKey: snap.identityKey,
        onUploadIdAssigned: (id) => hsUploadId = id,
        onProgress: (done, total) {
          if (!upSwapTriggered && done >= 4 * 1024 * 1024) {
            upSwapTriggered = true;
            // Real WAN_FRP -> LAN_DIRECT upgrade while chunk upload is active + TCP drop.
            // (Per v1.3.0 minimal refresh policy, WAN_FRP reconnect discovers latest LAN
            // endpoints rather than handleNetworkOrIpChange re-querying the server.)
            swapFuture = adapter.connect(
              wanEndpoint: pqcAddr,
              lanEndpoints: <String>[pqcLanAddr],
              serverSpkiSha256: spki,
              expectedServerMldsa65Sha256: mldsaPin,
              proxyMode: NetworkProxyMode.followSystemOrProxy,
            );
            unawaited(_ctrl(ctrl, '/ctrl/drop_next?n=1'));
          }
        },
      );
      expect(upSwapTriggered, isTrue);
      final swappedSnap = await swapFuture!;
      expect(swappedSnap.state, GatewayConnectionState.lanDirect);
      expect(adapter.activeChannel!.endpoint, pqcLanAddr);
      expect(adapter.activeChannel!.sessionHandle, isNot(equals(initialWanHandle)));
      expect(hsUploadId, isNotNull);
      expect(RegExp(r'^[0-9a-f]{32}$').hasMatch(hsUploadId!), isTrue);

      final hsDlFile = File(p.join(tmp.path, 'hotswap_dl.bin'));
      var dlDropTriggered = false;
      await adapter.downloadFileWithResume(
        remotePath: '/hotswap.bin',
        targetFile: hsDlFile,
        identityKey: snap.identityKey,
        onProgress: (done, total) {
          if (!dlDropTriggered && done >= 2 * 1024 * 1024) {
            dlDropTriggered = true;
            unawaited(_ctrl(ctrl, '/ctrl/drop_next?n=1'));
          }
        },
      );
      expect(dlDropTriggered, isTrue);
      expect(
        sha256.convert(await hsDlFile.readAsBytes()).toString(),
        hsExpectedSha,
      );

      // Cross-end alignment: 0-byte upload uses total_chunks == 0, bitmap == "",
      // sends zero chunk PUTs, and completes cleanly.
      final emptyFile = File(p.join(tmp.path, 'empty.bin'));
      await emptyFile.writeAsBytes(const <int>[], flush: true);
      final emptyInit = await adapter.initChunkedUpload(
        targetPath: '/empty_init.bin',
        totalBytes: 0,
        chunkBytes: 4 * 1024 * 1024,
        expectedSha256Hex: sha256.convert(const <int>[]).toString(),
      );
      expect(emptyInit.totalChunks, 0);
      expect(emptyInit.receivedBitmapB64, isEmpty);
      await adapter.deleteTask(emptyInit.uploadId);
      final emptyUploaded = await adapter.uploadFileWithResume(
        localFile: emptyFile,
        targetPath: '/empty.bin',
        identityKey: snap.identityKey,
      );
      expect(emptyUploaded, 0);
      expect((await adapter.stat('/empty.bin')).sizeBytes, 0);

      // Omitting ETag on a mid-download GET chunk MUST fail closed.
      final omitTarget = File(p.join(tmp.path, 'omit_etag.bin'));
      await _ctrl(ctrl, '/ctrl/omit_etag_next?on=1');
      await expectLater(
        adapter.downloadFileWithResume(
          remotePath: '/hotswap.bin',
          targetFile: omitTarget,
          identityKey: snap.identityKey,
        ),
        throwsA(isA<SftpMetadataException>()),
      );

      // > 32 MiB (40 MiB) deterministic mid-download replacement after chunk 0
      // (offset 256 KiB) triggers real If-Range mismatch HTTP 200, skips body early,
      // discards partial 256 KiB .part, resets to 0, reconnects, and matches seed=2 SHA-256.
      await _ctrl(
        ctrl,
        '/ctrl/put_synthetic_file?path=%2Fbig40.bin&size=41943040&seed=1',
        method: 'POST',
      );
      final staged2 = await _ctrl(
        ctrl,
        '/ctrl/stage_replace_on_range?path=%2Fbig40.bin&size=41943040&seed=2',
        method: 'POST',
      );
      final new40Sha = staged2['sha256'] as String;
      final beforeStats = await _ctrl(ctrl, '/ctrl/stats');
      final beforeIfRange200 = (beforeStats['if_range_200_hits'] as num).toInt();
      final big40Target = File(p.join(tmp.path, 'big40.bin'));
      var sawNonZeroBeforeReset = false;
      final big40Got = await adapter.downloadFileWithResume(
        remotePath: '/big40.bin',
        targetFile: big40Target,
        identityKey: snap.identityKey,
        onProgress: (done, total) {
          if (done == 256 * 1024) {
            sawNonZeroBeforeReset = true;
          }
        },
      );
      final afterStats = await _ctrl(ctrl, '/ctrl/stats');
      final afterIfRange200 = (afterStats['if_range_200_hits'] as num).toInt();
      expect(sawNonZeroBeforeReset, isTrue);
      expect(afterIfRange200, greaterThan(beforeIfRange200));
      expect(big40Got, 41943040);
      final big40ActualSha = (await sha256.bind(big40Target.openRead()).first).toString();
      expect(big40ActualSha, new40Sha);

      // CROSS_END_BUG_1 regression: filename containing space, UTF-8 Chinese, and literal '+'.
      // RFC 3986 Uri.encodeComponent encodes space as %20 and '+' as %2B so both PathUnescape
      // (real pcd-server) and QueryUnescape (test harness) preserve exact byte-for-byte names.
      const specialName = '报告 v1 + C++.bin';
      const specialPath = '/docs/$specialName';
      final specialBytes = utf8.encode('pqc-url-encoding-regression-v1.2.0');
      final specialSha = sha256.convert(specialBytes).toString();
      await adapter.uploadSmallFile(
        path: specialPath,
        bytes: Uint8List.fromList(specialBytes),
        contentSha256Hex: specialSha,
      );
      final specialEntries = await adapter.listDirectory('/docs');
      expect(specialEntries.map((e) => e.name), contains(specialName));
      expect(specialEntries.map((e) => e.name), isNot(contains('报告+v1+++C++.bin')));
      final specialStat = await adapter.stat(specialPath);
      expect(specialStat.sizeBytes, specialBytes.length);
      final specialRange = await adapter.readRange(
        path: specialPath,
        offset: 0,
        length: specialBytes.length,
      );
      expect(specialRange.bytes, equals(specialBytes));
      final specialShare = await adapter.createShare(
        targetPath: specialPath,
        ttlSeconds: 300,
        maxDownloads: 1,
      );
      expect(specialShare.shareUrlPath, startsWith('/drive/s/'));
      await adapter.revokeShare(specialShare.shareId);

      // Lock & zeroize tears down sessions and loopback proxy
      final stream = await adapter.registerPreviewStream(
        remotePath: '/swap.bin',
        filename: 'swap.bin',
        sizeBytes: replacement.length,
      );
      expect(stream.url.host, '127.0.0.1');
      await adapter.lockAndZeroize();
      expect(adapter.routeSnapshot.state, GatewayConnectionState.disconnected);
      expect(adapter.activeChannel, isNull);
    },
    skip: canRunNative ? false : 'Set PCD_PQC_CORE_LIB and PCD_HARNESS_BIN on Linux',
  );
}
