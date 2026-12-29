import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/pairing/application/device_pairing_service.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/pairing_payload.dart';
import 'package:sftp_cloud_drive/features/pqc_core/data/pcd_pqc_ffi.dart';

Future<Map<String, dynamic>> _ctrl(
  String ctrlAddr,
  String path, {
  String method = 'GET',
  List<int>? body,
}) async {
  final client = HttpClient();
  try {
    final req = await client.openUrl(method, Uri.parse('http://$ctrlAddr$path'));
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
    'v1.3.0 native E2E: WAN_FRP LAN cache refresh (2 minimal triggers), A->B QR bridge-burning, replay 401 & rotation rollback/drain',
    () async {
      final proc = await Process.start(harnessBin!, const <String>[]);
      addTearDown(() {
        proc.stdin.close();
        proc.kill();
      });
      final ready = jsonDecode(
        await proc.stdout
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first,
      ) as Map<String, dynamic>;
      final ctrl = ready['ctrl_addr'] as String;
      final pqcWanAddr = ready['pqc_addr'] as String;
      final spki = ready['server_spki_sha256'] as String;
      final mldsaPin = ready['server_mldsa65_sha256'] as String;

      final ffi = PcdPqcFfi(libraryPath: libPath);
      final devA = ffi.generateDeviceKeys();
      await _ctrl(
        ctrl,
        '/ctrl/seed_key',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, String>{
            'key_label': 'owner-phone-a',
            'ed25519_pub': devA.ed25519PubB64,
            'mldsa65_pub': devA.mldsa65PubB64,
          }),
        ),
      );

      // Task 1: Server advertizes unreachable private LAN IPs + invalid dirty entries.
      await _ctrl(
        ctrl,
        '/ctrl/set_lan',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, Object>{
            'lan_endpoints': <String>[
              '192.168.199.88:8443',
              '10.255.255.2:8443',
              '127.0.0.1:9999',
              '8.8.8.8:8443',
              'public.example.com:8443',
              '192.168.199.88:0',
            ],
          }),
        ),
      );

      final persistedLan = <String>[];
      final adapterA = PqcDriveGatewayAdapter(
        ffi: ffi,
        keyBundleProvider: () async => devA,
        lanProbeTimeout: const Duration(milliseconds: 200),
        allowLoopbackLanForTesting: true,
        onVerifiedLanEndpointsChanged: (eps) async {
          persistedLan
            ..clear()
            ..addAll(eps);
          return eps;
        },
      );
      addTearDown(adapterA.dispose);

      final snapA = await adapterA.connect(
        wanEndpoint: pqcWanAddr,
        serverSpkiSha256: spki,
        expectedServerMldsa65Sha256: mldsaPin,
        proxyMode: NetworkProxyMode.followSystemOrProxy,
      );
      expect(snapA.state, GatewayConnectionState.wanFrp);
      // MUST persist valid private LAN IPs immediately even while staying on WAN_FRP!
      expect(
        persistedLan,
        equals(const <String>['192.168.199.88:8443', '10.255.255.2:8443']),
      );

      // Minimal refresh trigger ①: WAN_FRP reconnect re-queries /system/endpoints and evicts stale DHCP IP.
      await _ctrl(
        ctrl,
        '/ctrl/set_lan',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, Object>{
            'lan_endpoints': <String>['192.168.1.28:8443'],
          }),
        ),
      );
      await adapterA.connect(
        wanEndpoint: pqcWanAddr,
        serverSpkiSha256: spki,
        expectedServerMldsa65Sha256: mldsaPin,
        proxyMode: NetworkProxyMode.followSystemOrProxy,
      );
      expect(persistedLan, equals(const <String>['192.168.1.28:8443']));

      // Pure `fetchSystemEndpoints(persistLanCache: false)` must NOT overwrite cache.
      await _ctrl(
        ctrl,
        '/ctrl/set_lan',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, Object>{
            'lan_endpoints': <String>['192.168.1.77:8443'],
          }),
        ),
      );
      final pureInfo = await adapterA.fetchSystemEndpoints();
      expect(pureInfo.lanEndpoints, equals(const <String>['192.168.1.77:8443']));
      expect(persistedLan, equals(const <String>['192.168.1.28:8443']));

      // Minimal refresh trigger ②: opening pairing QR re-queries /system/endpoints and evicts stale DHCP IP.
      await _ctrl(
        ctrl,
        '/ctrl/set_lan',
        method: 'POST',
        body: utf8.encode(
          jsonEncode(<String, Object>{
            'lan_endpoints': <String>['192.168.1.66:8443'],
          }),
        ),
      );

      final coordA = PairingTempKeyCoordinator(
        gateway: adapterA,
        keyGenerator: ffi.generateDeviceKeys,
        allowLoopbackForTesting: true,
      );
      final prepared = await coordA.prepareSession(
        currentSettings: SftpSettings(
          pqcWanEndpoint: pqcWanAddr,
          hasExplicitPqcWan: true,
          cachedLanEndpoints: List<String>.unmodifiable(persistedLan),
          pqcServerSpkiSha256: spki,
          pqcServerMldsa65Sha256: mldsaPin,
        ),
      );
      expect(persistedLan, equals(const <String>['192.168.1.66:8443']));
      expect(prepared.tempKeyLabel, startsWith('临时握手（'));
      expect(prepared.lanEndpointsIncluded, equals(const <String>['192.168.1.66:8443']));
      expect(prepared.lanEndpointsIncluded, isNot(contains('192.168.199.88:8443')));
      expect(prepared.lanEndpointsIncluded, isNot(contains('192.168.1.28:8443')));
      expect(prepared.pairingUri, startsWith('pcd://pair/v1?'));

      // New device B parses QR, authenticates with temporary seed, rotates to its own formal key,
      // and deletes temp_key_id.
      final parsedOnB = PairingPayload.parseUri(
        prepared.pairingUri,
        allowLoopbackForTesting: true,
      );
      expect(parsedOnB.lanEndpoints, equals(const <String>['192.168.1.66:8443']));
      final tempEd = parsedOnB.encodeEd25519SeedB64();
      final tempMl = parsedOnB.encodeMldsa65SeedB64();
      parsedOnB.zeroize();
      final derivedTemp = ffi.deriveDeviceKeys(
        ed25519SeedB64: tempEd,
        mldsa65SeedB64: tempMl,
      );
      final tempBundle = DevicePqcKeyBundle(
        keyId: derivedTemp.keyId,
        ed25519SeedB64: tempEd,
        ed25519PubB64: derivedTemp.ed25519PubB64,
        mldsa65SeedB64: tempMl,
        mldsa65PubB64: derivedTemp.mldsa65PubB64,
      );

      final adapterB = PqcDriveGatewayAdapter(
        ffi: ffi,
        isTemporaryGateway: true,
        keyBundleProvider: () async => null,
        lanProbeTimeout: const Duration(milliseconds: 200),
        allowLoopbackLanForTesting: true,
      );
      addTearDown(adapterB.dispose);

      await adapterB.connectWithTemporaryBundle(
        temporaryBundle: tempBundle,
        wanEndpoint: parsedOnB.wanEndpoint,
        serverSpkiSha256: parsedOnB.serverSpkiSha256,
        expectedServerMldsa65Sha256: parsedOnB.serverMldsa65Sha256,
        proxyMode: NetworkProxyMode.followSystemOrProxy,
      );

      // Native regression: disposing an isolated temporary gateway MUST NOT
      // tear down unrelated production adapter A's live Rust TLS session!
      final tempDisposeCheck = PqcDriveGatewayAdapter(
        ffi: ffi,
        isTemporaryGateway: true,
        keyBundleProvider: () async => null,
        allowLoopbackLanForTesting: true,
      );
      await tempDisposeCheck.dispose();
      final keysWhileTempDisposed = await adapterA.listDeviceKeys();
      expect(keysWhileTempDisposed, isNotEmpty);

      DevicePqcKeyBundle? persistedOnB;
      final rotationB = await adapterB.rotateOwnDeviceKey(
        keyLabel: 'tablet-b',
        persistNewBundle: (bundle) async => persistedOnB = bundle,
      );
      expect(persistedOnB, isNotNull);
      expect(rotationB.oldKeyId, tempBundle.keyId);
      expect(rotationB.newBundle.keyId, isNot(tempBundle.keyId));
      expect(rotationB.oldKeyDeleted, isTrue);

      // Old device A poll detects new device tablet-b and cleans up idempotently.
      final completed = await coordA.pollForCompletion();
      expect(completed, isNotNull);
      expect(completed!.joinedDevice?.keyLabel, 'tablet-b');
      expect(coordA.isDestroyed, isTrue);

      // Replaying the QR temporary seed MUST fail with HTTP 401!
      final replayAdapter = PqcDriveGatewayAdapter(
        ffi: ffi,
        keyBundleProvider: () async => null,
        allowLoopbackLanForTesting: true,
      );
      addTearDown(replayAdapter.dispose);
      await expectLater(
        replayAdapter.connectWithTemporaryBundle(
          temporaryBundle: tempBundle,
          wanEndpoint: parsedOnB.wanEndpoint,
          serverSpkiSha256: parsedOnB.serverSpkiSha256,
          expectedServerMldsa65Sha256: parsedOnB.serverMldsa65Sha256,
          proxyMode: NetworkProxyMode.followSystemOrProxy,
        ),
        throwsA(
          isA<PqcCoreException>().having((e) => e.httpStatus, 'httpStatus', 401),
        ),
      );

      // LAN-only replay (no WAN endpoint) MUST surface the 401
      // auth rejection instead of claiming LAN is unreachable!
      final lanOnlySnap = await replayAdapter.connectWithTemporaryBundle(
        temporaryBundle: tempBundle,
        wanEndpoint: null,
        lanEndpoints: <String>[parsedOnB.wanEndpoint],
        serverSpkiSha256: parsedOnB.serverSpkiSha256,
        expectedServerMldsa65Sha256: parsedOnB.serverMldsa65Sha256,
        proxyMode: NetworkProxyMode.followSystemOrProxy,
      );
      expect(lanOnlySnap.state, GatewayConnectionState.disconnected);
      expect(lanOnlySnap.lastError, contains('401'));

      // Failure during persistNewBundle MUST roll back server's new_key_id
      // and leave B's original valid key intact (zero self-lock!).
      final beforeKeysCount = (await adapterB.listDeviceKeys()).length;
      await expectLater(
        adapterB.rotateOwnDeviceKey(
          keyLabel: 'tablet-b-broken',
          persistNewBundle: (_) async => throw StateError('simulated disk fault'),
        ),
        throwsStateError,
      );
      final afterRollbackKeys = await adapterB.listDeviceKeys();
      expect(afterRollbackKeys.length, beforeKeysCount);
      expect(
        afterRollbackKeys.map((k) => k.keyId),
        contains(rotationB.newBundle.keyId),
      );

      // Successful rotation during active chunked upload drains seamlessly!
      final tmp = await Directory.systemTemp.createTemp('pcd_v13_rot_');
      addTearDown(() => tmp.delete(recursive: true));
      final rng = Random(20261229);
      final uploadData = Uint8List.fromList(
        List<int>.generate(9 * 1024 * 1024, (_) => rng.nextInt(256)),
      );
      final upFile = File(p.join(tmp.path, 'during_rotate.bin'));
      await upFile.writeAsBytes(uploadData, flush: true);

      var rotateStarted = false;
      Future<DeviceKeyRotationResult>? rotFuture;
      await adapterB.uploadFileWithResume(
        localFile: upFile,
        targetPath: '/during_rotate.bin',
        identityKey: adapterB.routeSnapshot.identityKey,
        onProgress: (done, total) {
          if (!rotateStarted && done >= 4 * 1024 * 1024) {
            rotateStarted = true;
            rotFuture = adapterB.rotateOwnDeviceKey(
              keyLabel: 'tablet-b-rotated',
              persistNewBundle: (b) async => persistedOnB = b,
            );
          }
        },
      );
      expect(rotateStarted, isTrue);
      final rotFinal = await rotFuture!;
      expect(rotFinal.oldKeyDeleted, isTrue);
      expect(rotFinal.newBundle.keyId, isNot(rotationB.newBundle.keyId));
      final dlFile = File(p.join(tmp.path, 'verify.bin'));
      await adapterB.downloadFileWithResume(
        remotePath: '/during_rotate.bin',
        targetFile: dlFile,
        identityKey: adapterB.routeSnapshot.identityKey,
      );
      expect(
        sha256.convert(await dlFile.readAsBytes()).toString(),
        sha256.convert(uploadData).toString(),
      );
    },
    skip: canRunNative ? false : 'Set PCD_PQC_CORE_LIB and PCD_HARNESS_BIN',
  );
}
