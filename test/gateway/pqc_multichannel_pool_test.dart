import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/connection/data/proxy_socket_dialer.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/pqc_core/data/pcd_pqc_ffi.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_cancel_token.dart';

final String _kSpki = 'a' * 64;
final String _kMldsa = 'b' * 64;

final class _NoOpDirectTunnelBridge implements DirectTunnelBridge {
  @override
  Future<DirectTunnelHandle?> openTunnel({
    required String host,
    required int port,
    required bool isLan,
    required Duration timeout,
  }) async =>
      null;
}

DevicePqcKeyBundle _makeBundle(int seed) {
  final edSeed = List<int>.filled(32, seed);
  final edPub = List<int>.filled(32, seed + 1);
  final mlSeed = List<int>.filled(32, seed + 2);
  final mlPub = List<int>.filled(1952, seed + 3);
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

final class _ConnectCall {
  _ConnectCall({
    required this.handle,
    required this.endpoint,
    required this.routeKind,
    required this.existingSessionToken,
    required this.ed25519SeedB64,
  });

  final int handle;
  final String endpoint;
  final PqRouteKind routeKind;
  final String? existingSessionToken;
  final String ed25519SeedB64;
}

final class _HttpCall {
  _HttpCall({
    required this.sessionHandle,
    required this.method,
    required this.path,
    required this.headers,
  });

  final int sessionHandle;
  final String method;
  final String path;
  final Map<String, String> headers;
}

final class _ControlledPqcFfi implements PcdPqcFfi {
  _ControlledPqcFfi({
    required this.primaryBundle,
    required this.rotatedBundle,
  });

  final DevicePqcKeyBundle primaryBundle;
  final DevicePqcKeyBundle rotatedBundle;

  int _nextHandle = 1;
  int _tokenSeq = 1;

  final List<_ConnectCall> connectCalls = <_ConnectCall>[];
  final List<_HttpCall> httpCalls = <_HttpCall>[];
  final List<int> closedHandles = <int>[];
  int zeroizeCalls = 0;

  int get freshAuthCount => connectCalls
      .where((c) => c.existingSessionToken == null || c.existingSessionToken!.isEmpty)
      .length;

  String nextToken() => 'tok-${_tokenSeq++}';

  PqcConnectOutcome makeOutcome({
    required int handle,
    required String endpoint,
    required PqRouteKind routeKind,
    required String keyId,
    required String sessionToken,
    required bool reused,
  }) {
    final channel = PinnedPqChannel(
      endpoint: endpoint,
      routeKind: routeKind,
      verifiedSpkiSha256: _kSpki,
      serverMldsa65Sha256: _kMldsa,
      negotiatedKexGroup: 'X25519MLKEM768',
      negotiatedKexGroupId: 0x11ec,
      protocolVersion: 'TLSv1_3',
      serverMldsaVerified: true,
      sessionHandle: handle,
      serverMldsa65Tofu: false,
    );
    return PqcConnectOutcome(
      channel: channel,
      keyId: keyId,
      sessionToken: sessionToken,
      sessionReused: reused,
      principal: reused
          ? null
          : AuthPrincipal(
              keyId: keyId,
              keyLabel: 'test-device',
              spkiVerified: true,
              sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 900000,
            ),
    );
  }

  Future<PqcConnectOutcome> Function(_ConnectCall call)? onConnect;
  Future<PqcHttpResponse> Function(_HttpCall call)? onHttp;
  DevicePqcKeyBundle Function()? onGenerateKeys;

  @override
  String? get libraryPath => null;

  @override
  String version() => 'fake-1.0';

  @override
  DevicePqcKeyBundle generateDeviceKeys() =>
      onGenerateKeys != null ? onGenerateKeys!() : rotatedBundle;

  @override
  ({String keyId, String ed25519PubB64, String mldsa65PubB64}) deriveDeviceKeys({
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
  }) {
    return (
      keyId: primaryBundle.keyId,
      ed25519PubB64: primaryBundle.ed25519PubB64,
      mldsa65PubB64: primaryBundle.mldsa65PubB64,
    );
  }

  @override
  String computeKeyId({
    required String ed25519PubB64,
    required String mldsa65PubB64,
  }) =>
      primaryBundle.keyId;

  @override
  PqcConnectOutcome connectAndAuth({
    required String dialHost,
    required int dialPort,
    required String endpointDisplay,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
    bool useBridge = false,
    String? bridgeAuthTokenHex,
    int timeoutMs = 8000,
    String? existingSessionToken,
  }) {
    throw UnimplementedError('Tests use connectAndAuthAsync');
  }

  @override
  Future<PqcConnectOutcome> connectAndAuthAsync({
    required String dialHost,
    required int dialPort,
    required String endpointDisplay,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
    bool useBridge = false,
    String? bridgeAuthTokenHex,
    int timeoutMs = 8000,
    String? existingSessionToken,
  }) {
    final handle = _nextHandle++;
    final call = _ConnectCall(
      handle: handle,
      endpoint: endpointDisplay,
      routeKind: routeKind,
      existingSessionToken: existingSessionToken,
      ed25519SeedB64: ed25519SeedB64,
    );
    connectCalls.add(call);
    if (onConnect != null) {
      return onConnect!(call);
    }
    final isRotated = ed25519SeedB64 == rotatedBundle.ed25519SeedB64;
    final reused = existingSessionToken != null && existingSessionToken.isNotEmpty;
    return Future<PqcConnectOutcome>.value(
      makeOutcome(
        handle: handle,
        endpoint: endpointDisplay,
        routeKind: routeKind,
        keyId: isRotated ? rotatedBundle.keyId : primaryBundle.keyId,
        sessionToken: reused ? existingSessionToken : nextToken(),
        reused: reused,
      ),
    );
  }

  @override
  PqcHttpResponse httpRequest({
    required int sessionHandle,
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    int timeoutMs = 15000,
  }) {
    throw UnimplementedError('Tests use httpRequestAsync');
  }

  @override
  Future<PqcHttpResponse> httpRequestAsync({
    required int sessionHandle,
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    int timeoutMs = 15000,
  }) {
    final call = _HttpCall(
      sessionHandle: sessionHandle,
      method: method,
      path: path,
      headers: headers,
    );
    httpCalls.add(call);
    if (onHttp != null) {
      return onHttp!(call);
    }
    return Future<PqcHttpResponse>.value(_jsonResponse(200, <String, Object?>{}));
  }

  @override
  int closeSession(int handleId) {
    closedHandles.add(handleId);
    return 0;
  }

  @override
  int zeroizeAll() {
    zeroizeCalls++;
    return 0;
  }
}

PqcHttpResponse _jsonResponse(
  int status,
  Map<String, Object?> body, {
  bool connectionClosed = false,
  Map<String, String> headers = const <String, String>{},
}) {
  final encoded = Uint8List.fromList(utf8.encode(jsonEncode(body)));
  return PqcHttpResponse(
    status: status,
    headers: <String, String>{
      'content-type': 'application/json',
      ...headers,
    },
    bodyBytes: encoded,
    bytesWritten: encoded.length,
    connectionClosed: connectionClosed,
  );
}

PqcHttpResponse _thumbResponse({bool connectionClosed = false}) {
  final bytes = Uint8List.fromList(<int>[0xff, 0xd8, 0xff, 0xd9]);
  return PqcHttpResponse(
    status: 200,
    headers: const <String, String>{
      'x-snapshot-reliable': 'true',
      'etag': '"v1thumb-1-2-100-1-1-w480-q72"',
    },
    bodyBytes: bytes,
    bytesWritten: bytes.length,
    connectionClosed: connectionClosed,
  );
}

PqcHttpResponse _endpointsResponse({List<String> lanEndpoints = const <String>[]}) =>
    _jsonResponse(200, <String, Object?>{
      'lan_endpoints': lanEndpoints,
      'server_spki_sha256': _kSpki,
      'server_mldsa65_sha256': _kMldsa,
      'fs_strong_snapshot': true,
    });

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late DevicePqcKeyBundle bundleA;
  late DevicePqcKeyBundle bundleB;

  setUp(() {
    bundleA = _makeBundle(10);
    bundleB = _makeBundle(40);
  });

  PqcDriveGatewayAdapter createAdapter(
    _ControlledPqcFfi ffi, {
    PqcKeyBundleProvider? keyProvider,
    DirectTunnelBridge? directTunnelBridge,
    bool isTemporaryGateway = false,
    ServerMldsaPinSaver? onServerMldsaPinTofu,
    ServerMldsaPinLoader? loadPersistedServerMldsaPin,
    Duration auxIdleTtl = const Duration(seconds: 120),
    int maxReconnectAttempts = 3,
    Duration reconnectBackoff = const Duration(milliseconds: 500),
  }) {
    return PqcDriveGatewayAdapter(
      ffi: ffi,
      keyBundleProvider: keyProvider ?? () async => bundleA,
      directTunnelBridge: directTunnelBridge ?? _NoOpDirectTunnelBridge(),
      isTemporaryGateway: isTemporaryGateway,
      onServerMldsaPinTofu: onServerMldsaPinTofu,
      loadPersistedServerMldsaPin: loadPersistedServerMldsaPin,
      useAsyncIsolates: true,
      allowLoopbackLanForTesting: true,
      auxIdleTtl: auxIdleTtl,
      maxReconnectAttempts: maxReconnectAttempts,
      reconnectBackoff: reconnectBackoff,
    );
  }

  test('runs 6 thumbnails concurrently, dispatches idle channel past blocked bulk waiter, and keeps control unblocked', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final thumbGate = Completer<void>();
    var activeThumbs = 0;
    var peakThumbs = 0;
    var activeBulk = 0;
    var peakTotalAux = 0;
    var listDirCompletedUnderLoad = false;

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        activeThumbs++;
        if (activeThumbs > peakThumbs) peakThumbs = activeThumbs;
        final total = activeThumbs + activeBulk;
        if (total > peakTotalAux) peakTotalAux = total;
        await thumbGate.future;
        activeThumbs--;
        return _thumbResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list')) {
        listDirCompletedUnderLoad = true;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final primaryHandle = adapter.activeChannel!.sessionHandle;

    // 1. Warm 6 aux channels concurrently.
    final thumbFutures = <Future<GatewayThumbnailResult?>>[
      for (var i = 0; i < 6; i++) adapter.fetchThumbnail('/p_$i.jpg'),
    ];
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(peakThumbs, 6);
    expect(adapter.auxChannelCount, 6);
    expect(
      ffi.httpCalls
          .where((c) => c.path.startsWith('/drive/v1/fs/thumbnail'))
          .every((c) => c.sessionHandle != primaryHandle),
      isTrue,
    );
    thumbGate.complete();
    await Future.wait(thumbFutures);

    // 2. With 6 idle aux channels: block 2 bulk + queue a 3rd bulk, then send 1 single thumbnail.
    // The eligible thumbnail must immediately reuse one of the 4 idle aux channels.
    final singleThumbDone = Completer<void>();
    final bulkGate1 = Completer<void>();
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/uploads/')) {
        activeBulk++;
        await bulkGate1.future;
        activeBulk--;
        return _jsonResponse(200, <String, Object?>{});
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        if (!singleThumbDone.isCompleted) singleThumbDone.complete();
        return _thumbResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list')) {
        listDirCompletedUnderLoad = true;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    final threeBulk = <Future<void>>[
      for (var i = 0; i < 3; i++)
        adapter.uploadChunk(
          uploadId: '1' * 32,
          chunkIndex: i,
          bytes: Uint8List(8),
          chunkSha256Hex: 'c' * 64,
        ),
    ];
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(adapter.activeBulkLeases, 2);

    final oneThumb = await adapter.fetchThumbnail('/bypass_blocked_bulk.jpg')
        .timeout(const Duration(seconds: 1));
    expect(oneThumb, isNotNull);
    expect(singleThumbDone.isCompleted, isTrue);

    // 3. Saturate 2 bulk + 6 thumbs -> capped at 7 total aux leases while listDirectory returns immediately.
    final thumbGate2 = Completer<void>();
    activeThumbs = 0;
    peakTotalAux = 0;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        activeThumbs++;
        if (activeBulk + activeThumbs > peakTotalAux) {
          peakTotalAux = activeBulk + activeThumbs;
        }
        await thumbGate2.future;
        activeThumbs--;
        return _thumbResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list')) {
        listDirCompletedUnderLoad = true;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    final saturatedThumbs = <Future<GatewayThumbnailResult?>>[
      for (var i = 0; i < 6; i++) adapter.fetchThumbnail('/s_$i.jpg'),
    ];
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(adapter.activeBulkLeases, 2);
    expect(adapter.activeThumbLeases, 5);
    expect(peakTotalAux, 7);
    expect(adapter.auxChannelCount, lessThanOrEqualTo(7));

    final entries = await adapter.listDirectory('/');
    expect(entries, isEmpty);
    expect(listDirCompletedUnderLoad, isTrue);
    expect(
      ffi.httpCalls.lastWhere((c) => c.path.startsWith('/drive/v1/fs/list')).sessionHandle,
      primaryHandle,
    );

    bulkGate1.complete();
    thumbGate2.complete();
    await Future.wait(threeBulk);
    await Future.wait(saturatedThumbs);
  });

  test('aux dial 401 does not blacklist endpoint and 6 concurrent 401s perform single-flight refresh', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final tokensByHandle = <int, String>{};
    var expireNextReusedOnce = true;
    var expiredToken = '';

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && expireNextReusedOnce) {
        expireNextReusedOnce = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'reused session_token rejected with HTTP 401',
          httpStatus: 401,
        );
      }
      final tok = isReuse ? call.existingSessionToken! : ffi.nextToken();
      tokensByHandle[call.handle] = tok;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: tok,
        reused: isReuse,
      );
    };

    var activeWarm = 0;
    final warmGate = Completer<void>();
    var warmCount = 0;
    var burstCount = 0;
    final burstGate = Completer<void>();

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        if (call.path.contains('warm_')) {
          warmCount++;
          activeWarm++;
          if (warmCount == 6 && !warmGate.isCompleted) warmGate.complete();
          await warmGate.future;
          activeWarm--;
          return _thumbResponse();
        }
        final tok = tokensByHandle[call.sessionHandle];
        if (tok == expiredToken) {
          burstCount++;
          if (burstCount == 6 && !burstGate.isCompleted) burstGate.complete();
          await burstGate.future;
          return _jsonResponse(401, <String, Object?>{'error': 'expired'});
        }
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final initialToken = tokensByHandle[adapter.activeChannel!.sessionHandle]!;
    final freshBefore = ffi.freshAuthCount;

    final firstThumb = await adapter.fetchThumbnail('/first.jpg');
    expect(firstThumb, isNotNull);
    expect(adapter.blacklistedEndpoints, isEmpty);
    expect(ffi.freshAuthCount, freshBefore + 1);
    final postReuseToken = tokensByHandle[adapter.activeChannel!.sessionHandle]!;
    expect(postReuseToken, isNot(initialToken));

    await Future.wait(<Future<GatewayThumbnailResult?>>[
      for (var i = 0; i < 6; i++) adapter.fetchThumbnail('/warm_$i.jpg'),
    ]);
    expect(activeWarm, 0);
    expect(adapter.auxChannelCount, 6);

    expiredToken = postReuseToken;
    final freshBeforeBurst = ffi.freshAuthCount;
    final burstResults = await Future.wait(<Future<GatewayThumbnailResult?>>[
      for (var i = 0; i < 6; i++) adapter.fetchThumbnail('/burst_$i.jpg'),
    ]);
    expect(burstResults.every((r) => r != null), isTrue);
    expect(ffi.freshAuthCount, freshBeforeBurst + 1);
    expect(adapter.blacklistedEndpoints, isEmpty);
  });

  test('revoked key 401 on fresh verify disconnects, clears identity, and prevents auto-reconnect', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var keyRevoked = false;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (keyRevoked && !isReuse) {
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'key revoked',
          httpStatus: 401,
        );
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      return _jsonResponse(401, <String, Object?>{'error': 'revoked'});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    keyRevoked = true;
    final freshBefore = ffi.freshAuthCount;

    await expectLater(
      adapter.listDirectory('/'),
      throwsA(isA<PqcCoreException>()),
    );
    expect(ffi.freshAuthCount, freshBefore + 1);
    expect(adapter.routeSnapshot.isConnected, isFalse);
    expect(adapter.routeSnapshot.identityKey, isEmpty);
    expect(await adapter.failoverAndReconnect(), isNull);
  });

  test('failing aux dials settle without infinite retry loops (including null keys and identity mismatch)', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    DevicePqcKeyBundle? currentKey = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => currentKey);
    addTearDown(adapter.dispose);

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // Cached session key bundle shields aux dials when external provider momentarily returns null or stale keys.
    currentKey = null;
    final dialsBeforeCached = ffi.connectCalls.length;
    final cachedRes = await adapter.fetchThumbnail('/cached_key.jpg').timeout(const Duration(seconds: 1));
    expect(cachedRes, isNotNull);
    expect(ffi.connectCalls.length, dialsBeforeCached + 1);

    // Start transient dial failure check from a clean empty auxiliary pool.
    currentKey = bundleA;
    final freshFfi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final freshAdapter = createAdapter(freshFfi, keyProvider: () async => currentKey);
    addTearDown(freshAdapter.dispose);
    freshFfi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      return _thumbResponse();
    };
    await freshAdapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(freshAdapter.auxChannelCount, 0);
    freshFfi.onConnect = (call) async {
      throw const PqcCoreException(
        errorCode: 'CONNECT_FAILED',
        message: 'transient dial refusal',
      );
    };
    final beforeTransient = freshFfi.connectCalls.length;
    final results = await Future.wait(
      <Future<void>>[
        for (var i = 0; i < 3; i++)
          freshAdapter.fetchThumbnail('/t_$i.jpg').then((_) {}, onError: (Object _) {}),
      ],
    ).timeout(const Duration(seconds: 1));
    expect(results.length, 3);
    expect(freshFfi.connectCalls.length - beforeTransient, lessThanOrEqualTo(3));
  });

  test('401 with connectionClosed closes retired aux handle without reassigning it', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var firstThumb = true;
    int? closedAuxHandle;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        if (firstThumb) {
          firstThumb = false;
          closedAuxHandle = call.sessionHandle;
          return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
        }
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final res = await adapter.fetchThumbnail('/closed_401.jpg');
    expect(res, isNotNull);
    expect(closedAuxHandle, isNotNull);
    expect(ffi.closedHandles, contains(closedAuxHandle));
  });

  test('aux connection close stays isolated and fetchThumbnail retries once transparently', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var thumbAttempt = 0;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        thumbAttempt++;
        if (thumbAttempt == 1) {
          throw const PqcCoreException(
            errorCode: 'IO_ERROR',
            message: 'broken pipe on aux socket',
          );
        }
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    final states = <GatewayConnectionState>[];
    final sub = adapter.routeSnapshots.listen((s) => states.add(s.state));
    addTearDown(sub.cancel);

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    states.clear();

    final res = await adapter.fetchThumbnail('/retry.jpg');
    expect(res, isNotNull);
    expect(thumbAttempt, 2);
    expect(adapter.routeSnapshot.isConnected, isTrue);
    expect(states, isNot(contains(GatewayConnectionState.disconnected)));
  });

  test('rotateOwnDeviceKey drains busy aux channels before deleting old key and discards late old-identity dials', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    final auxBusyGate = Completer<void>();
    final deletedPaths = <String>[];
    final lateAuxDialCompleter = Completer<PqcConnectOutcome>();
    var holdLateAuxDial = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && holdLateAuxDial) {
        return lateAuxDialCompleter.future;
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        await auxBusyGate.future;
        return _thumbResponse();
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'phone-rotated',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        deletedPaths.add(call.path);
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final busyThumb = adapter.fetchThumbnail('/busy.jpg');
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(adapter.auxChannelCount, 1);
    final oldAuxHandle = ffi.httpCalls
        .firstWhere((c) => c.path.startsWith('/drive/v1/fs/thumbnail'))
        .sessionHandle;

    holdLateAuxDial = true;
    final lateThumb = adapter.fetchThumbnail('/late.jpg');
    await Future<void>.delayed(const Duration(milliseconds: 30));
    final lateDialCall = ffi.connectCalls.last;
    expect(lateDialCall.existingSessionToken, isNotNull);

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && call.handle == lateDialCall.handle) {
        return lateAuxDialCompleter.future;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleB.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };

    final rotationFuture = adapter.rotateOwnDeviceKey(
      keyLabel: 'phone-rotated',
      persistNewBundle: (newBundle) async {
        activeBundle = newBundle;
      },
    );

    // Wait briefly so rotation begins waiting for the busy aux channel.
    await Future<void>.delayed(const Duration(milliseconds: 80));
    expect(deletedPaths, isEmpty);

    // Finish the late old-identity aux dial: it MUST be immediately closed and discarded.
    lateAuxDialCompleter.complete(
      ffi.makeOutcome(
        handle: lateDialCall.handle,
        endpoint: lateDialCall.endpoint,
        routeKind: lateDialCall.routeKind,
        keyId: bundleA.keyId,
        sessionToken: lateDialCall.existingSessionToken!,
        reused: true,
      ),
    );
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(ffi.closedHandles, contains(lateDialCall.handle));

    // Hold busy channel past the 3s drain deadline so deletion is deferred to onDrained.
    final rotResult = await rotationFuture;
    expect(rotResult.oldKeyDeletionDeferred, isTrue);
    expect(deletedPaths, isEmpty);

    auxBusyGate.complete();
    await busyThumb;
    await lateThumb;
    await Future<void>.delayed(const Duration(milliseconds: 60));

    expect(ffi.closedHandles, contains(oldAuxHandle));
    expect(deletedPaths, contains('/drive/v1/keys/${bundleA.keyId}'));
  });

  test('idle aux channels are evicted by single lazy timer and timer stops when empty', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(
      ffi,
      auxIdleTtl: const Duration(milliseconds: 80),
    );
    addTearDown(adapter.dispose);

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(adapter.isAuxIdleTimerActive, isFalse);

    await adapter.fetchThumbnail('/idle.jpg');
    expect(adapter.auxChannelCount, 1);
    expect(adapter.isAuxIdleTimerActive, isTrue);

    await Future<void>.delayed(const Duration(milliseconds: 140));
    expect(adapter.auxChannelCount, 0);
    expect(adapter.isAuxIdleTimerActive, isFalse);
  });

  test('WAN to LAN hot-swap retires old WAN aux channels cleanly', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var advertiseLan = false;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (!advertiseLan && call.routeKind == PqRouteKind.lanDirect) {
        throw const PqcCoreException(
          errorCode: 'CONNECT_FAILED',
          message: 'lan unreachable initially',
        );
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse(
          lanEndpoints: advertiseLan ? const <String>['127.0.0.1:8443'] : const <String>[],
        );
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      wanEndpoint: '127.0.0.1:18443',
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(adapter.routeSnapshot.state, GatewayConnectionState.wanFrp);

    await adapter.fetchThumbnail('/wan.jpg');
    expect(adapter.auxChannelCount, 1);
    final oldWanAuxHandle = ffi.httpCalls
        .lastWhere((c) => c.path.startsWith('/drive/v1/fs/thumbnail'))
        .sessionHandle;

    advertiseLan = true;
    await adapter.handleNetworkOrIpChange();
    expect(adapter.routeSnapshot.state, GatewayConnectionState.lanDirect);
    expect(adapter.auxChannelCount, 0);
    expect(ffi.closedHandles, contains(oldWanAuxHandle));
  });

  test('simultaneous cold-pool aux dial 401s trigger only one fresh verify and 503 does not revoke anchors', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final coldGate = Completer<void>();
    var cold401s = 0;
    var staleToken = '';
    var return503OnFresh = false;
    final tokensByHandle = <int, String>{};

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && call.existingSessionToken == staleToken) {
        cold401s++;
        if (cold401s == 3 && !coldGate.isCompleted) coldGate.complete();
        await coldGate.future;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'reused token expired',
          httpStatus: 401,
        );
      }
      if (!isReuse && return503OnFresh) {
        return503OnFresh = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'service temporarily unavailable',
          httpStatus: 503,
        );
      }
      final tok = isReuse ? call.existingSessionToken! : ffi.nextToken();
      tokensByHandle[call.handle] = tok;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: tok,
        reused: isReuse,
      );
    };

    var forceOne401 = false;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list') && forceOne401) {
        forceOne401 = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    staleToken = tokensByHandle[adapter.activeChannel!.sessionHandle]!;
    final freshBefore = ffi.freshAuthCount;

    final results = await Future.wait(<Future<GatewayThumbnailResult?>>[
      for (var i = 0; i < 6; i++) adapter.fetchThumbnail('/cold_$i.jpg'),
    ]);
    expect(results.every((r) => r != null), isTrue);
    expect(ffi.freshAuthCount, freshBefore + 1);
    expect(adapter.blacklistedEndpoints, isEmpty);

    // HTTP 503 on fresh verify must NOT wipe reconnect anchors or disconnect.
    forceOne401 = true;
    return503OnFresh = true;
    await expectLater(adapter.listDirectory('/'), throwsA(isA<PqcCoreException>()));
    expect(adapter.routeSnapshot.isConnected, isTrue);
    expect(adapter.routeSnapshot.identityKey, isNotEmpty);
  });

  test('HTTP 200 thumbnail with connectionClosed returns valid bytes once and retires closed handle', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var thumbCalls = 0;
    int? closedHandle;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        thumbCalls++;
        closedHandle = call.sessionHandle;
        return _thumbResponse(connectionClosed: true);
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final res = await adapter.fetchThumbnail('/one_shot.jpg');
    expect(res, isNotNull);
    expect(thumbCalls, 1);
    expect(ffi.closedHandles, contains(closedHandle));
    expect(adapter.routeSnapshot.isConnected, isTrue);
  });

  test('temporary gateway rotation caches active key bundle for aux dials when provider returns null', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = PqcDriveGatewayAdapter(
      ffi: ffi,
      keyBundleProvider: () async => null,
      directTunnelBridge: _NoOpDirectTunnelBridge(),
      isTemporaryGateway: true,
      useAsyncIsolates: true,
      allowLoopbackLanForTesting: true,
    );
    addTearDown(adapter.dispose);

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      final useB = call.handle >= 2;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: useB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'temp-promoted',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connectWithTemporaryBundle(
      temporaryBundle: bundleA,
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await adapter.rotateOwnDeviceKey(
      keyLabel: 'temp-promoted',
      persistNewBundle: (_) async {},
    );

    final thumb = await adapter.fetchThumbnail('/after_temp_rotate.jpg');
    expect(thumb, isNotNull);
    expect(adapter.routeSnapshot.isConnected, isTrue);
  });

  test('cancelled waiter queued during refresh prunes cleanly and unchanged refresh token stops loop', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final refreshGate = Completer<void>();
    var holdNextFresh = false;
    var returnUnchangedToken = false;
    var latestToken = '';
    int? unchangedVerifyHandle;

    final pruneInitDone = Completer<void>();
    final pruneReuseGate = Completer<void>();
    var holdPruneReuse = false;
    var triggerList401 = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && holdPruneReuse) {
        holdPruneReuse = false;
        await pruneReuseGate.future;
        throw const PqcCoreException(
          errorCode: 'IO_ERROR',
          message: 'aborted after prune',
        );
      }
      if (!isReuse && holdNextFresh) {
        holdNextFresh = false;
        await refreshGate.future;
      }
      if (isReuse && returnUnchangedToken) {
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'reuse probe HTTP 401',
          httpStatus: 401,
        );
      }
      final tok = isReuse
          ? call.existingSessionToken!
          : (returnUnchangedToken ? latestToken : ffi.nextToken());
      if (!isReuse && returnUnchangedToken) {
        unchangedVerifyHandle = call.handle;
      }
      if (!isReuse && !returnUnchangedToken) {
        latestToken = tok;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: tok,
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list') && triggerList401) {
        triggerList401 = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      if (call.method == 'POST' && call.path == '/drive/v1/uploads') {
        if (!pruneInitDone.isCompleted) pruneInitDone.complete();
        return _jsonResponse(201, <String, Object?>{
          'upload_id': '2' * 32,
          'chunk_bytes': 4 * 1024 * 1024,
          'total_chunks': 1,
          'received_bitmap_b64': 'AA==',
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/tasks/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // 1. Cancelled waiter queued while refresh is pending must prune cleanly without hanging.
    final tmpDir = await Directory.systemTemp.createTemp('pcd_prune_test_');
    addTearDown(() => tmpDir.delete(recursive: true));
    final sampleUp = await File('${tmpDir.path}/sample.bin').writeAsBytes(Uint8List.fromList(<int>[1, 2, 3, 4]));
    holdPruneReuse = true;
    var cancelled = false;
    final chunkFuture = adapter.uploadFileWithResume(
      localFile: sampleUp,
      targetPath: '/x.bin',
      identityKey: adapter.routeSnapshot.identityKey,
      isCancelled: () => cancelled,
    ).catchError((Object _) => -1);
    await pruneInitDone.future;
    triggerList401 = true;
    holdNextFresh = true;
    final listFuture = adapter.listDirectory('/');
    for (var i = 0; i < 40 && adapter.pendingAuxWaitersCount == 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(adapter.pendingAuxWaitersCount, greaterThanOrEqualTo(1));
    cancelled = true;
    refreshGate.complete();
    pruneReuseGate.complete();
    expect(await listFuture, isEmpty);
    expect(await chunkFuture, -1);
    holdPruneReuse = false;

    // 2. Fresh verify returning the exact current rejected token must close that handle and stop immediately.
    expect(latestToken, isNotEmpty);
    returnUnchangedToken = true;
    final freshBefore = ffi.freshAuthCount;
    await expectLater(
      adapter.fetchThumbnail('/same_tok_loop.jpg').timeout(const Duration(seconds: 2)),
      throwsA(isA<PqcCoreException>()),
    );
    expect(ffi.freshAuthCount - freshBefore, 1);
    expect(unchangedVerifyHandle, isNotNull);
    expect(ffi.closedHandles, contains(unchangedVerifyHandle));
  });

  test('rotation commit beats in-flight old-key refresh, concurrent primary 401/SESSION_CLOSED stays connected, and 429/503 never blacklists', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    final persistGate = Completer<void>();
    final oldRefreshEntered = Completer<void>();
    final oldRefreshGate = Completer<void>();
    var holdOldRefresh = false;
    int? oldRefreshHandle;
    var firstList401 = false;
    var auth429NextFresh = false;
    final seenPostComplete = <int>[];
    var cancelComplete = false;
    var failCompleteOnce401 = false;
    final completeRefreshGate = Completer<void>();
    var holdCompleteRefresh = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (!isReuse && auth429NextFresh) {
        auth429NextFresh = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 429',
          httpStatus: 429,
        );
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (!isReuse && holdOldRefresh && !isB) {
        holdOldRefresh = false;
        oldRefreshHandle = call.handle;
        if (!oldRefreshEntered.isCompleted) oldRefreshEntered.complete();
        await oldRefreshGate.future;
      }
      if (!isReuse && holdCompleteRefresh) {
        holdCompleteRefresh = false;
        await completeRefreshGate.future;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list')) {
        if (firstList401) {
          firstList401 = false;
          return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      if (call.path.endsWith('/complete')) {
        seenPostComplete.add(seenPostComplete.length + 1);
        if (failCompleteOnce401) {
          failCompleteOnce401 = false;
          return _jsonResponse(401, <String, Object?>{'error': 'expired'});
        }
        return _jsonResponse(200, <String, Object?>{});
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // 1. Two concurrent primary requests serialize cleanly: 1 refresh, zero disconnects, both succeed.
    final freshBeforePair = ffi.freshAuthCount;
    firstList401 = true;
    final states = <GatewayConnectionState>[];
    final sub = adapter.routeSnapshots.listen((s) => states.add(s.state));
    addTearDown(sub.cancel);
    final pair = await Future.wait(<Future<List<GatewayFileEntry>>>[
      adapter.listDirectory('/'),
      adapter.listDirectory('/'),
    ]);
    expect(pair.length, 2);
    expect(ffi.freshAuthCount, freshBeforePair + 1);
    expect(states, isNot(contains(GatewayConnectionState.disconnected)));

    // 2. Fresh HTTP 429 never blacklists endpoint.
    firstList401 = true;
    auth429NextFresh = true;
    await expectLater(adapter.listDirectory('/'), throwsA(isA<PqcCoreException>()));
    expect(adapter.blacklistedEndpoints, isEmpty);

    // Re-establish clean connected primary before rotation test step 3.
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // 3. Rotation committing B invalidates an already-started old-key A refresh.
    // Trigger A's refresh via an auxiliary dial 401 so the primary channel remains
    // free for addDeviceKey during rotation.
    holdOldRefresh = true;
    final prevOnConnect = ffi.onConnect;
    var triggerOldAux401 = true;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && triggerOldAux401) {
        triggerOldAux401 = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 401',
          httpStatus: 401,
        );
      }
      return prevOnConnect!(call);
    };
    final oldThumbFut = adapter.fetchThumbnail('/old_a.jpg').then((_) {}, onError: (Object _) {});
    await oldRefreshEntered.future;
    ffi.onConnect = prevOnConnect;
    final rotFuture = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async {
        await persistGate.future;
        activeBundle = b;
      },
    );
    await Future<void>.delayed(const Duration(milliseconds: 20));
    persistGate.complete();
    await rotFuture;
    oldRefreshGate.complete();
    await oldThumbFut;
    expect(adapter.currentPrincipal?.keyId, bundleB.keyId);
    expect(oldRefreshHandle, isNotNull);
    expect(ffi.closedHandles, contains(oldRefreshHandle));

    // 4. Dual 401 on aux handles retires both without returning either to pool.
    final prevClosedLen = ffi.closedHandles.length;
    await expectLater(adapter.fetchThumbnail('/dup401.jpg'), throwsA(isA<PqcCoreException>()));
    expect(ffi.closedHandles.length, greaterThan(prevClosedLen));
    expect(adapter.auxChannelCount, 0);

    // 5. Cancel while complete POST awaits 401 refresh does not replay complete POST.
    failCompleteOnce401 = true;
    holdCompleteRefresh = true;
    cancelComplete = false;
    final tmp = await Directory.systemTemp.createTemp('pcd_pool_up_');
    addTearDown(() => tmp.delete(recursive: true));
    final f = await File('${tmp.path}/tiny.bin').writeAsBytes(Uint8List(0));
    // Re-use _uploadFileWithResume path cleanly with custom handler for init.
    ffi.onHttp = (call) async {
      if (call.method == 'POST' && call.path == '/drive/v1/uploads') {
        return _jsonResponse(201, <String, Object?>{
          'upload_id': '1' * 32,
          'chunk_bytes': 4 * 1024 * 1024,
          'total_chunks': 0,
          'received_bitmap_b64': '',
        });
      }
      if (call.path.endsWith('/complete')) {
        seenPostComplete.add(seenPostComplete.length + 1);
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/tasks/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };
    final upFut = adapter.uploadFileWithResume(
      localFile: f,
      targetPath: '/tiny.bin',
      identityKey: adapter.routeSnapshot.identityKey,
      isCancelled: () => cancelComplete,
    );
    await Future<void>.delayed(const Duration(milliseconds: 30));
    cancelComplete = true;
    completeRefreshGate.complete();
    await expectLater(upFut, throwsA(isA<TransferCancelledException>()));
    expect(seenPostComplete.length, 1);
  });

  test('rotation failure on replacement B dial settles queued A waiter without hanging', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    final lateADial = Completer<PqcConnectOutcome>();
    var failBDials = false;
    var holdFirstAux = true;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && holdFirstAux) {
        holdFirstAux = false;
        return lateADial.future;
      }
      if (isReuse && failBDials) {
        throw const PqcCoreException(errorCode: 'CONNECT_FAILED', message: 'b aux down');
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-fail-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final waiterFut = adapter.fetchThumbnail('/rebind_fail.jpg');
    await Future<void>.delayed(const Duration(milliseconds: 20));
    failBDials = true;
    await adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-fail-b',
      persistNewBundle: (b) async => activeBundle = b,
    );
    lateADial.complete(
      ffi.makeOutcome(
        handle: 999,
        endpoint: '127.0.0.1:8443',
        routeKind: PqRouteKind.lanDirect,
        keyId: bundleA.keyId,
        sessionToken: 'tok-stale',
        reused: true,
      ),
    );
    await expectLater(
      waiterFut.timeout(const Duration(seconds: 2)),
      throwsA(isA<PqcCoreException>()),
    );
  });

  test('forced aux reprobe keeps healthy cached-key primary alive when external provider returns null', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    DevicePqcKeyBundle? externalKey = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => externalKey);
    addTearDown(adapter.dispose);

    var contentGetCalls = 0;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list')) {
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.path.startsWith('/drive/v1/fs/content') && call.method == 'HEAD') {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '128',
            'etag': '"v1-1-1-128-100-100"',
            'x-snapshot-reliable': 'true',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
          ifRange200Oversized: false,
        );
      }
      if (call.path.startsWith('/drive/v1/fs/content') && call.method == 'GET') {
        contentGetCalls++;
        throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'aux transport reset');
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final genBefore = adapter.securityGenerationForTesting;
    externalKey = null;

    // Trigger route failover reprobes on a healthy cached-key session with null provider.
    final res = await adapter.failoverAndReconnect();
    expect(res, isNotNull);
    expect(adapter.securityGenerationForTesting, genBefore);
    expect(adapter.routeSnapshot.isConnected, isTrue);

    final tmpDir = await Directory.systemTemp.createTemp('pcd_reprobe_');
    addTearDown(() => tmpDir.delete(recursive: true));
    final dst = File('${tmpDir.path}/out.bin');
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/file.bin',
        targetFile: dst,
        identityKey: adapter.routeSnapshot.identityKey,
      ),
      throwsA(isA<PqcCoreException>()),
    );
    expect(contentGetCalls, greaterThanOrEqualTo(2));
    expect(adapter.securityGenerationForTesting, genBefore);
    expect(adapter.routeSnapshot.isConnected, isTrue);
    expect(await adapter.listDirectory('/'), isEmpty);
  });

  test('POST requests queued behind refresh do not run concurrently and IO_ERROR/SESSION_CLOSED POST is never replayed', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final refreshEntered = Completer<void>();
    final releaseRefresh = Completer<void>();
    var firstList = true;
    var postIoCalls = 0;
    var postClosedCalls = 0;
    var postSeenDuringRefresh = false;
    var refreshingNow = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (!isReuse && ffi.freshAuthCount > 1) {
        refreshingNow = true;
        if (!refreshEntered.isCompleted) refreshEntered.complete();
        await releaseRefresh.future;
        refreshingNow = false;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        return _endpointsResponse();
      }
      if (call.path.startsWith('/drive/v1/fs/list')) {
        if (firstList) {
          firstList = false;
          return _jsonResponse(401, <String, Object?>{'error': 'expired'});
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.method == 'POST' && call.path == '/drive/v1/shares') {
        if (refreshingNow) postSeenDuringRefresh = true;
        postIoCalls++;
        throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'response lost after commit');
      }
      if (call.method == 'POST' && call.path == '/drive/v1/fs/mkdir') {
        if (refreshingNow) postSeenDuringRefresh = true;
        postClosedCalls++;
        throw const PqcCoreException(errorCode: 'SESSION_CLOSED', message: 'session revoked mid-request');
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final listFut = adapter.listDirectory('/');
    await refreshEntered.future;
    final postIoFut = adapter.createShare(
      targetPath: '/doc.pdf',
      ttlSeconds: 3600,
      maxDownloads: 1,
    );
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(postIoCalls, 0);
    expect(postSeenDuringRefresh, isFalse);

    releaseRefresh.complete();
    expect(await listFut, isEmpty);
    await expectLater(postIoFut, throwsA(isA<PqcCoreException>()));
    expect(postIoCalls, 1);

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final postClosedFut = adapter.createDirectory('/mid_revoke');
    await expectLater(postClosedFut, throwsA(isA<PqcCoreException>()));
    expect(postClosedCalls, 1);
  });

  test('superseded primary 401+close during rotation commit preserves queued waiters for B', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    final persistGate = Completer<void>();
    final persistEntered = Completer<void>();
    var firstList = true;
    var holdAuxDial = true;
    final auxDialGate = Completer<void>();
    final states = <GatewayConnectionState>[];

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && holdAuxDial) {
        holdAuxDial = false;
        await auxDialGate.future;
        throw const PqcCoreException(errorCode: 'SESSION_CLOSED', message: 'old aux cancelled');
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      if (call.path.startsWith('/drive/v1/fs/list') && firstList) {
        firstList = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final sub = adapter.routeSnapshots.listen((s) => states.add(s.state));
    addTearDown(sub.cancel);

    final thumbFut = adapter.fetchThumbnail('/survive_rot.jpg');
    for (var i = 0; i < 40 && adapter.pendingAuxWaitersCount == 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(adapter.pendingAuxWaitersCount, greaterThanOrEqualTo(1));

    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
        activeBundle = b;
      },
    );
    await persistEntered.future;
    await adapter.listDirectory('/').then((_) {}, onError: (Object _) {});
    // Reverse ordering: A's closing aux dial fails while persistence is STILL blocked.
    auxDialGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 20));
    persistGate.complete();
    await rotFut;

    expect(await thumbFut.timeout(const Duration(seconds: 2)), isNotNull);
    expect(states, isNot(contains(GatewayConnectionState.disconnected)));
  });

  test('transient 503 refresh clears authRefreshing so subsequent connectionClosed disconnects', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var listStep = 0;
    var failNextFresh503 = true;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (!isReuse && ffi.freshAuthCount > 1 && failNextFresh503) {
        failNextFresh503 = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 503',
          httpStatus: 503,
        );
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list')) {
        listStep++;
        if (listStep == 1) {
          return _jsonResponse(401, <String, Object?>{'error': 'expired'});
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]}, connectionClosed: true);
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await expectLater(adapter.listDirectory('/'), throwsA(isA<PqcCoreException>()));
    expect(adapter.routeSnapshot.isConnected, isTrue);

    expect(await adapter.listDirectory('/'), isEmpty);
    expect(adapter.routeSnapshot.isConnected, isFalse);
  });

  test('auxiliary HTTP 401 enforces episode refresh cap without intervening success', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final freshBefore = ffi.freshAuthCount;
    await expectLater(adapter.fetchThumbnail('/cap_1.jpg'), throwsA(isA<PqcCoreException>()));
    await expectLater(adapter.fetchThumbnail('/cap_2.jpg'), throwsA(isA<PqcCoreException>()));
    await expectLater(adapter.fetchThumbnail('/cap_3.jpg'), throwsA(isA<PqcCoreException>()));
    expect(ffi.freshAuthCount - freshBefore, 1);
  });

  test('obsolete slow aux-dial refresh on A never blocks auxiliary acquisition after reconnecting as B', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    final slowRefreshEntered = Completer<void>();
    final slowRefreshGate = Completer<void>();
    var holdOldRefresh = true;
    var rejectAReuse401 = true;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (isReuse && !isB && rejectAReuse401) {
        rejectAReuse401 = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 401',
          httpStatus: 401,
        );
      }
      if (!isReuse && !isB && holdOldRefresh && ffi.freshAuthCount > 1) {
        holdOldRefresh = false;
        if (!slowRefreshEntered.isCompleted) slowRefreshEntered.complete();
        await slowRefreshGate.future;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final staleThumb = adapter.fetchThumbnail('/stale_a.jpg').then((_) {}, onError: (Object _) {});
    await slowRefreshEntered.future;

    activeBundle = bundleB;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(adapter.dialingAuxCount, 0);

    final thumb = await adapter.fetchThumbnail('/fresh_b.jpg').timeout(const Duration(seconds: 1));
    expect(thumb, isNotNull);
    slowRefreshGate.complete();
    await staleThumb;
  });

  test('failed rotation persistence with retired primary disconnects cleanly and settles waiters', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final auxGate = Completer<void>();
    var firstList = true;
    var holdAux = true;
    var auxDialsDuringPersist = 0;
    var inPersist = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && inPersist) {
        auxDialsDuringPersist++;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 401',
          httpStatus: 401,
        );
      }
      if (isReuse && holdAux) {
        holdAux = false;
        await auxGate.future;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 401',
          httpStatus: 401,
        );
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      if (call.path.startsWith('/drive/v1/fs/list') && firstList) {
        firstList = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final queuedThumb = adapter.fetchThumbnail('/persist_fail.jpg');
    for (var i = 0; i < 40 && adapter.pendingAuxWaitersCount == 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        inPersist = true;
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
        inPersist = false;
        throw StateError('disk write failed');
      },
    );
    await persistEntered.future;
    auxGate.complete();
    await adapter.listDirectory('/').then((_) {}, onError: (Object _) {});
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(auxDialsDuringPersist, 0);

    persistGate.complete();
    await expectLater(rotFut, throwsA(isA<StateError>()));
    await expectLater(
      queuedThumb.timeout(const Duration(seconds: 2)),
      throwsA(isA<ConnectionFailedException>()),
    );
    expect(adapter.routeSnapshot.isConnected, isFalse);
  });

  test('successful aux HTTP resets episode seq so later 401 episode refreshes again', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    var failFresh503 = true;
    var thumbStep = 0;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (!isReuse && ffi.freshAuthCount > 1 && failFresh503) {
        failFresh503 = false;
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'verify endpoint returned HTTP 503',
          httpStatus: 503,
        );
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) {
        thumbStep++;
        if (thumbStep == 1 || thumbStep == 3) {
          return _jsonResponse(401, <String, Object?>{'error': 'expired'});
        }
        return _thumbResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final freshBefore = ffi.freshAuthCount;
    // Episode 1: aux 401 triggers 1 refresh which fails transiently (503).
    await expectLater(adapter.fetchThumbnail('/ep1.jpg'), throwsA(isA<PqcCoreException>()));
    expect(ffi.freshAuthCount - freshBefore, 1);
    // Intervening successful aux response on the same session resets episode cap & seq.
    expect(await adapter.fetchThumbnail('/ok.jpg'), isNotNull);
    // Episode 2: later aux 401 must be allowed to initiate a fresh refresh and succeed.
    expect(await adapter.fetchThumbnail('/ep2.jpg'), isNotNull);
    expect(ffi.freshAuthCount - freshBefore, 2);
  });

  test('in-flight automatic reprobe never reverts a committed A-to-B rotation', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final reprobeDialEntered = Completer<void>();
    final releaseReprobeDial = Completer<void>();
    var gateNextADial = false;
    var contentGets = 0;

    final adapter = createAdapter(
      ffi,
      keyProvider: () async => activeBundle,
    );
    addTearDown(adapter.dispose);

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (!isReuse && !isB && gateNextADial) {
        gateNextADial = false;
        if (!reprobeDialEntered.isCompleted) reprobeDialEntered.complete();
        await releaseReprobeDial.future;
        throw const PqcCoreException(errorCode: 'CONNECT_FAILED', message: 'stale reprobe failed');
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/content') && call.method == 'HEAD') {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '128',
            'etag': '"v1-1-1-128-100-100"',
            'x-snapshot-reliable': 'true',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
          ifRange200Oversized: false,
        );
      }
      if (call.path.startsWith('/drive/v1/fs/content') && call.method == 'GET') {
        contentGets++;
        if (contentGets == 2) {
          gateNextADial = true;
        }
        throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'force reprobe');
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final routeStates = <GatewayConnectionState>[];
    final stateSub = adapter.routeSnapshots.listen((s) => routeStates.add(s.state));
    addTearDown(stateSub.cancel);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_rot_reprobe_');
    addTearDown(() => tmpDir.delete(recursive: true));
    final dlFut = adapter.downloadFileWithResume(
      remotePath: '/file.bin',
      targetFile: File('${tmpDir.path}/out.bin'),
      identityKey: adapter.routeSnapshot.identityKey,
    ).then((_) {}, onError: (Object _) {});

    // Wait until forceReprobe=true dial for key A is actually in flight.
    await reprobeDialEntered.future;
    // Commit A->B rotation while the stale reprobe is mid-dial.
    await adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async => activeBundle = b,
    );
    releaseReprobeDial.complete();
    await dlFut;

    expect(routeStates, isNot(contains(GatewayConnectionState.disconnected)));
    expect(adapter.currentPrincipal?.keyId, bundleB.keyId);
    expect(adapter.routeSnapshot.isConnected, isTrue);
    expect(await adapter.listDirectory('/'), isEmpty);
  });

  test('stale rotation clearing commit flag wakes replacement-session waiters', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final otherBundle = _makeBundle(90);

    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      final kid = call.ed25519SeedB64 == bundleB.ed25519SeedB64
          ? bundleB.keyId
          : (call.ed25519SeedB64 == otherBundle.ed25519SeedB64
              ? otherBundle.keyId
              : bundleA.keyId);
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: kid,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;
    // Different identity connects while persistence is still running.
    activeBundle = otherBundle;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final replacementThumb = adapter.fetchThumbnail('/after_stale_rot.jpg');
    persistGate.complete();
    await rotFut;
    expect(await replacementThumb.timeout(const Duration(seconds: 2)), isNotNull);
    expect(adapter.currentPrincipal?.keyId, otherBundle.keyId);
  });

  test('replacement session C handles closing 401 independently during stale A-to-B persistence', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final otherBundle = _makeBundle(91);
    var cListFirst = true;

    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      final kid = call.ed25519SeedB64 == bundleB.ed25519SeedB64
          ? bundleB.keyId
          : (call.ed25519SeedB64 == otherBundle.ed25519SeedB64
              ? otherBundle.keyId
              : bundleA.keyId);
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: kid,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.path.startsWith('/drive/v1/fs/list') &&
          activeBundle.keyId == otherBundle.keyId &&
          cListFirst) {
        cListFirst = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
      }
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;
    activeBundle = otherBundle;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    // While A->B persistence is STILL blocked, C must refresh and serve normally.
    expect(await adapter.listDirectory('/'), isEmpty);
    expect(await adapter.fetchThumbnail('/c_live.jpg').timeout(const Duration(seconds: 2)), isNotNull);
    persistGate.complete();
    await rotFut;
    expect(adapter.currentPrincipal?.keyId, otherBundle.keyId);
  });

  test('cancel token wakes queued upload waiter immediately while refresh gate stays blocked', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final refreshEntered = Completer<void>();
    final refreshGate = Completer<void>();
    final initDone = Completer<void>();
    final reuseGate = Completer<void>();
    var holdFresh = false;
    var holdReuse = true;
    var trigger401 = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse && holdReuse) {
        holdReuse = false;
        await reuseGate.future;
        throw const PqcCoreException(
          errorCode: 'IO_ERROR',
          message: 'aborted after cancel check',
        );
      }
      if (!isReuse && holdFresh) {
        holdFresh = false;
        if (!refreshEntered.isCompleted) refreshEntered.complete();
        await refreshGate.future;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list') && trigger401) {
        trigger401 = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      if (call.method == 'POST' && call.path == '/drive/v1/uploads') {
        if (!initDone.isCompleted) initDone.complete();
        return _jsonResponse(201, <String, Object?>{
          'upload_id': '3' * 32,
          'chunk_bytes': 4 * 1024 * 1024,
          'total_chunks': 1,
          'received_bitmap_b64': 'AA==',
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/tasks/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final tmpDir = await Directory.systemTemp.createTemp('pcd_stop_cancel_');
    addTearDown(() => tmpDir.delete(recursive: true));
    final sample = await File('${tmpDir.path}/up.bin').writeAsBytes(Uint8List.fromList(<int>[1, 2, 3, 4]));

    final token = TransferCancelToken();
    var unregisterCalls = 0;
    final uploadFuture = adapter.uploadFileWithResume(
      localFile: sample,
      targetPath: '/cancel_while_refresh.bin',
      identityKey: adapter.routeSnapshot.identityKey,
      isCancelled: () => token.isCancelled,
      isPaused: () => token.isPaused,
      registerStopListener: token.addStopListener,
      unregisterStopListener: (listener) {
        unregisterCalls++;
        token.removeStopListener(listener);
      },
    );
    // Once init completes, hold the refresh triggered by listDirectory so upload chunk stays queued.
    await initDone.future;
    trigger401 = true;
    holdFresh = true;
    final listFuture = adapter.listDirectory('/');
    await refreshEntered.future;
    for (var i = 0; i < 40 && adapter.pendingAuxWaitersCount == 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(adapter.pendingAuxWaitersCount, greaterThanOrEqualTo(1));

    // Cancel MUST settle immediately BEFORE refreshGate or reuseGate is released.
    token.cancel();
    await expectLater(
      uploadFuture.timeout(const Duration(seconds: 1)),
      throwsA(isA<TransferCancelledException>()),
    );
    expect(adapter.pendingAuxWaitersCount, 0);
    expect(unregisterCalls, greaterThanOrEqualTo(1));

    refreshGate.complete();
    reuseGate.complete();
    expect(await listFuture, isEmpty);
  });

  test('cancel token pause wakes queued download waiter immediately while rotation persistence stays blocked', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '1024',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-1-100-1024-1-1"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final tmpDir = await Directory.systemTemp.createTemp('pcd_stop_pause_');
    addTearDown(() => tmpDir.delete(recursive: true));
    final target = File('${tmpDir.path}/dl.bin');

    final rotFuture = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    final token = TransferCancelToken();
    var unregisterCalls = 0;
    final dlFuture = adapter.downloadFileWithResume(
      remotePath: '/dl.bin',
      targetFile: target,
      identityKey: adapter.routeSnapshot.identityKey,
      isCancelled: () => token.isCancelled,
      isPaused: () => token.isPaused,
      registerStopListener: token.addStopListener,
      unregisterStopListener: (listener) {
        unregisterCalls++;
        token.removeStopListener(listener);
      },
    );
    for (var i = 0; i < 40 && adapter.pendingAuxWaitersCount == 0; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(adapter.pendingAuxWaitersCount, greaterThanOrEqualTo(1));

    // Pause MUST settle immediately BEFORE persistGate is released.
    token.pause();
    await expectLater(
      dlFuture.timeout(const Duration(seconds: 1)),
      throwsA(isA<TransferPausedException>()),
    );
    expect(adapter.pendingAuxWaitersCount, 0);
    expect(unregisterCalls, greaterThanOrEqualTo(1));

    persistGate.complete();
    await rotFuture;
  });

  test('stale same-token refresh failure after same-identity reconnect never rejects new session waiters', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final oldBridgeCloseEntered = Completer<void>();
    final oldBridgeCloseGate = Completer<void>();
    var bridgeCallSeq = 0;
    final bridge = _GatedBridge(onOpen: (seq) {
      return DirectTunnelHandle(
        tunnelId: 'tun-$seq',
        bridgePort: 41000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (seq == 3) {
            if (!oldBridgeCloseEntered.isCompleted) oldBridgeCloseEntered.complete();
            await oldBridgeCloseGate.future;
          }
        },
      );
    }, nextSeq: () => ++bridgeCallSeq);

    final adapter = createAdapter(ffi, directTunnelBridge: bridge);
    addTearDown(adapter.dispose);

    String? initialToken;
    var auxSeq = 0;
    final newSessionAuxEntered = Completer<void>();
    final newSessionAuxGate = Completer<void>();
    var holdNewSessionAux = false;

    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (isReuse) {
        auxSeq++;
        if (auxSeq == 1) {
          throw const PqcCoreException(
            errorCode: 'AUTH_REJECTED',
            message: 'verify endpoint returned HTTP 401',
            httpStatus: 401,
          );
        }
        if (holdNewSessionAux) {
          holdNewSessionAux = false;
          if (!newSessionAuxEntered.isCompleted) newSessionAuxEntered.complete();
          await newSessionAuxGate.future;
        }
        return ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: call.existingSessionToken!,
          reused: true,
        );
      }
      final freshCount = ffi.freshAuthCount;
      // Call 1: initial token T. Call 2: refresh verify returns exact same token T. Call 3: reconnect returns healthy token U.
      final tok = (freshCount <= 2) ? (initialToken ??= 'tok-stale-t') : 'tok-healthy-u';
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: tok,
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final oldThumb = adapter.fetchThumbnail('/old_t.jpg').then((_) {}, onError: (Object _) {});
    await oldBridgeCloseEntered.future;

    // Reconnect with the SAME identity (bundleA + _kSpki) obtaining healthy token U.
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    holdNewSessionAux = true;
    final healthyThumb = adapter.fetchThumbnail('/healthy_u.jpg');
    await newSessionAuxEntered.future;

    // Release delayed bridge close for stale token T refresh failure.
    oldBridgeCloseGate.complete();
    await oldThumb;

    // Healthy waiter on token U must complete cleanly after its aux dial finishes.
    newSessionAuxGate.complete();
    expect(await healthyThumb.timeout(const Duration(seconds: 2)), isNotNull);
  });

  test('primary channel serializes concurrent requests so follower cannot observe pre-refresh session closed', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final firstReqEntered = Completer<void>();
    final firstReqGate = Completer<void>();
    var activePrimaryCalls = 0;
    var peakPrimaryCalls = 0;
    var listSeq = 0;

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list')) {
        listSeq++;
        activePrimaryCalls++;
        if (activePrimaryCalls > peakPrimaryCalls) {
          peakPrimaryCalls = activePrimaryCalls;
        }
        try {
          if (activePrimaryCalls > 1) {
            // Simulate reversed follower SESSION_CLOSED if ever dispatched concurrently.
            throw const PqcCoreException(errorCode: 'SESSION_CLOSED', message: 'revoked by sibling');
          }
          if (listSeq == 1) {
            if (!firstReqEntered.isCompleted) firstReqEntered.complete();
            await firstReqGate.future;
            return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
          }
          return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
        } finally {
          activePrimaryCalls--;
        }
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final states = <GatewayConnectionState>[];
    final sub = adapter.routeSnapshots.listen((s) => states.add(s.state));
    addTearDown(sub.cancel);
    final freshBefore = ffi.freshAuthCount;

    final f1 = adapter.listDirectory('/');
    await firstReqEntered.future;
    final f2 = adapter.listDirectory('/');
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(peakPrimaryCalls, 1);

    firstReqGate.complete();
    final results = await Future.wait(<Future<List<GatewayFileEntry>>>[f1, f2]);
    expect(results.length, 2);
    expect(peakPrimaryCalls, 1);
    expect(ffi.freshAuthCount, freshBefore + 1);
    expect(states, isNot(contains(GatewayConnectionState.disconnected)));
  });

  test('stale WAN discovery cannot hijack newer explicit connection validation epoch', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final discoveryEntered = Completer<void>();
    final discoveryGate = Completer<void>();
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    var firstEndpointsCall = true;
    var holdPinLoad = false;

    final adapter = createAdapter(
      ffi,
      loadPersistedServerMldsaPin: (spki) async {
        if (holdPinLoad) {
          holdPinLoad = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);

    var lanUpgradeDialAttempted = false;
    ffi.onConnect = (call) async {
      if (call.routeKind == PqRouteKind.lanDirect) {
        lanUpgradeDialAttempted = true;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: (call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty)
            ? call.existingSessionToken!
            : ffi.nextToken(),
        reused: call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        if (firstEndpointsCall) {
          firstEndpointsCall = false;
          if (!discoveryEntered.isCompleted) discoveryEntered.complete();
          await discoveryGate.future;
        }
        return _endpointsResponse(lanEndpoints: const <String>['127.0.0.1:8443']);
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    final firstWan = adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await discoveryEntered.future;

    // Start newer explicit connection with conflicting ML-DSA pin while pin lookup pauses.
    holdPinLoad = true;
    final conflictingConnect = adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: 'c' * 64,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;

    // Release old discovery with a reachable LAN candidate; it must abort cleanly.
    discoveryGate.complete();
    await firstWan;
    expect(lanUpgradeDialAttempted, isFalse);

    // Release newer validation; it must complete validation and reject the conflicting pin.
    pinGate.complete();
    await expectLater(
      conflictingConnect,
      throwsA(
        isA<PqcCoreException>().having((e) => e.errorCode, 'errorCode', 'SERVER_MLDSA_INVALID'),
      ),
    );
  });

  test('lockAndZeroize teardown barrier prevents concurrent reconnect from being zeroized by stale lock', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final oldCloseEntered = Completer<void>();
    final oldCloseGate = Completer<void>();
    var bridgeSeq = 0;
    final bridge = _GatedBridge(
      nextSeq: () => ++bridgeSeq,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'lock-tun-$seq',
        bridgePort: 42000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (seq == 1) {
            if (!oldCloseEntered.isCompleted) oldCloseEntered.complete();
            await oldCloseGate.future;
          }
        },
      ),
    );
    final adapter = createAdapter(ffi, directTunnelBridge: bridge);
    addTearDown(adapter.dispose);

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final dialsBeforeLock = ffi.connectCalls.length;
    final lockFuture = adapter.lockAndZeroize();
    await oldCloseEntered.future;

    // Concurrent reconnect must wait behind the active teardown barrier.
    final reconnectFuture = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await Future<void>.delayed(const Duration(milliseconds: 25));
    expect(ffi.connectCalls.length, dialsBeforeLock);

    oldCloseGate.complete();
    await lockFuture;
    final snap = await reconnectFuture;
    expect(snap.isConnected, isTrue);
    expect(ffi.zeroizeCalls, 1);
    expect(await adapter.listDirectory('/'), isEmpty);
  });

  test('disposing temporary gateway during blocked rotation persistence closes provisional handle without zeroizeAll', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, isTemporaryGateway: true);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    int? handleA;
    int? handleB;

    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (isB) {
        handleB = call.handle;
      } else {
        handleA ??= call.handle;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFuture = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;
    expect(adapter.provisionalChannelCount, 1);

    await adapter.dispose();
    // Both A and un-installed provisional B must be closed BEFORE persistence completes.
    expect(handleA, isNotNull);
    expect(handleB, isNotNull);
    expect(ffi.closedHandles, contains(handleA));
    expect(ffi.closedHandles, contains(handleB));
    expect(adapter.provisionalChannelCount, 0);
    expect(ffi.zeroizeCalls, 0);

    persistGate.complete();
    await rotFuture;
  });

  test('concurrent key rotations are mutually exclusive and keep active and persisted keys aligned', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final bundleC = _makeBundle(77);
    var genSeq = 0;
    ffi.onGenerateKeys = () => (++genSeq == 1) ? bundleB : bundleC;
    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final persistedKeyIds = <String>[];
    var addKeyCalls = 0;

    ffi.onConnect = (call) async {
      final kid = call.ed25519SeedB64 == bundleB.ed25519SeedB64
          ? bundleB.keyId
          : (call.ed25519SeedB64 == bundleC.ed25519SeedB64 ? bundleC.keyId : bundleA.keyId);
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: kid,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        addKeyCalls++;
        return _jsonResponse(201, <String, Object?>{
          'key_id': addKeyCalls == 1 ? bundleB.keyId : bundleC.keyId,
          'key_label': 'rot',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotB = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async {
        persistedKeyIds.add(b.keyId);
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    await expectLater(
      adapter.rotateOwnDeviceKey(
        keyLabel: 'rot-c',
        persistNewBundle: (b) async {
          persistedKeyIds.add(b.keyId);
        },
      ),
      throwsA(isA<ConnectionFailedException>()),
    );
    expect(addKeyCalls, 1);

    persistGate.complete();
    final result = await rotB;
    expect(result.newBundle.keyId, bundleB.keyId);
    expect(persistedKeyIds, <String>[bundleB.keyId]);
    expect(adapter.currentPrincipal?.keyId, bundleB.keyId);
    expect(adapter.isRotationInFlightForTesting, isFalse);
  });

  test('queued primary deleteEntry never executes against a replacement identity after lock and reconnect', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    final slowListEntered = Completer<void>();
    final slowListGate = Completer<void>();
    final deleteHandles = <int>[];
    int? handleB;

    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (isB) handleB = call.handle;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list')) {
        if (!slowListEntered.isCompleted) {
          slowListEntered.complete();
          await slowListGate.future;
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/fs/entry')) {
        deleteHandles.add(call.sessionHandle);
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final slowList = adapter.listDirectory('/').then((_) {}, onError: (Object _) {});
    await slowListEntered.future;
    final queuedDelete = adapter.deleteEntry('/important.dat');

    await adapter.lockAndZeroize();
    activeBundle = bundleB;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(handleB, isNotNull);

    slowListGate.complete();
    await slowList;
    await expectLater(queuedDelete, throwsA(isA<IdentityChangedException>()));
    expect(deleteHandles, isEmpty);
  });

  test('stale WAN discovery returning connectionClosed or IO_ERROR never supersedes newer explicit pin validation', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final discoveryEntered = Completer<void>();
    final discoveryGate = Completer<void>();
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    var firstEndpoints = true;
    var holdPin = false;

    final adapter = createAdapter(
      ffi,
      loadPersistedServerMldsaPin: (_) async {
        if (holdPin) {
          holdPin = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);

    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        if (firstEndpoints) {
          firstEndpoints = false;
          if (!discoveryEntered.isCompleted) discoveryEntered.complete();
          await discoveryGate.future;
          return _jsonResponse(
            200,
            <String, Object?>{
              'lan_endpoints': const <String>['127.0.0.1:8443'],
              'server_spki_sha256': _kSpki,
              'server_mldsa65_sha256': _kMldsa,
              'fs_strong_snapshot': true,
            },
            connectionClosed: true,
          );
        }
        return _endpointsResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    final firstWan = adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await discoveryEntered.future;

    holdPin = true;
    final conflicting = adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: 'd' * 64,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;

    // Release stale discovery with connectionClosed=true; newer validation must still own epoch.
    discoveryGate.complete();
    await firstWan;

    pinGate.complete();
    await expectLater(
      conflicting,
      throwsA(
        isA<PqcCoreException>().having((e) => e.errorCode, 'errorCode', 'SERVER_MLDSA_INVALID'),
      ),
    );
  });

  test('rotation refuses to promote provisional handle drained by unreachable same-identity reconnect', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, isTemporaryGateway: true);
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    var failLanOnlyDial = false;
    int? handleB;

    ffi.onConnect = (call) async {
      if (failLanOnlyDial && call.routeKind == PqRouteKind.lanDirect) {
        throw const PqcCoreException(errorCode: 'CONNECT_FAILED', message: 'lan unreachable');
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (isB) handleB = call.handle;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;
    expect(handleB, isNotNull);
    expect(adapter.provisionalChannelCount, 1);

    // Same-identity unreachable LAN-only reconnect clears primary A and drains provisional B.
    failLanOnlyDial = true;
    final snapAfterFail = await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:9999'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(snapAfterFail.isConnected, isFalse);
    expect(ffi.closedHandles, contains(handleB));
    expect(adapter.provisionalChannelCount, 0);

    // Persistence succeeding afterwards MUST NOT promote closed handle B.
    persistGate.complete();
    final rotResult = await rotFut;
    expect(rotResult.routeSnapshot.isConnected, isFalse);
    expect(adapter.routeSnapshot.isConnected, isFalse);
  });

  test('overlapping teardown closes detached primary session synchronously before second clear returns', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final auxCloseEntered = Completer<void>();
    final auxCloseGate = Completer<void>();
    var bridgeSeq = 0;
    final bridge = _GatedBridge(
      nextSeq: () => ++bridgeSeq,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'ov-tun-$seq',
        bridgePort: 43000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (seq == 2) {
            if (!auxCloseEntered.isCompleted) auxCloseEntered.complete();
            await auxCloseGate.future;
          }
        },
      ),
    );
    final adapter = createAdapter(
      ffi,
      isTemporaryGateway: true,
      directTunnelBridge: bridge,
    );

    int? primaryHandleA;
    ffi.onConnect = (call) async {
      final isReuse = call.existingSessionToken != null && call.existingSessionToken!.isNotEmpty;
      if (!isReuse) primaryHandleA ??= call.handle;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: isReuse ? call.existingSessionToken! : ffi.nextToken(),
        reused: isReuse,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/thumbnail')) return _thumbResponse();
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(await adapter.fetchThumbnail('/warm.jpg'), isNotNull);
    expect(primaryHandleA, isNotNull);

    // Trigger identity switch clear (blocks while aux bridge #2 closes).
    final switchConnect = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: 'e' * 64,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    ).then((_) {}, onError: (Object _) {});
    await auxCloseEntered.future;

    // Concurrent dispose on temporary gateway (no zeroizeAll) must still see primary A closed.
    await adapter.dispose();
    expect(ffi.closedHandles, contains(primaryHandleA));
    expect(ffi.zeroizeCalls, 0);

    auxCloseGate.complete();
    await switchConnect;
  });

  test('stale discovery 401 refresh never retries against or detaches replacement primary', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final oldBridgeCloseEntered = Completer<void>();
    final oldBridgeCloseGate = Completer<void>();
    var heldOnce = false;
    var bridgeSeq = 0;
    final bridge = _GatedBridge(
      nextSeq: () => ++bridgeSeq,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'disc-tun-$seq',
        bridgePort: 44000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          // Close #1 is primary A being retired after refresh installs channel #2.
          if (seq == 1 && !heldOnce) {
            heldOnce = true;
            if (!oldBridgeCloseEntered.isCompleted) oldBridgeCloseEntered.complete();
            await oldBridgeCloseGate.future;
          }
        },
      ),
    );
    final adapter = createAdapter(ffi, directTunnelBridge: bridge);
    addTearDown(adapter.dispose);

    var firstEndpoints401 = true;
    final endpointHandles = <int>[];
    var connectSeq = 0;
    int? replacementHandle;

    ffi.onConnect = (call) async {
      connectSeq++;
      if (connectSeq == 3) {
        replacementHandle = call.handle;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        endpointHandles.add(call.sessionHandle);
        if (firstEndpoints401) {
          firstEndpoints401 = false;
          return _jsonResponse(401, <String, Object?>{'error': 'expired'});
        }
        return _endpointsResponse();
      }
      return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await oldBridgeCloseEntered.future;

    // Newer explicit same-identity connection replaces the primary and discovery token.
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    oldBridgeCloseGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 25));

    // Only initial connect #1 and replacement connect #3 may query endpoints;
    // stale discovery #1 must NEVER replay after refresh or against replacement #3.
    expect(replacementHandle, 3);
    expect(endpointHandles, <int>[1, 3]);
    expect(adapter.activeChannel?.sessionHandle, replacementHandle);
    expect(adapter.routeSnapshot.isConnected, isTrue);
    expect(await adapter.listDirectory('/'), isEmpty);
  });

  test('failed provisional promotion after persistence clears superseded credentials and blocks failover with old key', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, isTemporaryGateway: true);
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    var failLanOnlyDial = false;

    ffi.onConnect = (call) async {
      if (failLanOnlyDial && call.routeKind == PqRouteKind.lanDirect) {
        throw const PqcCoreException(errorCode: 'CONNECT_FAILED', message: 'lan unreachable');
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    failLanOnlyDial = true;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:9999'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final dialsBeforeFinish = ffi.connectCalls.length;
    persistGate.complete();
    final rotResult = await rotFut;
    expect(rotResult.routeSnapshot.isConnected, isFalse);

    // Automatic failover MUST NOT reconnect using superseded key A after B persisted.
    failLanOnlyDial = false;
    final reconnected = await adapter.failoverAndReconnect();
    expect(reconnected, isNull);
    expect(ffi.connectCalls.length, dialsBeforeFinish);
  });

  test('rotation completion never overrides a newer conflicting explicit pin rejection', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(
      ffi,
      loadPersistedServerMldsaPin: (_) async => _kMldsa,
    );
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    // Newer explicit connection rejects a conflicting ML-DSA pin.
    await expectLater(
      adapter.connect(
        lanEndpoints: const <String>['127.0.0.1:8443'],
        serverSpkiSha256: _kSpki,
        expectedServerMldsa65Sha256: 'f' * 64,
        proxyMode: NetworkProxyMode.bypassVpnForLan,
      ),
      throwsA(
        isA<PqcCoreException>().having((e) => e.errorCode, 'errorCode', 'SERVER_MLDSA_INVALID'),
      ),
    );
    expect(adapter.routeSnapshot.isConnected, isFalse);

    persistGate.complete();
    final rotResult = await rotFut;
    expect(rotResult.routeSnapshot.isConnected, isFalse);
    expect(adapter.routeSnapshot.isConnected, isFalse);
    expect(await adapter.failoverAndReconnect(), isNull);
  });

  test('suspended pin validation cannot reinstall superseded key A after rotation B persisted', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    var holdPin = false;

    final adapter = createAdapter(
      ffi,
      loadPersistedServerMldsaPin: (_) async {
        if (holdPin) {
          holdPin = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    // Concurrent reconnect captures bundleA and pauses inside pin loader.
    holdPin = true;
    final staleConnectA = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;

    // B persists and evicts A (bumping securityGeneration while keeping pin validation epoch).
    persistGate.complete();
    await rotFut;
    final dialsBeforePinRelease = ffi.connectCalls.length;

    // Releasing pin loader MUST NOT proceed with superseded bundleA.
    pinGate.complete();
    await staleConnectA;
    expect(ffi.connectCalls.length, dialsBeforePinRelease);
    expect(adapter.currentPrincipal, isNull);
  });

  test('lost rotation promotion after persistence retires replacement primary A instead of leaking it', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, isTemporaryGateway: true);
    addTearDown(adapter.dispose);

    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    var failLanOnly = false;
    int? replacementHandleA;

    ffi.onConnect = (call) async {
      if (failLanOnly && call.routeKind == PqRouteKind.lanDirect) {
        throw const PqcCoreException(errorCode: 'CONNECT_FAILED', message: 'lan down');
      }
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      if (!isB) replacementHandleA = call.handle;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    // Step 1: Unreachable LAN-only reconnect drains provisional B.
    failLanOnly = true;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:9999'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    // Step 2: Same-identity reconnect installs a live replacement primary A.
    failLanOnly = false;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(adapter.routeSnapshot.isConnected, isTrue);
    final liveHandleA = replacementHandleA;
    expect(liveHandleA, isNotNull);

    // Step 3: Persistence completes, promotion loses ownership, and liveHandleA MUST be closed (not leaked).
    persistGate.complete();
    final rotResult = await rotFut;
    expect(rotResult.routeSnapshot.isConnected, isFalse);
    await Future<void>.delayed(const Duration(milliseconds: 10));
    expect(ffi.closedHandles, contains(liveHandleA));
    expect(ffi.zeroizeCalls, 0);
  });

  test('rotation persistence failure with retired primary does not supersede active pin validation', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    var holdPin = false;
    var closeNextList = false;

    final adapter = createAdapter(
      ffi,
      loadPersistedServerMldsaPin: (_) async {
        if (holdPin) {
          holdPin = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list') && closeNextList) {
        closeNextList = false;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]}, connectionClosed: true);
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
        throw StateError('persist failed');
      },
    );
    await persistEntered.future;

    // Start newer explicit conflicting pin validation while rotation persists.
    holdPin = true;
    final conflicting = adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: 'e' * 64,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;

    // Retire original primary during active pin validation, then fail rotation persistence.
    closeNextList = true;
    await adapter.listDirectory('/');
    persistGate.complete();
    await expectLater(rotFut, throwsA(isA<StateError>()));

    // Newer conflicting pin validation must still own its epoch and reject explicitly.
    pinGate.complete();
    await expectLater(
      conflicting,
      throwsA(
        isA<PqcCoreException>().having((e) => e.errorCode, 'errorCode', 'SERVER_MLDSA_INVALID'),
      ),
    );
  });

  test('persisted rotation evicts A and retires live channels synchronously before provisional bridge close resolves', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final bCloseEntered = Completer<void>();
    final bCloseGate = Completer<void>();
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    var holdPin = false;
    var bridgeSeq = 0;

    final bridge = _GatedBridge(
      nextSeq: () => ++bridgeSeq,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'evict-tun-$seq',
        bridgePort: 45000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          // Bridge #2 is provisional B closed when promotion loses to active pin validation.
          if (seq == 2) {
            if (!bCloseEntered.isCompleted) bCloseEntered.complete();
            await bCloseGate.future;
          }
        },
      ),
    );
    final adapter = createAdapter(
      ffi,
      directTunnelBridge: bridge,
      loadPersistedServerMldsaPin: (_) async {
        if (holdPin) {
          holdPin = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    holdPin = true;
    final pendingPinA = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;

    // Complete persistence while pin validation is active; eviction must run before B close resolves.
    persistGate.complete();
    await bCloseEntered.future;
    final dialsWhileClosing = ffi.connectCalls.length;
    expect(adapter.activeChannel, isNull);
    expect(adapter.currentPrincipal, isNull);

    // Release pin validation while B's bridge close is STILL blocked.
    pinGate.complete();
    await pendingPinA;
    expect(ffi.connectCalls.length, dialsWhileClosing);
    expect(adapter.routeSnapshot.isConnected, isFalse);

    bCloseGate.complete();
    await rotFut;
    expect(adapter.routeSnapshot.isConnected, isFalse);
  });

  test('stale discovery closing retained primary after failed replacement WAN dial disconnects cleanly', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final discoveryEntered = Completer<void>();
    final discoveryGate = Completer<void>();
    var firstEndpoints = true;
    var failNextWan = false;

    final adapter = createAdapter(ffi);
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      if (failNextWan && call.routeKind == PqRouteKind.wanFrp) {
        failNextWan = false;
        throw const PqcCoreException(errorCode: 'CONNECT_FAILED', message: 'wan unreachable');
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) {
        if (firstEndpoints) {
          firstEndpoints = false;
          if (!discoveryEntered.isCompleted) discoveryEntered.complete();
          await discoveryGate.future;
          return _jsonResponse(
            200,
            <String, Object?>{
              'lan_endpoints': const <String>[],
              'server_spki_sha256': _kSpki,
              'server_mldsa65_sha256': _kMldsa,
              'fs_strong_snapshot': true,
            },
            connectionClosed: true,
          );
        }
        return _endpointsResponse();
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    final firstWan = adapter.connect(
      wanEndpoint: '203.0.113.10:8443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await discoveryEntered.future;

    // Replacement WAN dial fails, preserving original primary A while rotating discovery token.
    failNextWan = true;
    await expectLater(
      adapter.connect(
        wanEndpoint: '203.0.113.10:8443',
        serverSpkiSha256: _kSpki,
        expectedServerMldsa65Sha256: _kMldsa,
        proxyMode: NetworkProxyMode.bypassVpnForLan,
      ),
      throwsA(isA<PqcCoreException>()),
    );
    expect(adapter.routeSnapshot.isConnected, isTrue);

    // Now stale discovery returns connectionClosed on retained primary A; snapshot must disconnect.
    discoveryGate.complete();
    await firstWan;
    expect(adapter.activeChannel, isNull);
    expect(adapter.routeSnapshot.isConnected, isFalse);
  });

  test('superseded key A cannot be reinstalled after identity was cleared prior to B persistence', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    DevicePqcKeyBundle? currentKey = bundleA;
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    var holdPin = false;

    final adapter = createAdapter(
      ffi,
      keyProvider: () async => currentKey,
      loadPersistedServerMldsaPin: (_) async {
        if (holdPin) {
          holdPin = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    // Step 1: Missing key transiently clears _activeIdentityKey and provisional B.
    currentKey = null;
    await expectLater(
      adapter.connect(
        lanEndpoints: const <String>['127.0.0.1:8443'],
        serverSpkiSha256: _kSpki,
        expectedServerMldsa65Sha256: _kMldsa,
        proxyMode: NetworkProxyMode.bypassVpnForLan,
      ),
      throwsA(isA<ConnectionFailedException>()),
    );
    // Step 2: Key A reappears and suspends in pin validation.
    currentKey = bundleA;
    holdPin = true;
    final staleConnectA = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;

    // Step 3: B persists while _activeIdentityKey is empty.
    persistGate.complete();
    await rotFut;
    final dialsBeforeRelease = ffi.connectCalls.length;

    // Releasing pin validation MUST reject superseded key A and reconcile snapshot.
    pinGate.complete();
    final returnedSnap = await staleConnectA;
    expect(ffi.connectCalls.length, dialsBeforeRelease);
    expect(returnedSnap.isConnected, isFalse);
    expect(adapter.routeSnapshot.state, GatewayConnectionState.disconnected);
  });

  test('second lockAndZeroize during teardown invalidates reconnect queued behind first lock', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final closeEntered = Completer<void>();
    final closeGate = Completer<void>();
    var bridgeSeq = 0;
    final bridge = _GatedBridge(
      nextSeq: () => ++bridgeSeq,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'lock2-tun-$seq',
        bridgePort: 46000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (seq == 1) {
            if (!closeEntered.isCompleted) closeEntered.complete();
            await closeGate.future;
          }
        },
      ),
    );
    final adapter = createAdapter(ffi, directTunnelBridge: bridge);
    addTearDown(adapter.dispose);
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final dialsBeforeLock = ffi.connectCalls.length;

    final lock1 = adapter.lockAndZeroize();
    await closeEntered.future;

    // Reconnect R queues behind L1; then newer lock L2 arrives.
    final queuedReconnect = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final lock2 = adapter.lockAndZeroize();

    closeGate.complete();
    await Future.wait(<Future<void>>[lock1, lock2]);
    final snap = await queuedReconnect;
    expect(snap.isConnected, isFalse);
    expect(adapter.routeSnapshot.isConnected, isFalse);
    expect(ffi.connectCalls.length, dialsBeforeLock);
  });

  test('lost rotation promotion while connecting reconciles snapshot to disconnected and returns disconnected', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final persistEntered = Completer<void>();
    final persistGate = Completer<void>();
    final pinEntered = Completer<void>();
    final pinGate = Completer<void>();
    var holdPin = false;
    var closeNextList = false;

    final adapter = createAdapter(
      ffi,
      loadPersistedServerMldsaPin: (_) async {
        if (holdPin) {
          holdPin = false;
          if (!pinEntered.isCompleted) pinEntered.complete();
          await pinGate.future;
        }
        return _kMldsa;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list') && closeNextList) {
        closeNextList = false;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]}, connectionClosed: true);
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rotFut = adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (_) async {
        if (!persistEntered.isCompleted) persistEntered.complete();
        await persistGate.future;
      },
    );
    await persistEntered.future;

    // Close primary A while keeping its identity, then start reconnect (emits connecting).
    closeNextList = true;
    await adapter.listDirectory('/');
    holdPin = true;
    final reconnectFut = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await pinEntered.future;
    expect(adapter.routeSnapshot.state, GatewayConnectionState.connecting);

    // B persists during pin validation; reconnect returns and MUST reconcile connecting -> disconnected.
    persistGate.complete();
    await rotFut;
    pinGate.complete();
    final returned = await reconnectFut;
    expect(returned.state, GatewayConnectionState.disconnected);
    expect(adapter.routeSnapshot.state, GatewayConnectionState.disconnected);
  });

  test('successful rotation blacklists old key A against future reconnects even if server deletion fails', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    var activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);

    ffi.onConnect = (call) async {
      final isB = call.ed25519SeedB64 == bundleB.ed25519SeedB64;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: isB ? bundleB.keyId : bundleA.keyId,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(500, <String, Object?>{'error': 'delete failed'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final rot = await adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async {
        activeBundle = b;
      },
    );
    expect(rot.oldKeyDeleted, isFalse);
    expect(adapter.currentPrincipal?.keyId, bundleB.keyId);

    // Even if a stale provider hands back A after a successful rotation, connect MUST reject A.
    final dialsBefore = ffi.connectCalls.length;
    activeBundle = bundleA;
    await expectLater(
      adapter.connect(
        lanEndpoints: const <String>['127.0.0.1:8443'],
        serverSpkiSha256: _kSpki,
        expectedServerMldsa65Sha256: _kMldsa,
        proxyMode: NetworkProxyMode.bypassVpnForLan,
      ),
      throwsA(isA<IdentityChangedException>()),
    );
    expect(ffi.connectCalls.length, dialsBefore);
  });

  test('retired primary during rejected superseded-key reconnect reconciles snapshot and settles aux waiters', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final bundleC = _makeBundle(88);
    DevicePqcKeyBundle activeBundle = bundleA;
    final keyEntered = Completer<void>();
    final keyGate = Completer<void>();
    var gateNextKey = false;
    var closeNextList = false;

    final adapter = createAdapter(
      ffi,
      keyProvider: () async {
        if (gateNextKey) {
          gateNextKey = false;
          if (!keyEntered.isCompleted) keyEntered.complete();
          await keyGate.future;
        }
        return activeBundle;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      final kid = call.ed25519SeedB64 == bundleB.ed25519SeedB64
          ? bundleB.keyId
          : (call.ed25519SeedB64 == bundleC.ed25519SeedB64 ? bundleC.keyId : bundleA.keyId);
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: kid,
        sessionToken: ffi.nextToken(),
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list') && closeNextList) {
        closeNextList = false;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]}, connectionClosed: true);
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    // Rotate A -> B so A is recorded as superseded, then switch to unrelated identity C.
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async => activeBundle = b,
    );
    activeBundle = bundleC;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // Start reconnect that pauses in key resolution, queue an aux waiter behind validation,
    // and retire C's primary while validation suppresses channel close emission.
    gateNextKey = true;
    activeBundle = bundleA;
    final rejectedReconnect = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await keyEntered.future;
    final queuedThumb = adapter.fetchThumbnail('/stranded.jpg');
    closeNextList = true;
    await adapter.listDirectory('/');

    final thumbExpectation = expectLater(
      queuedThumb.timeout(const Duration(seconds: 2)),
      throwsA(isA<ConnectionFailedException>()),
    );
    keyGate.complete();
    await expectLater(rejectedReconnect, throwsA(isA<IdentityChangedException>()));
    await thumbExpectation;
    expect(adapter.routeSnapshot.isConnected, isFalse);
    expect(adapter.pendingAuxWaitersCount, 0);
  });

  test('superseded primary 401 refresh reconciles closed primary and settles queued aux waiters', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final bundleC = _makeBundle(99);
    DevicePqcKeyBundle activeBundle = bundleA;
    final auxDialEntered = Completer<void>();
    final auxDialGate = Completer<void>();
    final refreshEntered = Completer<void>();
    final refreshGate = Completer<void>();
    final keyEntered = Completer<void>();
    final keyGate = Completer<void>();
    var holdNextAuxDial = false;
    var trigger401Close = false;
    var holdNextRefresh = false;
    var gateNextKey = false;
    var cToken = '';

    final adapter = createAdapter(
      ffi,
      keyProvider: () async {
        if (gateNextKey) {
          gateNextKey = false;
          if (!keyEntered.isCompleted) keyEntered.complete();
          await keyGate.future;
        }
        return activeBundle;
      },
    );
    addTearDown(adapter.dispose);
    ffi.onConnect = (call) async {
      if (holdNextAuxDial && call.ed25519SeedB64 == bundleC.ed25519SeedB64) {
        holdNextAuxDial = false;
        if (!auxDialEntered.isCompleted) auxDialEntered.complete();
        await auxDialGate.future;
        return ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleC.keyId,
          sessionToken: cToken,
          reused: true,
        );
      }
      if (holdNextRefresh && call.ed25519SeedB64 == bundleC.ed25519SeedB64) {
        holdNextRefresh = false;
        if (!refreshEntered.isCompleted) refreshEntered.complete();
        await refreshGate.future;
        throw const ConnectionFailedException('stale refresh transport error');
      }
      final kid = call.ed25519SeedB64 == bundleB.ed25519SeedB64
          ? bundleB.keyId
          : (call.ed25519SeedB64 == bundleC.ed25519SeedB64 ? bundleC.keyId : bundleA.keyId);
      final tok = ffi.nextToken();
      if (kid == bundleC.keyId) cToken = tok;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: kid,
        sessionToken: tok,
        reused: false,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list') && trigger401Close) {
        trigger401Close = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'}, connectionClosed: true);
      }
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': bundleB.keyId,
          'key_label': 'rot-b',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    // Rotate A -> B so A is superseded, then connect with unrelated identity C.
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await adapter.rotateOwnDeviceKey(
      keyLabel: 'rot-b',
      persistNewBundle: (b) async => activeBundle = b,
    );
    activeBundle = bundleC;
    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // Enqueue a real thumbnail waiter BEFORE primary retirement while an aux dial is in flight.
    holdNextAuxDial = true;
    final queuedThumb = adapter.fetchThumbnail('/stranded-after-superseded.jpg');
    final thumbExpectation = expectLater(
      queuedThumb.timeout(const Duration(seconds: 2)),
      throwsA(isA<ConnectionFailedException>()),
    );
    await auxDialEntered.future;
    expect(adapter.pendingAuxWaitersCount, greaterThan(0));

    // Primary 401 with connectionClosed claims authRefreshing and parks in refresh handshake.
    trigger401Close = true;
    holdNextRefresh = true;
    final listFuture = adapter.listDirectory('/');
    final listExpectation = expectLater(listFuture, throwsA(isA<PqcCoreException>()));
    await refreshEntered.future;

    // Reconnect advances epoch and rejects superseded key A while authRefreshing is still true.
    gateNextKey = true;
    activeBundle = bundleA;
    final rejectedReconnect = adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await keyEntered.future;
    keyGate.complete();
    await expectLater(rejectedReconnect, throwsA(isA<IdentityChangedException>()));
    expect(adapter.pendingAuxWaitersCount, greaterThan(0));

    // Release the stale aux dial (epoch already moved) and throw from stale refresh.
    refreshGate.complete();
    auxDialGate.complete();
    await listExpectation;
    await thumbExpectation;
    expect(adapter.routeSnapshot.isConnected, isFalse);
    expect(adapter.pendingAuxWaitersCount, 0);
  });

  test('same-version HTTP 200 reset without SHA-256 preserves HEAD digest and rejects corrupted payload', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_reset_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final destFile = File('${tmpDir.path}/payload.bin');
    final goodBytes = Uint8List.fromList(List<int>.generate(64, (i) => i));
    final badBytes = Uint8List.fromList(List<int>.generate(64, (i) => i ^ 0xff));
    final goodSha = sha256.convert(goodBytes).toString();
    var getCount = 0;

    final sharedToken = ffi.nextToken();
    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    var headCount = 0;
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCount++;
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${goodBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            if (headCount == 1) 'x-content-sha256': goodSha,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        getCount++;
        if (getCount == 1) {
          final slice = Uint8List.sublistView(goodBytes, 0, 16);
          return PqcHttpResponse(
            status: 206,
            headers: <String, String>{
              'content-range': 'bytes 0-15/${goodBytes.length}',
              'content-length': '${slice.length}',
              'x-snapshot-reliable': 'true',
              'etag': '"v1-strong"',
            },
            bodyBytes: slice,
            bytesWritten: slice.length,
            connectionClosed: false,
          );
        }
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${badBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: badBytes,
          bytesWritten: badBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/payload.bin',
      identityKey: idKey,
    );
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/payload.bin',
        targetFile: destFile,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(getCount, 2);
    expect(await destFile.exists(), isFalse);
    expect(await staging.partFile.exists(), isFalse);
    // Keep metadata after digest mismatch so a digest-free retry cannot bypass verification.
    expect(await staging.metaFile.exists(), isTrue);
    final retainedMeta =
        jsonDecode(await staging.metaFile.readAsString()) as Map<String, dynamic>;
    expect(retainedMeta['content_sha256'], goodSha);
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/payload.bin',
        targetFile: destFile,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(headCount, 2);
    expect(getCount, 3);
    expect(await destFile.exists(), isFalse);
  });

  test('same-ETag size drift and digest-free version switch fail closed without discarding established SHA-256', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_reset_drift_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final goodBytes = Uint8List.fromList(List<int>.generate(64, (i) => i));
    final altBytes = Uint8List.fromList(List<int>.generate(48, (i) => i + 1));
    final goodSha = sha256.convert(goodBytes).toString();
    final sharedToken = ffi.nextToken();
    var mode = 'same-etag-size-drift';
    var getCount = 0;

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${goodBytes.length}',
            'x-snapshot-reliable': mode == 'weak-to-strong-no-sha' ? 'false' : 'true',
            if (mode != 'weak-to-strong-no-sha') 'etag': '"v1-strong"',
            'x-content-sha256': goodSha,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        getCount++;
        if (getCount == 1 && mode == 'same-etag-size-drift') {
          final slice = Uint8List.sublistView(goodBytes, 0, 16);
          return PqcHttpResponse(
            status: 206,
            headers: <String, String>{
              'content-range': 'bytes 0-15/${goodBytes.length}',
              'content-length': '${slice.length}',
              'x-snapshot-reliable': 'true',
              'etag': '"v1-strong"',
            },
            bodyBytes: slice,
            bytesWritten: slice.length,
            connectionClosed: false,
          );
        }
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${altBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': mode == 'weak-to-strong-no-sha' ? '"v2-strong"' : '"v1-strong"',
          },
          bodyBytes: altBytes,
          bytesWritten: altBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;

    final dest1 = File('${tmpDir.path}/size_drift.bin');
    final staging1 = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: dest1,
      remotePath: '/size_drift.bin',
      identityKey: idKey,
    );
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/size_drift.bin',
        targetFile: dest1,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(await dest1.exists(), isFalse);
    // Early rejection must leave the original 16-byte partial file and metadata intact.
    expect(await staging1.partFile.exists(), isTrue);
    expect(await staging1.partFile.length(), 16);
    final savedMeta1 =
        jsonDecode(await staging1.metaFile.readAsString()) as Map<String, dynamic>;
    expect(savedMeta1['content_sha256'], goodSha);
    expect(savedMeta1['expected_size'], goodBytes.length);

    mode = 'weak-to-strong-no-sha';
    getCount = 0;
    final dest2 = File('${tmpDir.path}/weak_to_strong.bin');
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/weak_to_strong.bin',
        targetFile: dest2,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(await dest2.exists(), isFalse);
  });

  test('pause before first chunk preserves HEAD SHA-256 across resume even when second HEAD and GET omit it', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_pause_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final goodBytes = Uint8List.fromList(List<int>.generate(64, (i) => i + 3));
    final badBytes = Uint8List.fromList(List<int>.generate(64, (i) => i ^ 0xaa));
    final goodSha = sha256.convert(goodBytes).toString();
    final sharedToken = ffi.nextToken();
    final auxDialEntered = Completer<void>();
    final auxDialGate = Completer<void>();
    var holdFirstAuxDial = true;
    var headCount = 0;

    ffi.onConnect = (call) async {
      if (holdFirstAuxDial && call.handle != 1) {
        holdFirstAuxDial = false;
        if (!auxDialEntered.isCompleted) auxDialEntered.complete();
        await auxDialGate.future;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: sharedToken,
        reused: call.handle != 1,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCount++;
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${goodBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            if (headCount == 1) 'x-content-sha256': goodSha,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${badBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: badBytes,
          bytesWritten: badBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/paused.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/paused.bin',
      identityKey: idKey,
    );

    final token = TransferCancelToken();
    final firstAttempt = expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/paused.bin',
        targetFile: destFile,
        identityKey: idKey,
        isPaused: () => token.isPaused,
        registerStopListener: token.addStopListener,
        unregisterStopListener: token.removeStopListener,
      ),
      throwsA(isA<TransferPausedException>()),
    );
    await auxDialEntered.future;
    token.pause();
    await firstAttempt;
    auxDialGate.complete();
    expect(await staging.partFile.exists(), isTrue);
    expect(await staging.partFile.length(), 0);
    final savedMeta =
        jsonDecode(await staging.metaFile.readAsString()) as Map<String, dynamic>;
    expect(savedMeta['content_sha256'], goodSha);

    // Resume with HEAD and GET both omitting X-Content-SHA256; digest must still be enforced.
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/paused.bin',
        targetFile: destFile,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(headCount, 2);
    expect(await destFile.exists(), isFalse);
  });

  test('cross-invocation size contradiction under same ETag fails closed and preserves metadata', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_cross_size_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final goodBytes = Uint8List.fromList(List<int>.generate(64, (i) => i + 5));
    final badBytes = Uint8List.fromList(List<int>.generate(48, (i) => i + 9));
    final goodSha = sha256.convert(goodBytes).toString();
    final sharedToken = ffi.nextToken();
    final auxDialEntered = Completer<void>();
    final auxDialGate = Completer<void>();
    var holdFirstAuxDial = true;
    var headCount = 0;

    ffi.onConnect = (call) async {
      if (holdFirstAuxDial && call.handle != 1) {
        holdFirstAuxDial = false;
        if (!auxDialEntered.isCompleted) auxDialEntered.complete();
        await auxDialGate.future;
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: sharedToken,
        reused: call.handle != 1,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCount++;
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': headCount == 1 ? '${goodBytes.length}' : '${badBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            if (headCount == 1) 'x-content-sha256': goodSha,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${badBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: badBytes,
          bytesWritten: badBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/cross_size.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/cross_size.bin',
      identityKey: idKey,
    );

    final token = TransferCancelToken();
    final firstAttempt = expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/cross_size.bin',
        targetFile: destFile,
        identityKey: idKey,
        isPaused: () => token.isPaused,
        registerStopListener: token.addStopListener,
        unregisterStopListener: token.removeStopListener,
      ),
      throwsA(isA<TransferPausedException>()),
    );
    await auxDialEntered.future;
    token.pause();
    await firstAttempt;
    auxDialGate.complete();

    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/cross_size.bin',
        targetFile: destFile,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(await destFile.exists(), isFalse);
    final savedMeta =
        jsonDecode(await staging.metaFile.readAsString()) as Map<String, dynamic>;
    expect(savedMeta['content_sha256'], goodSha);
    expect(savedMeta['expected_size'], goodBytes.length);
  });

  test('queued primary download HEAD wakes immediately on pause without overtaking predecessor', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_primary_pause_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final listEntered = Completer<void>();
    final listGate = Completer<void>();
    final order = <String>[];
    var holdFirstList = true;
    var headCalls = 0;

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: ffi.nextToken(),
          reused: false,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list')) {
        if (holdFirstList) {
          holdFirstList = false;
          order.add('list-1-start');
          if (!listEntered.isCompleted) listEntered.complete();
          await listGate.future;
          order.add('list-1-end');
        } else {
          order.add('list-2');
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCalls++;
        return _jsonResponse(500, <String, Object?>{'error': 'should not execute'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final list1 = adapter.listDirectory('/');
    await listEntered.future;

    final token = TransferCancelToken();
    final headStopRegistered = Completer<void>();
    final dlPaused = adapter.downloadFileWithResume(
      remotePath: '/queued.bin',
      targetFile: File('${tmpDir.path}/queued.bin'),
      identityKey: idKey,
      isPaused: () => token.isPaused,
      registerStopListener: (listener) {
        token.addStopListener(listener);
        if (!headStopRegistered.isCompleted) headStopRegistered.complete();
      },
      unregisterStopListener: token.removeStopListener,
    );
    // Wait until HEAD actually registered its stop listener in _runPrimarySerial.
    await headStopRegistered.future.timeout(const Duration(seconds: 2));
    final list2 = adapter.listDirectory('/');

    // Pause while HEAD is queued behind list1; download must settle BEFORE list1 finishes.
    token.pause();
    await expectLater(
      dlPaused.timeout(const Duration(seconds: 2)),
      throwsA(isA<TransferPausedException>()),
    );
    expect(headCalls, 0);
    // list2 must still wait behind list1 even though dlPaused woke early.
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(order, <String>['list-1-start']);

    listGate.complete();
    await list1;
    await list2;
    expect(order, <String>['list-1-start', 'list-1-end', 'list-2']);
    expect(headCalls, 0);
  });

  test('queued primary download HEAD wakes as cancelled without overtaking predecessor when isCancelled is omitted', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_primary_cancel_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final listEntered = Completer<void>();
    final listGate = Completer<void>();
    final order = <String>[];
    var holdFirstList = true;
    var headCalls = 0;

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: ffi.nextToken(),
          reused: false,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list')) {
        if (holdFirstList) {
          holdFirstList = false;
          order.add('list-1-start');
          if (!listEntered.isCompleted) listEntered.complete();
          await listGate.future;
          order.add('list-1-end');
        } else {
          order.add('list-2');
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCalls++;
        return _jsonResponse(500, <String, Object?>{'error': 'should not execute'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final list1 = adapter.listDirectory('/');
    await listEntered.future;

    final token = TransferCancelToken();
    final headStopRegistered = Completer<void>();
    final dlCancelled = adapter.downloadFileWithResume(
      remotePath: '/queued_cancel.bin',
      targetFile: File('${tmpDir.path}/queued_cancel.bin'),
      identityKey: idKey,
      isPaused: () => token.isPaused,
      registerStopListener: (listener) {
        token.addStopListener(listener);
        if (!headStopRegistered.isCompleted) headStopRegistered.complete();
      },
      unregisterStopListener: token.removeStopListener,
    );
    await headStopRegistered.future.timeout(const Duration(seconds: 2));
    final list2 = adapter.listDirectory('/');

    token.cancel();
    await expectLater(
      dlCancelled.timeout(const Duration(seconds: 2)),
      throwsA(isA<TransferCancelledException>()),
    );
    expect(headCalls, 0);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(order, <String>['list-1-start']);

    listGate.complete();
    await list1;
    await list2;
    expect(order, <String>['list-1-start', 'list-1-end', 'list-2']);
    expect(headCalls, 0);
  });

  test('dispose isolates own handles from sibling adapter while global lockAndZeroize barriers new connects', () async {
    final ffi = _SharedRegistryPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final closeEnteredA = Completer<void>();
    final closeGateA = Completer<void>();
    final closeEnteredB = Completer<void>();
    final closeGateB = Completer<void>();
    var seqA = 0;
    var seqB = 0;
    final bridgeA = _GatedBridge(
      nextSeq: () => ++seqA,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'iso-a-$seq',
        bridgePort: 47000 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (!closeEnteredA.isCompleted) closeEnteredA.complete();
          await closeGateA.future;
        },
      ),
    );
    final bridgeB = _GatedBridge(
      nextSeq: () => ++seqB,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'iso-b-$seq',
        bridgePort: 47100 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (!closeEnteredB.isCompleted) closeEnteredB.complete();
          await closeGateB.future;
        },
      ),
    );
    final adapterA = createAdapter(ffi, directTunnelBridge: bridgeA);
    final adapterB = createAdapter(ffi, directTunnelBridge: bridgeB);
    final adapterC = createAdapter(ffi);
    addTearDown(adapterB.dispose);
    addTearDown(adapterC.dispose);

    await adapterA.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final handleA = ffi.liveHandles.single;

    // Begin unawaited dispose of A; while A waits on bridge teardown, B connects.
    final disposeA = adapterA.dispose();
    await closeEnteredA.future;

    final snapB = await adapterB.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    expect(snapB.isConnected, isTrue);
    final handleB = ffi.liveHandles.single;
    expect(handleB, isNot(handleA));

    closeGateA.complete();
    await disposeA;
    expect(ffi.zeroizeCalls, 0);
    expect(ffi.closedHandles, contains(handleA));
    expect(ffi.liveHandles, contains(handleB));
    expect(await adapterB.listDirectory('/'), isEmpty);

    // Explicit global lockAndZeroize on B must block C.connect() until zeroizeAll completes.
    final dialsBeforeLock = ffi.connectCalls.length;
    final lockB = adapterB.lockAndZeroize();
    await closeEnteredB.future;

    final connectC = adapterC.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await Future<void>.delayed(const Duration(milliseconds: 25));
    expect(ffi.connectCalls.length, dialsBeforeLock);

    closeGateB.complete();
    await lockB;
    final snapC = await connectC;
    expect(snapC.isConnected, isTrue);
    expect(ffi.zeroizeCalls, 1);
    expect(ffi.liveHandles.length, 1);
    expect(await adapterC.listDirectory('/'), isEmpty);
  });

  test('explicit lockAndZeroize during dispose upgrades to global barrier and failed newer global lock keeps predecessor barrier', () async {
    final ffi = _SharedRegistryPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final closeEnteredA = Completer<void>();
    final closeGateA = Completer<void>();
    var seqA = 0;
    final bridgeA = _GatedBridge(
      nextSeq: () => ++seqA,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'upg-a-$seq',
        bridgePort: 47200 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (!closeEnteredA.isCompleted) closeEnteredA.complete();
          await closeGateA.future;
        },
      ),
    );
    final adapterA = createAdapter(ffi, directTunnelBridge: bridgeA);
    final adapterB = createAdapter(ffi);
    addTearDown(adapterB.dispose);

    await adapterA.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final disposeA = adapterA.dispose();
    await closeEnteredA.future;

    final dialsBeforeUpgrade = ffi.connectCalls.length;
    final lockA = adapterA.lockAndZeroize();
    final connectB = adapterB.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await Future<void>.delayed(const Duration(milliseconds: 25));
    expect(ffi.connectCalls.length, dialsBeforeUpgrade);

    closeGateA.complete();
    await Future.wait(<Future<void>>[disposeA, lockA]);
    expect(ffi.zeroizeCalls, 1);
    final snapB = await connectB;
    expect(snapB.isConnected, isTrue);

    // Predecessor barrier preservation when newer global teardown fails early.
    final closeEnteredP = Completer<void>();
    final closeGateP = Completer<void>();
    var seqP = 0;
    final bridgeP = _GatedBridge(
      nextSeq: () => ++seqP,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'pred-p-$seq',
        bridgePort: 47300 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (!closeEnteredP.isCompleted) closeEnteredP.complete();
          await closeGateP.future;
        },
      ),
    );
    final adapterP = createAdapter(ffi, directTunnelBridge: bridgeP);
    final adapterF = createAdapter(ffi);
    final adapterN = createAdapter(ffi);
    addTearDown(adapterP.dispose);
    addTearDown(adapterF.dispose);
    addTearDown(adapterN.dispose);

    await adapterP.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final handleBeforeF = Set<int>.from(ffi.liveHandles);
    await adapterF.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final handleF = ffi.liveHandles.difference(handleBeforeF).single;
    ffi.failCloseHandles.add(handleF);

    final dialsBeforeChain = ffi.connectCalls.length;
    final lockP = adapterP.lockAndZeroize();
    await closeEnteredP.future;
    final lockF = adapterF.lockAndZeroize();
    final connectN = adapterN.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await Future<void>.delayed(const Duration(milliseconds: 25));
    expect(ffi.connectCalls.length, dialsBeforeChain);

    closeGateP.complete();
    await lockP;
    await expectLater(lockF, throwsA(isA<StateError>()));
    final snapN = await connectN;
    expect(snapN.isConnected, isTrue);
    expect(await adapterN.listDirectory('/'), isEmpty);
    ffi.failCloseHandles.clear();
  });

  test('sibling connect suspended inside pin saver aborts and closes handle after global lockAndZeroize', () async {
    final ffi = _SharedRegistryPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final saverEntered = Completer<void>();
    final saverGate = Completer<void>();
    final adapterA = createAdapter(ffi);
    final adapterB = createAdapter(
      ffi,
      onServerMldsaPinTofu: (_, _) async {
        if (!saverEntered.isCompleted) saverEntered.complete();
        await saverGate.future;
      },
    );
    addTearDown(adapterA.dispose);
    addTearDown(adapterB.dispose);

    await adapterA.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final handlesBeforeB = Set<int>.from(ffi.liveHandles);

    final connectB = adapterB.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await saverEntered.future.timeout(const Duration(seconds: 2));
    final handleB = ffi.liveHandles.difference(handlesBeforeB).single;

    // Explicit global lock on sibling A while B is suspended in await saver(...).
    await adapterA.lockAndZeroize();
    expect(ffi.zeroizeCalls, 1);
    expect(ffi.liveHandles, isEmpty);

    saverGate.complete();
    await expectLater(
      connectB.timeout(const Duration(seconds: 2)),
      throwsA(isA<IdentityChangedException>()),
    );
    expect(ffi.liveHandles.contains(handleB), isFalse);
    expect(ffi.closedHandles, contains(handleB));
    expect(adapterB.routeSnapshot.isConnected, isFalse);
  });

  test('throwing registerStopListener releases queued slot after predecessor without stalling serial chain', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_stop_throw_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final listEntered = Completer<void>();
    final listGate = Completer<void>();
    final order = <String>[];
    var holdFirstList = true;
    var headCalls = 0;

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: ffi.nextToken(),
          reused: false,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list')) {
        if (holdFirstList) {
          holdFirstList = false;
          order.add('list-1-start');
          if (!listEntered.isCompleted) listEntered.complete();
          await listGate.future;
          order.add('list-1-end');
        } else {
          order.add('list-2');
        }
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
      }
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCalls++;
        return _jsonResponse(500, <String, Object?>{'error': 'should not execute'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final list1 = adapter.listDirectory('/');
    await listEntered.future;

    final dlThrow = adapter.downloadFileWithResume(
      remotePath: '/throw_listener.bin',
      targetFile: File('${tmpDir.path}/throw_listener.bin'),
      identityKey: idKey,
      registerStopListener: (_) => throw StateError('listener boom'),
    );
    final list2 = adapter.listDirectory('/');

    await expectLater(
      dlThrow.timeout(const Duration(seconds: 2)),
      throwsA(isA<StateError>()),
    );
    expect(headCalls, 0);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(order, <String>['list-1-start']);

    listGate.complete();
    await list1;
    await list2;
    expect(order, <String>['list-1-start', 'list-1-end', 'list-2']);
    expect(headCalls, 0);
  });

  test('auxiliary waiter terminates cleanly without microtask retry loop during sibling global lockAndZeroize', () async {
    final ffi = _SharedRegistryPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final closeEnteredA = Completer<void>();
    final closeGateA = Completer<void>();
    final auxDialEntered = Completer<void>();
    final auxDialGate = Completer<void>();
    var seqA = 0;
    final bridgeA = _GatedBridge(
      nextSeq: () => ++seqA,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'aux-a-$seq',
        bridgePort: 47400 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (!closeEnteredA.isCompleted) closeEnteredA.complete();
          await closeGateA.future;
        },
      ),
    );
    final adapterA = createAdapter(ffi, directTunnelBridge: bridgeA);
    final adapterB = createAdapter(ffi);
    addTearDown(adapterA.dispose);
    addTearDown(adapterB.dispose);

    await adapterA.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await adapterB.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // Gate the auxiliary dial so it is in flight when sibling A starts global lock.
    ffi.onConnect = (call) async {
      if (!auxDialEntered.isCompleted) auxDialEntered.complete();
      await auxDialGate.future;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: call.existingSessionToken ?? ffi.nextToken(),
        reused: call.existingSessionToken != null,
      );
    };
    final thumbFuture = adapterB.fetchThumbnail('/thumb.jpg');
    await auxDialEntered.future.timeout(const Duration(seconds: 2));
    final dialsDuringAux = ffi.connectCalls.length;

    final lockA = adapterA.lockAndZeroize();
    await closeEnteredA.future;
    auxDialGate.complete();

    await expectLater(
      thumbFuture.timeout(const Duration(seconds: 2)),
      throwsA(isA<IdentityChangedException>()),
    );
    expect(ffi.connectCalls.length, dialsDuringAux);

    closeGateA.complete();
    await lockA;
  });

  test('WAN discovery persistence crossing sibling global lockAndZeroize skips LAN promotion', () async {
    final ffi = _SharedRegistryPqcFfi(
      primaryBundle: bundleA,
      rotatedBundle: bundleB,
      discoveredLanEndpoints: const <String>['127.0.0.1:8443'],
    );
    final saveLanEntered = Completer<void>();
    final saveLanGate = Completer<void>();
    var wanConnects = 0;
    final adapterA = createAdapter(ffi);
    final adapterB = PqcDriveGatewayAdapter(
      ffi: ffi,
      keyBundleProvider: () async => bundleA,
      directTunnelBridge: _NoOpDirectTunnelBridge(),
      onVerifiedLanEndpointsChanged: (endpoints) async {
        if (!saveLanEntered.isCompleted) saveLanEntered.complete();
        await saveLanGate.future;
        return endpoints;
      },
      useAsyncIsolates: true,
      allowLoopbackLanForTesting: true,
    );
    addTearDown(adapterA.dispose);
    addTearDown(adapterB.dispose);

    await adapterA.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    final connectB = adapterB.connect(
      wanEndpoint: '127.0.0.1:9443',
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await saveLanEntered.future.timeout(const Duration(seconds: 2));
    wanConnects = ffi.connectCalls.length;

    await adapterA.lockAndZeroize();
    saveLanGate.complete();
    await connectB;
    await Future<void>.delayed(const Duration(milliseconds: 25));
    // Discovery must not promote or dial any LAN endpoint after the global lock transition.
    expect(ffi.connectCalls.length, wanConnects);
  });

  test('auxiliary waiter queued during reconnect validation fails cleanly when sibling global lock fires', () async {
    final ffi = _SharedRegistryPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final closeEnteredA = Completer<void>();
    final closeGateA = Completer<void>();
    final keyEnteredB = Completer<void>();
    final keyGateB = Completer<void>();
    var holdKeyB = false;
    var seqA = 0;
    final bridgeA = _GatedBridge(
      nextSeq: () => ++seqA,
      onOpen: (seq) => DirectTunnelHandle(
        tunnelId: 'p104-a-$seq',
        bridgePort: 47500 + seq,
        authToken: '0123456789abcdef0123456789abcdef',
        onClose: () async {
          if (!closeEnteredA.isCompleted) closeEnteredA.complete();
          await closeGateA.future;
        },
      ),
    );
    final adapterA = createAdapter(ffi, directTunnelBridge: bridgeA);
    final adapterB = createAdapter(
      ffi,
      keyProvider: () async {
        if (holdKeyB) {
          holdKeyB = false;
          if (!keyEnteredB.isCompleted) keyEnteredB.complete();
          await keyGateB.future;
        }
        return bundleA;
      },
    );
    addTearDown(adapterA.dispose);
    addTearDown(adapterB.dispose);

    await adapterA.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await adapterB.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );

    // 1. Start same-server reconnect on B suspended inside keyBundleProvider (validation active).
    holdKeyB = true;
    final reconnectB = adapterB.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    await keyEnteredB.future.timeout(const Duration(seconds: 2));

    // 2. Queue thumbnail waiter on B before any aux dial starts (validation suppresses dispatch).
    final thumbB = adapterB.fetchThumbnail('/queued_during_validate.jpg');
    await Future<void>.delayed(const Duration(milliseconds: 10));

    // 3. Sibling A begins global teardown and stays suspended in bridge close.
    final lockA = adapterA.lockAndZeroize();
    await closeEnteredA.future;

    // 4. B's key provider finishes -> reconnect aborts with IdentityChangedException
    //    and queued thumbnail waiter must immediately fail instead of stranding.
    keyGateB.complete();
    await expectLater(
      reconnectB.timeout(const Duration(seconds: 2)),
      throwsA(isA<IdentityChangedException>()),
    );
    await expectLater(
      thumbB.timeout(const Duration(seconds: 2)),
      throwsA(isA<IdentityChangedException>()),
    );

    closeGateA.complete();
    await lockA;
  });

  test('malformed staging metadata and whitespace content_sha256 fail closed', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_bad_meta_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final payload = Uint8List.fromList(List<int>.generate(64, (i) => i + 1));
    final sharedToken = ffi.nextToken();

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${payload.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${payload.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: payload,
          bytesWritten: payload.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/bad_meta.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/bad_meta.bin',
      identityKey: idKey,
    );
    await staging.metaFile.parent.create(recursive: true);

    for (final badMeta in <Map<String, Object?>>[
      <String, Object?>{
        'identity_key': idKey,
        'remote_path': '/bad_meta.bin',
        'expected_size': payload.length,
        'snapshot_reliable': true,
        'strong_etag': '"v1-strong"',
        'content_sha256': '   ',
      },
      <String, Object?>{
        'remote_path': '/bad_meta.bin',
        'expected_size': payload.length,
        'snapshot_reliable': true,
        'strong_etag': '"v1-strong"',
        'content_sha256': sha256.convert(payload).toString(),
      },
    ]) {
      await staging.metaFile.writeAsString(jsonEncode(badMeta));
      await expectLater(
        adapter.downloadFileWithResume(
          remotePath: '/bad_meta.bin',
          targetFile: destFile,
          identityKey: idKey,
        ),
        throwsA(isA<SftpMetadataException>()),
      );
      expect(await destFile.exists(), isFalse);
    }
  });

  test('HEAD-established SHA-256 survives >16 consecutive rotations and onDigestEstablished lock-in', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    DevicePqcKeyBundle activeBundle = bundleA;
    final adapter = createAdapter(ffi, keyProvider: () async => activeBundle);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_rot17_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final goodBytes = Uint8List.fromList(List<int>.generate(64, (i) => i + 7));
    final badBytes = Uint8List.fromList(List<int>.generate(64, (i) => i ^ 0x55));
    final goodSha = sha256.convert(goodBytes).toString();
    var currentKid = bundleA.keyId;
    var nextSeed = 40;
    var currentToken = '';
    final auxDialEntered = Completer<void>();
    final auxDialGate = Completer<void>();
    var holdFirstAuxDial = true;
    var headCount = 0;

    final seenEdSeeds = <String>{};
    ffi.onConnect = (call) async {
      if (holdFirstAuxDial && call.handle != 1) {
        holdFirstAuxDial = false;
        if (!auxDialEntered.isCompleted) auxDialEntered.complete();
        await auxDialGate.future;
      }
      final isAux = !seenEdSeeds.add(call.ed25519SeedB64);
      final tok = isAux ? currentToken : ffi.nextToken();
      if (!isAux) currentToken = tok;
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: currentKid,
        sessionToken: tok,
        reused: isAux,
      );
    };
    ffi.onGenerateKeys = () {
      final b = _makeBundle(nextSeed++);
      currentKid = b.keyId;
      return b;
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'POST' && call.path == '/drive/v1/keys') {
        return _jsonResponse(201, <String, Object?>{
          'key_id': currentKid,
          'key_label': 'rot-$nextSeed',
          'created_unix_ms': DateTime.now().millisecondsSinceEpoch,
        });
      }
      if (call.method == 'DELETE' && call.path.startsWith('/drive/v1/keys/')) {
        return _jsonResponse(204, <String, Object?>{});
      }
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCount++;
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${goodBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            if (headCount == 1) 'x-content-sha256': goodSha,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '${badBytes.length}',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: badBytes,
          bytesWritten: badBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final origId = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/rot17.bin');
    String? lockedDigest;

    final token = TransferCancelToken();
    final firstAttempt = expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/rot17.bin',
        targetFile: destFile,
        identityKey: origId,
        isPaused: () => token.isPaused,
        registerStopListener: token.addStopListener,
        unregisterStopListener: token.removeStopListener,
        onDigestEstablished: (sha) => lockedDigest = sha,
      ),
      throwsA(isA<TransferPausedException>()),
    );
    await auxDialEntered.future;
    token.pause();
    await firstAttempt;
    auxDialGate.complete();
    expect(lockedDigest, goodSha);

    // Perform 17 consecutive rotations so lineage depth exceeds the old cap of 16.
    for (var i = 0; i < 17; i++) {
      await adapter.rotateOwnDeviceKey(
        keyLabel: 'rot-seq-$i',
        persistNewBundle: (b) async => activeBundle = b,
      );
    }
    final latestId = adapter.routeSnapshot.identityKey;
    expect(latestId, isNot(origId));

    // Even WITHOUT passing expectedContentSha256Hex, predecessor lookup must find origId's metadata.
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/rot17.bin',
        targetFile: destFile,
        identityKey: latestId,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(headCount, 2);
    expect(await destFile.exists(), isFalse);
  });

  test('contradictory chunk digest under same ETag is never latched or persisted', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_chunk_contra_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final badDigest = sha256.convert(List<int>.filled(48, 0x42)).toString();
    final sharedToken = ffi.nextToken();

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 206,
          headers: <String, String>{
            'content-range': 'bytes 0-15/48',
            'content-length': '16',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            'x-content-sha256': badDigest,
          },
          bodyBytes: Uint8List(16),
          bytesWritten: 16,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/contra.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/contra.bin',
      identityKey: idKey,
    );
    final latched = <String>[];

    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/contra.bin',
        targetFile: destFile,
        identityKey: idKey,
        onDigestEstablished: latched.add,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(latched, isEmpty);
    expect(await destFile.exists(), isFalse);
    final meta =
        jsonDecode(await staging.metaFile.readAsString()) as Map<String, dynamic>;
    expect(meta['content_sha256'], isNull);
    expect(meta['expected_size'], 64);
  });

  test('contradictory HEAD digest never replaces established metadata digest in callback', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_head_contra_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final trustedDigest = 'a' * 64;
    final contradictoryDigest = 'b' * 64;
    final sharedToken = ffi.nextToken();

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            'x-content-sha256': contradictoryDigest,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/head_contra.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/head_contra.bin',
      identityKey: idKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    await staging.metaFile.writeAsString(
      jsonEncode(<String, Object?>{
        'identity_key': idKey,
        'remote_path': '/head_contra.bin',
        'expected_size': 64,
        'snapshot_reliable': true,
        'strong_etag': '"v1-strong"',
        'content_sha256': trustedDigest,
      }),
    );
    final latched = <String>[];

    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/head_contra.bin',
        targetFile: destFile,
        identityKey: idKey,
        onDigestEstablished: latched.add,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(latched, <String>[trustedDigest]);
    expect(await destFile.exists(), isFalse);
  });

  test('download joining 401 refresh wakes immediately on pause instead of failing with 401', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_refresh_pause_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final refreshEntered = Completer<void>();
    final refreshGate = Completer<void>();
    final dlGetEntered = Completer<void>();
    final dlGetGate = Completer<void>();
    var firstToken = '';
    var return401OnThumb = true;
    var holdRefresh = true;
    var return401OnGet = true;

    ffi.onConnect = (call) async {
      if (call.handle == 1) {
        firstToken = ffi.nextToken();
        return ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: firstToken,
          reused: false,
        );
      }
      if (holdRefresh && call.existingSessionToken == null) {
        holdRefresh = false;
        if (!refreshEntered.isCompleted) refreshEntered.complete();
        await refreshGate.future;
        throw const ConnectionFailedException('transient refresh error');
      }
      return ffi.makeOutcome(
        handle: call.handle,
        endpoint: call.endpoint,
        routeKind: call.routeKind,
        keyId: bundleA.keyId,
        sessionToken: firstToken,
        reused: true,
      );
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/thumbnail') && return401OnThumb) {
        return401OnThumb = false;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content') && return401OnGet) {
        return401OnGet = false;
        if (!dlGetEntered.isCompleted) dlGetEntered.complete();
        await dlGetGate.future;
        return _jsonResponse(401, <String, Object?>{'error': 'expired'});
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    // Start download FIRST so its aux GET already holds a channel before refresh starts.
    final token = TransferCancelToken();
    final dlFuture = adapter.downloadFileWithResume(
      remotePath: '/refresh_pause.bin',
      targetFile: File('${tmpDir.path}/refresh_pause.bin'),
      identityKey: idKey,
      isPaused: () => token.isPaused,
      registerStopListener: token.addStopListener,
      unregisterStopListener: token.removeStopListener,
    );
    final dlExpectation = expectLater(
      dlFuture.timeout(const Duration(seconds: 2)),
      throwsA(isA<TransferPausedException>()),
    );
    await dlGetEntered.future;

    // Now thumbnail triggers 401 refresh and holds it open.
    final thumbFuture = adapter.fetchThumbnail('/trigger401.jpg');
    final thumbExpectation = expectLater(thumbFuture, throwsA(isA<PqcCoreException>()));
    await refreshEntered.future;

    // Release download's GET with 401 so it joins the in-flight refresh directly.
    dlGetGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 20));
    token.pause();
    await dlExpectation;

    // Release refresh after download already settled as paused.
    refreshGate.complete();
    await thumbExpectation;
  });

  test('same-ETag size contradiction preserves established metadata digest via callback', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_size_cb_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final trustedDigest = 'a' * 64;
    final contradictoryDigest = 'b' * 64;
    final sharedToken = ffi.nextToken();

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: <String, String>{
            'content-length': '48',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
            'x-content-sha256': contradictoryDigest,
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/size_cb.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/size_cb.bin',
      identityKey: idKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    await staging.metaFile.writeAsString(
      jsonEncode(<String, Object?>{
        'identity_key': idKey,
        'remote_path': '/size_cb.bin',
        'expected_size': 64,
        'snapshot_reliable': true,
        'strong_etag': '"v1-strong"',
        'content_sha256': trustedDigest,
      }),
    );
    final latched = <String>[];

    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/size_cb.bin',
        targetFile: destFile,
        identityKey: idKey,
        onDigestEstablished: latched.add,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(latched, <String>[trustedDigest]);
    expect(await destFile.exists(), isFalse);
  });

  test('pause during final failed forced reconnect settles as paused instead of failing', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(
      ffi,
      keyProvider: () async => bundleA,
      maxReconnectAttempts: 2,
      reconnectBackoff: Duration.zero,
    );
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_reconn_pause_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final secondReconnectEntered = Completer<void>();
    final secondReconnectGate = Completer<void>();
    var reconnectCount = 0;

    ffi.onConnect = (call) async {
      if (call.handle == 1) {
        return ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: ffi.nextToken(),
          reused: false,
        );
      }
      reconnectCount++;
      if (reconnectCount == 1) {
        throw const ConnectionFailedException('first reconnect failed');
      }
      if (!secondReconnectEntered.isCompleted) secondReconnectEntered.complete();
      await secondReconnectGate.future;
      throw const ConnectionFailedException('final reconnect failed');
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'head failed');
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final token = TransferCancelToken();
    final dlFuture = adapter.downloadFileWithResume(
      remotePath: '/reconn_pause.bin',
      targetFile: File('${tmpDir.path}/reconn_pause.bin'),
      identityKey: idKey,
      isPaused: () => token.isPaused,
      registerStopListener: token.addStopListener,
      unregisterStopListener: token.removeStopListener,
    );
    final dlExpectation = expectLater(
      dlFuture.timeout(const Duration(seconds: 2)),
      throwsA(isA<TransferPausedException>()),
    );
    await secondReconnectEntered.future;
    token.pause();
    await dlExpectation;
    secondReconnectGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 20));
  });

  test('digest-free version change rejection preserves saved metadata digest across cancel and retry', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_ver_chg_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final trustedDigest = 'a' * 64;
    final differentBytes = Uint8List.fromList(List<int>.generate(64, (i) => i + 11));
    final sharedToken = ffi.nextToken();

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v2-strong"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v2-strong"',
          },
          bodyBytes: differentBytes,
          bytesWritten: differentBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/ver_chg.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/ver_chg.bin',
      identityKey: idKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    await staging.metaFile.writeAsString(
      jsonEncode(<String, Object?>{
        'identity_key': idKey,
        'remote_path': '/ver_chg.bin',
        'expected_size': 64,
        'snapshot_reliable': true,
        'strong_etag': '"v1-strong"',
        'content_sha256': trustedDigest,
      }),
    );
    String? retained;
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/ver_chg.bin',
        targetFile: destFile,
        identityKey: idKey,
        onDigestEstablished: (sha) => retained = sha,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(retained, trustedDigest);

    // Simulate cancellation removing metadata, then retry with the retained digest.
    await staging.metaFile.delete();
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/ver_chg.bin',
        targetFile: destFile,
        identityKey: idKey,
        expectedContentSha256Hex: retained,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(await destFile.exists(), isFalse);
  });

  test('fresh upload reconnect wakes immediately on pause instead of holding slot', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_up_reconn_pause_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final srcFile = File('${tmpDir.path}/upload.bin');
    await srcFile.writeAsBytes(List<int>.filled(64, 3));
    final reconnectEntered = Completer<void>();
    final reconnectGate = Completer<void>();
    var closeNextList = true;

    ffi.onConnect = (call) async {
      if (call.handle == 1) {
        return ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: ffi.nextToken(),
          reused: false,
        );
      }
      if (!reconnectEntered.isCompleted) reconnectEntered.complete();
      await reconnectGate.future;
      throw const ConnectionFailedException('upload reconnect failed');
    };
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.path.startsWith('/drive/v1/fs/list') && closeNextList) {
        closeNextList = false;
        return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]}, connectionClosed: true);
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    // Mark primary retired while preserving connected identity so upload enters reconnect.
    await adapter.listDirectory('/');

    final token = TransferCancelToken();
    final upFuture = adapter.uploadFileWithResume(
      localFile: srcFile,
      targetPath: '/upload.bin',
      identityKey: idKey,
      isPaused: () => token.isPaused,
      registerStopListener: token.addStopListener,
      unregisterStopListener: token.removeStopListener,
    );
    final upExpectation = expectLater(
      upFuture.timeout(const Duration(seconds: 2)),
      throwsA(isA<TransferPausedException>()),
    );
    await reconnectEntered.future;
    token.pause();
    await upExpectation;
    reconnectGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 20));
  });

  test('saved metadata digest is latched before HEAD so early HEAD failure cannot lose provenance across cancel and retry', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_pre_head_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final trustedDigest = 'a' * 64;
    final badBytes = Uint8List.fromList(List<int>.generate(64, (i) => i + 13));
    final sharedToken = ffi.nextToken();
    var headCount = 0;

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        headCount++;
        if (headCount == 1) {
          return _jsonResponse(500, <String, Object?>{'error': 'transient head error'});
        }
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      if (call.method == 'GET' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: badBytes,
          bytesWritten: badBytes.length,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/pre_head.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/pre_head.bin',
      identityKey: idKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    await staging.metaFile.writeAsString(
      jsonEncode(<String, Object?>{
        'identity_key': idKey,
        'remote_path': '/pre_head.bin',
        'expected_size': 64,
        'snapshot_reliable': true,
        'strong_etag': '"v1-strong"',
        'content_sha256': trustedDigest,
      }),
    );
    final latched = <String>[];
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/pre_head.bin',
        targetFile: destFile,
        identityKey: idKey,
        onDigestEstablished: latched.add,
      ),
      throwsA(isA<PqcCoreException>()),
    );
    expect(latched, <String>[trustedDigest]);

    // Simulate cancellation removing metadata, then retry with the latched digest.
    await staging.metaFile.delete();
    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/pre_head.bin',
        targetFile: destFile,
        identityKey: idKey,
        expectedContentSha256Hex: latched.single,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(await destFile.exists(), isFalse);
  });

  test('mismatched metadata identity or remote path fails closed without overwriting metadata', () async {
    final ffi = _ControlledPqcFfi(primaryBundle: bundleA, rotatedBundle: bundleB);
    final adapter = createAdapter(ffi, keyProvider: () async => bundleA);
    addTearDown(adapter.dispose);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_meta_bind_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final trustedDigest = 'e' * 64;
    final sharedToken = ffi.nextToken();

    ffi.onConnect = (call) async => ffi.makeOutcome(
          handle: call.handle,
          endpoint: call.endpoint,
          routeKind: call.routeKind,
          keyId: bundleA.keyId,
          sessionToken: sharedToken,
          reused: call.handle != 1,
        );
    ffi.onHttp = (call) async {
      if (call.path.startsWith('/drive/v1/system/endpoints')) return _endpointsResponse();
      if (call.method == 'HEAD' && call.path.startsWith('/drive/v1/fs/content')) {
        return PqcHttpResponse(
          status: 200,
          headers: const <String, String>{
            'content-length': '64',
            'x-snapshot-reliable': 'true',
            'etag': '"v1-strong"',
          },
          bodyBytes: Uint8List(0),
          bytesWritten: 0,
          connectionClosed: false,
        );
      }
      return _jsonResponse(200, <String, Object?>{});
    };

    await adapter.connect(
      lanEndpoints: const <String>['127.0.0.1:8443'],
      serverSpkiSha256: _kSpki,
      expectedServerMldsa65Sha256: _kMldsa,
      proxyMode: NetworkProxyMode.bypassVpnForLan,
    );
    final idKey = adapter.routeSnapshot.identityKey;
    final destFile = File('${tmpDir.path}/meta_bind.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: destFile,
      remotePath: '/meta_bind.bin',
      identityKey: idKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    final originalRaw = jsonEncode(<String, Object?>{
      'identity_key': 'other-identity',
      'remote_path': '/meta_bind.bin',
      'expected_size': 64,
      'snapshot_reliable': true,
      'strong_etag': '"v1-strong"',
      'content_sha256': trustedDigest,
    });
    await staging.metaFile.writeAsString(originalRaw);

    await expectLater(
      adapter.downloadFileWithResume(
        remotePath: '/meta_bind.bin',
        targetFile: destFile,
        identityKey: idKey,
      ),
      throwsA(isA<SftpMetadataException>()),
    );
    expect(await staging.metaFile.readAsString(), originalRaw);
    expect(await destFile.exists(), isFalse);
  });
}

final class _SharedRegistryPqcFfi extends _ControlledPqcFfi {
  _SharedRegistryPqcFfi({
    required super.primaryBundle,
    required super.rotatedBundle,
    this.discoveredLanEndpoints = const <String>[],
  });

  final List<String> discoveredLanEndpoints;
  final Set<int> liveHandles = <int>{};
  final Set<int> failCloseHandles = <int>{};

  @override
  Future<PqcConnectOutcome> connectAndAuthAsync({
    required String dialHost,
    required int dialPort,
    required String endpointDisplay,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
    bool useBridge = false,
    String? bridgeAuthTokenHex,
    int timeoutMs = 8000,
    String? existingSessionToken,
  }) async {
    final outcome = await super.connectAndAuthAsync(
      dialHost: dialHost,
      dialPort: dialPort,
      endpointDisplay: endpointDisplay,
      routeKind: routeKind,
      serverSpkiSha256: serverSpkiSha256,
      expectedServerMldsa65Sha256: expectedServerMldsa65Sha256,
      ed25519SeedB64: ed25519SeedB64,
      mldsa65SeedB64: mldsa65SeedB64,
      useBridge: useBridge,
      bridgeAuthTokenHex: bridgeAuthTokenHex,
      timeoutMs: timeoutMs,
      existingSessionToken: existingSessionToken,
    );
    liveHandles.add(outcome.channel.sessionHandle);
    return outcome;
  }

  @override
  Future<PqcHttpResponse> httpRequestAsync({
    required int sessionHandle,
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    int timeoutMs = 15000,
  }) async {
    if (!liveHandles.contains(sessionHandle)) {
      throw const PqcCoreException(
        errorCode: 'SESSION_CLOSED',
        message: 'native session revoked',
      );
    }
    if (path.startsWith('/drive/v1/system/endpoints')) {
      return _endpointsResponse(lanEndpoints: discoveredLanEndpoints);
    }
    return _jsonResponse(200, <String, Object?>{'entries': <Object?>[]});
  }

  @override
  int closeSession(int handleId) {
    liveHandles.remove(handleId);
    if (failCloseHandles.remove(handleId)) {
      throw StateError('simulated close failure');
    }
    return super.closeSession(handleId);
  }

  @override
  int zeroizeAll() {
    liveHandles.clear();
    return super.zeroizeAll();
  }
}

final class _GatedBridge implements DirectTunnelBridge {
  _GatedBridge({
    required this.onOpen,
    required this.nextSeq,
  });

  final DirectTunnelHandle Function(int seq) onOpen;
  final int Function() nextSeq;

  @override
  Future<DirectTunnelHandle?> openTunnel({
    required String host,
    required int port,
    required bool isLan,
    required Duration timeout,
  }) async =>
      onOpen(nextSeq());
}
