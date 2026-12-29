import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/passcode_key_envelope_service.dart';
import 'package:sftp_cloud_drive/features/connection/data/proxy_socket_dialer.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/preview/data/local_loopback_range_proxy.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/chunked_transfer_engine.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/fake_sftp.dart';
import 'support/in_memory_key_store.dart';

final class _StaticTokenBridge implements DirectTunnelBridge {
  _StaticTokenBridge({this.authToken});

  final String? authToken;
  int closedCount = 0;

  @override
  Future<DirectTunnelHandle?> openTunnel({
    required String host,
    required int port,
    required bool isLan,
    required Duration timeout,
  }) async {
    return DirectTunnelHandle(
      tunnelId: 'tun-adv-1',
      bridgePort: 12345,
      authToken: authToken,
      onClose: () async => closedCount++,
    );
  }
}

final class _HotSwapRecordingSession extends InMemorySftpSession {
  _HotSwapRecordingSession({
    required super.endpoint,
    required super.files,
    this.omitMtime = false,
    this.dropReadAfter,
    this.alwaysFailWrite = false,
  });

  final bool omitMtime;
  final int? dropReadAfter;
  final bool alwaysFailWrite;
  bool _droppedRead = false;
  final List<int> readOffsets = <int>[];
  final List<String> removedFiles = <String>[];

  @override
  Future<RemoteFileEntry> stat(String path) async {
    final base = await super.stat(path);
    return RemoteFileEntry(
      name: base.name,
      fullPath: base.fullPath,
      isDirectory: base.isDirectory,
      sizeBytes: base.sizeBytes,
      modifiedAt: omitMtime ? null : base.modifiedAt,
    );
  }

  @override
  Future<void> removeFile(String path) async {
    removedFiles.add(path);
    await super.removeFile(path);
  }

  @override
  Future<SftpFileHandle> openFile(String path, SftpOpenMode mode) async {
    final existing = files[path];
    final initial = switch (mode) {
      SftpOpenMode.read => existing!,
      SftpOpenMode.writeTruncate => Uint8List(0),
      SftpOpenMode.writeExistingOrCreate => existing ?? Uint8List(0),
      SftpOpenMode.writeAppend => existing ?? Uint8List(0),
    };
    late final InMemorySftpFileHandle handle;
    handle = InMemorySftpFileHandle(
      path: path,
      initialBytes: initial,
      mode: mode,
      onRead: (offset, _) {
        readOffsets.add(offset);
        if (dropReadAfter != null && !_droppedRead && offset >= dropReadAfter!) {
          _droppedRead = true;
          throw const ConnectionFailedException('Simulated mid-download disconnect');
        }
      },
      onWrite: (offset, _) {
        if (alwaysFailWrite) {
          files[path] = handle.snapshotBytes();
          throw const ConnectionFailedException('Exhausted network failure');
        }
      },
      onClose: () {
        if (mode != SftpOpenMode.read) {
          files[path] = handle.snapshotBytes();
        }
      },
    );
    openedHandles.add(handle);
    return handle;
  }
}

Future<({int statusCode, String body})> _sendRawHttp({
  required int port,
  required String rawRequest,
}) async {
  final socket = await Socket.connect('127.0.0.1', port);
  try {
    socket.write(rawRequest);
    await socket.flush();
    final bytes = await socket.fold<List<int>>(<int>[], (acc, c) => acc..addAll(c));
    final text = String.fromCharCodes(bytes);
    final split = text.split('\r\n\r\n');
    final statusLine = split.first.split('\r\n').first;
    final code = int.parse(statusLine.split(' ')[1]);
    return (statusCode: code, body: split.length > 1 ? split.sublist(1).join('\r\n\r\n') : '');
  } finally {
    socket.destroy();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Zero hardcoded IP & cache preservation', () {
    test('fresh install has empty LAN cache (zero 192.168.1.6:2022 or port 2022 prefill)', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final repo = SettingsRepository(prefs);
      final settings = await repo.loadSettings();
      expect(settings.cachedLanEndpoints, isEmpty);
      expect(settings.frpEndpoint, isEmpty);
      expect(settings.cachedLanEndpoints.join(','), isNot(contains('192.168.1.6')));
      expect(settings.cachedLanEndpoints.join(','), isNot(contains('2022')));
    });

    test('retry exhaustion preserves server temp upload file (removeTempOnFailure = false)', () async {
      final tmp = await Directory.systemTemp.createTemp('pcd_b3_upload_');
      addTearDown(() => tmp.delete(recursive: true));
      final localFile = File(p.join(tmp.path, 'data.bin'));
      await localFile.writeAsBytes(Uint8List.fromList(List<int>.generate(65536, (i) => i & 0xff)));

      final sharedFiles = <String, Uint8List>{};
      final failing = _HotSwapRecordingSession(
        endpoint: const EndpointAddress(host: '10.0.0.2', port: 8443),
        files: sharedFiles,
        alwaysFailWrite: true,
      );
      final handle = SftpSessionHandle(
        session: failing,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
        identityKey: 'id-a',
      );
      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 16384,
        reconnectDelays: const <Duration>[Duration(milliseconds: 5)],
      );

      await expectLater(
        engine.uploadFile(
          sessionBroker: TransferSessionBroker(
            acquireCurrentHandle: () => handle,
            tryReconnectOrFailover: (_) async => handle,
          ),
          localFile: localFile,
          remotePath: '/data.bin',
          taskId: '0123456789abcdef0123456789abcdef',
          cancelToken: TransferCancelToken(),
        ),
        throwsA(isA<ConnectionFailedException>()),
      );
      // Must NOT delete incomplete server temp file on transient failure!
      expect(failing.removedFiles, isEmpty);
    });

    test('upload hot-swap across different identityKey fails closed with IdentityChangedException', () async {
      final tmp = await Directory.systemTemp.createTemp('pcd_b3_idswitch_');
      addTearDown(() => tmp.delete(recursive: true));
      final localFile = File(p.join(tmp.path, 'swap.bin'));
      await localFile.writeAsBytes(Uint8List.fromList(List<int>.generate(65536, (i) => i & 0xff)));

      final files = <String, Uint8List>{};
      final h1 = SftpSessionHandle(
        session: _HotSwapRecordingSession(
          endpoint: const EndpointAddress(host: '10.0.0.2', port: 8443),
          files: files,
        ),
        routeKind: ActiveRouteKind.frpRelay,
        epoch: 1,
        identityKey: 'identity-A',
      );
      final h2 = SftpSessionHandle(
        session: _HotSwapRecordingSession(
          endpoint: const EndpointAddress(host: '10.0.0.3', port: 8443),
          files: files,
        ),
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 2,
        identityKey: 'identity-B',
      );
      var callCount = 0;
      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 16384,
        reconnectDelays: const <Duration>[],
      );
      await expectLater(
        engine.uploadFile(
          sessionBroker: TransferSessionBroker(
            acquireCurrentHandle: () {
              callCount++;
              return callCount <= 1 ? h1 : h2;
            },
            tryReconnectOrFailover: (_) async => h2,
          ),
          localFile: localFile,
          remotePath: '/swap.bin',
          taskId: 'fedcba9876543210fedcba9876543210',
          cancelToken: TransferCancelToken(),
        ),
        throwsA(isA<IdentityChangedException>()),
      );
    });
  });

  group('DirectTunnelBridge token Fail-Closed', () {
    test('rejects missing, empty, truncated, and non-hex auth tokens before connecting loopback', () async {
      for (final bad in <String?>[null, '', '   ', 'abcd', 'z' * 32, 'a' * 31]) {
        final bridge = _StaticTokenBridge(authToken: bad);
        final dialer = SftpSocketDialer(directTunnelBridge: bridge);
        await expectLater(
          dialer.dial(
            target: const EndpointAddress(host: '10.0.0.5', port: 8443),
            proxyMode: NetworkProxyMode.bypassVpnForLan,
            customProxyRaw: '',
            timeout: const Duration(seconds: 2),
            isLanRoute: true,
          ),
          throwsA(isA<ConnectionFailedException>()),
        );
        expect(bridge.closedCount, 1);
      }
    });

    test('no_non_vpn_network Platform result fails closed without falling back to VPN', () async {
      const channel = MethodChannel('com.junlin.sftp_cloud_drive/direct_socket_test');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        return <String, Object>{
          'supported': false,
          'reason': 'no_non_vpn_network',
        };
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });
      final bridge = MethodChannelDirectTunnelBridge(channel: channel);
      await expectLater(
        bridge.openTunnel(
          host: '10.0.0.5',
          port: 8443,
          isLan: true,
          timeout: const Duration(seconds: 2),
        ),
        throwsA(isA<ConnectionFailedException>()),
      );
    });

    test('missing authToken from native MethodChannel closes tunnel and throws', () async {
      const channel = MethodChannel('com.junlin.sftp_cloud_drive/direct_socket_test2');
      var closedTunnel = false;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'openDirectTunnel') {
          return <String, Object>{
            'supported': true,
            'tunnelId': 'tun-bad',
            'bridgePort': 54321,
          };
        }
        if (call.method == 'closeDirectTunnel') {
          closedTunnel = true;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });
      final bridge = MethodChannelDirectTunnelBridge(channel: channel);
      await expectLater(
        bridge.openTunnel(
          host: '10.0.0.5',
          port: 8443,
          isLan: true,
          timeout: const Duration(seconds: 2),
        ),
        throwsA(isA<ConnectionFailedException>()),
      );
      expect(closedTunnel, isTrue);
    });
  });

  group('LocalLoopbackRangeProxy 3-layer locks', () {
    test('Host spoofing, wrong port, missing Host, and duplicate Host return 403 with zero upstream reads', () async {
      var upstreamReads = 0;
      final proxy = LocalLoopbackRangeProxy(chunkSizeBytes: 512);
      addTearDown(proxy.stop);
      final reg = await proxy.registerStream(
        remotePath: '/secret.mp4',
        filename: 'secret.mp4',
        sizeBytes: 1024,
        identityKey: 'id-1',
        rangeReader: ({required remotePath, required offset, required length, ifRange}) async {
          upstreamReads++;
          return GatewayRangeReadResult(
            statusCode: 206,
            bytes: Uint8List(length),
            strongEtag: '"v1-secret"',
            totalSizeBytes: 1024,
          );
        },
      );
      final port = proxy.port!;
      final path = reg.url.path;

      final attacks = <String>[
        'GET $path HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n',
        'GET $path HTTP/1.1\r\nHost: 127.0.0.1:${port + 1}\r\nConnection: close\r\n\r\n',
        'GET $path HTTP/1.1\r\nHost: localhost:$port\r\nConnection: close\r\n\r\n',
        'GET $path HTTP/1.1\r\nConnection: close\r\n\r\n',
        'GET $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nHost: evil.com\r\nConnection: close\r\n\r\n',
        'HEAD $path HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n',
      ];
      for (final raw in attacks) {
        final resp = await _sendRawHttp(port: port, rawRequest: raw);
        expect(resp.statusCode, HttpStatus.forbidden, reason: 'Failed for:\n$raw');
        expect(resp.body, isNot(contains('secret.mp4')));
      }
      expect(upstreamReads, 0);
    });

    test('cross-file, extra path segment, identity switch, and idle TTL expiry all return 403', () async {
      var now = DateTime.utc(2026, 12, 28, 12, 0, 0);
      var activeId = 'identity-A';
      final proxy = LocalLoopbackRangeProxy(
        chunkSizeBytes: 512,
        idleTtl: const Duration(seconds: 30),
        activeIdentityKeyProvider: () => activeId,
        clock: () => now,
      );
      addTearDown(proxy.stop);
      final reg = await proxy.registerStream(
        remotePath: '/demo.mp4',
        filename: 'demo.mp4',
        sizeBytes: 1024,
        identityKey: 'identity-A',
        rangeReader: ({required remotePath, required offset, required length, ifRange}) async {
          return GatewayRangeReadResult(
            statusCode: 206,
            bytes: Uint8List(length),
            strongEtag: '"v1-demo"',
            totalSizeBytes: 1024,
          );
        },
      );
      final port = proxy.port!;
      final tok = reg.token;

      // Cross-file filename tamper -> 403
      final crossFile = await _sendRawHttp(
        port: port,
        rawRequest: 'GET /stream/$tok/other.mp4 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n',
      );
      expect(crossFile.statusCode, HttpStatus.forbidden);

      // Extra path segment -> 403
      final extraSeg = await _sendRawHttp(
        port: port,
        rawRequest: 'GET /stream/$tok/demo.mp4/extra HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n',
      );
      expect(extraSeg.statusCode, HttpStatus.forbidden);

      // Encoded slash -> 403
      final slashSmuggle = await _sendRawHttp(
        port: port,
        rawRequest: 'GET /stream/$tok/a%2fb.mp4 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n',
      );
      expect(slashSmuggle.statusCode, HttpStatus.forbidden);

      // Identity switch -> 403
      activeId = 'identity-B';
      final wrongId = await _sendRawHttp(
        port: port,
        rawRequest: 'GET /stream/$tok/demo.mp4 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n',
      );
      expect(wrongId.statusCode, HttpStatus.forbidden);

      // Idle TTL expiry -> 403 and evicted
      activeId = 'identity-A';
      now = now.add(const Duration(seconds: 31));
      final expired = await _sendRawHttp(
        port: port,
        rawRequest: 'GET /stream/$tok/demo.mp4 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n',
      );
      expect(expired.statusCode, HttpStatus.forbidden);
      expect(proxy.registeredStreamCount, 0);
    });

    test('stop() forcefully closes listening port and tears down active detached socket within 500ms', () async {
      final proxy = LocalLoopbackRangeProxy(chunkSizeBytes: 64);
      final reg = await proxy.registerStream(
        remotePath: '/slow.mp4',
        filename: 'slow.mp4',
        sizeBytes: 1024 * 1024,
        identityKey: 'id-live',
        rangeReader: ({required remotePath, required offset, required length, ifRange}) async {
          await Future<void>.delayed(const Duration(seconds: 5));
          return GatewayRangeReadResult(
            statusCode: 206,
            bytes: Uint8List(length),
            strongEtag: '"v1-slow"',
            totalSizeBytes: 1024 * 1024,
          );
        },
      );
      final port = proxy.port!;
      final clientSocket = await Socket.connect('127.0.0.1', port);
      final closedCompleter = Completer<void>();
      clientSocket.listen(
        (_) {},
        onDone: () {
          if (!closedCompleter.isCompleted) closedCompleter.complete();
        },
        onError: (_) {
          if (!closedCompleter.isCompleted) closedCompleter.complete();
        },
      );
      clientSocket.write(
        'GET ${reg.url.path} HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n',
      );
      await clientSocket.flush();
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final sw = Stopwatch()..start();
      await proxy.stop();
      await closedCompleter.future.timeout(const Duration(milliseconds: 500));
      sw.stop();

      expect(sw.elapsedMilliseconds, lessThan(500));
      expect(proxy.isRunning, isFalse);
      await expectLater(
        Socket.connect('127.0.0.1', port, timeout: const Duration(milliseconds: 300)),
        throwsA(isA<SocketException>()),
      );
      clientSocket.destroy();
    });
  });

  group('Anti-splice on same-size file replacement (weak FS)', () {
    test('restarts download from offset 0 when mtime metadata is absent across disconnect', () async {
      final tmp = await Directory.systemTemp.createTemp('pcd_b3_splice_');
      addTearDown(() => tmp.delete(recursive: true));
      final rng = Random(42);
      final fileV1 = Uint8List.fromList(List<int>.generate(65536, (_) => rng.nextInt(256)));
      final fileV2 = Uint8List.fromList(List<int>.generate(65536, (_) => rng.nextInt(256)));
      final files = <String, Uint8List>{'/doc.bin': fileV1};
      final target = File(p.join(tmp.path, 'doc.bin'));

      final s1 = _HotSwapRecordingSession(
        endpoint: const EndpointAddress(host: '10.0.0.1', port: 8443),
        files: files,
        omitMtime: true,
        dropReadAfter: 16384,
      );
      final s2 = _HotSwapRecordingSession(
        endpoint: const EndpointAddress(host: '10.0.0.2', port: 8443),
        files: files,
        omitMtime: true,
      );
      final h1 = SftpSessionHandle(session: s1, routeKind: ActiveRouteKind.frpRelay, epoch: 1, identityKey: 'id-1');
      final h2 = SftpSessionHandle(session: s2, routeKind: ActiveRouteKind.lanDirect, epoch: 2, identityKey: 'id-1');
      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 8192,
        reconnectDelays: const <Duration>[Duration(milliseconds: 5)],
      );

      await engine.downloadFileWithResume(
        sessionBroker: TransferSessionBroker(
          acquireCurrentHandle: () => h1,
          tryReconnectOrFailover: (_) async {
            // Replace file mid-switch with SAME size, DIFFERENT content, NO mtime!
            files['/doc.bin'] = fileV2;
            return h2;
          },
        ),
        remotePath: '/doc.bin',
        targetFile: target,
        identityKey: 'id-1',
        cancelToken: TransferCancelToken(),
      );

      expect(s2.readOffsets.first, 0);
      expect(
        sha256.convert(await target.readAsBytes()).toString(),
        sha256.convert(fileV2).toString(),
      );
    });
  });

  group('PasscodeKeyEnvelopeService PQC bundle sealing', () {
    test('seals and unseals Ed25519 + ML-DSA-65 seed bundle and rejects wrong passcode', () async {
      const svc = PasscodeKeyEnvelopeService(iterations: 10000);
      final validMlPubB64 = base64Encode(List<int>.filled(1952, 0x44));
      final env = await svc.sealPqcBundle(
        keyId: '0123456789abcdef0123456789abcdef',
        ed25519SeedB64: 'ERERERERERERERERERERERERERERERERERERERERERE=',
        mldsa65SeedB64: 'IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=',
        ed25519PubB64: 'MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=',
        mldsa65PubB64: validMlPubB64,
        deviceLabel: 'test-phone',
        passcode: 'correct123',
      );
      expect(
        await svc.unsealPqcBundle(envelope: env, passcode: 'wrong123'),
        isNull,
      );
      final opened = await svc.unsealPqcBundle(envelope: env, passcode: 'correct123');
      expect(opened, isNotNull);
      expect(opened!.keyId, '0123456789abcdef0123456789abcdef');
      expect(opened.mldsa65SeedB64, 'IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=');
      expect(base64Decode(opened.mldsa65PubB64).length, 1952);
    });
  });

  group('Security and transport regressions', () {
    test('AuthPrincipal enforces spkiVerified at runtime (no assert-only check)', () {
      expect(
        () => AuthPrincipal(
          keyId: '0123456789abcdef0123456789abcdef',
          keyLabel: 'phone',
          spkiVerified: false,
          sessionExpiresUnixMs: 1900000000000,
        ),
        throwsA(isA<StateError>()),
      );
    });

    test('SecureKeyStore isolates ML-DSA-65 pins per server SPKI', () async {
      final ks = InMemorySecureKeyStore();
      await ks.writeServerPqcMldsa65Pin('a' * 64, serverSpkiSha256: '1' * 64);
      await ks.writeServerPqcMldsa65Pin('b' * 64, serverSpkiSha256: '2' * 64);
      expect(await ks.readServerPqcMldsa65Pin(serverSpkiSha256: '1' * 64), 'a' * 64);
      expect(await ks.readServerPqcMldsa65Pin(serverSpkiSha256: '2' * 64), 'b' * 64);
      expect(await ks.readServerPqcMldsa65Pin(serverSpkiSha256: '3' * 64), isNull);
    });

    test('loopback rangeReader rejects empty identityKey and aborts on snapshot flip or missing ETag', () async {
      final proxy = LocalLoopbackRangeProxy(chunkSizeBytes: 8);
      addTearDown(proxy.stop);
      proxy.setActiveIdentityKey('id-A');

      final okReg = await proxy.registerStream(
        remotePath: '/a.bin',
        filename: 'a.bin',
        sizeBytes: 16,
        rangeReader: ({
          required String remotePath,
          required int offset,
          required int length,
          String? ifRange,
        }) async =>
            GatewayRangeReadResult(
              statusCode: 206,
              bytes: Uint8List(length),
              strongEtag: '"v1-a"',
              totalSizeBytes: 16,
            ),
      );
      expect(okReg.identityKey, 'id-A');

      final emptyProxy = LocalLoopbackRangeProxy(chunkSizeBytes: 8);
      addTearDown(emptyProxy.stop);
      await expectLater(
        emptyProxy.registerStream(
          remotePath: '/a.bin',
          filename: 'a.bin',
          sizeBytes: 16,
          rangeReader: ({
            required String remotePath,
            required int offset,
            required int length,
            String? ifRange,
          }) async =>
              GatewayRangeReadResult(
                statusCode: 206,
                bytes: Uint8List(length),
                strongEtag: '"v1-a"',
                totalSizeBytes: 16,
              ),
        ),
        throwsA(isA<StateError>()),
      );

      // Chunk 0 missing strong ETag MUST abort before emitting any byte.
      final noEtagReg = await proxy.registerStream(
        remotePath: '/noetag.bin',
        filename: 'noetag.bin',
        sizeBytes: 16,
        identityKey: 'id-A',
        rangeReader: ({
          required String remotePath,
          required int offset,
          required int length,
          String? ifRange,
        }) async =>
            GatewayRangeReadResult(
              statusCode: 206,
              bytes: Uint8List.fromList(List<int>.filled(8, 7)),
              strongEtag: null,
              snapshotReliable: true,
              totalSizeBytes: 16,
            ),
      );
      final noEtagClient = HttpClient();
      addTearDown(() => noEtagClient.close(force: true));
      final noEtagResp = await (await noEtagClient.getUrl(noEtagReg.url)).close();
      final noEtagBytes = <int>[];
      try {
        await for (final c in noEtagResp) {
          noEtagBytes.addAll(c);
        }
      } on Object {
        // Expected abort before chunk 0 emission.
      }
      expect(noEtagBytes, isEmpty);

      // Mismatched totalSizeBytes MUST abort before emitting any byte.
      final badSizeReg = await proxy.registerStream(
        remotePath: '/badsize.bin',
        filename: 'badsize.bin',
        sizeBytes: 16,
        identityKey: 'id-A',
        rangeReader: ({
          required String remotePath,
          required int offset,
          required int length,
          String? ifRange,
        }) async =>
            GatewayRangeReadResult(
              statusCode: 206,
              bytes: Uint8List.fromList(List<int>.filled(8, 9)),
              strongEtag: '"v1-ok"',
              snapshotReliable: true,
              totalSizeBytes: 32,
            ),
      );
      final badSizeResp = await (await noEtagClient.getUrl(badSizeReg.url)).close();
      final badSizeBytes = <int>[];
      try {
        await for (final c in badSizeResp) {
          badSizeBytes.addAll(c);
        }
      } on Object {
        // Expected abort on size mismatch.
      }
      expect(badSizeBytes, isEmpty);

      var call = 0;
      final reg = await proxy.registerStream(
        remotePath: '/flip.bin',
        filename: 'flip.bin',
        sizeBytes: 16,
        identityKey: 'id-A',
        rangeReader: ({
          required String remotePath,
          required int offset,
          required int length,
          String? ifRange,
        }) async {
          call++;
          if (call == 1) {
            return GatewayRangeReadResult(
              statusCode: 206,
              bytes: Uint8List.fromList(List<int>.filled(8, 1)),
              strongEtag: '"v1-abc"',
              snapshotReliable: true,
              totalSizeBytes: 16,
            );
          }
          // Chunk 2 omits strongEtag -> MUST abort stream instead of splicing!
          return GatewayRangeReadResult(
            statusCode: 206,
            bytes: Uint8List.fromList(List<int>.filled(8, 2)),
            strongEtag: null,
            snapshotReliable: true,
            totalSizeBytes: 16,
          );
        },
      );
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      final req = await client.getUrl(reg.url);
      final resp = await req.close();
      final collected = <int>[];
      try {
        await for (final chunk in resp) {
          collected.addAll(chunk);
        }
      } on Object {
        // Expected abrupt disconnect on missing ETag.
      }
      expect(collected.length, lessThan(16));
    });
  });
}
