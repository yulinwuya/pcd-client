import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/preview/data/local_loopback_range_proxy.dart';

import '../support/fake_sftp.dart';

final class _TrackingSftpSession extends InMemorySftpSession {
  _TrackingSftpSession({
    required super.endpoint,
    required super.files,
  });

  int totalClosedHandles = 0;

  @override
  Future<SftpFileHandle> openFile(String path, SftpOpenMode mode) async {
    final data = files[path]!;
    late final InMemorySftpFileHandle handle;
    handle = InMemorySftpFileHandle(
      path: path,
      initialBytes: data,
      mode: mode,
      readDelay: const Duration(milliseconds: 5),
      onClose: () {
        totalClosedHandles++;
      },
    );
    openedHandles.add(handle);
    return handle;
  }
}

void main() {
  group('LocalLoopbackRangeProxy', () {
    late Uint8List payload;
    late _TrackingSftpSession session;
    late SftpSessionHandle sessionHandle;
    late LocalLoopbackRangeProxy proxy;
    late ProxyStreamRegistration reg;
    late HttpClient client;

    setUp(() async {
      payload = Uint8List.fromList(
        List<int>.generate(4096, (i) => (i * 31 + 7) & 0xFF),
      );
      session = _TrackingSftpSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/video/demo.mp4': payload},
      );
      sessionHandle = SftpSessionHandle(
        session: session,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
      );
      proxy = LocalLoopbackRangeProxy(chunkSizeBytes: 256);
      reg = await proxy.registerStream(
        remotePath: '/video/demo.mp4',
        filename: 'demo.mp4',
        sizeBytes: payload.length,
        sessionAcquirer: () async => sessionHandle.acquireLease(),
      );
      client = HttpClient();
    });

    tearDown(() async {
      client.close(force: true);
      await proxy.stop();
    });

    test('binds strictly to 127.0.0.1 ephemeral port and rejects invalid/missing/revoked tokens with 403', () async {
      expect(proxy.boundAddress, InternetAddress.loopbackIPv4);
      expect(proxy.port, isNotNull);
      expect(proxy.port!, greaterThan(0));
      expect(reg.url.host, '127.0.0.1');

      final badReq = await client.getUrl(
        Uri.parse('http://127.0.0.1:${proxy.port}/stream/wrong-token/demo.mp4'),
      );
      final badRes = await badReq.close();
      expect(badRes.statusCode, HttpStatus.forbidden);
      await badRes.drain<void>();

      final missingReq = await client.getUrl(
        Uri.parse('http://127.0.0.1:${proxy.port}/demo.mp4'),
      );
      final missingRes = await missingReq.close();
      expect(missingRes.statusCode, HttpStatus.forbidden);
      await missingRes.drain<void>();

      // Revoking token immediately yields 403.
      proxy.revokeStream(reg.token);
      final revReq = await client.getUrl(reg.url);
      final revRes = await revReq.close();
      expect(revRes.statusCode, HttpStatus.forbidden);
      await revRes.drain<void>();
    });

    test('HEAD ignores Range and returns full Accept-Ranges, Content-Length, and Content-Type without body', () async {
      final req = await client.headUrl(reg.url);
      req.headers.set(HttpHeaders.rangeHeader, 'bytes=10-20');
      final res = await req.close();
      expect(res.statusCode, HttpStatus.ok);
      expect(res.headers.value(HttpHeaders.acceptRangesHeader), 'bytes');
      expect(res.contentLength, payload.length);
      expect(res.headers.contentType?.mimeType, 'video/mp4');
      final body = await res.fold<List<int>>(<int>[], (acc, chunk) => acc..addAll(chunk));
      expect(body, isEmpty);
    });

    test('full GET returns 200 OK with byte-exact content; unknown unit and multi-range fall back to 200', () async {
      for (final header in <String?>[null, 'items=0-1', 'bytes=0-10, 20-30']) {
        final req = await client.getUrl(reg.url);
        if (header != null) {
          req.headers.set(HttpHeaders.rangeHeader, header);
        }
        final res = await req.close();
        expect(res.statusCode, HttpStatus.ok);
        expect(res.contentLength, payload.length);
        expect(await _readAllBytes(res), payload);
      }
      expect(session.totalClosedHandles, greaterThanOrEqualTo(3));
      expect(sessionHandle.activeLeases, 0);
    });

    test('RFC 7233 ranges (closed, open-ended, suffix, concurrent reuse) return exact 206 slices and 416 when out-of-bounds', () async {
      // Concurrent Range requests reuse the same token cleanly.
      final futures = await Future.wait(<Future<(int, String?, Uint8List)>>[
        _fetchRange(client, reg.url, 'bytes=100-299'),
        _fetchRange(client, reg.url, 'bytes=500-'),
        _fetchRange(client, reg.url, 'bytes=-128'),
      ]);

      expect(futures[0].$1, HttpStatus.partialContent);
      expect(futures[0].$2, 'bytes 100-299/4096');
      expect(futures[0].$3, payload.sublist(100, 300));

      expect(futures[1].$1, HttpStatus.partialContent);
      expect(futures[1].$2, 'bytes 500-4095/4096');
      expect(futures[1].$3, payload.sublist(500));

      expect(futures[2].$1, HttpStatus.partialContent);
      expect(futures[2].$2, 'bytes 3968-4095/4096');
      expect(futures[2].$3, payload.sublist(4096 - 128));

      final r4Req = await client.getUrl(reg.url);
      r4Req.headers.set(HttpHeaders.rangeHeader, 'bytes=9000-9999');
      final r4Res = await r4Req.close();
      expect(r4Res.statusCode, HttpStatus.requestedRangeNotSatisfiable);
      expect(r4Res.headers.value(HttpHeaders.contentRangeHeader), 'bytes */4096');
      await r4Res.drain<void>();
      expect(sessionHandle.activeLeases, 0);
    });

    test('closes underlying SFTP file handle and releases lease when client aborts mid-stream', () async {
      final largePayload = Uint8List.fromList(
        List<int>.generate(256 * 1024, (i) => i & 0xFF),
      );
      final largeSession = _TrackingSftpSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/video/big.mp4': largePayload},
      );
      final largeHandle = SftpSessionHandle(
        session: largeSession,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
      );
      final largeReg = await proxy.registerStream(
        remotePath: '/video/big.mp4',
        filename: 'big.mp4',
        sizeBytes: largePayload.length,
        sessionAcquirer: () async => largeHandle.acquireLease(),
      );

      final socket = await Socket.connect('127.0.0.1', proxy.port!);
      socket.write(
        'GET ${largeReg.url.path} HTTP/1.1\r\nHost: 127.0.0.1:${proxy.port}\r\nConnection: close\r\n\r\n',
      );
      await socket.flush();
      await socket.first;
      socket.destroy();

      final deadline = DateTime.now().add(const Duration(milliseconds: 1500));
      while (DateTime.now().isBefore(deadline)) {
        if (largeSession.openedHandles.isNotEmpty &&
            largeSession.openedHandles.every((h) => h.isClosed) &&
            largeHandle.activeLeases == 0) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      expect(largeSession.openedHandles, isNotEmpty);
      expect(largeSession.openedHandles.every((h) => h.isClosed), isTrue);
      expect(largeHandle.activeLeases, 0);
    });
  });
}

Future<(int, String?, Uint8List)> _fetchRange(
  HttpClient client,
  Uri url,
  String rangeValue,
) async {
  final req = await client.getUrl(url);
  req.headers.set(HttpHeaders.rangeHeader, rangeValue);
  final res = await req.close();
  final bytes = await _readAllBytes(res);
  return (res.statusCode, res.headers.value(HttpHeaders.contentRangeHeader), bytes);
}

Future<Uint8List> _readAllBytes(HttpClientResponse res) async {
  final builder = BytesBuilder(copy: false);
  await for (final chunk in res) {
    builder.add(chunk);
  }
  return builder.takeBytes();
}
