import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/utils/constant_time.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';

/// Descriptor returned when registering a remote file for loopback streaming.
final class ProxyStreamRegistration {
  const ProxyStreamRegistration({
    required this.token,
    required this.url,
    required this.remotePath,
    required this.sizeBytes,
    required this.contentType,
    required this.identityKey,
  });

  final String token;
  final Uri url;
  final String remotePath;
  final int sizeBytes;
  final String contentType;
  final String identityKey;
}

typedef ProxySessionAcquirer = Future<SftpSessionLease> Function();

/// Protocol-agnostic range reader used by [PqcDriveGatewayAdapter].
typedef ProxyRangeReader = Future<GatewayRangeReadResult> Function({
  required String remotePath,
  required int offset,
  required int length,
  String? ifRange,
});

final class _RegisteredStream {
  _RegisteredStream({
    required this.token,
    required this.identityKey,
    required this.remotePath,
    required this.filename,
    required this.sizeBytes,
    required this.contentType,
    this.sessionAcquirer,
    this.rangeReader,
    this.strongEtag,
    this.contentSha256,
    required this.registeredAt,
  })  : assert(sessionAcquirer != null || rangeReader != null),
        lastAccessedAt = registeredAt;

  final String token;
  String identityKey;
  final String remotePath;
  final String filename;
  final int sizeBytes;
  final String contentType;
  final ProxySessionAcquirer? sessionAcquirer;
  final ProxyRangeReader? rangeReader;
  String? strongEtag;
  String? contentSha256;
  bool? snapshotReliable;
  final DateTime registeredAt;
  DateTime lastAccessedAt;
  int activeRequests = 0;
  bool revoked = false;
}

final class _ByteRange {
  const _ByteRange({required this.start, required this.end});
  final int start;
  final int end;
  int get length => end - start + 1;
}

enum _RangeParseStatus {
  noneOrIgnored,
  valid,
  unsatisfiable,
}

/// In-process HTTP/1.1 Range proxy bound strictly to `127.0.0.1:0` with three
/// defense-in-depth locks:
/// 1) Strict single-value `Host == 127.0.0.1:<port>` check (HTTP 403 otherwise).
/// 2) 32-byte CSPRNG capability URL restricted to exact 3 segments
///    `/stream/<token>/<encoded_filename>`, constant-time token & filename match,
///    bound to `{ identityKey, remotePath, sizeBytes }`, idle TTL auto-eviction,
///    and live active `identityKey` verification on every request.
/// 3) `stop()` forcefully tears down the listening socket AND all active or
///    detached sockets (called on lock screen, background relock, and identity switch).
final class LocalLoopbackRangeProxy {
  LocalLoopbackRangeProxy({
    this.chunkSizeBytes = AppDefaults.proxyChunkSizeBytes,
    this.maxRegisteredStreams = 16,
    this.ioTimeout = const Duration(seconds: 15),
    this.idleTtl = const Duration(minutes: 5),
    this._activeIdentityKeyProvider,
    DateTime Function()? clock,
  })  : assert(chunkSizeBytes > 0),
        _clock = clock ?? DateTime.now;

  final int chunkSizeBytes;
  final int maxRegisteredStreams;
  final Duration ioTimeout;
  final Duration idleTtl;
  String Function()? _activeIdentityKeyProvider;
  final DateTime Function() _clock;
  final Random _random = Random.secure();
  final Map<String, _RegisteredStream> _streams = <String, _RegisteredStream>{};
  final Set<Socket> _activeSockets = <Socket>{};

  HttpServer? _server;
  Future<void>? _startFuture;
  String _explicitActiveIdentityKey = '';
  int _generation = 0;

  bool get isRunning => _server != null;
  int? get port => _server?.port;
  InternetAddress? get boundAddress => _server?.address;
  int get registeredStreamCount => _streams.length;
  int get activeSocketCount => _activeSockets.length;

  /// Updates the live active identity provider dynamically when identity changes.
  void setActiveIdentityKey(String identityKey) {
    _explicitActiveIdentityKey = identityKey;
  }

  /// Atomically rebinds active in-flight preview streams strictly during a
  /// same-server, same-device `rotateOwnDeviceKey` rotation (`wire_protocol_v1.md` §5.1).
  /// Never call this on server switch or lock screen.
  void rebindActiveIdentityKey(String oldIdentityKey, String newIdentityKey) {
    if (oldIdentityKey.isEmpty || newIdentityKey.isEmpty) return;
    _explicitActiveIdentityKey = newIdentityKey;
    for (final stream in _streams.values) {
      if (!stream.revoked && stream.identityKey == oldIdentityKey) {
        stream.identityKey = newIdentityKey;
      }
    }
  }

  /// Optional late binding for provider graph wiring (preserves existing provider if already bound unless forced).
  void setActiveIdentityKeyProvider(
    String Function() provider, {
    bool overwrite = false,
  }) {
    if (overwrite || _activeIdentityKeyProvider == null) {
      _activeIdentityKeyProvider = provider;
    }
  }

  String _currentActiveIdentityKey() {
    if (_explicitActiveIdentityKey.isNotEmpty) {
      return _explicitActiveIdentityKey;
    }
    final cb = _activeIdentityKeyProvider;
    if (cb != null) {
      return cb();
    }
    return '';
  }

  /// Starts listening strictly on `InternetAddress.loopbackIPv4` port `0`.
  Future<void> start() {
    if (_server != null) return Future<void>.value();
    final existing = _startFuture;
    if (existing != null) return existing;

    final future = () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      _server = server;
      unawaited(
        server.forEach((request) {
          unawaited(_handleRequest(request));
        }),
      );
    }();
    _startFuture = future;
    future.whenComplete(() {
      if (identical(_startFuture, future)) {
        _startFuture = null;
      }
    });
    return future;
  }

  /// Registers a remote file and returns a capability URL protected by a
  /// 32-byte CSPRNG random token bound to `{ identityKey, remotePath, sizeBytes }`.
  Future<ProxyStreamRegistration> registerStream({
    required String remotePath,
    required String filename,
    required int sizeBytes,
    ProxySessionAcquirer? sessionAcquirer,
    ProxyRangeReader? rangeReader,
    String identityKey = '',
    String? strongEtag,
    String? contentSha256,
    String? contentType,
  }) async {
    if (sizeBytes < 0) {
      throw ArgumentError.value(sizeBytes, 'sizeBytes', 'must not be negative');
    }
    if (sessionAcquirer == null && rangeReader == null) {
      throw ArgumentError('Either sessionAcquirer or rangeReader must be supplied');
    }
    _purgeExpiredStreams();
    final gen = _generation;
    await start();
    if (gen != _generation || _server == null) {
      throw StateError('回环代理已停止，拒绝注册新预览流');
    }
    final server = _server!;

    while (_streams.length >= maxRegisteredStreams) {
      String? evictKey;
      for (final entry in _streams.entries) {
        if (entry.value.activeRequests == 0) {
          evictKey = entry.key;
          break;
        }
      }
      if (evictKey == null) {
        throw StateError('活跃媒体流数量已达上限（$maxRegisteredStreams）');
      }
      _streams.remove(evictKey)?.revoked = true;
    }

    final resolvedIdentity =
        identityKey.isNotEmpty ? identityKey : _currentActiveIdentityKey();
    if (rangeReader != null && resolvedIdentity.isEmpty) {
      throw StateError('rangeReader 预览流必须绑定非空 identityKey');
    }
    final token = _generateToken();
    final resolvedContentType = contentType ?? guessMimeType(filename);
    final safeFilename = Uri.encodeComponent(filename);
    final now = _clock();

    _streams[token] = _RegisteredStream(
      token: token,
      identityKey: resolvedIdentity,
      remotePath: remotePath,
      filename: filename,
      sizeBytes: sizeBytes,
      contentType: resolvedContentType,
      sessionAcquirer: sessionAcquirer,
      rangeReader: rangeReader,
      strongEtag: strongEtag,
      contentSha256: contentSha256,
      registeredAt: now,
    );

    final url = Uri.parse(
      'http://127.0.0.1:${server.port}/stream/$token/$safeFilename',
    );
    return ProxyStreamRegistration(
      token: token,
      url: url,
      remotePath: remotePath,
      sizeBytes: sizeBytes,
      contentType: resolvedContentType,
      identityKey: resolvedIdentity,
    );
  }

  static final RegExp _strongEtagPattern = RegExp(r'^"[^"\r\n]+"$');
  static final RegExp _sha256Pattern = RegExp(r'^[0-9a-f]{64}$');

  String? _parseStrongEtag(String? raw) {
    if (raw == null) return null;
    final trimmed = raw.trim();
    if (trimmed.isEmpty ||
        trimmed.startsWith('W/') ||
        !_strongEtagPattern.hasMatch(trimmed)) {
      return null;
    }
    return trimmed;
  }

  String? _parseSha256Hex(String? raw) {
    if (raw == null) return null;
    final trimmed = raw.trim().toLowerCase();
    return _sha256Pattern.hasMatch(trimmed) ? trimmed : null;
  }

  void revokeStream(String token) {
    final removed = _streams.remove(token);
    if (removed != null) {
      removed.revoked = true;
    }
  }

  void revokeAllStreams() {
    for (final stream in _streams.values) {
      stream.revoked = true;
    }
    _streams.clear();
  }

  /// Forcefully revokes all capability tokens, invalidates concurrent
  /// registrations, destroys all active and detached client sockets, and closes
  /// the listening loopback port immediately.
  Future<void> stop() async {
    _generation++;
    revokeAllStreams();
    final pendingStart = _startFuture;
    if (pendingStart != null) {
      try {
        await pendingStart;
      } on Object {
        // Ignore bind error during shutdown.
      }
    }
    // Re-purge in case any concurrent registration completed right before stop.
    revokeAllStreams();
    for (final socket in _activeSockets.toList(growable: false)) {
      socket.destroy();
    }
    _activeSockets.clear();
    final server = _server;
    _server = null;
    if (server != null) {
      await server.close(force: true);
    }
  }

  String _generateToken() {
    final bytes = List<int>.generate(32, (_) => _random.nextInt(256));
    return base64UrlEncode(bytes).replaceAll('=', '');
  }

  void _purgeExpiredStreams() {
    final now = _clock();
    final expiredTokens = <String>[];
    for (final entry in _streams.entries) {
      final stream = entry.value;
      if (stream.revoked ||
          (stream.activeRequests == 0 &&
              now.difference(stream.lastAccessedAt) >= idleTtl)) {
        expiredTokens.add(entry.key);
      }
    }
    for (final tok in expiredTokens) {
      _streams.remove(tok)?.revoked = true;
    }
  }

  _RegisteredStream? _lookupByConstantTimeToken(String candidateToken) {
    _RegisteredStream? matched;
    for (final entry in _streams.entries) {
      if (constantTimeEqualsString(entry.key, candidateToken)) {
        matched = entry.value;
      }
    }
    return matched;
  }

  bool _isStrictLoopbackHostValid(HttpRequest request) {
    final serverPort = _server?.port;
    if (serverPort == null || serverPort <= 0) return false;
    final hostValues = request.headers[HttpHeaders.hostHeader];
    if (hostValues == null || hostValues.length != 1) {
      return false;
    }
    final expected = '127.0.0.1:$serverPort';
    return constantTimeEqualsString(hostValues.first, expected);
  }

  Future<void> _sendForbidden(HttpResponse response) async {
    response.statusCode = HttpStatus.forbidden;
    response.headers.set(HttpHeaders.cacheControlHeader, 'no-store');
    response.write('Forbidden');
    await response.close();
  }

  Future<void> _handleRequest(HttpRequest request) async {
    final response = request.response;
    response.bufferOutput = false;

    try {
      // Lock 1: DNS Rebinding protection — require exact single-value Host == 127.0.0.1:<port>.
      if (!_isStrictLoopbackHostValid(request)) {
        await _sendForbidden(response);
        return;
      }

      final method = request.method.toUpperCase();
      if (method != 'GET' && method != 'HEAD') {
        response.statusCode = HttpStatus.methodNotAllowed;
        response.headers.set(HttpHeaders.allowHeader, 'GET, HEAD');
        await response.close();
        return;
      }

      // Lock 2a: Exact 3-segment capability path `/stream/<token>/<encoded_filename>`.
      final rawPath = request.uri.path;
      final lowerRawPath = rawPath.toLowerCase();
      if (rawPath.contains('//') ||
          lowerRawPath.contains('%2f') ||
          lowerRawPath.contains('%5c') ||
          rawPath.contains('\\')) {
        await _sendForbidden(response);
        return;
      }
      final segments = request.uri.pathSegments;
      if (segments.length != 3 ||
          segments[0] != 'stream' ||
          segments[1].isEmpty ||
          segments[2].isEmpty) {
        await _sendForbidden(response);
        return;
      }

      _purgeExpiredStreams();

      final stream = _lookupByConstantTimeToken(segments[1]);
      if (stream == null || stream.revoked) {
        await _sendForbidden(response);
        return;
      }

      // Lock 2b: Idle TTL re-check & exact filename binding check.
      final now = _clock();
      if (now.difference(stream.lastAccessedAt) >= idleTtl) {
        revokeStream(stream.token);
        await _sendForbidden(response);
        return;
      }
      if (!constantTimeEqualsString(segments[2], stream.filename)) {
        await _sendForbidden(response);
        return;
      }

      // Lock 2c: Re-verify active identityKey on EVERY request.
      final activeIdentity = _currentActiveIdentityKey();
      if (stream.rangeReader != null) {
        if (stream.identityKey.isEmpty ||
            activeIdentity.isEmpty ||
            !constantTimeEqualsString(stream.identityKey, activeIdentity)) {
          await _sendForbidden(response);
          return;
        }
      } else if (stream.identityKey.isNotEmpty || activeIdentity.isNotEmpty) {
        if (!constantTimeEqualsString(stream.identityKey, activeIdentity)) {
          await _sendForbidden(response);
          return;
        }
      }
      stream.lastAccessedAt = now;

      final totalSize = stream.sizeBytes;
      response.headers
        ..set(HttpHeaders.acceptRangesHeader, 'bytes')
        ..set(HttpHeaders.contentTypeHeader, stream.contentType)
        ..set(HttpHeaders.cacheControlHeader, 'no-store')
        ..set('X-Content-Type-Options', 'nosniff');

      if (method == 'HEAD') {
        response.statusCode = HttpStatus.ok;
        response.headers.contentLength = totalSize;
        await response.close();
        return;
      }

      final rangeHeader = request.headers.value(HttpHeaders.rangeHeader);
      _ByteRange? range;
      if (rangeHeader != null && rangeHeader.trim().isNotEmpty) {
        final parsed = _parseRangeHeader(rangeHeader, totalSize);
        if (parsed.status == _RangeParseStatus.unsatisfiable) {
          response.statusCode = HttpStatus.requestedRangeNotSatisfiable;
          response.headers.set(
            HttpHeaders.contentRangeHeader,
            'bytes */$totalSize',
          );
          await response.close();
          return;
        }
        range = parsed.range;
      }

      if (range != null) {
        response.statusCode = HttpStatus.partialContent;
        response.headers.set(
          HttpHeaders.contentRangeHeader,
          'bytes ${range.start}-${range.end}/$totalSize',
        );
        response.headers.contentLength = range.length;
      } else {
        response.statusCode = HttpStatus.ok;
        response.headers.contentLength = totalSize;
      }

      if (totalSize == 0) {
        await response.close();
        return;
      }

      final startOffset = range?.start ?? 0;
      final endInclusive = range?.end ?? (totalSize - 1);
      response.persistentConnection = false;
      if (stream.rangeReader != null) {
        await _streamFromRangeReader(
          stream: stream,
          response: response,
          startOffset: startOffset,
          endInclusive: endInclusive,
        );
      } else {
        await _streamFromSftp(
          stream: stream,
          response: response,
          startOffset: startOffset,
          endInclusive: endInclusive,
        );
      }
    } on SocketException {
      // Client disconnected mid-stream.
    } on HttpException {
      // Client aborted HTTP connection mid-stream.
    } on Object {
      try {
        response.statusCode = HttpStatus.internalServerError;
        await response.close();
      } on Object {
        // Response socket may already be closed.
      }
    }
  }

  Future<void> _streamFromRangeReader({
    required _RegisteredStream stream,
    required HttpResponse response,
    required int startOffset,
    required int endInclusive,
  }) async {
    stream.activeRequests++;
    var clientDisconnected = false;
    var writeFailed = false;
    void Function()? cancelPendingOp;
    Socket? socket;
    StreamSubscription<Uint8List>? socketSub;

    void markDisconnected() {
      if (!clientDisconnected) {
        clientDisconnected = true;
        final cancel = cancelPendingOp;
        cancelPendingOp = null;
        cancel?.call();
      }
    }

    final reader = stream.rangeReader!;
    try {
      socket = await response.detachSocket(writeHeaders: true);
      _activeSockets.add(socket);
      socketSub = socket.listen(
        (_) {},
        onDone: markDisconnected,
        onError: (Object _) => markDisconnected(),
        cancelOnError: true,
      );
      unawaited(
        socket.done.then(
          (_) => markDisconnected(),
          onError: (Object _) => markDisconnected(),
        ),
      );

      var currentOffset = startOffset;
      while (!clientDisconnected && !stream.revoked && currentOffset <= endInclusive) {
        // Re-verify active identity before EVERY upstream chunk read.
        final activeIdentity = _currentActiveIdentityKey();
        if (stream.identityKey.isEmpty ||
            activeIdentity.isEmpty ||
            !constantTimeEqualsString(stream.identityKey, activeIdentity)) {
          writeFailed = true;
          break;
        }
        stream.lastAccessedAt = _clock();
        final remaining = endInclusive - currentOffset + 1;
        final toRead = remaining < chunkSizeBytes ? remaining : chunkSizeBytes;
        final safeIfRange =
            (stream.strongEtag != null && !stream.strongEtag!.startsWith('W/'))
                ? stream.strongEtag
                : null;

        final result = await _awaitCancelable<GatewayRangeReadResult?>(
          operation: reader(
            remotePath: stream.remotePath,
            offset: currentOffset,
            length: toRead,
            ifRange: safeIfRange,
          ).timeout(ioTimeout),
          onRegisterCancel: (cb) => cancelPendingOp = cb,
          isCancelled: () => clientDisconnected || stream.revoked,
          cancelledValue: null,
        );
        if (result == null ||
            clientDisconnected ||
            stream.revoked) {
          break;
        }
        if (result.bodySkippedOversized) {
          writeFailed = true;
          break;
        }
        final chunkBytes = result.requireBytes();
        if (chunkBytes.isEmpty) {
          writeFailed = true;
          break;
        }
        // Post-await identity re-check prevents emitting a late chunk after lock/switch.
        final postIdentity = _currentActiveIdentityKey();
        if (stream.identityKey.isEmpty ||
            postIdentity.isEmpty ||
            !constantTimeEqualsString(stream.identityKey, postIdentity)) {
          writeFailed = true;
          break;
        }
        if (result.statusCode == HttpStatus.ok && currentOffset > 0) {
          writeFailed = true;
          break;
        }
        if (result.totalSizeBytes == null ||
            result.totalSizeBytes != stream.sizeBytes) {
          writeFailed = true;
          break;
        }
        if (stream.snapshotReliable != null &&
            stream.snapshotReliable != result.snapshotReliable) {
          writeFailed = true;
          break;
        }
        // Enforce registration-time prebound validators even on chunk 0.
        final parsedEtag = _parseStrongEtag(result.strongEtag);
        final parsedSha = _parseSha256Hex(result.contentSha256);
        if (stream.strongEtag != null &&
            (!result.snapshotReliable || parsedEtag != stream.strongEtag)) {
          writeFailed = true;
          break;
        }
        if (stream.snapshotReliable == null &&
            stream.strongEtag == null &&
            stream.contentSha256 != null &&
            (result.snapshotReliable || parsedSha != stream.contentSha256)) {
          writeFailed = true;
          break;
        }
        // Reject declared SHA-256 conflicts across BOTH weak and strong snapshots.
        if (parsedSha != null) {
          if (stream.contentSha256 != null &&
              stream.contentSha256 != parsedSha) {
            writeFailed = true;
            break;
          }
          stream.contentSha256 ??= parsedSha;
        }
        // Require valid mode-specific validator BEFORE emitting ANY chunk (including chunk 0).
        if (result.snapshotReliable) {
          if (parsedEtag == null) {
            writeFailed = true;
            break;
          }
          if (stream.strongEtag != null && stream.strongEtag != parsedEtag) {
            writeFailed = true;
            break;
          }
          stream.strongEtag ??= parsedEtag;
        } else {
          if (parsedSha == null) {
            writeFailed = true;
            break;
          }
        }
        stream.snapshotReliable ??= result.snapshotReliable;
        // Verify full upstream body BEFORE slicing down to requested prefix.
        if (currentOffset == 0 &&
            chunkBytes.length == stream.sizeBytes &&
            stream.contentSha256 != null) {
          final actualSha = sha256.convert(chunkBytes).toString().toLowerCase();
          if (actualSha != stream.contentSha256) {
            writeFailed = true;
            break;
          }
        }
        final slice = chunkBytes.length > remaining
            ? chunkBytes.sublist(0, remaining)
            : chunkBytes;
        socket.add(slice);

        final flushed = await _awaitCancelable<bool>(
          operation: socket
              .flush()
              .timeout(ioTimeout)
              .then((_) => true, onError: (Object _) => false),
          onRegisterCancel: (cb) => cancelPendingOp = cb,
          isCancelled: () => clientDisconnected || stream.revoked,
          cancelledValue: false,
        );
        if (!flushed || clientDisconnected || stream.revoked) {
          writeFailed = true;
          break;
        }
        currentOffset += slice.length;
      }
    } on SocketException {
      writeFailed = true;
      markDisconnected();
    } on HttpException {
      writeFailed = true;
      markDisconnected();
    } on TimeoutException {
      writeFailed = true;
      markDisconnected();
    } on StateError {
      writeFailed = true;
      markDisconnected();
    } finally {
      cancelPendingOp = null;
      stream.activeRequests--;
      try {
        await socketSub?.cancel();
      } on Object {
        // Non-fatal subscription cancel error.
      } finally {
        if (socket != null) {
          _activeSockets.remove(socket);
          if (clientDisconnected || writeFailed || stream.revoked) {
            socket.destroy();
          } else {
            try {
              await socket.close().timeout(const Duration(seconds: 3));
            } on Object {
              socket.destroy();
            }
          }
        }
      }
    }
  }

  Future<void> _streamFromSftp({
    required _RegisteredStream stream,
    required HttpResponse response,
    required int startOffset,
    required int endInclusive,
  }) async {
    stream.activeRequests++;
    var clientDisconnected = false;
    var writeFailed = false;
    void Function()? cancelPendingOp;
    Socket? socket;
    StreamSubscription<Uint8List>? socketSub;
    SftpSessionLease? lease;
    SftpFileHandle? fileHandle;

    void markDisconnected() {
      if (!clientDisconnected) {
        clientDisconnected = true;
        final cancel = cancelPendingOp;
        cancelPendingOp = null;
        cancel?.call();
      }
    }

    try {
      socket = await response.detachSocket(writeHeaders: true);
      _activeSockets.add(socket);
      socketSub = socket.listen(
        (_) {},
        onDone: markDisconnected,
        onError: (Object _) => markDisconnected(),
        cancelOnError: true,
      );
      unawaited(
        socket.done.then(
          (_) => markDisconnected(),
          onError: (Object _) => markDisconnected(),
        ),
      );

      lease = await _awaitCancelable<SftpSessionLease?>(
        operation: stream.sessionAcquirer!().timeout(ioTimeout),
        onRegisterCancel: (cb) => cancelPendingOp = cb,
        isCancelled: () => clientDisconnected || stream.revoked,
        cancelledValue: null,
      );
      if (lease == null || clientDisconnected || stream.revoked) {
        return;
      }
      if (stream.identityKey.isNotEmpty &&
          lease.identityKey.isNotEmpty &&
          !constantTimeEqualsString(stream.identityKey, lease.identityKey)) {
        writeFailed = true;
        return;
      }

      fileHandle = await _awaitCancelable<SftpFileHandle?>(
        operation: lease.session
            .openFile(stream.remotePath, SftpOpenMode.read)
            .timeout(ioTimeout),
        onRegisterCancel: (cb) => cancelPendingOp = cb,
        isCancelled: () => clientDisconnected || stream.revoked,
        cancelledValue: null,
      );
      if (fileHandle == null || clientDisconnected || stream.revoked) {
        return;
      }

      var currentOffset = startOffset;
      while (!clientDisconnected && !stream.revoked && currentOffset <= endInclusive) {
        final activeIdentity = _currentActiveIdentityKey();
        if ((stream.identityKey.isNotEmpty || activeIdentity.isNotEmpty) &&
            !constantTimeEqualsString(stream.identityKey, activeIdentity)) {
          writeFailed = true;
          break;
        }
        stream.lastAccessedAt = _clock();
        final remaining = endInclusive - currentOffset + 1;
        final toRead = remaining < chunkSizeBytes ? remaining : chunkSizeBytes;

        final chunk = await _awaitCancelable<Uint8List?>(
          operation: fileHandle
              .read(length: toRead, offset: currentOffset)
              .timeout(ioTimeout),
          onRegisterCancel: (cb) => cancelPendingOp = cb,
          isCancelled: () => clientDisconnected || stream.revoked,
          cancelledValue: null,
        );
        if (chunk == null || chunk.isEmpty || clientDisconnected || stream.revoked) {
          break;
        }
        final postIdentity = _currentActiveIdentityKey();
        if ((stream.identityKey.isNotEmpty || postIdentity.isNotEmpty) &&
            !constantTimeEqualsString(stream.identityKey, postIdentity)) {
          writeFailed = true;
          break;
        }
        final slice = chunk.length > remaining
            ? chunk.sublist(0, remaining)
            : chunk;
        socket.add(slice);

        final flushed = await _awaitCancelable<bool>(
          operation: socket
              .flush()
              .timeout(ioTimeout)
              .then((_) => true, onError: (Object _) => false),
          onRegisterCancel: (cb) => cancelPendingOp = cb,
          isCancelled: () => clientDisconnected || stream.revoked,
          cancelledValue: false,
        );
        if (!flushed || clientDisconnected || stream.revoked) {
          writeFailed = true;
          break;
        }
        currentOffset += slice.length;
      }
    } on SocketException {
      writeFailed = true;
      markDisconnected();
    } on HttpException {
      writeFailed = true;
      markDisconnected();
    } on TimeoutException {
      writeFailed = true;
      markDisconnected();
    } on StateError {
      writeFailed = true;
      markDisconnected();
    } finally {
      cancelPendingOp = null;
      stream.activeRequests--;
      try {
        try {
          await socketSub?.cancel();
        } on Object {
          // Non-fatal subscription cancel error.
        }
        if (fileHandle != null) {
          try {
            await fileHandle.close().timeout(const Duration(seconds: 5));
          } on Object {
            // Do not prevent lease release if remote close throws or times out.
          }
        }
      } finally {
        lease?.release();
        if (socket != null) {
          _activeSockets.remove(socket);
          if (clientDisconnected || writeFailed || stream.revoked) {
            socket.destroy();
          } else {
            try {
              await socket.close().timeout(const Duration(seconds: 3));
            } on Object {
              socket.destroy();
            }
          }
        }
      }
    }
  }

  Future<T> _awaitCancelable<T>({
    required Future<T> operation,
    required void Function(void Function()? cb) onRegisterCancel,
    required bool Function() isCancelled,
    required T cancelledValue,
  }) {
    if (isCancelled()) {
      operation.then(
        (value) {
          if (value is SftpSessionLease) {
            value.release();
          } else if (value is SftpFileHandle) {
            unawaited(value.close());
          }
        },
        onError: (Object _) {},
      );
      return Future<T>.value(cancelledValue);
    }

    final completer = Completer<T>();
    onRegisterCancel(() {
      if (!completer.isCompleted) {
        completer.complete(cancelledValue);
      }
    });
    operation.then(
      (value) {
        onRegisterCancel(null);
        if (!completer.isCompleted) {
          completer.complete(value);
        } else {
          if (value is SftpSessionLease) {
            value.release();
          } else if (value is SftpFileHandle) {
            unawaited(value.close());
          }
        }
      },
      onError: (Object err, StackTrace st) {
        onRegisterCancel(null);
        if (!completer.isCompleted) {
          completer.completeError(err, st);
        }
      },
    );
    return completer.future;
  }

  ({ _RangeParseStatus status, _ByteRange? range }) _parseRangeHeader(
    String header,
    int totalSize,
  ) {
    final trimmed = header.trim();
    if (!trimmed.toLowerCase().startsWith('bytes=')) {
      return (status: _RangeParseStatus.noneOrIgnored, range: null);
    }
    final spec = trimmed.substring(6).trim();
    if (spec.isEmpty || spec.contains(',')) {
      return (status: _RangeParseStatus.noneOrIgnored, range: null);
    }
    if (totalSize <= 0) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }

    final dash = spec.indexOf('-');
    if (dash < 0) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }

    final startPart = spec.substring(0, dash).trim();
    final endPart = spec.substring(dash + 1).trim();
    final digitsOnly = RegExp(r'^[0-9]+$');

    if (startPart.isEmpty && endPart.isEmpty) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }

    if (startPart.isEmpty) {
      if (!digitsOnly.hasMatch(endPart)) {
        return (status: _RangeParseStatus.unsatisfiable, range: null);
      }
      final suffixLength = int.tryParse(endPart);
      if (suffixLength == null || suffixLength <= 0) {
        return (status: _RangeParseStatus.unsatisfiable, range: null);
      }
      final start = suffixLength >= totalSize ? 0 : totalSize - suffixLength;
      return (
        status: _RangeParseStatus.valid,
        range: _ByteRange(start: start, end: totalSize - 1),
      );
    }

    if (!digitsOnly.hasMatch(startPart)) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }
    final start = int.tryParse(startPart);
    if (start == null || start < 0 || start >= totalSize) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }

    if (endPart.isEmpty) {
      return (
        status: _RangeParseStatus.valid,
        range: _ByteRange(start: start, end: totalSize - 1),
      );
    }

    if (!digitsOnly.hasMatch(endPart)) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }
    final rawEnd = int.tryParse(endPart);
    if (rawEnd == null || rawEnd < start) {
      return (status: _RangeParseStatus.unsatisfiable, range: null);
    }
    final end = rawEnd >= totalSize ? totalSize - 1 : rawEnd;
    return (
      status: _RangeParseStatus.valid,
      range: _ByteRange(start: start, end: end),
    );
  }
}
