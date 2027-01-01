import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';

/// Test-only controlled [DriveGatewayAdapter] implementing realistic state
/// transitions, error injection, call logs, and lock/zeroize counters without
/// baking fake data into `lib/`.
class FakeDriveGatewayAdapter implements DriveGatewayAdapter {
  FakeDriveGatewayAdapter({
    GatewayRouteSnapshot? initialSnapshot,
    this.principal,
    Map<String, Uint8List>? files,
    Set<String>? directories,
    List<DeviceKeyRecord>? deviceKeys,
    List<ShareLinkRecord>? shares,
    List<ServerTaskRecord>? tasks,
  })  : _snapshot = initialSnapshot ??
            const GatewayRouteSnapshot(
              state: GatewayConnectionState.lanDirect,
              epoch: 1,
              activeEndpoint: '192.168.1.6:8443',
              identityKey: 'test-identity',
              negotiatedKexGroup: 'X25519MLKEM768',
              spkiVerified: true,
              serverMldsaVerified: true,
              fsStrongSnapshot: true,
            ),
        files = files ?? <String, Uint8List>{},
        directories = directories ?? <String>{'/'},
        deviceKeys = deviceKeys ?? <DeviceKeyRecord>[],
        shares = shares ?? <ShareLinkRecord>[],
        tasks = tasks ?? <ServerTaskRecord>[];

  final StreamController<GatewayRouteSnapshot> _stream =
      StreamController<GatewayRouteSnapshot>.broadcast();
  final StreamController<({String oldIdentityKey, String newIdentityKey})>
      _rotationStream = StreamController<
          ({String oldIdentityKey, String newIdentityKey})>.broadcast();

  GatewayRouteSnapshot _snapshot;
  AuthPrincipal? principal;
  final Map<String, Uint8List> files;
  final Set<String> directories;
  final Set<String> omitSizePaths = <String>{};
  final List<DeviceKeyRecord> deviceKeys;
  final List<ShareLinkRecord> shares;
  final List<ServerTaskRecord> tasks;

  // Test instrumentation counters & error injectors.
  int connectCalls = 0;
  int lockAndZeroizeCalls = 0;
  int stopAllPreviewStreamsCalls = 0;
  int revokePreviewStreamCalls = 0;
  final List<String> deletedKeyIds = <String>[];
  final List<String> revokedShareIds = <String>[];
  final List<OfflineDownloadRequest> submittedDownloads =
      <OfflineDownloadRequest>[];
  final List<String> pausedTaskIds = <String>[];
  final List<String> resumedTaskIds = <String>[];
  final List<String> deletedTaskIds = <String>[];

  Object? listKeysError;
  Object? addKeyError;
  Object? deleteKeyError;
  Object? listSharesError;
  Object? createShareError;
  Object? revokeShareError;
  Object? submitDownloadError;
  Object? listTasksError;
  Object? pauseTaskError;
  Object? resumeTaskError;
  Object? deleteTaskError;
  Object? rotateKeyError;
  Duration uploadDelay = Duration.zero;
  final Map<String, Uint8List> thumbnails = <String, Uint8List>{};
  final Map<String, GatewayThumbnailResult> thumbnailResults =
      <String, GatewayThumbnailResult>{};
  final Map<String, int> thumbnailErrorStatuses = <String, int>{};
  final List<String> fetchedThumbnailPaths = <String>[];
  final List<String> listDirectoryCalls = <String>[];
  final List<({String fromPath, String toPath})> renameCalls =
      <({String fromPath, String toPath})>[];
  List<String> advertisedLanEndpoints = const <String>[];
  final List<bool> fetchSystemEndpointsPersistFlags = <bool>[];
  DevicePqcKeyBundle Function()? nextRotatedBundleFactory;
  bool deleteOldKeyReturns404 = false;
  int rotateKeyCalls = 0;
  int connectWithTempCalls = 0;
  final List<DevicePqcKeyBundle> tempBundlesUsed = <DevicePqcKeyBundle>[];

  int _seq = 1;

  void emitSnapshot(GatewayRouteSnapshot next) {
    _snapshot = next;
    if (!_stream.isClosed) {
      _stream.add(next);
    }
  }

  @override
  GatewayRouteSnapshot get routeSnapshot => _snapshot;

  @override
  Stream<GatewayRouteSnapshot> get routeSnapshots => _stream.stream;

  @override
  Stream<({String oldIdentityKey, String newIdentityKey})>
      get identityRotations => _rotationStream.stream;

  @override
  AuthPrincipal? get currentPrincipal => principal;

  @override
  PinnedPqChannel? get activeChannel => null;

  @override
  Future<GatewayRouteSnapshot> connect({
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  }) async {
    connectCalls++;
    final endpoint = lanEndpoints.isNotEmpty
        ? lanEndpoints.first
        : (wanEndpoint ?? '192.168.1.6:8443');
    final isLan = lanEndpoints.isNotEmpty;
    final keyId = principal?.keyId.trim().toLowerCase() ?? '';
    final next = GatewayRouteSnapshot(
      state: isLan
          ? GatewayConnectionState.lanDirect
          : GatewayConnectionState.wanFrp,
      epoch: _snapshot.epoch + 1,
      activeEndpoint: endpoint,
      identityKey: keyId.isNotEmpty
          ? '${serverSpkiSha256.toLowerCase()}|$keyId'
          : 'pqc|${serverSpkiSha256.toLowerCase()}',
      negotiatedKexGroup: 'X25519MLKEM768',
      spkiVerified: true,
      serverMldsaVerified: true,
      fsStrongSnapshot: true,
    );
    emitSnapshot(next);
    return next;
  }

  @override
  Future<GatewayRouteSnapshot> connectWithTemporaryBundle({
    required DevicePqcKeyBundle temporaryBundle,
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    required String expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  }) async {
    connectWithTempCalls++;
    tempBundlesUsed.add(temporaryBundle);
    final match = deviceKeys.where((k) => k.keyId == temporaryBundle.keyId);
    if (match.isEmpty) {
      throw const PqcCoreException(
        errorCode: 'HTTP_401',
        message: 'temporary key rejected or expired',
        httpStatus: 401,
      );
    }
    final rec = match.first;
    principal = AuthPrincipal(
      keyId: rec.keyId,
      keyLabel: rec.keyLabel,
      spkiVerified: true,
      sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
    );
    return connect(
      wanEndpoint: wanEndpoint,
      lanEndpoints: lanEndpoints,
      serverSpkiSha256: serverSpkiSha256,
      expectedServerMldsa65Sha256: expectedServerMldsa65Sha256,
      proxyMode: proxyMode,
    );
  }

  @override
  Future<DeviceKeyRotationResult> rotateOwnDeviceKey({
    required String keyLabel,
    required Future<void> Function(DevicePqcKeyBundle newBundle) persistNewBundle,
    Future<void> Function(DevicePqcKeyBundle newBundle)? rollbackPersistedBundle,
    void Function(String spkiSha256, String oldKeyId, String newKeyId)?
        onRotationPairReady,
  }) async {
    rotateKeyCalls++;
    if (rotateKeyError != null) throw rotateKeyError!;
    final oldPrincipal = principal;
    if (oldPrincipal == null) {
      throw const ConnectionFailedException('not authenticated');
    }
    final oldIdentityKey = _snapshot.identityKey;
    final seed = 0x50 + _seq;
    final newBundle = nextRotatedBundleFactory?.call() ??
        DevicePqcKeyBundle(
          keyId: sha256
              .convert(<int>[
                ...utf8.encode('PCD-KEY-V1\x00'),
                ...List<int>.filled(32, seed),
                ...List<int>.filled(kMldsa65PubKeyBytes, seed + 1),
              ])
              .toString()
              .substring(0, 32),
          ed25519SeedB64: base64Encode(List<int>.filled(32, seed + 2)),
          ed25519PubB64: base64Encode(List<int>.filled(32, seed)),
          mldsa65SeedB64: base64Encode(List<int>.filled(32, seed + 3)),
          mldsa65PubB64:
              base64Encode(List<int>.filled(kMldsa65PubKeyBytes, seed + 1)),
        );
    final newRec = await addDeviceKey(
      keyLabel: keyLabel,
      ed25519PubB64: newBundle.ed25519PubB64,
      mldsa65PubB64: newBundle.mldsa65PubB64,
    );
    final spkiPart = oldIdentityKey.contains('|')
        ? oldIdentityKey.split('|').first
        : 'test-spki';
    onRotationPairReady?.call(spkiPart, oldPrincipal.keyId, newRec.keyId);
    var persisted = false;
    try {
      await persistNewBundle(newBundle);
      persisted = true;
    } on Object {
      if (!persisted) {
        await deleteDeviceKey(newRec.keyId);
      }
      rethrow;
    }
    principal = AuthPrincipal(
      keyId: newRec.keyId,
      keyLabel: newRec.keyLabel,
      spkiVerified: true,
      sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
    );
    final newIdentityKey = '$spkiPart|${newRec.keyId}';
    final nextSnap = GatewayRouteSnapshot(
      state: _snapshot.state,
      epoch: _snapshot.epoch + 1,
      activeEndpoint: _snapshot.activeEndpoint,
      identityKey: newIdentityKey,
      negotiatedKexGroup: 'X25519MLKEM768',
      spkiVerified: true,
      serverMldsaVerified: true,
      fsStrongSnapshot: true,
    );
    if (oldIdentityKey.isNotEmpty && !_rotationStream.isClosed) {
      _rotationStream.add(
        (oldIdentityKey: oldIdentityKey, newIdentityKey: newIdentityKey),
      );
    }
    emitSnapshot(nextSnap);
    if (!deleteOldKeyReturns404) {
      await deleteDeviceKey(oldPrincipal.keyId);
    } else {
      deletedKeyIds.add(oldPrincipal.keyId);
      deviceKeys.removeWhere((k) => k.keyId == oldPrincipal.keyId);
    }
    return DeviceKeyRotationResult(
      oldKeyId: oldPrincipal.keyId,
      newBundle: newBundle,
      newKeyRecord: newRec,
      oldKeyDeleted: true,
      routeSnapshot: nextSnap,
    );
  }

  @override
  Future<GatewayRouteSnapshot> handleNetworkOrIpChange() async => _snapshot;

  @override
  Future<PinnedPqChannel?> failoverAndReconnect() async => null;

  @override
  Future<void> lockAndZeroize() async {
    lockAndZeroizeCalls++;
    emitSnapshot(
      GatewayRouteSnapshot(
        state: GatewayConnectionState.disconnected,
        epoch: _snapshot.epoch + 1,
      ),
    );
  }

  @override
  Future<void> dispose() async {
    await _stream.close();
    await _rotationStream.close();
  }

  @override
  Future<SystemEndpointsInfo> fetchSystemEndpoints({
    bool persistLanCache = false,
  }) async {
    fetchSystemEndpointsPersistFlags.add(persistLanCache);
    return SystemEndpointsInfo(
      lanEndpoints: List<String>.unmodifiable(advertisedLanEndpoints),
      serverSpkiSha256: 'a' * 64,
      serverMldsa65Sha256: 'b' * 64,
      fsStrongSnapshot: true,
    );
  }

  @override
  Future<GatewayThumbnailResult?> fetchThumbnail(
    String path, {
    int maxPx = 480,
    int quality = 72,
  }) async {
    fetchedThumbnailPaths.add(path);
    final errStatus = thumbnailErrorStatuses[path];
    if (errStatus == 404 || errStatus == 415) return null;
    if (errStatus != null) {
      throw PqcCoreException(
        errorCode: 'HTTP_$errStatus',
        message: 'thumbnail error',
        httpStatus: errStatus,
      );
    }
    final explicit = thumbnailResults[path];
    if (explicit != null) return explicit;
    final raw = thumbnails[path];
    if (raw == null) return null;
    final src = files[path];
    final clampedPx = maxPx.clamp(128, 1024);
    final clampedQ = quality.clamp(40, 90);
    return GatewayThumbnailResult(
      bytes: raw,
      strongEtag: src != null
          ? '"v1thumb-1-100-${src.length}-1700000000-1700000000-w$clampedPx-q$clampedQ"'
          : null,
      snapshotReliable: src != null,
    );
  }

  @override
  Future<List<GatewayFileEntry>> listDirectory(String path) async {
    final norm = path.isEmpty ? '/' : path;
    listDirectoryCalls.add(norm);
    final prefix = norm == '/' ? '/' : '$norm/';
    final result = <GatewayFileEntry>[];
    final seenDirs = <String>{};

    for (final dir in directories) {
      if (dir == '/' || dir == norm || !dir.startsWith(prefix)) continue;
      final rest = dir.substring(prefix.length);
      final slash = rest.indexOf('/');
      final name = slash < 0 ? rest : rest.substring(0, slash);
      if (name.isEmpty || !seenDirs.add(name)) continue;
      result.add(
        GatewayFileEntry(
          name: name,
          relPath: norm == '/' ? '/$name' : '$norm/$name',
          isDir: true,
          sizeBytes: null,
          snapshotReliable: true,
        ),
      );
    }

    for (final entry in files.entries) {
      if (!entry.key.startsWith(prefix)) continue;
      final rest = entry.key.substring(prefix.length);
      if (rest.contains('/')) continue;
      final omitSize = omitSizePaths.contains(entry.key);
      result.add(
        GatewayFileEntry(
          name: rest,
          relPath: entry.key,
          isDir: false,
          sizeBytes: omitSize ? null : entry.value.length,
          strongEtag: '"v1-1-100-${entry.value.length}-1700000000-1700000000"',
          contentSha256: sha256.convert(entry.value).toString(),
          snapshotReliable: true,
        ),
      );
    }
    return result;
  }

  @override
  Future<GatewayFileEntry> stat(String path) async {
    final data = files[path];
    if (data == null) {
      throw PqcCoreException(
        errorCode: 'HTTP_404',
        message: '文件不存在：$path',
        httpStatus: 404,
      );
    }
    final omitSize = omitSizePaths.contains(path);
    final slash = path.lastIndexOf('/');
    final name = slash >= 0 ? path.substring(slash + 1) : path;
    return GatewayFileEntry(
      name: name,
      relPath: path,
      isDir: false,
      sizeBytes: omitSize ? null : data.length,
      strongEtag: '"v1-1-100-${data.length}-1700000000-1700000000"',
      contentSha256: sha256.convert(data).toString(),
      snapshotReliable: true,
    );
  }

  @override
  Future<void> createDirectory(String path) async {
    directories.add(path);
  }

  @override
  Future<void> renameEntry(String fromPath, String toPath) async {
    renameCalls.add((fromPath: fromPath, toPath: toPath));
    if (files.containsKey(fromPath)) {
      files[toPath] = files.remove(fromPath)!;
      return;
    }
    if (fromPath != '/' && directories.contains(fromPath)) {
      final oldPrefix = '$fromPath/';
      final dirsToMove = directories
          .where((d) => d == fromPath || d.startsWith(oldPrefix))
          .toList(growable: false);
      for (final d in dirsToMove) {
        directories.remove(d);
        directories.add('$toPath${d.substring(fromPath.length)}');
      }
      final filesToMove = files.keys
          .where((k) => k.startsWith(oldPrefix))
          .toList(growable: false);
      for (final k in filesToMove) {
        files['$toPath${k.substring(fromPath.length)}'] = files.remove(k)!;
      }
    }
  }

  @override
  Future<void> deleteEntry(String path) async {
    files.remove(path);
    directories.remove(path);
  }

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    final data = files[path];
    if (data == null) {
      throw PqcCoreException(
        errorCode: 'HTTP_404',
        message: '文件不存在：$path',
        httpStatus: 404,
      );
    }
    final end = (offset + length) > data.length ? data.length : (offset + length);
    final slice = offset >= data.length
        ? Uint8List(0)
        : Uint8List.sublistView(data, offset, end);
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: slice,
      strongEtag: '"v1-1-100-${data.length}-1700000000-1700000000"',
      contentRange:
          'bytes $offset-${slice.isEmpty ? offset : offset + slice.length - 1}/${data.length}',
      totalSizeBytes: data.length,
      snapshotReliable: true,
    );
  }

  @override
  Future<void> uploadSmallFile({
    required String path,
    required Uint8List bytes,
    required String contentSha256Hex,
  }) async {
    files[path] = Uint8List.fromList(bytes);
  }

  @override
  Future<UploadSessionInit> initChunkedUpload({
    required String targetPath,
    required int totalBytes,
    required int chunkBytes,
    required String expectedSha256Hex,
  }) async {
    final id = '${_seq++}'.padLeft(32, '0');
    return UploadSessionInit(
      uploadId: id,
      chunkBytes: chunkBytes,
      totalChunks: totalBytes == 0 ? 0 : (totalBytes + chunkBytes - 1) ~/ chunkBytes,
      receivedBitmapB64: '',
    );
  }

  @override
  Future<void> uploadChunk({
    required String uploadId,
    required int chunkIndex,
    required Uint8List bytes,
    required String chunkSha256Hex,
  }) async {}

  @override
  Future<void> completeChunkedUpload(String uploadId) async {}

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    if (omitSizePaths.contains(remotePath)) {
      throw const SftpMetadataException('服务端未返回有效文件大小，拒绝下载');
    }
    final data = files[remotePath];
    if (data == null) {
      throw const SftpMetadataException('远端文件不存在');
    }
    await targetFile.parent.create(recursive: true);
    await targetFile.writeAsBytes(data, flush: true);
    onProgress?.call(data.length, data.length);
    return data.length;
  }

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
    final data = await localFile.readAsBytes();
    final actualSha = sha256.convert(data).toString().toLowerCase();
    if (expectedSourceSha256Hex != null) {
      final normExpected = expectedSourceSha256Hex.trim().toLowerCase();
      if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normExpected) ||
          actualSha != normExpected) {
        throw const FormatException(
          'Upload source SHA-256 mismatch before gateway transfer started',
        );
      }
    }
    final uploadId = existingUploadId ?? '${_seq++}'.padLeft(32, '0');
    onUploadIdAssigned?.call(uploadId);
    if (uploadDelay > Duration.zero) {
      await Future<void>.delayed(uploadDelay);
    }
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    if (isPaused?.call() == true) {
      throw const TransferPausedException();
    }
    files[targetPath] = data;
    onProgress?.call(data.length, data.length);
    return data.length;
  }

  @override
  Future<GatewayPreviewStreamHandle> registerPreviewStream({
    required String remotePath,
    required String filename,
    required int sizeBytes,
    String? contentType,
    String? expectedStrongEtag,
    String? expectedContentSha256,
  }) async {
    final token = 'tok_${_seq++}';
    return GatewayPreviewStreamHandle(
      token: token,
      url: Uri.parse('http://127.0.0.1:45678/stream/$token/${Uri.encodeComponent(filename)}'),
      remotePath: remotePath,
      sizeBytes: sizeBytes,
      contentType: contentType ?? 'application/octet-stream',
    );
  }

  @override
  void revokePreviewStream(String token) {
    revokePreviewStreamCalls++;
  }

  @override
  Future<void> stopAllPreviewStreams() async {
    stopAllPreviewStreamsCalls++;
  }

  @override
  Future<ServerTaskRecord> submitOfflineDownload(
    OfflineDownloadRequest request,
  ) async {
    submittedDownloads.add(request);
    if (submitDownloadError != null) throw submitDownloadError!;
    final isMagnet = request.uri?.toLowerCase().startsWith('magnet:') == true;
    final record = ServerTaskRecord(
      taskId: '${_seq++}'.padLeft(32, '0'),
      taskKind: ServerTaskKind.offlineDownload,
      keyId: principal?.keyId ?? 'a' * 32,
      keyLabel: principal?.keyLabel ?? 'test-phone',
      targetPath: request.targetDir == '/'
          ? '/${request.optionalFilename ?? 'offline.item'}'
          : '${request.targetDir}/${request.optionalFilename ?? 'offline.item'}',
      totalBytes: isMagnet ? null : 1024 * 1024,
      transferredBytes: 0,
      status: ServerTaskStatus.active,
      updatedUnixMs: DateTime.now().millisecondsSinceEpoch,
    );
    tasks.add(record);
    return record;
  }

  @override
  Future<List<ServerTaskRecord>> listTasks() async {
    if (listTasksError != null) throw listTasksError!;
    return List<ServerTaskRecord>.unmodifiable(tasks);
  }

  @override
  Future<void> pauseTask(String taskId) async {
    if (pauseTaskError != null) throw pauseTaskError!;
    pausedTaskIds.add(taskId);
    final idx = tasks.indexWhere((t) => t.taskId == taskId);
    if (idx >= 0) {
      final old = tasks[idx];
      tasks[idx] = ServerTaskRecord(
        taskId: old.taskId,
        taskKind: old.taskKind,
        keyId: old.keyId,
        keyLabel: old.keyLabel,
        targetPath: old.targetPath,
        totalBytes: old.totalBytes,
        transferredBytes: old.transferredBytes,
        chunkBytes: old.chunkBytes,
        receivedBitmapB64: old.receivedBitmapB64,
        status: ServerTaskStatus.paused,
        errorMessage: old.errorMessage,
        updatedUnixMs: DateTime.now().millisecondsSinceEpoch,
      );
    }
  }

  @override
  Future<void> resumeTask(String taskId) async {
    if (resumeTaskError != null) throw resumeTaskError!;
    resumedTaskIds.add(taskId);
    final idx = tasks.indexWhere((t) => t.taskId == taskId);
    if (idx >= 0) {
      final old = tasks[idx];
      tasks[idx] = ServerTaskRecord(
        taskId: old.taskId,
        taskKind: old.taskKind,
        keyId: old.keyId,
        keyLabel: old.keyLabel,
        targetPath: old.targetPath,
        totalBytes: old.totalBytes,
        transferredBytes: old.transferredBytes,
        chunkBytes: old.chunkBytes,
        receivedBitmapB64: old.receivedBitmapB64,
        status: ServerTaskStatus.active,
        errorMessage: old.errorMessage,
        updatedUnixMs: DateTime.now().millisecondsSinceEpoch,
      );
    }
  }

  @override
  Future<void> deleteTask(String taskId) async {
    if (deleteTaskError != null) throw deleteTaskError!;
    deletedTaskIds.add(taskId);
    tasks.removeWhere((t) => t.taskId == taskId);
  }

  @override
  Future<ShareLinkRecord> createShare({
    required String targetPath,
    required int ttlSeconds,
    required int maxDownloads,
  }) async {
    if (createShareError != null) throw createShareError!;
    final id = '${_seq++}'.padLeft(32, '0');
    final token = 'tok$id';
    final expires = DateTime.now().millisecondsSinceEpoch + ttlSeconds * 1000;
    final stored = ShareLinkRecord(
      shareId: id,
      targetPath: targetPath,
      fileName: targetPath.split('/').last,
      expiresUnixMs: expires,
      remainingDownloads: maxDownloads,
      maxDownloads: maxDownloads,
    );
    shares.add(stored);
    return ShareLinkRecord(
      shareId: id,
      shareUrlPath: '/drive/s/$token',
      targetPath: targetPath,
      fileName: targetPath.split('/').last,
      expiresUnixMs: expires,
      remainingDownloads: maxDownloads,
      maxDownloads: maxDownloads,
    );
  }

  @override
  Future<List<ShareLinkRecord>> listShares() async {
    if (listSharesError != null) throw listSharesError!;
    return List<ShareLinkRecord>.unmodifiable(shares);
  }

  @override
  Future<void> revokeShare(String shareId) async {
    if (revokeShareError != null) throw revokeShareError!;
    revokedShareIds.add(shareId);
    shares.removeWhere((s) => s.shareId == shareId);
  }

  final List<Map<String, String>> addedWebKeys = <Map<String, String>>[];
  final List<bool> listDeviceKeysIncludeWebCalls = <bool>[];
  Object? addWebKeyError;

  @override
  Future<List<DeviceKeyRecord>> listDeviceKeys({bool includeWeb = false}) async {
    if (listKeysError != null) throw listKeysError!;
    listDeviceKeysIncludeWebCalls.add(includeWeb);
    final items = includeWeb
        ? deviceKeys
        : deviceKeys.where((k) => !k.isWebKey);
    return List<DeviceKeyRecord>.unmodifiable(items);
  }

  @override
  Future<DeviceKeyRecord> addDeviceKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String mldsa65PubB64,
  }) async {
    if (addKeyError != null) throw addKeyError!;
    final ed = base64Decode(ed25519PubB64);
    final ml = base64Decode(mldsa65PubB64);
    if (ed.length != kEd25519PubKeyBytes || ml.length != kMldsa65PubKeyBytes) {
      throw const FormatException('Invalid public key length');
    }
    final keyId = sha256
        .convert(<int>[...utf8.encode('PCD-KEY-V1\x00'), ...ed, ...ml])
        .toString()
        .substring(0, 32);
    final rec = DeviceKeyRecord(
      keyId: keyId,
      keyLabel: keyLabel,
      ed25519PubB64: ed25519PubB64,
      mldsa65PubB64: mldsa65PubB64,
      createdUnixMs: DateTime.now().millisecondsSinceEpoch,
    );
    deviceKeys.add(rec);
    return rec;
  }

  @override
  Future<DeviceKeyRecord> addWebKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String scope,
    required String ttlMode,
  }) async {
    if (addWebKeyError != null) throw addWebKeyError!;
    final ed = decodeStrictBase64WithLength(ed25519PubB64, kEd25519PubKeyBytes);
    if (ed == null) {
      throw const FormatException('Invalid Ed25519 public key encoding');
    }
    if (scope != kWebUploadKeyScope && scope != kWebRwKeyScope) {
      throw FormatException('Invalid web key scope: $scope');
    }
    if (ttlMode != kSingleKeyTtlMode && ttlMode != kPersistentKeyTtlMode) {
      throw FormatException('Invalid web key ttlMode: $ttlMode');
    }
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final keyId = computeWebKeyId(ed25519PubRaw: ed);
    addedWebKeys.add(<String, String>{
      'key_kind': kWebEd25519KeyKind,
      'key_label': keyLabel,
      'ed25519_pub': ed25519PubB64,
      'scope': scope,
      'ttl_mode': ttlMode,
    });
    final rec = DeviceKeyRecord(
      keyId: keyId,
      keyLabel: keyLabel,
      ed25519PubB64: ed25519PubB64,
      mldsa65PubB64: null,
      createdUnixMs: nowMs,
      keyKind: kWebEd25519KeyKind,
      scope: scope,
      ttlMode: ttlMode,
      expiresUnixMs: ttlMode == kSingleKeyTtlMode
          ? nowMs + const Duration(hours: 12).inMilliseconds
          : 0,
    );
    deviceKeys.add(rec);
    return rec;
  }

  @override
  Future<void> deleteDeviceKey(String keyId) async {
    if (deleteKeyError != null) throw deleteKeyError!;
    deletedKeyIds.add(keyId);
    deviceKeys.removeWhere((k) => k.keyId == keyId);
  }
}
