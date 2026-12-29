import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_cancel_token.dart';

export 'package:sftp_cloud_drive/features/transfer/domain/transfer_cancel_token.dart';

typedef TransferProgressCallback = void Function(
  int transferredBytes,
  int totalBytes,
  double speedBytesPerSecond,
);

/// Supplies live verified SFTP handles so transfers transparently hot-swap to
/// newly established routes (e.g. FRP -> LAN speedup) and automatically fail
/// over and resume across disconnects (e.g. LAN -> FRP) without interrupting.
final class TransferSessionBroker {
  const TransferSessionBroker({
    required this.acquireCurrentHandle,
    required this.tryReconnectOrFailover,
  });

  final SftpSessionHandle? Function() acquireCurrentHandle;
  final Future<SftpSessionHandle?> Function(SftpSessionHandle? failedHandle)
      tryReconnectOrFailover;
}

final class _PartResumeMeta {
  const _PartResumeMeta({
    required this.remotePath,
    required this.expectedSize,
    required this.remoteModifiedAtMillis,
    required this.identityKey,
    this.strongEtag,
    this.snapshotReliable = false,
  });

  final String remotePath;
  final int expectedSize;
  final int? remoteModifiedAtMillis;
  final String identityKey;
  final String? strongEtag;
  final bool snapshotReliable;

  Map<String, Object?> toJson() => <String, Object?>{
        'schema_version': 2,
        'remote_path': remotePath,
        'expected_size': expectedSize,
        'remote_modified_at_ms': remoteModifiedAtMillis,
        'identity_key': identityKey,
        'strong_etag': strongEtag,
        'snapshot_reliable': snapshotReliable,
      };

  bool matches({
    required String remotePath,
    required int expectedSize,
    required int? remoteModifiedAtMillis,
    required String identityKey,
    String? strongEtag,
    bool snapshotReliable = false,
  }) {
    if (this.remotePath != remotePath ||
        this.expectedSize != expectedSize ||
        this.identityKey != identityKey) {
      return false;
    }
    if (snapshotReliable || this.snapshotReliable) {
      return strongEtag != null &&
          this.strongEtag != null &&
          strongEtag == this.strongEtag;
    }
    // Fail-closed against torn splices when mtime metadata is missing.
    return remoteModifiedAtMillis != null &&
        this.remoteModifiedAtMillis != null &&
        this.remoteModifiedAtMillis == remoteModifiedAtMillis;
  }

  static _PartResumeMeta? tryParse(String text) {
    try {
      final decoded = jsonDecode(text);
      if (decoded is! Map<Object?, Object?>) return null;
      final schema = decoded['schema_version'];
      if (schema != 1 && schema != 2) return null;
      final remotePath = decoded['remote_path'];
      final expectedSize = decoded['expected_size'];
      final mtime = decoded['remote_modified_at_ms'];
      final identityKey = decoded['identity_key'];
      final strongEtag = decoded['strong_etag'];
      final snapshotReliable = decoded['snapshot_reliable'];
      if (remotePath is! String || expectedSize is! int || expectedSize < 0) {
        return null;
      }
      if (mtime != null && mtime is! int) return null;
      if (identityKey is! String) return null;
      return _PartResumeMeta(
        remotePath: remotePath,
        expectedSize: expectedSize,
        remoteModifiedAtMillis: mtime as int?,
        identityKey: identityKey,
        strongEtag: strongEtag is String ? strongEtag : null,
        snapshotReliable: snapshotReliable is bool ? snapshotReliable : false,
      );
    } on FormatException {
      return null;
    }
  }
}

/// Streaming chunked upload & metadata-verified `.part` resume download engine
/// with seamless cross-network (`FRP <-> LAN`) hot-swap, per-op timeouts, and
/// disconnect auto-resume.
final class ChunkedTransferEngine {
  ChunkedTransferEngine({
    this.chunkSizeBytes = AppDefaults.transferChunkSizeBytes,
    this.reconnectDelays = defaultReconnectDelays,
    this.ioTimeout = const Duration(seconds: 15),
  }) : assert(chunkSizeBytes > 0);

  static const List<Duration> defaultReconnectDelays = <Duration>[
    Duration(milliseconds: 400),
    Duration(milliseconds: 1000),
    Duration(milliseconds: 2000),
    Duration(milliseconds: 3500),
  ];

  final int chunkSizeBytes;
  final List<Duration> reconnectDelays;
  final Duration ioTimeout;

  bool _isFatalNonRetryable(Object error) {
    return error is TransferCancelledException ||
        error is TransferPausedException ||
        error is HostKeyVerificationException ||
        error is IdentityChangedException ||
        error is SftpMetadataException;
  }

  /// Streams a local file to an isolated remote temp file
  /// `.<name>.uploading.<taskId>.part` and commits it atomically.
  ///
  /// New uploads MUST leave [allowInitialResume] `false` so the first open
  /// truncates cleanly. Only resuming the exact same paused task or internal
  /// cross-network failover/hot-swap switches to `writeExistingOrCreate`.
  Future<void> uploadFile({
    SftpSession? session,
    TransferSessionBroker? sessionBroker,
    required File localFile,
    required String remotePath,
    required String taskId,
    required TransferCancelToken cancelToken,
    bool allowInitialResume = false,
    TransferProgressCallback? onProgress,
  }) async {
    assert(session != null || sessionBroker != null);
    cancelToken.throwIfStopped();
    if (!await localFile.exists()) {
      throw const SftpMetadataException('待上传本地文件不存在或已被移除');
    }
    final totalBytes = await localFile.length();
    final parent = remoteParentPath(remotePath);
    final baseName = remoteBaseName(remotePath);
    final tempRemotePath = joinRemoteRawChild(
      parent,
      '.$baseName.uploading.$taskId.part',
    );

    final stopwatch = Stopwatch()..start();
    var transferred = 0;
    var retryAttempt = 0;
    var committed = false;
    var removeTempOnFailure = false;

    SftpSessionHandle? currentHandle;
    SftpSessionLease? currentLease;
    SftpFileHandle? remoteFile;
    SftpSession? activeSession = session;

    Future<void> closeRemoteFileOnly() async {
      final rf = remoteFile;
      remoteFile = null;
      if (rf != null) {
        try {
          await rf.close().timeout(ioTimeout);
        } on Object {
          // Best-effort close.
        }
      }
    }

    Future<void> releaseCurrentHandles() async {
      await closeRemoteFileOnly();
      currentLease?.release();
      currentLease = null;
    }

    String? expectedIdentityKey;

    Future<void> acquireSession({bool failover = false}) async {
      if (sessionBroker == null) {
        activeSession = session;
        return;
      }
      SftpSessionHandle? nextHandle;
      if (!failover) {
        final cand = sessionBroker.acquireCurrentHandle();
        if (cand != null && !cand.isRetired && !cand.isClosed) {
          nextHandle = cand;
        }
      }
      nextHandle ??= await sessionBroker.tryReconnectOrFailover(currentHandle);
      if (nextHandle == null || nextHandle.isRetired || nextHandle.isClosed) {
        throw const ConnectionFailedException('上传期间无法建立可用的安全传输通道');
      }
      expectedIdentityKey ??= nextHandle.identityKey;
      if (expectedIdentityKey!.isNotEmpty &&
          nextHandle.identityKey.isNotEmpty &&
          nextHandle.identityKey != expectedIdentityKey) {
        throw const IdentityChangedException('上传热切前后身份不一致，已拒绝串流');
      }
      currentHandle = nextHandle;
      currentLease = nextHandle.acquireLease();
      activeSession = currentLease!.session;
    }

    Future<void> openRemoteForOffset({required bool resumeIfExists}) async {
      final s = activeSession!;
      if (!resumeIfExists) {
        transferred = 0;
        remoteFile = await s
            .openFile(tempRemotePath, SftpOpenMode.writeTruncate)
            .timeout(ioTimeout);
        return;
      }
      final opened = await s
          .openFile(tempRemotePath, SftpOpenMode.writeExistingOrCreate)
          .timeout(ioTimeout);
      // Track immediately so any error in getSize() closes this handle cleanly.
      remoteFile = opened;
      final existingSize = await opened.getSize().timeout(ioTimeout);
      if (existingSize == null || existingSize < 0 || existingSize > totalBytes) {
        remoteFile = null;
        try {
          await opened.close().timeout(ioTimeout);
        } on Object {
          // Best-effort close.
        }
        transferred = 0;
        remoteFile = await s
            .openFile(tempRemotePath, SftpOpenMode.writeTruncate)
            .timeout(ioTimeout);
      } else {
        transferred = existingSize;
      }
    }

    Future<bool> retryAfterError(Object err) async {
      if (sessionBroker == null || _isFatalNonRetryable(err)) {
        return false;
      }
      await releaseCurrentHandles();
      while (retryAttempt < reconnectDelays.length) {
        cancelToken.throwIfStopped();
        final delay = reconnectDelays[retryAttempt];
        retryAttempt++;
        try {
          await acquireSession(failover: true);
          return true;
        } on Object catch (reconnectErr) {
          if (_isFatalNonRetryable(reconnectErr)) rethrow;
          await Future<void>.delayed(delay);
        }
      }
      return false;
    }

    try {
      await acquireSession();
      var resumeMode = allowInitialResume;

      while (true) {
        cancelToken.throwIfStopped();
        try {
          if (remoteFile == null) {
            await openRemoteForOffset(resumeIfExists: resumeMode);
            resumeMode = true;
            onProgress?.call(transferred, totalBytes, 0.0);
          }

          var hotSwapped = false;
          if (transferred < totalBytes) {
            await for (final rawChunk in localFile.openRead(transferred)) {
              cancelToken.throwIfStopped();
              final data =
                  rawChunk is Uint8List ? rawChunk : Uint8List.fromList(rawChunk);
              var sliceOffset = 0;
              while (sliceOffset < data.length) {
                cancelToken.throwIfStopped();
                final remaining = data.length - sliceOffset;
                final partLen =
                    remaining < chunkSizeBytes ? remaining : chunkSizeBytes;
                final part = (sliceOffset == 0 && partLen == data.length)
                    ? data
                    : Uint8List.sublistView(
                        data,
                        sliceOffset,
                        sliceOffset + partLen,
                      );
                await remoteFile!
                    .write(part, offset: transferred)
                    .timeout(ioTimeout);
                transferred += part.length;
                sliceOffset += part.length;
                retryAttempt = 0;

                final elapsedSec = stopwatch.elapsedMicroseconds / 1000000.0;
                final speed = elapsedSec > 0 ? transferred / elapsedSec : 0.0;
                onProgress?.call(transferred, totalBytes, speed);

                // Check forward route hot-swap (e.g. FRP -> LAN speedup).
                if (sessionBroker != null && transferred < totalBytes) {
                  final latest = sessionBroker.acquireCurrentHandle();
                  if (latest != null &&
                      !identical(latest, currentHandle) &&
                      !latest.isRetired &&
                      !latest.isClosed) {
                    if (expectedIdentityKey != null &&
                        expectedIdentityKey!.isNotEmpty &&
                        latest.identityKey != expectedIdentityKey) {
                      throw const IdentityChangedException('上传热切前后身份不一致，已拒绝串流');
                    }
                    await remoteFile!.flush().timeout(ioTimeout);
                    await releaseCurrentHandles();
                    currentHandle = latest;
                    currentLease = latest.acquireLease();
                    activeSession = currentLease!.session;
                    hotSwapped = true;
                    break;
                  }
                }
              }
              if (hotSwapped) break;
            }
          }

          if (hotSwapped) {
            continue;
          }

          cancelToken.throwIfStopped();
          if (transferred != totalBytes) {
            throw SftpMetadataException(
              '上传字节数不一致（已写 $transferred / 本地 $totalBytes），已中止提交',
            );
          }
          if (totalBytes == 0) {
            onProgress?.call(0, 0, 0.0);
          }

          await remoteFile!.flush().timeout(ioTimeout);
          await closeRemoteFileOnly();

          cancelToken.throwIfStopped();
          await _commitRemoteTempFile(
            session: activeSession!,
            tempRemotePath: tempRemotePath,
            targetRemotePath: remotePath,
            taskId: taskId,
          );
          committed = true;
          return;
        } on TransferCancelledException {
          removeTempOnFailure = true;
          rethrow;
        } on TransferPausedException {
          rethrow;
        } on Object catch (err) {
          final recovered = await retryAfterError(err);
          if (!recovered) {
            // Preserve resumable temp cache on transient network exhaustion;
            // only explicit cancel() deletes the incomplete upload cache.
            rethrow;
          }
        }
      }
    } finally {
      // Remove incomplete temp file BEFORE releasing the active session lease.
      await closeRemoteFileOnly();
      if (!committed && removeTempOnFailure && activeSession != null) {
        try {
          await activeSession!.removeFile(tempRemotePath).timeout(ioTimeout);
        } on Object {
          // Best-effort cleanup of incomplete upload temp file.
        }
      }
      currentLease?.release();
      currentLease = null;
    }
  }

  Future<void> _commitRemoteTempFile({
    required SftpSession session,
    required String tempRemotePath,
    required String targetRemotePath,
    required String taskId,
  }) async {
    try {
      await session.rename(tempRemotePath, targetRemotePath).timeout(ioTimeout);
      return;
    } on Object {
      // Some SFTP servers reject overwriting an existing destination via rename.
    }

    final parent = remoteParentPath(targetRemotePath);
    final baseName = remoteBaseName(targetRemotePath);
    final backupPath = joinRemoteRawChild(
      parent,
      '.$baseName.bak.$taskId',
    );
    var backedUp = false;
    try {
      await session.rename(targetRemotePath, backupPath).timeout(ioTimeout);
      backedUp = true;
      await session.rename(tempRemotePath, targetRemotePath).timeout(ioTimeout);
      if (backedUp) {
        try {
          await session.removeFile(backupPath).timeout(ioTimeout);
        } on Object {
          // Non-fatal stale backup cleanup.
        }
      }
    } catch (_) {
      if (backedUp) {
        try {
          await session.rename(backupPath, targetRemotePath).timeout(ioTimeout);
        } on Object {
          // Best-effort rollback.
        }
      }
      rethrow;
    }
  }

  /// Streams [remotePath] into [targetFile] using `<target>.part` paired with
  /// `<target>.part.meta.json` provenance validation.
  ///
  /// When reopening after a cross-network switch or disconnect, verifies BOTH
  /// remote file size and modification timestamp. If the remote file changed,
  /// restarts safely from offset 0 by truncating the local `.part` file.
  Future<int> downloadFileWithResume({
    SftpSession? session,
    TransferSessionBroker? sessionBroker,
    required String remotePath,
    required File targetFile,
    required TransferCancelToken cancelToken,
    String identityKey = '',
    int? expectedModifiedAtMillis,
    TransferProgressCallback? onProgress,
  }) async {
    assert(session != null || sessionBroker != null);
    cancelToken.throwIfStopped();
    final parentDir = targetFile.parent;
    if (!await parentDir.exists()) {
      await parentDir.create(recursive: true);
    }

    final partFile = File('${targetFile.path}.part');
    final metaFile = File('${targetFile.path}.part.meta.json');

    SftpSessionHandle? currentHandle;
    SftpSessionLease? currentLease;
    SftpFileHandle? remoteFile;
    RandomAccessFile? localRaf;
    SftpSession? activeSession = session;
    var clearTempOnCancel = false;
    var retryAttempt = 0;

    Future<void> releaseRemote() async {
      final rf = remoteFile;
      remoteFile = null;
      if (rf != null) {
        try {
          await rf.close().timeout(ioTimeout);
        } on Object {
          // Best-effort close.
        }
      }
      currentLease?.release();
      currentLease = null;
    }

    Future<void> closeLocalRaf() async {
      final raf = localRaf;
      localRaf = null;
      if (raf != null) {
        try {
          await raf.flush();
        } finally {
          await raf.close();
        }
      }
    }

    Future<void> writeMeta({
      required int size,
      required int? modifiedAtMs,
    }) async {
      final meta = _PartResumeMeta(
        remotePath: remotePath,
        expectedSize: size,
        remoteModifiedAtMillis: modifiedAtMs,
        identityKey: identityKey,
      );
      await metaFile.writeAsString(jsonEncode(meta.toJson()), flush: true);
    }

    Future<int?> safeStatModifiedAtMs(SftpSession s) async {
      try {
        final stat = await s.stat(remotePath).timeout(ioTimeout);
        return stat.modifiedAt?.millisecondsSinceEpoch;
      } on Object {
        return null;
      }
    }

    Future<void> acquireSession({bool failover = false}) async {
      if (sessionBroker == null) {
        activeSession = session;
        return;
      }
      SftpSessionHandle? nextHandle;
      if (!failover) {
        final cand = sessionBroker.acquireCurrentHandle();
        if (cand != null && !cand.isRetired && !cand.isClosed) {
          nextHandle = cand;
        }
      }
      nextHandle ??= await sessionBroker.tryReconnectOrFailover(currentHandle);
      if (nextHandle == null || nextHandle.isRetired || nextHandle.isClosed) {
        throw const ConnectionFailedException('下载期间无法建立可用的安全传输通道');
      }
      if (identityKey.isNotEmpty &&
          nextHandle.identityKey.isNotEmpty &&
          nextHandle.identityKey != identityKey) {
        throw const IdentityChangedException('下载热切前后身份不一致，已拒绝串流');
      }
      currentHandle = nextHandle;
      currentLease = nextHandle.acquireLease();
      activeSession = currentLease!.session;
    }

    Future<bool> retryAfterError(Object err) async {
      if (sessionBroker == null || _isFatalNonRetryable(err)) {
        return false;
      }
      if (localRaf != null) {
        try {
          await localRaf!.flush();
        } on Object {
          // Best-effort flush before failover.
        }
      }
      await releaseRemote();
      while (retryAttempt < reconnectDelays.length) {
        cancelToken.throwIfStopped();
        final delay = reconnectDelays[retryAttempt];
        retryAttempt++;
        try {
          await acquireSession(failover: true);
          return true;
        } on Object catch (reconnectErr) {
          if (_isFatalNonRetryable(reconnectErr)) rethrow;
          await Future<void>.delayed(delay);
        }
      }
      return false;
    }

    try {
      await acquireSession();
      int? remoteSize;
      var trackedModifiedAtMs = expectedModifiedAtMillis;
      var baselineSawServerMtime = false;
      int offset = 0;
      var sessionStartOffset = 0;
      final stopwatch = Stopwatch()..start();

      while (true) {
        cancelToken.throwIfStopped();
        try {
          if (remoteFile == null) {
            final currentStatMtimeMs = await safeStatModifiedAtMs(activeSession!);
            remoteFile = await activeSession!
                .openFile(remotePath, SftpOpenMode.read)
                .timeout(ioTimeout);
            final fetchedSize = await remoteFile!.getSize().timeout(ioTimeout);
            if (fetchedSize == null || fetchedSize < 0) {
              throw const SftpMetadataException(
                '服务端未返回有效文件大小，已拒绝下载以保护本地文件完整性',
              );
            }

            if (remoteSize == null) {
              remoteSize = fetchedSize;
              if (currentStatMtimeMs != null) {
                baselineSawServerMtime = true;
                trackedModifiedAtMs = currentStatMtimeMs;
              } else {
                trackedModifiedAtMs = null;
              }
              cancelToken.throwIfStopped();
              final canResume = await _canSafelyResume(
                partFile: partFile,
                metaFile: metaFile,
                remotePath: remotePath,
                remoteSize: remoteSize,
                expectedModifiedAtMillis: trackedModifiedAtMs,
                identityKey: identityKey,
              );
              if (canResume) {
                offset = await partFile.length();
              } else {
                offset = 0;
                await writeMeta(
                  size: remoteSize,
                  modifiedAtMs: trackedModifiedAtMs,
                );
              }
              sessionStartOffset = offset;
              await closeLocalRaf();
              localRaf = await partFile.open(
                mode: offset > 0 ? FileMode.append : FileMode.write,
              );
              if (offset > 0) {
                final curLen = await localRaf!.length();
                if (curLen > offset) {
                  await localRaf!.truncate(offset);
                }
                await localRaf!.setPosition(offset);
              }
              onProgress?.call(offset, remoteSize, 0.0);
            } else {
              final sizeChanged = fetchedSize != remoteSize;
              final mtimeChanged =
                  (trackedModifiedAtMs != null &&
                          currentStatMtimeMs != null &&
                          currentStatMtimeMs != trackedModifiedAtMs) ||
                      (baselineSawServerMtime && currentStatMtimeMs == null) ||
                      (trackedModifiedAtMs == null && currentStatMtimeMs == null);
              if (sizeChanged || mtimeChanged) {
                // Remote file was replaced mid-transfer: restart cleanly from 0
                // instead of stitching old and new bytes together.
                remoteSize = fetchedSize;
                trackedModifiedAtMs = currentStatMtimeMs;
                baselineSawServerMtime = currentStatMtimeMs != null;
                offset = 0;
                sessionStartOffset = 0;
                await writeMeta(
                  size: remoteSize,
                  modifiedAtMs: trackedModifiedAtMs,
                );
                await closeLocalRaf();
                localRaf = await partFile.open(mode: FileMode.write);
                onProgress?.call(0, remoteSize, 0.0);
              } else {
                localRaf ??= await partFile.open(
                  mode: offset > 0 ? FileMode.append : FileMode.write,
                );
                if (offset > 0) {
                  final curLen = await localRaf!.length();
                  if (curLen > offset) {
                    await localRaf!.truncate(offset);
                  }
                  await localRaf!.setPosition(offset);
                }
              }
            }
          }

          final targetSize = remoteSize!;
          while (offset < targetSize) {
            cancelToken.throwIfStopped();
            final remaining = targetSize - offset;
            final toRead = remaining < chunkSizeBytes ? remaining : chunkSizeBytes;
            final chunk = await remoteFile!
                .read(length: toRead, offset: offset)
                .timeout(ioTimeout);
            cancelToken.throwIfStopped();
            if (chunk.isEmpty) {
              throw ConnectionFailedException(
                '远端读取提前返回 EOF（已写入 $offset / $targetSize 字节），正在尝试重连续传',
              );
            }
            await localRaf!.writeFrom(chunk);
            offset += chunk.length;
            retryAttempt = 0;

            final sessionBytes = offset - sessionStartOffset;
            final elapsedSec = stopwatch.elapsedMicroseconds / 1000000.0;
            final speed = elapsedSec > 0 ? sessionBytes / elapsedSec : 0.0;
            onProgress?.call(offset, targetSize, speed);

            // Forward hot-swap check (e.g. FRP -> LAN speedup).
            if (sessionBroker != null && offset < targetSize) {
              final latest = sessionBroker.acquireCurrentHandle();
              if (latest != null &&
                  !identical(latest, currentHandle) &&
                  !latest.isRetired &&
                  !latest.isClosed) {
                if (identityKey.isNotEmpty &&
                    latest.identityKey.isNotEmpty &&
                    latest.identityKey != identityKey) {
                  throw const IdentityChangedException('下载热切前后身份不一致，已拒绝串流');
                }
                await localRaf!.flush();
                await releaseRemote();
                currentHandle = latest;
                currentLease = latest.acquireLease();
                activeSession = currentLease!.session;
                break;
              }
            }
          }

          if (remoteFile == null && offset < targetSize) {
            // Re-open on the newly hot-swapped session.
            continue;
          }

          await closeLocalRaf();

          cancelToken.throwIfStopped();
          if (offset != targetSize) {
            throw ConnectionFailedException(
              '下载未完整结束（已写入 $offset / $targetSize 字节），已保留 .part 文件供续传',
            );
          }

          await _commitLocalPartFile(partFile: partFile, targetFile: targetFile);
          if (await metaFile.exists()) {
            try {
              await metaFile.delete();
            } on Object {
              // Non-fatal metadata cleanup.
            }
          }
          return offset;
        } on TransferCancelledException {
          clearTempOnCancel = true;
          rethrow;
        } on TransferPausedException {
          rethrow;
        } on Object catch (err) {
          final recovered = await retryAfterError(err);
          if (!recovered) rethrow;
        }
      }
    } finally {
      try {
        await closeLocalRaf();
      } finally {
        await releaseRemote();
      }
      if (clearTempOnCancel) {
        for (final f in <File>[partFile, metaFile]) {
          if (await f.exists()) {
            try {
              await f.delete();
            } on Object {
              // Best-effort cleanup on cancel.
            }
          }
        }
      }
    }
  }

  Future<bool> _canSafelyResume({
    required File partFile,
    required File metaFile,
    required String remotePath,
    required int remoteSize,
    required int? expectedModifiedAtMillis,
    required String identityKey,
  }) async {
    if (!await partFile.exists() || !await metaFile.exists()) {
      return false;
    }
    final partLen = await partFile.length();
    if (partLen <= 0 || partLen >= remoteSize) {
      return false;
    }
    try {
      final metaText = await metaFile.readAsString();
      final parsed = _PartResumeMeta.tryParse(metaText);
      if (parsed == null) return false;
      return parsed.matches(
        remotePath: remotePath,
        expectedSize: remoteSize,
        remoteModifiedAtMillis: expectedModifiedAtMillis,
        identityKey: identityKey,
      );
    } on Object {
      return false;
    }
  }

  Future<void> _commitLocalPartFile({
    required File partFile,
    required File targetFile,
  }) async {
    final backupFile = File('${targetFile.path}.bak');
    if (await backupFile.exists()) {
      await backupFile.delete();
    }
    final hadTarget = await targetFile.exists();
    if (hadTarget) {
      await targetFile.rename(backupFile.path);
    }
    try {
      await partFile.rename(targetFile.path);
      if (hadTarget && await backupFile.exists()) {
        try {
          await backupFile.delete();
        } on Object {
          // Non-fatal backup cleanup.
        }
      }
    } catch (_) {
      if (hadTarget && !await targetFile.exists() && await backupFile.exists()) {
        try {
          await backupFile.rename(targetFile.path);
        } on Object {
          // Best-effort rollback to preserve previous local file.
        }
      }
      rethrow;
    }
  }
}
