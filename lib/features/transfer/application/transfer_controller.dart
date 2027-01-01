import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';
import 'package:sftp_cloud_drive/features/transfer/data/download_directory_bridge.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_cancel_token.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_task.dart';

final NotifierProvider<TransferController, List<TransferTask>>
    transferControllerProvider =
    NotifierProvider<TransferController, List<TransferTask>>(
  TransferController.new,
);

/// Coordinates bounded-concurrency FIFO streaming upload and metadata-verified
/// `.part` resumable download tasks with target-path mutual exclusion and
/// connection-identity isolation.
final class TransferController extends Notifier<List<TransferTask>> {
  final Map<String, TransferCancelToken> _tokens =
      <String, TransferCancelToken>{};
  final Map<String, ({int length, int modifiedAtMs, String? sha256Hex})>
      _uploadSourceFingerprints =
      <String, ({int length, int modifiedAtMs, String? sha256Hex})>{};
  final Set<String> _resumeEligibleUploads = <String>{};
  final List<String> _fifoQueue = <String>[];
  final Map<String, String> _reservedTargetOwners = <String, String>{};
  // Shared across identity invalidations and provider rebuilds so in-flight
  // cleanup and unwinding gateway downloads/exports finish before same-path reuse.
  static final Map<
      String,
      List<({
        String taskId,
        String remotePath,
        String targetPath,
        String? stagingPath,
        Set<String> identityLineage,
        Future<void> done,
      })>> _stagingCleanupBarriers = <String,
      List<({
        String taskId,
        String remotePath,
        String targetPath,
        String? stagingPath,
        Set<String> identityLineage,
        Future<void> done,
      })>>{};
  static final Map<
      String,
      List<({
        String taskId,
        String remotePath,
        String targetPath,
        String? stagingPath,
        Set<String> identityLineage,
        Future<void> done,
      })>> _activeDownloadOps = <String,
      List<({
        String taskId,
        String remotePath,
        String targetPath,
        String? stagingPath,
        Set<String> identityLineage,
        Future<void> done,
      })>>{};
  final Random _random = Random.secure();
  final Map<String, String> _rotatedIdentityAliases = <String, String>{};
  final Map<String, int> _taskAttemptOrder = <String, int>{};
  int _attemptSeq = 0;
  int _runningCount = 0;
  int _identityGeneration = 0;

  @override
  List<TransferTask> build() {
    final gateway = ref.watch(driveGatewayAdapterProvider);
    final rotSub = gateway.identityRotations.listen((event) {
      rebindRotatedIdentity(
        oldIdentityKey: event.oldIdentityKey,
        newIdentityKey: event.newIdentityKey,
      );
    });
    ref.onDispose(() {
      _identityGeneration++;
      _runningCount = 0;
      unawaited(rotSub.cancel());
      for (final token in _tokens.values) {
        token.cancel();
      }
      _tokens.clear();
      _uploadSourceFingerprints.clear();
      _resumeEligibleUploads.clear();
      _fifoQueue.clear();
      _reservedTargetOwners.clear();
      _rotatedIdentityAliases.clear();
      _taskAttemptOrder.clear();
    });
    return const <TransferTask>[];
  }

  /// Rebinds queued, paused, failed, and active tasks strictly after a verified
  /// same-server key rotation, keeping `_identityGeneration` stable.
  void rebindRotatedIdentity({
    required String oldIdentityKey,
    required String newIdentityKey,
  }) {
    final oldNorm = oldIdentityKey.trim();
    final newNorm = newIdentityKey.trim();
    if (oldNorm.isEmpty || newNorm.isEmpty || oldNorm == newNorm) return;
    _rotatedIdentityAliases[oldNorm] = newNorm;
    var changed = false;
    final next = state.map((task) {
      if (_resolveIdentityAlias(task.identityKey) == newNorm &&
          task.identityKey != newNorm) {
        changed = true;
        return task.copyWith(identityKey: newNorm);
      }
      return task;
    }).toList(growable: false);
    if (changed && ref.mounted) {
      state = next;
    }
  }

  String _resolveIdentityAlias(String candidate) {
    var cursor = candidate;
    final visited = <String>{};
    while (visited.add(cursor)) {
      final mapped = _rotatedIdentityAliases[cursor];
      if (mapped == null || mapped == cursor) return cursor;
      cursor = mapped;
    }
    return cursor;
  }

  bool _matchesCurrentIdentity(String taskIdentity) {
    if (taskIdentity.isEmpty) return false;
    final current = _currentIdentityKey();
    if (current.isEmpty) return false;
    return taskIdentity == current || _resolveIdentityAlias(taskIdentity) == current;
  }

  bool _matchesNonEmptyCurrentIdentity(String taskIdentity) =>
      taskIdentity.isNotEmpty && _matchesCurrentIdentity(taskIdentity);

  void _applyCancelledState(String id, {int? expectedGen}) {
    _resumeEligibleUploads.remove(id);
    _updateTask(
      id,
      (t) => t.copyWith(
        status: TransferStatus.cancelled,
        clearServerUploadId: true,
        clearUploadSourceSha256: true,
        clearError: true,
        transferredBytes: 0,
        speedBytesPerSecond: 0,
        completedAt: DateTime.now(),
      ),
      expectedGen: expectedGen,
    );
  }

  void _tryDeleteRemoteUploadBestEffort(String? uploadId, String identityKey) {
    if (uploadId == null || uploadId.isEmpty || !ref.mounted) return;
    final gateway = ref.read(driveGatewayAdapterProvider);
    if (!gateway.routeSnapshot.isConnected ||
        gateway.routeSnapshot.identityKey.isEmpty) {
      return;
    }
    if (!_matchesNonEmptyCurrentIdentity(identityKey)) return;
    unawaited(
      gateway.deleteTask(uploadId).catchError((Object _) {
        // Best-effort cleanup of server staging chunks without blocking UI.
      }),
    );
  }

  Set<String> _collectIdentityLineageKeys(String baseIdentity) {
    final candidateKeys = <String>{
      if (baseIdentity.isNotEmpty) baseIdentity,
    };
    var changed = true;
    while (changed) {
      changed = false;
      for (final entry in _rotatedIdentityAliases.entries) {
        if (candidateKeys.contains(entry.value) &&
            candidateKeys.add(entry.key)) {
          changed = true;
        }
      }
    }
    return candidateKeys;
  }

  bool _stagingOverlaps({
    required String remotePathA,
    required String targetPathA,
    required String? stagingPathA,
    required Set<String> lineageA,
    required String remotePathB,
    required String targetPathB,
    required String? stagingPathB,
    required Set<String> lineageB,
  }) =>
      (stagingPathA != null && stagingPathA == stagingPathB) ||
      (targetPathA == targetPathB &&
          remotePathA == remotePathB &&
          lineageA.any(lineageB.contains));

  List<Future<void>> _collectOverlappingStagingWaits(
    String lockKey, {
    required String remotePath,
    required String targetPath,
    required String? stagingPath,
    required Set<String> identityLineage,
  }) {
    final waits = <Future<void>>[];
    for (final map in <Map<String, List<({
      String taskId,
      String remotePath,
      String targetPath,
      String? stagingPath,
      Set<String> identityLineage,
      Future<void> done,
    })>>>[_activeDownloadOps, _stagingCleanupBarriers]) {
      final entries = map[lockKey];
      if (entries == null) continue;
      for (final entry in entries) {
        if (_stagingOverlaps(
          remotePathA: entry.remotePath,
          targetPathA: entry.targetPath,
          stagingPathA: entry.stagingPath,
          lineageA: entry.identityLineage,
          remotePathB: remotePath,
          targetPathB: targetPath,
          stagingPathB: stagingPath,
          lineageB: identityLineage,
        )) {
          waits.add(entry.done);
        }
      }
    }
    return waits;
  }

  Future<void> _settleDownloadCleanup(TransferTask task, String lockKey) {
    final waits = _collectOverlappingStagingWaits(
      lockKey,
      remotePath: task.remotePath,
      targetPath: task.stagingPath ?? task.localPath,
      stagingPath: task.stagingPath,
      identityLineage: _collectIdentityLineageKeys(task.identityKey),
    );
    final cleanup = _deleteDownloadPartFilesBestEffort(task, lockKey);
    if (waits.isNotEmpty) {
      unawaited(cleanup);
      return Future<void>.value();
    }
    return cleanup;
  }

  Future<void> _awaitDownloadPathQuiescent(
    String lockKey, {
    required String remotePath,
    required String targetPath,
    required String? stagingPath,
    required Set<String> identityLineage,
    TransferCancelToken? stopToken,
  }) async {
    while (true) {
      if (stopToken != null) {
        if (stopToken.isCancelled) throw const TransferCancelledException();
        if (stopToken.isPaused) throw const TransferPausedException();
      }
      final waits = _collectOverlappingStagingWaits(
        lockKey,
        remotePath: remotePath,
        targetPath: targetPath,
        stagingPath: stagingPath,
        identityLineage: identityLineage,
      );
      if (waits.isEmpty) return;
      if (stopToken == null) {
        await Future.wait(waits);
        continue;
      }
      final stopWake = Completer<void>();
      void onStop() {
        if (!stopWake.isCompleted) stopWake.complete();
      }
      stopToken.addStopListener(onStop);
      try {
        await Future.any<void>(<Future<void>>[
          Future.wait(waits).then<void>((_) {}),
          stopWake.future,
        ]);
      } finally {
        stopToken.removeStopListener(onStop);
      }
    }
  }

  Future<void> _deleteDownloadPartFilesBestEffort(
    TransferTask task,
    String lockKey,
  ) {
    // Capture predecessor identity keys synchronously before any await or
    // alias-map clear during identity invalidation.
    final candidateKeys = _collectIdentityLineageKeys(task.identityKey);
    final taskTargetPath = task.stagingPath ?? task.localPath;
    final startGen = _identityGeneration;
    final waits = _collectOverlappingStagingWaits(
      lockKey,
      remotePath: task.remotePath,
      targetPath: taskTargetPath,
      stagingPath: task.stagingPath,
      identityLineage: candidateKeys,
    );
    final cleanupDone = Completer<void>();
    final cleanupEntry = (
      taskId: task.id,
      remotePath: task.remotePath,
      targetPath: taskTargetPath,
      stagingPath: task.stagingPath,
      identityLineage: candidateKeys,
      done: cleanupDone.future,
    );
    (_stagingCleanupBarriers[lockKey] ??= []).add(cleanupEntry);
    final cleanup = () async {
      try {
        if (waits.isNotEmpty) {
          await Future.wait(waits);
        }
        final ownerId = _reservedTargetOwners[lockKey];
        final ownerTask = (ownerId != null && ownerId != task.id)
            ? _findTask(ownerId)
            : null;
        final otherOwnsDestination = ownerId != null && ownerId != task.id;
        final ownerLineage = ownerTask == null
            ? const <String>{}
            : _collectIdentityLineageKeys(ownerTask.identityKey);
        final myAttemptOrder = _taskAttemptOrder[task.id] ?? 0;
        final newerLiveTasks = ref.mounted
            ? state
                .where(
                  (t) =>
                      t.id != task.id &&
                      t.direction == TransferDirection.download &&
                      t.localPath == task.localPath &&
                      t.status != TransferStatus.completed &&
                      t.status != TransferStatus.cancelled &&
                      (_taskAttemptOrder[t.id] ?? 0) > myAttemptOrder,
                )
                .toList(growable: false)
            : const <TransferTask>[];
        if (task.stagingPath != null) {
          final sameStagingPath = (otherOwnsDestination &&
                  (ownerTask == null ||
                      ownerTask.stagingPath == task.stagingPath)) ||
              newerLiveTasks.any((t) => t.stagingPath == task.stagingPath);
          if (!sameStagingPath) {
            await _deleteBestEffort(File(task.stagingPath!));
          }
        }
        final targetFile = File(task.stagingPath ?? task.localPath);
        for (final key in candidateKeys) {
          final myTargetPath = targetFile.path;
          final sameDeterministicStaging = (otherOwnsDestination &&
                  (ownerTask == null ||
                      ((ownerTask.stagingPath ?? ownerTask.localPath) ==
                              myTargetPath &&
                          ownerTask.remotePath == task.remotePath &&
                          ownerLineage.contains(key)))) ||
              newerLiveTasks.any(
                (t) =>
                    (t.stagingPath ?? t.localPath) == myTargetPath &&
                    t.remotePath == task.remotePath &&
                    _collectIdentityLineageKeys(t.identityKey).contains(key),
              );
          if (sameDeterministicStaging) continue;
          final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
            targetFile: targetFile,
            remotePath: task.remotePath,
            identityKey: key,
          );
          // Preserve any valid established SHA-256 from staging metadata on the
          // task BEFORE deleting metadata so cancelling a queued or failed task
          // never discards digest provenance across a subsequent retry.
          // Fail closed: keep metaFile whenever it cannot be read, parsed,
          // validated, or safely latched onto the task.
          var allowMetaDelete = true;
          if (await staging.metaFile.exists()) {
            allowMetaDelete = false;
            try {
              final decoded = jsonDecode(await staging.metaFile.readAsString());
              if (decoded is Map<String, dynamic> &&
                  decoded['identity_key'] == key &&
                  decoded['remote_path'] == task.remotePath) {
                final rawSha = decoded['content_sha256'];
                if (rawSha == null) {
                  allowMetaDelete = true;
                } else if (rawSha is String) {
                  final sha = rawSha.trim().toLowerCase();
                  if (RegExp(r'^[0-9a-f]{64}$').hasMatch(sha)) {
                    _updateTask(
                      task.id,
                      (t) => t.expectedContentSha256Hex == null
                          ? t.copyWith(expectedContentSha256Hex: sha)
                          : t,
                      expectedGen: startGen,
                    );
                    final latchedTask =
                        ref.mounted ? _findTask(task.id) : null;
                    allowMetaDelete = startGen == _identityGeneration &&
                        ref.mounted &&
                        (latchedTask == null ||
                            latchedTask.expectedContentSha256Hex != null);
                  }
                }
              }
            } on Object {
              allowMetaDelete = false;
            }
          }
          await _deleteBestEffort(staging.partFile);
          if (allowMetaDelete) {
            await _deleteBestEffort(staging.metaFile);
          }
        }
      } finally {
        final entries = _stagingCleanupBarriers[lockKey];
        entries?.remove(cleanupEntry);
        if (entries != null && entries.isEmpty) {
          _stagingCleanupBarriers.remove(lockKey);
        }
        if (!cleanupDone.isCompleted) {
          cleanupDone.complete();
        }
      }
    }();
    return cleanup;
  }

  bool _tryAcquireReservation(String lockKey, String taskId) {
    final owner = _reservedTargetOwners[lockKey];
    if (owner != null && owner != taskId) {
      return false;
    }
    _reservedTargetOwners[lockKey] = taskId;
    return true;
  }

  void _releaseReservation(String lockKey, String taskId) {
    if (_reservedTargetOwners[lockKey] == taskId) {
      _reservedTargetOwners.remove(lockKey);
    }
  }

  String _generateTaskId() {
    final buf = StringBuffer();
    for (var i = 0; i < 16; i++) {
      buf.write(_random.nextInt(256).toRadixString(16).padLeft(2, '0'));
    }
    return buf.toString();
  }

  String _currentIdentityKey() {
    final gateway = ref.read(driveGatewayAdapterProvider);
    final active = gateway.routeSnapshot.identityKey;
    if (active.isNotEmpty) return active;
    if (gateway.routeSnapshot.isConnected) return '';
    final settings = ref.read(settingsControllerProvider).value;
    final keyState = ref.read(authKeyControllerProvider).value;
    final keyId = keyState?.pqcBundle?.keyId ?? keyState?.identity?.fingerprintSha256;
    if (settings == null ||
        settings.serverIdentityKey.isEmpty ||
        keyId == null ||
        keyId.isEmpty) {
      return '';
    }
    return composeConnectionIdentityKey(settings, keyId);
  }

  String _reservationKey(TransferDirection dir, String path) =>
      '${dir.name}:$path';

  /// Cancels active/queued transfers, clears ALL previous-identity task history
  /// (including completed/failed/cancelled entries), and advances generation so
  /// late async callbacks can never leak revoked metadata.
  void invalidateForIdentityChange() {
    _identityGeneration++;
    _runningCount = 0;
    _fifoQueue.clear();
    _resumeEligibleUploads.clear();
    _uploadSourceFingerprints.clear();
    final bridge = ref.mounted ? ref.read(downloadDirectoryBridgeProvider) : null;
    for (final task in state) {
      if (task.direction == TransferDirection.download &&
          task.destinationTreeUri != null &&
          task.isActive &&
          bridge != null) {
        unawaited(bridge.cancelExport(task.id));
      }
      if (task.direction == TransferDirection.download &&
          task.status != TransferStatus.completed) {
        final lockKey = _reservationKey(task.direction, task.localPath);
        unawaited(_deleteDownloadPartFilesBestEffort(task, lockKey));
      }
      if (task.direction == TransferDirection.upload &&
          task.deleteLocalSourceOnFinish &&
          task.status == TransferStatus.cancelled) {
        unawaited(_deleteBestEffort(File(task.localPath)));
      }
    }
    for (final token in _tokens.values) {
      token.cancel();
    }
    _tokens.clear();
    _reservedTargetOwners.clear();
    _rotatedIdentityAliases.clear();
    _taskAttemptOrder.clear();
    state = const <TransferTask>[];
  }

  Future<void> enqueueUpload({
    required String localPath,
    required String targetRemoteDir,
    String? overrideFileName,
    bool deleteLocalSourceOnFinish = false,
    String? expectedIdentityKey,
  }) async {
    final startGen = _identityGeneration;
    final activeAtStart = _currentIdentityKey();
    if (expectedIdentityKey != null &&
        expectedIdentityKey.isNotEmpty &&
        expectedIdentityKey != activeAtStart) {
      throw const IdentityChangedException();
    }
    final boundIdentity =
        (expectedIdentityKey != null && expectedIdentityKey.isNotEmpty)
            ? expectedIdentityKey
            : activeAtStart;
    if (boundIdentity.isEmpty) {
      throw const IdentityChangedException('当前会话身份为空，拒绝加入上传队列');
    }
    final file = File(localPath);
    if (!await file.exists()) {
      throw const SftpMetadataException('待上传文件不存在，无法加入队列');
    }
    final stat = await file.stat();
    if (!ref.mounted ||
        startGen != _identityGeneration ||
        _currentIdentityKey() != boundIdentity) {
      throw const IdentityChangedException();
    }
    final total = stat.size;
    final name = (overrideFileName != null && overrideFileName.isNotEmpty)
        ? overrideFileName
        : p.basename(localPath);
    final remotePath = joinRemoteRawChild(targetRemoteDir, name);
    final lockKey = _reservationKey(TransferDirection.upload, remotePath);
    final taskId = _generateTaskId();
    if (!_tryAcquireReservation(lockKey, taskId)) {
      throw SftpMetadataException('目标路径已有正在进行的上传任务：$remotePath');
    }

    _uploadSourceFingerprints[taskId] = (
      length: total,
      modifiedAtMs: stat.modified.millisecondsSinceEpoch,
      sha256Hex: null,
    );
    final task = TransferTask(
      id: taskId,
      direction: TransferDirection.upload,
      fileName: name,
      remotePath: remotePath,
      localPath: localPath,
      totalBytes: total,
      transferredBytes: 0,
      speedBytesPerSecond: 0,
      status: TransferStatus.queued,
      createdAt: DateTime.now(),
      identityKey: boundIdentity,
      deleteLocalSourceOnFinish: deleteLocalSourceOnFinish,
    );
    _fifoQueue.add(taskId);
    state = <TransferTask>[task, ...state];
    _pumpQueue();
  }

  Future<void> enqueueDownload(
    RemoteFileEntry entry, {
    String? expectedIdentityKey,
    DownloadDestination? destination,
  }) async {
    if (entry.isDirectory) return;
    if (entry.sizeBytes == null || entry.sizeBytes! < 0) {
      throw const SftpMetadataException('服务端未返回有效文件大小，拒绝加入下载队列');
    }
    final safeName = _sanitizeDownloadFileName(entry.name);
    final startGen = _identityGeneration;
    final activeAtStart = _currentIdentityKey();
    if (expectedIdentityKey != null &&
        expectedIdentityKey.isNotEmpty &&
        expectedIdentityKey != activeAtStart) {
      throw const IdentityChangedException();
    }
    final boundIdentity =
        (expectedIdentityKey != null && expectedIdentityKey.isNotEmpty)
            ? expectedIdentityKey
            : activeAtStart;
    if (boundIdentity.isEmpty) {
      throw const IdentityChangedException('当前会话身份为空，拒绝加入下载队列');
    }
    final privateDir = await _resolveDownloadDirectory();
    if (!ref.mounted ||
        startGen != _identityGeneration ||
        _currentIdentityKey() != boundIdentity) {
      throw const IdentityChangedException();
    }
    final String localPath;
    final String? stagingPath;
    final String? destinationTreeUri;
    final String destinationDisplayName;
    if (destination != null) {
      final stagingDir = Directory(p.join(privateDir.path, 'staging'));
      final keyPrefix = sha256
          .convert(
            utf8.encode(
              jsonEncode(<String>[
                boundIdentity,
                entry.fullPath,
                destination.uriOrPath,
              ]),
            ),
          )
          .toString()
          .substring(0, 32);
      stagingPath = p.join(stagingDir.path, '$keyPrefix.staged');
      destinationTreeUri = destination.isSafTree ? destination.uriOrPath : null;
      destinationDisplayName = destination.displayName.trim().isNotEmpty
          ? destination.displayName.trim()
          : p.basename(destination.uriOrPath);
      localPath = destination.isSafTree
          ? '${destination.uriOrPath}/$safeName'
          : p.join(destination.uriOrPath, safeName);
    } else {
      stagingPath = null;
      destinationTreeUri = null;
      destinationDisplayName = '';
      localPath = p.join(privateDir.path, safeName);
    }
    final lockKey = _reservationKey(TransferDirection.download, localPath);
    final taskId = _generateTaskId();
    if (!_tryAcquireReservation(lockKey, taskId)) {
      throw SftpMetadataException('本地目标文件正在下载中：$localPath');
    }

    final task = TransferTask(
      id: taskId,
      direction: TransferDirection.download,
      fileName: safeName,
      remotePath: entry.fullPath,
      localPath: localPath,
      totalBytes: entry.sizeBytes,
      transferredBytes: 0,
      speedBytesPerSecond: 0,
      status: TransferStatus.queued,
      createdAt: DateTime.now(),
      identityKey: boundIdentity,
      remoteModifiedAtMillis: entry.modifiedAt?.millisecondsSinceEpoch,
      expectedContentSha256Hex: entry.contentSha256,
      destinationTreeUri: destinationTreeUri,
      destinationDisplayName: destinationDisplayName,
      stagingPath: stagingPath,
    );
    _taskAttemptOrder[taskId] = ++_attemptSeq;
    _fifoQueue.add(taskId);
    state = <TransferTask>[task, ...state];
    _pumpQueue();
  }

  void pauseTask(String id) {
    final token = _tokens[id];
    if (token != null) {
      token.pause();
    } else {
      _fifoQueue.remove(id);
      _updateTask(
        id,
        (t) => t.status == TransferStatus.queued
            ? t.copyWith(status: TransferStatus.paused, speedBytesPerSecond: 0)
            : t,
      );
    }
  }

  void cancelTask(String id) {
    final target = _findTask(id);
    if (target == null ||
        target.status == TransferStatus.completed ||
        target.status == TransferStatus.cancelled) {
      return;
    }
    if (target.direction == TransferDirection.download &&
        target.destinationTreeUri != null) {
      unawaited(ref.read(downloadDirectoryBridgeProvider).cancelExport(id));
    }
    final token = _tokens[id];
    if (token != null) {
      token.cancel();
    } else {
      _fifoQueue.remove(id);
      final lockKey = _reservationKey(
        target.direction,
        target.direction == TransferDirection.upload
            ? target.remotePath
            : target.localPath,
      );
      if (target.direction == TransferDirection.upload) {
        _tryDeleteRemoteUploadBestEffort(
          target.serverUploadId,
          target.identityKey,
        );
      } else {
        unawaited(_deleteDownloadPartFilesBestEffort(target, lockKey));
      }
      _releaseReservation(lockKey, target.id);
      _applyCancelledState(id);
    }
  }

  void retryOrResumeTask(String id) {
    final target = _findTask(id);
    if (target == null) return;
    if (target.status != TransferStatus.failed &&
        target.status != TransferStatus.paused &&
        target.status != TransferStatus.cancelled) {
      return;
    }
    if (!_matchesCurrentIdentity(target.identityKey)) {
      _updateTask(
        id,
        (t) => t.copyWith(
          errorMessage: '所属连接身份已变更，请在新身份下重新发起任务',
        ),
      );
      return;
    }
    final currentId = _currentIdentityKey();
    if (target.identityKey.isNotEmpty &&
        currentId.isNotEmpty &&
        target.identityKey != currentId) {
      _updateTask(id, (t) => t.copyWith(identityKey: currentId));
    }
    final lockKey = _reservationKey(
      target.direction,
      target.direction == TransferDirection.upload
          ? target.remotePath
          : target.localPath,
    );
    if (!_tryAcquireReservation(lockKey, id)) {
      _updateTask(
        id,
        (t) => t.copyWith(
          errorMessage: '目标路径已有其他正在进行的任务，请等待完成后重试',
        ),
      );
      return;
    }
    final canResumeUpload = target.direction == TransferDirection.upload &&
        (target.status == TransferStatus.paused ||
            target.status == TransferStatus.failed) &&
        (target.transferredBytes > 0 || target.serverUploadId != null);
    if (canResumeUpload) {
      _resumeEligibleUploads.add(id);
    } else {
      _resumeEligibleUploads.remove(id);
    }
    final resetUploadProgress =
        target.direction == TransferDirection.upload && !canResumeUpload;
    _taskAttemptOrder[id] = ++_attemptSeq;
    _updateTask(
      id,
      (t) => t.copyWith(
        status: TransferStatus.queued,
        transferredBytes: resetUploadProgress ? 0 : t.transferredBytes,
        clearServerUploadId: resetUploadProgress,
        clearUploadSourceSha256: resetUploadProgress,
        clearError: true,
        clearCompletedAt: true,
        speedBytesPerSecond: 0,
      ),
    );
    if (!_fifoQueue.contains(id)) {
      _fifoQueue.add(id);
    }
    _pumpQueue();
  }

  void _cleanupHistoryTasks(
    Iterable<TransferTask> removed,
    List<TransferTask> remaining,
  ) {
    final activeLocalPaths = remaining
        .where((t) => t.direction == TransferDirection.upload)
        .map((t) => t.localPath)
        .toSet();
    for (final task in removed) {
      _uploadSourceFingerprints.remove(task.id);
      _resumeEligibleUploads.remove(task.id);
      _taskAttemptOrder.remove(task.id);
      if (task.direction == TransferDirection.upload &&
          task.deleteLocalSourceOnFinish &&
          task.status == TransferStatus.cancelled &&
          !activeLocalPaths.contains(task.localPath)) {
        unawaited(_deleteBestEffort(File(task.localPath)));
      }
    }
  }

  /// Removes a single terminal history record (`completed` or `cancelled`).
  void removeHistoryTask(String id) {
    final target = _findTask(id);
    if (target == null || !target.isHistoryRecord) return;
    final remaining = state.where((t) => t.id != id).toList(growable: false);
    state = remaining;
    _cleanupHistoryTasks(<TransferTask>[target], remaining);
  }

  /// Removes terminal history records (`completed` and `cancelled`) while
  /// preserving actionable local tasks (`queued`, `running`, `paused`, `failed`).
  void clearCompleted() {
    final removed =
        state.where((t) => t.isHistoryRecord).toList(growable: false);
    if (removed.isEmpty) return;
    final remaining =
        state.where((t) => !t.isHistoryRecord).toList(growable: false);
    state = remaining;
    _cleanupHistoryTasks(removed, remaining);
  }

  void _pumpQueue() {
    if (!ref.mounted) return;
    while (_runningCount < AppDefaults.maxConcurrentTransfers &&
        _fifoQueue.isNotEmpty) {
      final nextId = _fifoQueue.removeAt(0);
      final task = _findTask(nextId);
      if (task == null || task.status != TransferStatus.queued) {
        continue;
      }
      _runningCount++;
      unawaited(_runTask(task));
    }
  }

  Future<void> _runTask(TransferTask initialTask) async {
    final startGen = _identityGeneration;
    final token = TransferCancelToken();
    _tokens[initialTask.id] = token;
    final lockKey = _reservationKey(
      initialTask.direction,
      initialTask.direction == TransferDirection.upload
          ? initialTask.remotePath
          : initialTask.localPath,
    );
    _updateTask(
      initialTask.id,
      (t) => t.copyWith(
        status: TransferStatus.running,
        clearError: true,
        clearCompletedAt: true,
      ),
      expectedGen: startGen,
    );

    final gateway = ref.read(driveGatewayAdapterProvider);
    var keepReservation = false;
    String? knownUploadId = initialTask.serverUploadId;
    final cleanedUploadIds = <String>{};

    void cleanupRemoteUploadOnce([String? explicitId]) {
      if (initialTask.direction != TransferDirection.upload ||
          startGen != _identityGeneration ||
          !ref.mounted) {
        return;
      }
      final liveTask = _findTask(initialTask.id);
      final cleanupUploadId =
          explicitId ?? knownUploadId ?? liveTask?.serverUploadId;
      if (cleanupUploadId == null ||
          cleanupUploadId.isEmpty ||
          !cleanedUploadIds.add(cleanupUploadId)) {
        return;
      }
      _tryDeleteRemoteUploadBestEffort(
        cleanupUploadId,
        liveTask?.identityKey ?? initialTask.identityKey,
      );
    }

    try {
      if (!_matchesCurrentIdentity(initialTask.identityKey)) {
        throw const IdentityChangedException();
      }

      if (initialTask.direction == TransferDirection.upload) {
        final localFile = File(initialTask.localPath);
        final resumeCheck = await _checkUploadCanResume(
          taskId: initialTask.id,
          localFile: localFile,
          recordedTaskSha: initialTask.uploadSourceSha256Hex,
          expectedGen: startGen,
        );
        if (startGen != _identityGeneration) {
          throw const IdentityChangedException();
        }
        final currentSha = resumeCheck.currentSha;
        final canReuseUploadId =
            resumeCheck.allowResume && initialTask.serverUploadId != null;
        if (canReuseUploadId) {
          knownUploadId = initialTask.serverUploadId;
        } else {
          final supersededId = initialTask.serverUploadId;
          if (supersededId != null && supersededId.isNotEmpty) {
            cleanupRemoteUploadOnce(supersededId);
          }
          knownUploadId = null;
          _updateTask(
            initialTask.id,
            (t) => t.copyWith(
              transferredBytes: 0,
              clearServerUploadId: true,
              uploadSourceSha256Hex: currentSha,
            ),
            expectedGen: startGen,
          );
        }
        final watch = Stopwatch()..start();
        await gateway.uploadFileWithResume(
          localFile: localFile,
          targetPath: initialTask.remotePath,
          identityKey: initialTask.identityKey,
          existingUploadId: canReuseUploadId ? initialTask.serverUploadId : null,
          allowInitialResume: canReuseUploadId,
          expectedSourceSha256Hex: currentSha,
          onUploadIdAssigned: (uploadId) {
            knownUploadId = uploadId;
            if (token.isCancelled || startGen != _identityGeneration) {
              return;
            }
            _updateTask(
              initialTask.id,
              (t) => t.copyWith(
                serverUploadId: uploadId,
                uploadSourceSha256Hex: currentSha,
              ),
              expectedGen: startGen,
            );
          },
          isCancelled: () => token.isCancelled || startGen != _identityGeneration,
          isPaused: () => token.isPaused,
          registerStopListener: token.addStopListener,
          unregisterStopListener: token.removeStopListener,
          onProgress: (transferred, total) {
            final elapsedSec = watch.elapsedMilliseconds / 1000.0;
            final speed = elapsedSec > 0 ? transferred / elapsedSec : 0.0;
            _updateTask(
              initialTask.id,
              (t) => t.copyWith(
                transferredBytes: transferred,
                totalBytes: total,
                speedBytesPerSecond: speed,
              ),
              expectedGen: startGen,
            );
          },
        );
      } else {
        final taskLineage =
            _collectIdentityLineageKeys(initialTask.identityKey);
        final taskTargetPath = initialTask.stagingPath ?? initialTask.localPath;
        await _awaitDownloadPathQuiescent(
          lockKey,
          remotePath: initialTask.remotePath,
          targetPath: taskTargetPath,
          stagingPath: initialTask.stagingPath,
          identityLineage: taskLineage,
          stopToken: token,
        );
        if (startGen != _identityGeneration || !ref.mounted) {
          throw const IdentityChangedException();
        }
        if (token.isCancelled) {
          throw const TransferCancelledException();
        }
        if (token.isPaused) {
          throw const TransferPausedException();
        }
        final opDone = Completer<void>();
        final opEntry = (
          taskId: initialTask.id,
          remotePath: initialTask.remotePath,
          targetPath: taskTargetPath,
          stagingPath: initialTask.stagingPath,
          identityLineage: taskLineage,
          done: opDone.future,
        );
        (_activeDownloadOps[lockKey] ??= []).add(opEntry);
        final watch = Stopwatch()..start();
        final downloadTarget = File(initialTask.stagingPath ?? initialTask.localPath);
        try {
          final latestExpectedSha =
              _findTask(initialTask.id)?.expectedContentSha256Hex ??
                  initialTask.expectedContentSha256Hex;
          final finalBytes = await gateway.downloadFileWithResume(
            remotePath: initialTask.remotePath,
            targetFile: downloadTarget,
            identityKey: initialTask.identityKey,
            expectedContentSha256Hex: latestExpectedSha,
            isCancelled: () => token.isCancelled || startGen != _identityGeneration,
            isPaused: () => token.isPaused,
            registerStopListener: token.addStopListener,
            unregisterStopListener: token.removeStopListener,
            onDigestEstablished: initialTask.expectedContentSha256Hex != null
                ? null
                : (sha256Hex) {
                    _updateTask(
                      initialTask.id,
                      (t) => t.copyWith(expectedContentSha256Hex: sha256Hex),
                      expectedGen: startGen,
                    );
                  },
            onProgress: (transferred, total) {
              final elapsedSec = watch.elapsedMilliseconds / 1000.0;
              final speed = elapsedSec > 0 ? transferred / elapsedSec : 0.0;
              _updateTask(
                initialTask.id,
                (t) => t.copyWith(
                  transferredBytes: transferred,
                  totalBytes: total,
                  speedBytesPerSecond: speed,
                ),
                expectedGen: startGen,
              );
            },
          );
          if (token.isCancelled || startGen != _identityGeneration) {
            if (startGen == _identityGeneration) {
              await _deleteBestEffort(downloadTarget);
            }
            throw const TransferCancelledException();
          }
          if (token.isPaused) {
            throw const TransferPausedException();
          }
          final treeUri = initialTask.destinationTreeUri;
          String finalLocalPath = initialTask.localPath;
          String finalFileName = initialTask.fileName;
          String finalDisplayName = initialTask.destinationDisplayName;
          if (treeUri != null && treeUri.isNotEmpty) {
            final ({String exportedUri, String fileName, String displayName})
                exported;
            try {
              exported =
                  await ref.read(downloadDirectoryBridgeProvider).exportFileToTree(
                        exportId: initialTask.id,
                        sourcePath: downloadTarget.path,
                        treeUri: treeUri,
                        fileName: initialTask.fileName,
                        mimeType: guessMimeType(initialTask.fileName),
                      );
            } on PlatformException catch (err) {
              if (err.code == 'EXPORT_CANCELLED' ||
                  token.isCancelled ||
                  startGen != _identityGeneration) {
                throw const TransferCancelledException();
              }
              rethrow;
            }
            finalLocalPath = exported.exportedUri;
            finalFileName = exported.fileName;
            finalDisplayName = exported.displayName;
          } else if (initialTask.stagingPath != null) {
            finalLocalPath = await _moveFileToDestinationNoOverwrite(
              source: downloadTarget,
              destPath: initialTask.localPath,
              taskId: initialTask.id,
              isCancelled: () =>
                  token.isCancelled || startGen != _identityGeneration,
              isPaused: () => token.isPaused,
            );
            finalFileName = p.basename(finalLocalPath);
            final parentName = p.basename(p.dirname(finalLocalPath));
            finalDisplayName =
                parentName.isEmpty ? finalLocalPath : '$parentName/$finalFileName';
          }
          _updateTask(
            initialTask.id,
            (t) => t.copyWith(
              fileName: finalFileName,
              localPath: finalLocalPath,
              destinationDisplayName: finalDisplayName,
              transferredBytes: finalBytes,
              totalBytes: finalBytes,
            ),
            expectedGen: startGen,
          );
        } on TransferPausedException {
          rethrow;
        } on TransferCancelledException {
          rethrow;
        } on Object {
          if (!token.isCancelled &&
              startGen == _identityGeneration &&
              initialTask.stagingPath != null) {
            await _deleteBestEffort(File(initialTask.stagingPath!));
          }
          rethrow;
        } finally {
          final ops = _activeDownloadOps[lockKey];
          ops?.remove(opEntry);
          if (ops != null && ops.isEmpty) {
            _activeDownloadOps.remove(lockKey);
          }
          if (!opDone.isCompleted) {
            opDone.complete();
          }
        }
      }

      _updateTask(
        initialTask.id,
        (t) => t.copyWith(
          status: TransferStatus.completed,
          speedBytesPerSecond: 0,
          completedAt: DateTime.now(),
        ),
        expectedGen: startGen,
      );

      // Cleanup staged local file independently so cleanup failure never marks
      // a committed upload as failed.
      if (initialTask.direction == TransferDirection.upload &&
          initialTask.deleteLocalSourceOnFinish &&
          startGen == _identityGeneration) {
        try {
          final staged = File(initialTask.localPath);
          if (await staged.exists()) {
            await staged.delete();
          }
        } on Object {
          // Best-effort post-commit staging cleanup.
        }
      }
    } on TransferPausedException {
      if (token.isCancelled || startGen != _identityGeneration) {
        if (initialTask.direction == TransferDirection.download &&
            startGen == _identityGeneration) {
          await _settleDownloadCleanup(initialTask, lockKey);
        }
        cleanupRemoteUploadOnce();
        _applyCancelledState(initialTask.id, expectedGen: startGen);
        return;
      }
      keepReservation =
          initialTask.direction == TransferDirection.download &&
              startGen == _identityGeneration;
      _updateTask(
        initialTask.id,
        (t) => t.copyWith(
          status: TransferStatus.paused,
          speedBytesPerSecond: 0,
        ),
        expectedGen: startGen,
      );
    } on TransferCancelledException catch (err) {
      if (initialTask.direction == TransferDirection.download &&
          startGen == _identityGeneration) {
        await _settleDownloadCleanup(initialTask, lockKey);
      }
      if (!err.remoteCleanupAttempted) {
        cleanupRemoteUploadOnce();
      }
      _applyCancelledState(initialTask.id, expectedGen: startGen);
    } on Object catch (err) {
      if (token.isCancelled || startGen != _identityGeneration) {
        if (initialTask.direction == TransferDirection.download &&
            startGen == _identityGeneration) {
          await _settleDownloadCleanup(initialTask, lockKey);
        }
        cleanupRemoteUploadOnce();
        _applyCancelledState(initialTask.id, expectedGen: startGen);
        return;
      }
      _updateTask(
        initialTask.id,
        (t) => t.copyWith(
          status: TransferStatus.failed,
          errorMessage: err.toString(),
          speedBytesPerSecond: 0,
          completedAt: DateTime.now(),
        ),
        expectedGen: startGen,
      );
    } finally {
      if (ref.mounted && startGen == _identityGeneration) {
        _tokens.remove(initialTask.id);
        if (!keepReservation) {
          _releaseReservation(lockKey, initialTask.id);
        }
        if (_runningCount > 0) _runningCount--;
        _pumpQueue();
      }
    }
  }

  Future<({bool allowResume, String currentSha})> _checkUploadCanResume({
    required String taskId,
    required File localFile,
    required String? recordedTaskSha,
    required int expectedGen,
  }) async {
    final wantsResume = _resumeEligibleUploads.remove(taskId);
    final recorded = _uploadSourceFingerprints[taskId];
    if (!await localFile.exists()) {
      throw const SftpMetadataException('待上传源文件不存在，已中止上传');
    }
    final currentStat = await localFile.stat();
    if (expectedGen != _identityGeneration) {
      throw const IdentityChangedException();
    }
    // Bind server upload_id atomically to actual streaming SHA-256 so same-size,
    // same-mtime mutations in already-uploaded chunks never reuse stale uploadId.
    final currentSha =
        (await sha256.bind(localFile.openRead()).first).toString().toLowerCase();
    if (expectedGen != _identityGeneration) {
      throw const IdentityChangedException();
    }
    if (currentSha.length != 64) {
      throw const SftpMetadataException('无法计算上传源文件 SHA-256，已中止上传');
    }
    final expectedSha = recorded?.sha256Hex ?? recordedTaskSha;
    final matches = recorded != null &&
        recorded.length == currentStat.size &&
        recorded.modifiedAtMs == currentStat.modified.millisecondsSinceEpoch &&
        expectedSha != null &&
        expectedSha == currentSha;
    _uploadSourceFingerprints[taskId] = (
      length: currentStat.size,
      modifiedAtMs: currentStat.modified.millisecondsSinceEpoch,
      sha256Hex: currentSha,
    );
    return (allowResume: wantsResume && matches, currentSha: currentSha);
  }

  TransferTask? _findTask(String id) {
    if (!ref.mounted) return null;
    for (final t in state) {
      if (t.id == id) return t;
    }
    return null;
  }

  void _updateTask(
    String id,
    TransferTask Function(TransferTask task) update, {
    int? expectedGen,
  }) {
    if (!ref.mounted) return;
    if (expectedGen != null && expectedGen != _identityGeneration) return;
    state = state.map((t) => t.id == id ? update(t) : t).toList(growable: false);
  }

  String _sanitizeDownloadFileName(String raw) {
    final base = p.basename(raw.trim());
    if (base.isEmpty ||
        base == '.' ||
        base == '..' ||
        base.contains('/') ||
        base.contains(r'\')) {
      throw const SftpMetadataException('远端文件名非法，拒绝加入下载队列');
    }
    return base;
  }

  Future<void> _deleteBestEffort(File file) async {
    try {
      if (await file.exists()) {
        await file.delete();
      }
    } on Object {
      // Best-effort staging cleanup.
    }
  }

  Future<String> _moveFileToDestinationNoOverwrite({
    required File source,
    required String destPath,
    required String taskId,
    required bool Function() isCancelled,
    required bool Function() isPaused,
  }) async {
    final parentDir = File(destPath).parent;
    if (!await parentDir.exists()) {
      await parentDir.create(recursive: true);
    }
    final candidatePath = _pickNonOverwritingPath(destPath);
    final tmpFile = File('$candidatePath.tmp.$taskId');
    try {
      final sink = tmpFile.openWrite(mode: FileMode.writeOnly);
      try {
        await for (final chunk in source.openRead()) {
          if (isCancelled()) {
            throw const TransferCancelledException();
          }
          if (isPaused()) {
            throw const TransferPausedException();
          }
          sink.add(chunk);
        }
        await sink.flush();
      } finally {
        await sink.close();
      }
      if (isCancelled()) {
        await _deleteBestEffort(tmpFile);
        throw const TransferCancelledException();
      }
      if (isPaused()) {
        await _deleteBestEffort(tmpFile);
        throw const TransferPausedException();
      }
      // Allocate the final path exclusively so concurrent writers or existing
      // user files are never silently overwritten.
      for (var attempt = 0; attempt < 1000; attempt++) {
        final finalPath = attempt == 0
            ? candidatePath
            : _numberedCandidate(destPath, attempt);
        try {
          await File(finalPath).create(exclusive: true);
          await tmpFile.rename(finalPath);
          await _deleteBestEffort(source);
          return finalPath;
        } on FileSystemException {
          continue;
        }
      }
      throw SftpMetadataException('无法为下载文件分配不冲突的保存路径：$destPath');
    } on Object {
      await _deleteBestEffort(tmpFile);
      rethrow;
    }
  }

  String _pickNonOverwritingPath(String destPath) {
    if (FileSystemEntity.typeSync(destPath, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return destPath;
    }
    for (var i = 1; i < 10000; i++) {
      final candidate = _numberedCandidate(destPath, i);
      if (FileSystemEntity.typeSync(candidate, followLinks: false) ==
          FileSystemEntityType.notFound) {
        return candidate;
      }
    }
    throw SftpMetadataException('目标目录中同名文件过多：$destPath');
  }

  String _numberedCandidate(String destPath, int index) {
    final dir = p.dirname(destPath);
    final ext = p.extension(destPath);
    final stem = p.basenameWithoutExtension(destPath);
    return p.join(dir, '$stem ($index)$ext');
  }

  Future<Directory> _resolveDownloadDirectory() async {
    try {
      if (Platform.isAndroid) {
        final ext = await getExternalStorageDirectory();
        if (ext != null) {
          final dl = Directory(p.join(ext.path, 'Downloads'));
          if (!await dl.exists()) await dl.create(recursive: true);
          return dl;
        }
      }
      final docs = await getApplicationDocumentsDirectory();
      final dl = Directory(p.join(docs.path, 'Downloads'));
      if (!await dl.exists()) await dl.create(recursive: true);
      return dl;
    } on Object {
      final tmp = Directory(p.join(Directory.systemTemp.path, 'sftp_downloads'));
      if (!await tmp.exists()) await tmp.create(recursive: true);
      return tmp;
    }
  }
}
