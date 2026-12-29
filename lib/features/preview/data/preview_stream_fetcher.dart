import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';

final RegExp _kSha256Hex = RegExp(r'^[0-9a-f]{64}$');

bool _hasReliableEntryValidator(RemoteFileEntry entry) {
  if (entry.snapshotReliable) {
    return entry.strongEtag != null && entry.strongEtag!.isNotEmpty;
  }
  return entry.contentSha256 != null && _kSha256Hex.hasMatch(entry.contentSha256!);
}

/// Streams a remote file into the private [DiskLruPreviewCache] exclusively via
/// the protocol-agnostic [DriveGatewayAdapter] facade (`stat` + `readRange`),
/// enforcing size caps, missing-metadata rejection, per-chunk version
/// consistency, and weak-snapshot SHA-256 verification before commit.
Future<File> fetchGatewayFileToPreviewCache({
  required RemoteFileEntry entry,
  required DiskLruPreviewCache cache,
  required DriveGatewayAdapter gateway,
  required String identityKey,
  required int maxBytes,
  bool requireMatchingEntryValidators = false,
  void Function(int receivedBytes, int totalBytes)? onProgress,
  bool Function()? isCancelled,
}) async {
  // Enforce canonical 5-tuple ETag shape BEFORE any cache lookup or
  // fallback fetch when `requireMatchingEntryValidators` is enabled.
  if (requireMatchingEntryValidators &&
      entry.snapshotReliable &&
      (entry.strongEtag == null ||
          !isCanonicalSourceStrongEtag(entry.strongEtag!))) {
    throw const SftpMetadataException('强快照条目缺失规范五元组 ETag，已拒绝读取缓存或回退下载');
  }

  final knownSize = entry.sizeBytes;
  if (knownSize != null && knownSize > maxBytes) {
    final limitMb = maxBytes ~/ (1024 * 1024);
    throw PreviewSizeLimitException('文件体积超过 $limitMb MB 在线预览上限，请改为下载查看');
  }

  if (knownSize != null && knownSize > 0 && _hasReliableEntryValidator(entry)) {
    final preKey = cache.buildCacheKey(
      remotePath: entry.fullPath,
      sizeBytes: knownSize,
      modifiedAt: entry.modifiedAt,
      identityKey: identityKey,
      strongEtag: entry.snapshotReliable ? entry.strongEtag : null,
      contentSha256: entry.contentSha256,
    );
    final cached = await cache.getFile(preKey);
    if (cached != null) {
      final entrySha = entry.contentSha256?.toLowerCase();
      if (entrySha != null && _kSha256Hex.hasMatch(entrySha)) {
        final digest =
            (await sha256.bind(cached.openRead()).first).toString().toLowerCase();
        if (digest == entrySha) {
          onProgress?.call(knownSize, knownSize);
          return cached;
        }
        await cache.evict(preKey);
      } else {
        onProgress?.call(knownSize, knownSize);
        return cached;
      }
    }
  }

  File? tempFile;
  IOSink? sink;
  try {
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    final meta = await gateway.stat(entry.fullPath);
    final realSize = meta.sizeBytes;
    if (realSize == null || realSize < 0) {
      throw const SftpMetadataException('服务端未返回文件大小，无法启动在线预览');
    }
    if (realSize > maxBytes) {
      final limitMb = maxBytes ~/ (1024 * 1024);
      throw PreviewSizeLimitException('文件实际体积超过 $limitMb MB 在线预览上限，请改为下载查看');
    }

    final snapshotReliable = meta.snapshotReliable;
    final trackedEtag = snapshotReliable ? meta.strongEtag : null;
    final entrySha = entry.contentSha256?.toLowerCase();
    final metaSha = meta.contentSha256?.toLowerCase();
    if (entrySha != null && metaSha != null && entrySha != metaSha) {
      throw const SftpMetadataException('远端文件摘要与目录记录不一致，已拒绝预览');
    }
    var trackedSha256 = metaSha ?? entrySha;
    if (snapshotReliable && (trackedEtag == null || trackedEtag.isEmpty)) {
      throw const SftpMetadataException('强快照文件缺失有效 ETag，已拒绝预览防撕裂');
    }
    if (!snapshotReliable &&
        (trackedSha256 == null || !_kSha256Hex.hasMatch(trackedSha256))) {
      throw const SftpMetadataException('弱快照文件缺失有效 SHA-256，已拒绝预览防撕裂');
    }
    if (requireMatchingEntryValidators) {
      if (snapshotReliable != entry.snapshotReliable) {
        throw const ConnectionFailedException('远端文件快照模式已变更，已拒绝绑定旧缩略图摘要');
      }
      if (entry.snapshotReliable) {
        if (entry.strongEtag == null ||
            !isCanonicalSourceStrongEtag(entry.strongEtag!) ||
            trackedEtag == null ||
            !isCanonicalSourceStrongEtag(trackedEtag) ||
            trackedEtag != entry.strongEtag) {
          throw const ConnectionFailedException('强快照条目缺失或版本不匹配，已拒绝绑定旧缩略图摘要');
        }
      }
      if (entry.sizeBytes != null && realSize != entry.sizeBytes) {
        throw const ConnectionFailedException('远端文件大小已变更，已拒绝绑定旧缩略图摘要');
      }
    }

    final cacheKey = cache.buildCacheKey(
      remotePath: entry.fullPath,
      sizeBytes: realSize,
      modifiedAt: meta.mtimeUnixMs != null
          ? DateTime.fromMillisecondsSinceEpoch(meta.mtimeUnixMs!)
          : entry.modifiedAt,
      identityKey: identityKey,
      strongEtag: trackedEtag,
      contentSha256: trackedSha256,
    );
    final cachedAfterStat = await cache.getFile(cacheKey);
    if (cachedAfterStat != null) {
      if (trackedSha256 != null && _kSha256Hex.hasMatch(trackedSha256)) {
        final digest =
            (await sha256.bind(cachedAfterStat.openRead()).first)
                .toString()
                .toLowerCase();
        if (digest == trackedSha256) {
          onProgress?.call(realSize, realSize);
          return cachedAfterStat;
        }
        await cache.evict(cacheKey);
      } else {
        onProgress?.call(realSize, realSize);
        return cachedAfterStat;
      }
    }

    tempFile = await cache.allocateTempFile(cacheKey);
    sink = tempFile.openWrite();
    onProgress?.call(0, realSize);

    var offset = 0;
    const chunkLen = 256 * 1024;
    while (offset < realSize) {
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      final remaining = realSize - offset;
      final want = remaining < chunkLen ? remaining : chunkLen;
      final res = await gateway.readRange(
        path: entry.fullPath,
        offset: offset,
        length: want,
        ifRange: trackedEtag,
      );
      if (res.bodySkippedOversized ||
          (res.statusCode == HttpStatus.ok && offset > 0)) {
        throw const ConnectionFailedException('远端文件在预览期间发生变更，请重试');
      }
      if (res.snapshotReliable != snapshotReliable) {
        throw const ConnectionFailedException('远端文件快照模式在预览期间发生变更，请重试');
      }
      if (snapshotReliable && res.strongEtag != trackedEtag) {
        throw const ConnectionFailedException('远端文件版本在预览期间发生变更，请重试');
      }
      if (res.contentSha256 != null) {
        final resSha = res.contentSha256!.toLowerCase();
        if (trackedSha256 != null && resSha != trackedSha256) {
          throw const ConnectionFailedException('远端文件摘要在预览期间发生变更，请重试');
        }
        if (trackedSha256 == null && _kSha256Hex.hasMatch(resSha)) {
          trackedSha256 = resSha;
        }
      }
      if (!snapshotReliable && res.contentSha256?.toLowerCase() != trackedSha256) {
        throw const ConnectionFailedException('远端文件摘要在预览期间发生变更，请重试');
      }
      if (res.totalSizeBytes != null && res.totalSizeBytes != realSize) {
        throw const ConnectionFailedException('远端文件大小在预览期间发生变更，请重试');
      }
      final chunk = res.requireBytes();
      if (chunk.isEmpty) {
        throw const ConnectionFailedException('远端提前返回 EOF，在线预览已中止');
      }
      offset += chunk.length;
      if (offset > realSize) {
        throw const ConnectionFailedException('远端返回超出声明长度的数据，在线预览已中止');
      }
      if (offset > maxBytes) {
        final limitMb = maxBytes ~/ (1024 * 1024);
        throw PreviewSizeLimitException('文件流超出 $limitMb MB 在线预览上限');
      }
      sink.add(chunk);
      onProgress?.call(offset, realSize);
    }

    await sink.flush();
    await sink.close();
    sink = null;

    if (offset != realSize) {
      throw const ConnectionFailedException('在线预览拉取中断，请重试');
    }
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    // Verify actual bytes against any declared SHA-256 on BOTH strong and weak
    // snapshots before committing into the cache.
    if (trackedSha256 != null && _kSha256Hex.hasMatch(trackedSha256)) {
      final digest = (await sha256.bind(tempFile.openRead()).first).toString();
      if (digest != trackedSha256.toLowerCase()) {
        throw const SftpMetadataException('预览文件 SHA-256 校验失败，已清理临时缓存');
      }
    }
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }

    final finalCacheKey = cache.buildCacheKey(
      remotePath: entry.fullPath,
      sizeBytes: realSize,
      modifiedAt: meta.mtimeUnixMs != null
          ? DateTime.fromMillisecondsSinceEpoch(meta.mtimeUnixMs!)
          : entry.modifiedAt,
      identityKey: identityKey,
      strongEtag: trackedEtag,
      contentSha256: trackedSha256,
    );
    final committed = await cache.commitTempFile(finalCacheKey, tempFile);
    tempFile = null;
    return committed;
  } finally {
    try {
      await sink?.close();
    } on Object {
      // Best-effort sink close.
    }
    if (tempFile != null && await tempFile.exists()) {
      try {
        await tempFile.delete();
      } on Object {
        // Best-effort temp cleanup.
      }
    }
  }
}

/// Streams a remote file into the private [DiskLruPreviewCache] with strict size
/// guards and progress reporting so online previews (PDF / Office / ZIP) never
/// enter the user's download queue or pollute the Downloads folder.
Future<File> fetchRemoteFileToPreviewCache({
  required RemoteFileEntry entry,
  required DiskLruPreviewCache cache,
  required Future<SftpSessionLease> Function() sessionAcquirer,
  required String identityKey,
  required int maxBytes,
  void Function(int receivedBytes, int totalBytes)? onProgress,
  bool Function()? isCancelled,
}) async {
  final knownSize = entry.sizeBytes;
  if (knownSize != null && knownSize > maxBytes) {
    final limitMb = maxBytes ~/ (1024 * 1024);
    throw PreviewSizeLimitException('文件体积超过 $limitMb MB 在线预览上限，请改为下载查看');
  }

  if (knownSize != null && knownSize > 0) {
    final preKey = cache.buildCacheKey(
      remotePath: entry.fullPath,
      sizeBytes: knownSize,
      modifiedAt: entry.modifiedAt,
      identityKey: identityKey,
    );
    final cached = await cache.getFile(preKey);
    if (cached != null) {
      final entrySha = entry.contentSha256?.toLowerCase();
      if (entrySha != null && _kSha256Hex.hasMatch(entrySha)) {
        final digest =
            (await sha256.bind(cached.openRead()).first).toString().toLowerCase();
        if (digest == entrySha) {
          onProgress?.call(knownSize, knownSize);
          return cached;
        }
        await cache.evict(preKey);
      } else {
        onProgress?.call(knownSize, knownSize);
        return cached;
      }
    }
  }

  SftpSessionLease? lease;
  SftpFileHandle? handle;
  File? tempFile;
  IOSink? sink;
  try {
    lease = await sessionAcquirer();
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    handle = await lease.session.openFile(entry.fullPath, SftpOpenMode.read);
    final realSize = await handle.getSize();
    if (realSize == null || realSize < 0) {
      throw const SftpMetadataException('服务端未返回文件大小，无法启动在线预览');
    }
    if (realSize > maxBytes) {
      final limitMb = maxBytes ~/ (1024 * 1024);
      throw PreviewSizeLimitException('文件实际体积超过 $limitMb MB 在线预览上限，请改为下载查看');
    }

    final cacheKey = cache.buildCacheKey(
      remotePath: entry.fullPath,
      sizeBytes: realSize,
      modifiedAt: entry.modifiedAt,
      identityKey: identityKey,
    );
    final cachedAfterStat = await cache.getFile(cacheKey);
    if (cachedAfterStat != null) {
      onProgress?.call(realSize, realSize);
      return cachedAfterStat;
    }

    tempFile = await cache.allocateTempFile(cacheKey);
    sink = tempFile.openWrite();
    onProgress?.call(0, realSize);

    var offset = 0;
    const chunkLen = 256 * 1024;
    while (offset < realSize) {
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      final remaining = realSize - offset;
      final chunk = await handle.read(
        length: remaining < chunkLen ? remaining : chunkLen,
        offset: offset,
      );
      if (chunk.isEmpty) break;
      offset += chunk.length;
      if (offset > maxBytes) {
        final limitMb = maxBytes ~/ (1024 * 1024);
        throw PreviewSizeLimitException('文件流超出 $limitMb MB 在线预览上限');
      }
      sink.add(chunk);
      onProgress?.call(offset, realSize);
    }

    await sink.flush();
    await sink.close();
    sink = null;

    if (offset != realSize) {
      throw const ConnectionFailedException('在线预览拉取中断，请重试');
    }

    final committed = await cache.commitTempFile(cacheKey, tempFile);
    tempFile = null;
    return committed;
  } finally {
    try {
      await sink?.close();
    } on Object {
      // Best-effort sink close.
    }
    if (tempFile != null && await tempFile.exists()) {
      try {
        await tempFile.delete();
      } on Object {
        // Best-effort temp cleanup.
      }
    }
    try {
      await handle?.close();
    } on Object {
      // Best-effort handle close.
    } finally {
      lease?.release();
    }
  }
}
