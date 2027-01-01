import 'package:flutter/foundation.dart';

enum TransferDirection { upload, download }

enum TransferStatus {
  queued,
  running,
  paused,
  completed,
  failed,
  cancelled,
}

@immutable
final class TransferTask {
  const TransferTask({
    required this.id,
    required this.direction,
    required this.fileName,
    required this.remotePath,
    required this.localPath,
    required this.totalBytes,
    required this.transferredBytes,
    required this.speedBytesPerSecond,
    required this.status,
    required this.createdAt,
    this.identityKey = '',
    this.remoteModifiedAtMillis,
    this.errorMessage,
    this.completedAt,
    this.deleteLocalSourceOnFinish = false,
    this.serverUploadId,
    this.uploadSourceSha256Hex,
    this.expectedContentSha256Hex,
    this.destinationTreeUri,
    this.destinationDisplayName = '',
    this.stagingPath,
  });

  final String id;
  final TransferDirection direction;
  final String fileName;
  final String remotePath;
  final String localPath;
  final int? totalBytes;
  final int transferredBytes;
  final double speedBytesPerSecond;
  final TransferStatus status;
  final DateTime createdAt;
  final String identityKey;
  final int? remoteModifiedAtMillis;
  final String? errorMessage;
  final DateTime? completedAt;
  final bool deleteLocalSourceOnFinish;
  final String? serverUploadId;
  final String? uploadSourceSha256Hex;
  final String? expectedContentSha256Hex;
  final String? destinationTreeUri;
  final String destinationDisplayName;
  final String? stagingPath;

  double get progress {
    final total = totalBytes;
    if (total == null || total <= 0) {
      return status == TransferStatus.completed ? 1.0 : 0.0;
    }
    final ratio = transferredBytes / total;
    if (ratio < 0) return 0.0;
    if (ratio > 1) return 1.0;
    return ratio;
  }

  bool get isActive =>
      status == TransferStatus.queued ||
      status == TransferStatus.running ||
      status == TransferStatus.paused;

  bool get isFinished =>
      status == TransferStatus.completed ||
      status == TransferStatus.failed ||
      status == TransferStatus.cancelled;

  /// Entries shown in the local actionable queue (`queued`, `running`,
  /// `paused`, and `failed` awaiting retry or cancellation).
  bool get isActionableLocal => isActive || status == TransferStatus.failed;

  /// Terminal local history entries (`completed` and `cancelled`).
  bool get isHistoryRecord =>
      status == TransferStatus.completed || status == TransferStatus.cancelled;

  TransferTask copyWith({
    String? fileName,
    String? localPath,
    int? totalBytes,
    bool clearTotalBytes = false,
    int? transferredBytes,
    double? speedBytesPerSecond,
    TransferStatus? status,
    String? identityKey,
    String? errorMessage,
    bool clearError = false,
    DateTime? completedAt,
    bool clearCompletedAt = false,
    String? serverUploadId,
    bool clearServerUploadId = false,
    String? uploadSourceSha256Hex,
    bool clearUploadSourceSha256 = false,
    String? expectedContentSha256Hex,
    String? destinationDisplayName,
  }) {
    return TransferTask(
      id: id,
      direction: direction,
      fileName: fileName ?? this.fileName,
      remotePath: remotePath,
      localPath: localPath ?? this.localPath,
      totalBytes: clearTotalBytes ? null : (totalBytes ?? this.totalBytes),
      transferredBytes: transferredBytes ?? this.transferredBytes,
      speedBytesPerSecond: speedBytesPerSecond ?? this.speedBytesPerSecond,
      status: status ?? this.status,
      createdAt: createdAt,
      identityKey: identityKey ?? this.identityKey,
      remoteModifiedAtMillis: remoteModifiedAtMillis,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
      completedAt: clearCompletedAt ? null : (completedAt ?? this.completedAt),
      deleteLocalSourceOnFinish: deleteLocalSourceOnFinish,
      serverUploadId:
          clearServerUploadId ? null : (serverUploadId ?? this.serverUploadId),
      uploadSourceSha256Hex: clearUploadSourceSha256
          ? null
          : (uploadSourceSha256Hex ?? this.uploadSourceSha256Hex),
      expectedContentSha256Hex:
          expectedContentSha256Hex ?? this.expectedContentSha256Hex,
      destinationTreeUri: destinationTreeUri,
      destinationDisplayName:
          destinationDisplayName ?? this.destinationDisplayName,
      stagingPath: stagingPath,
    );
  }
}
