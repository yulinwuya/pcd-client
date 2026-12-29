import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/utils/byte_format.dart';

/// Metadata entry for a file or directory on the remote SFTP cloud drive.
///
/// For regular files, [sizeBytes] is `null` when the server omitted size
/// attributes. Consumers must run `stat` before transfer/streaming and fail
/// closed rather than fabricating `0`.
@immutable
final class RemoteFileEntry {
  const RemoteFileEntry({
    required this.name,
    required this.fullPath,
    required this.isDirectory,
    required this.sizeBytes,
    this.modifiedAt,
    this.accessedAt,
    this.permissionsOctal,
    this.isSymlink = false,
    this.strongEtag,
    this.contentSha256,
    this.snapshotReliable = false,
  });

  final String name;
  final String fullPath;
  final bool isDirectory;
  final int? sizeBytes;
  final DateTime? modifiedAt;
  final DateTime? accessedAt;
  final String? permissionsOctal;
  final bool isSymlink;
  final String? strongEtag;
  final String? contentSha256;
  final bool snapshotReliable;

  /// Dotfiles (including `/.sftp_endpoints.json`) are hidden by default.
  bool get isHidden => name.startsWith('.');

  bool get hasKnownSize => sizeBytes != null && sizeBytes! >= 0;

  String get extension {
    if (isDirectory) return '';
    final dot = name.lastIndexOf('.');
    if (dot <= 0 || dot == name.length - 1) return '';
    return name.substring(dot + 1).toLowerCase();
  }

  String get formattedSize {
    if (isDirectory) return '--';
    final size = sizeBytes;
    if (size == null) return '未知大小';
    return formatBytes(size);
  }

  RemoteFileEntry copyWith({
    String? name,
    String? fullPath,
    bool? isDirectory,
    int? sizeBytes,
    bool clearSize = false,
    DateTime? modifiedAt,
    DateTime? accessedAt,
    String? permissionsOctal,
    bool? isSymlink,
    String? strongEtag,
    String? contentSha256,
    bool? snapshotReliable,
  }) {
    return RemoteFileEntry(
      name: name ?? this.name,
      fullPath: fullPath ?? this.fullPath,
      isDirectory: isDirectory ?? this.isDirectory,
      sizeBytes: clearSize ? null : (sizeBytes ?? this.sizeBytes),
      modifiedAt: modifiedAt ?? this.modifiedAt,
      accessedAt: accessedAt ?? this.accessedAt,
      permissionsOctal: permissionsOctal ?? this.permissionsOctal,
      isSymlink: isSymlink ?? this.isSymlink,
      strongEtag: strongEtag ?? this.strongEtag,
      contentSha256: contentSha256 ?? this.contentSha256,
      snapshotReliable: snapshotReliable ?? this.snapshotReliable,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is RemoteFileEntry &&
        other.fullPath == fullPath &&
        other.name == name &&
        other.isDirectory == isDirectory &&
        other.sizeBytes == sizeBytes &&
        other.modifiedAt == modifiedAt &&
        other.permissionsOctal == permissionsOctal &&
        other.isSymlink == isSymlink &&
        other.strongEtag == strongEtag &&
        other.contentSha256 == contentSha256 &&
        other.snapshotReliable == snapshotReliable;
  }

  @override
  int get hashCode => Object.hash(
        fullPath,
        name,
        isDirectory,
        sizeBytes,
        modifiedAt,
        permissionsOctal,
        isSymlink,
        strongEtag,
        contentSha256,
        snapshotReliable,
      );
}
