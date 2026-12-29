import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';

/// Canonical 5-tuple strong ETag emitted by `pcd_server` (`fsguard.go:892`):
/// `"v1-<dev>-<ino>-<size>-<mtime_ns>-<ctime_ns>"` (signed negative timestamps allowed).
final RegExp kCanonicalStrongEtagPattern =
    RegExp(r'^"v1-([0-9]+-[0-9]+-[0-9]+-(?:-?[0-9]+)-(?:-?[0-9]+))"$');

bool isCanonicalSourceStrongEtag(String etag) =>
    kCanonicalStrongEtagPattern.hasMatch(etag.trim());

/// Route classification exposed to upper application and UI layers.
enum PqRouteKind {
  wanFrp('WAN_FRP'),
  lanDirect('LAN_DIRECT');

  const PqRouteKind(this.wireValue);
  final String wireValue;
}

/// High-level route state exposed strictly read-only to presentation layer.
enum GatewayConnectionState {
  disconnected,
  connecting,
  lanDirect,
  wanFrp,
}

/// Verified device identity attached to authenticated sessions.
@immutable
final class AuthPrincipal {
  AuthPrincipal({
    required this.keyId,
    required this.keyLabel,
    required this.spkiVerified,
    required this.sessionExpiresUnixMs,
  }) {
    if (!spkiVerified) {
      throw StateError('Refusing AuthPrincipal without verified SPKI');
    }
  }

  final String keyId;
  final String keyLabel;
  final bool spkiVerified;
  final int sessionExpiresUnixMs;
}

/// Immutable proof handle produced only after transport verification succeeds on:
/// 1) constant-time `SERVER_SPKI_SHA256` leaf certificate pin match,
/// 2) TLS 1.3 negotiated key exchange group readback == `X25519MLKEM768`,
/// 3) server Pure FIPS 204 `ML-DSA-65` challenge signature verification.
@immutable
final class PinnedPqChannel {
  PinnedPqChannel({
    required this.endpoint,
    required this.routeKind,
    required this.verifiedSpkiSha256,
    required this.serverMldsa65Sha256,
    required this.negotiatedKexGroup,
    required this.negotiatedKexGroupId,
    required this.protocolVersion,
    required this.serverMldsaVerified,
    required this.sessionHandle,
    this.serverMldsa65Tofu = false,
  }) {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(verifiedSpkiSha256)) {
      throw ArgumentError.value(
        verifiedSpkiSha256,
        'verifiedSpkiSha256',
        'must be 64 lowercase hex chars',
      );
    }
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(serverMldsa65Sha256)) {
      throw ArgumentError.value(
        serverMldsa65Sha256,
        'serverMldsa65Sha256',
        'must be 64 lowercase hex chars',
      );
    }
    if (negotiatedKexGroup != expectedKexGroup ||
        negotiatedKexGroupId != expectedKexGroupId) {
      throw StateError(
        'Refusing PinnedPqChannel without X25519MLKEM768 (got $negotiatedKexGroup / 0x${negotiatedKexGroupId.toRadixString(16)})',
      );
    }
    if (protocolVersion != 'TLSv1_3') {
      throw StateError('Refusing PinnedPqChannel without TLSv1_3');
    }
    if (!serverMldsaVerified) {
      throw StateError('Refusing PinnedPqChannel without server ML-DSA-65 verification');
    }
  }

  static const String expectedKexGroup = 'X25519MLKEM768';
  static const int expectedKexGroupId = 0x11ec;

  final String endpoint;
  final PqRouteKind routeKind;
  final String verifiedSpkiSha256;
  final String serverMldsa65Sha256;
  final String negotiatedKexGroup;
  final int negotiatedKexGroupId;
  final String protocolVersion;
  final bool serverMldsaVerified;
  final int sessionHandle;
  final bool serverMldsa65Tofu;
}

/// Read-only snapshot published by `DriveGatewayAdapter.routeSnapshots`.
@immutable
final class GatewayRouteSnapshot {
  const GatewayRouteSnapshot({
    required this.state,
    required this.epoch,
    this.activeEndpoint,
    this.identityKey = '',
    this.isProbingLan = false,
    this.lastError,
    this.rejectedLanEndpoints = const <String>[],
    this.negotiatedKexGroup,
    this.spkiVerified = false,
    this.serverMldsaVerified = false,
    this.fsStrongSnapshot,
    this.lastSwitchedAt,
  });

  static const GatewayRouteSnapshot initial = GatewayRouteSnapshot(
    state: GatewayConnectionState.disconnected,
    epoch: 0,
  );

  final GatewayConnectionState state;
  final int epoch;
  final String? activeEndpoint;
  final String identityKey;
  final bool isProbingLan;
  final String? lastError;
  final List<String> rejectedLanEndpoints;
  final String? negotiatedKexGroup;
  final bool spkiVerified;
  final bool serverMldsaVerified;
  final bool? fsStrongSnapshot;
  final DateTime? lastSwitchedAt;

  bool get isConnected =>
      state == GatewayConnectionState.lanDirect ||
      state == GatewayConnectionState.wanFrp;
}

/// Metadata entry returned by `GET /drive/v1/fs/list` or `HEAD /drive/v1/fs/content`.
/// Null [sizeBytes] is preserved faithfully (never fabricated as 0).
@immutable
final class GatewayFileEntry {
  const GatewayFileEntry({
    required this.name,
    required this.relPath,
    required this.isDir,
    required this.sizeBytes,
    this.mtimeUnixMs,
    this.strongEtag,
    this.contentSha256,
    this.snapshotReliable = false,
  });

  final String name;
  final String relPath;
  final bool isDir;
  final int? sizeBytes;
  final int? mtimeUnixMs;
  final String? strongEtag;
  final String? contentSha256;
  final bool snapshotReliable;

  static GatewayFileEntry fromJson(Map<String, dynamic> json) {
    final name = json['name'];
    final relPath = json['rel_path'];
    final isDir = json['is_dir'];
    if (name is! String || relPath is! String || isDir is! bool) {
      throw const FormatException('Malformed directory entry metadata');
    }
    final sizeRaw = json['size_bytes'];
    if (sizeRaw != null && (sizeRaw is! int || sizeRaw < 0)) {
      throw const FormatException('Invalid size_bytes in directory entry');
    }
    final mtimeRaw = json['mtime_unix_ms'];
    if (mtimeRaw != null && mtimeRaw is! int) {
      throw const FormatException('Invalid mtime_unix_ms in directory entry');
    }
    final etagRaw = json['strong_etag'];
    final shaRaw = json['content_sha256'];
    String? validatedSha;
    if (shaRaw != null) {
      if (shaRaw is! String) {
        throw const FormatException('Invalid content_sha256 type in directory entry');
      }
      final normSha = shaRaw.trim().toLowerCase();
      if (normSha.isNotEmpty) {
        if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normSha)) {
          throw const FormatException('Malformed content_sha256 in directory entry');
        }
        validatedSha = normSha;
      } else {
        throw const FormatException('Empty content_sha256 string in directory entry');
      }
    }
    final reliableRaw = json['snapshot_reliable'];
    return GatewayFileEntry(
      name: name,
      relPath: relPath,
      isDir: isDir,
      sizeBytes: sizeRaw as int?,
      mtimeUnixMs: mtimeRaw as int?,
      strongEtag: etagRaw is String && etagRaw.isNotEmpty ? etagRaw : null,
      contentSha256: validatedSha,
      snapshotReliable: reliableRaw is bool ? reliableRaw : false,
    );
  }

  /// Converts to the UI file model without fabricating missing [sizeBytes],
  /// enforcing single-segment child filename and normalized path containment.
  RemoteFileEntry toRemoteFileEntry({String? expectedParentDir}) {
    if (name.isEmpty ||
        name == '.' ||
        name == '..' ||
        name.contains('/') ||
        name.contains('\\') ||
        name.contains('\u0000')) {
      throw FormatException('Invalid directory entry name: $name');
    }
    final normalizedPath = normalizeRemotePath(relPath);
    if (normalizedPath == '/' || remoteBaseName(normalizedPath) != name) {
      throw FormatException('Directory entry path mismatch: $relPath vs $name');
    }
    if (expectedParentDir != null) {
      final normParent = normalizeRemotePath(expectedParentDir);
      final expectedPath = joinRemoteRawChild(normParent, name);
      if (normalizedPath != expectedPath) {
        throw FormatException(
          'Directory entry escaped parent $normParent: $relPath',
        );
      }
    }
    return RemoteFileEntry(
      name: name,
      fullPath: normalizedPath,
      isDirectory: isDir,
      sizeBytes: sizeBytes,
      modifiedAt: mtimeUnixMs != null
          ? DateTime.fromMillisecondsSinceEpoch(mtimeUnixMs!)
          : null,
      strongEtag: strongEtag,
      contentSha256: contentSha256,
      snapshotReliable: snapshotReliable,
    );
  }
}

/// System discovery response from `GET /drive/v1/system/endpoints`.
@immutable
final class SystemEndpointsInfo {
  const SystemEndpointsInfo({
    required this.lanEndpoints,
    required this.serverSpkiSha256,
    required this.serverMldsa65Sha256,
    required this.fsStrongSnapshot,
  });

  final List<String> lanEndpoints;
  final String serverSpkiSha256;
  final String serverMldsa65Sha256;
  final bool fsStrongSnapshot;
}

/// Maximum safe Unix epoch millisecond value accepted for key timestamps
/// (Year 3000-01-01T00:00:00Z, strictly within Dart DateTime's safe range).
const int kMaxSafeUnixMs = 32503680000000;

/// Maximum accepted lifetime for a `single` web key (12 hours + 60 s clock slack).
const int kMaxSingleWebKeyTtlMs = 12 * 3600 * 1000 + 60000;

/// Returns whether [value] is a valid positive Unix millisecond timestamp.
bool isValidPositiveUnixMs(int value) => value > 0 && value <= kMaxSafeUnixMs;

/// Returns whether a `single` web key's expiration falls strictly after
/// [createdUnixMs] and within the 12-hour (+60 s slack) maximum TTL window.
bool isValidSingleWebKeyExpiry({
  required int createdUnixMs,
  required int expiresUnixMs,
}) =>
    isValidPositiveUnixMs(expiresUnixMs) &&
    expiresUnixMs > createdUnixMs &&
    (expiresUnixMs - createdUnixMs) <= kMaxSingleWebKeyTtlMs;

/// Authorized peer device or web key record from `GET /drive/v1/keys`.
@immutable
final class DeviceKeyRecord {
  const DeviceKeyRecord({
    required this.keyId,
    required this.keyLabel,
    required this.ed25519PubB64,
    this.mldsa65PubB64,
    required this.createdUnixMs,
    this.keyKind = kAppPqcKeyKind,
    this.scope = kAppFullKeyScope,
    this.ttlMode = kPersistentKeyTtlMode,
    this.expiresUnixMs = 0,
  });

  final String keyId;
  final String keyLabel;
  final String ed25519PubB64;
  final String? mldsa65PubB64;
  final int createdUnixMs;
  final String keyKind;
  final String scope;
  final String ttlMode;
  final int expiresUnixMs;

  bool get isWebKey => keyKind == kWebEd25519KeyKind;
  bool get isSingleTtl => ttlMode == kSingleKeyTtlMode;
  bool get isWebUploadOnly => scope == kWebUploadKeyScope;

  static DeviceKeyRecord fromJson(Map<String, dynamic> json) {
    final keyId = json['key_id'];
    final keyLabel = json['key_label'];
    final edPub = json['ed25519_pub'];
    final mlPub = json['mldsa65_pub'];
    final created = json['created_unix_ms'];
    final keyKindRaw = json['key_kind'];
    final scopeRaw = json['scope'];
    final ttlModeRaw = json['ttl_mode'];
    final expiresRaw = json['expires_unix_ms'];
    if (keyId is! String ||
        keyLabel is! String ||
        edPub is! String ||
        created is! int ||
        !isValidPositiveUnixMs(created)) {
      throw const FormatException('Malformed device key record');
    }
    if (keyKindRaw != null && keyKindRaw is! String) {
      throw const FormatException('Invalid key_kind in device key record');
    }
    final keyKind = (keyKindRaw as String?) ?? kAppPqcKeyKind;

    if (keyKind == kAppPqcKeyKind) {
      if (mlPub is! String) {
        throw const FormatException('Malformed app_pqc mldsa65_pub');
      }
      if (scopeRaw != null && scopeRaw is! String) {
        throw const FormatException('Invalid scope in app_pqc key record');
      }
      if (ttlModeRaw != null && ttlModeRaw is! String) {
        throw const FormatException('Invalid ttl_mode in app_pqc key record');
      }
      if (expiresRaw != null && expiresRaw is! int) {
        throw const FormatException(
          'Invalid expires_unix_ms in app_pqc key record',
        );
      }
      final scope = (scopeRaw as String?) ?? kAppFullKeyScope;
      final ttlMode = (ttlModeRaw as String?) ?? kPersistentKeyTtlMode;
      final expiresUnixMs = (expiresRaw as int?) ?? 0;
      if (scope != kAppFullKeyScope ||
          ttlMode != kPersistentKeyTtlMode ||
          expiresUnixMs != 0) {
        throw const FormatException('Invalid metadata for app_pqc key record');
      }
      if (!verifyDeviceKeyIdMatchesPubs(
        declaredKeyId: keyId,
        ed25519PubB64: edPub,
        mldsa65PubB64: mlPub,
      )) {
        throw const FormatException(
          'Device key record key_id does not match canonical SHA-256 derivation',
        );
      }
      return DeviceKeyRecord(
        keyId: keyId,
        keyLabel: keyLabel,
        ed25519PubB64: edPub,
        mldsa65PubB64: mlPub,
        createdUnixMs: created,
        keyKind: keyKind,
        scope: scope,
        ttlMode: ttlMode,
        expiresUnixMs: expiresUnixMs,
      );
    }

    if (keyKind == kWebEd25519KeyKind) {
      if (mlPub != null && (mlPub is! String || mlPub.isNotEmpty)) {
        throw const FormatException(
          'web_ed25519 key record must have empty mldsa65_pub',
        );
      }
      if (scopeRaw is! String ||
          (scopeRaw != kWebUploadKeyScope && scopeRaw != kWebRwKeyScope)) {
        throw const FormatException('Invalid scope for web_ed25519 key record');
      }
      if (ttlModeRaw is! String ||
          (ttlModeRaw != kSingleKeyTtlMode &&
              ttlModeRaw != kPersistentKeyTtlMode)) {
        throw const FormatException(
          'Missing or invalid ttl_mode for web_ed25519 key record',
        );
      }
      if (expiresRaw is! int) {
        throw const FormatException(
          'Missing or invalid expires_unix_ms for web_ed25519 key record',
        );
      }
      if (ttlModeRaw == kSingleKeyTtlMode) {
        if (!isValidSingleWebKeyExpiry(
          createdUnixMs: created,
          expiresUnixMs: expiresRaw,
        )) {
          throw const FormatException(
            'single web_ed25519 key requires valid expires_unix_ms within 12h of creation',
          );
        }
      } else if (expiresRaw != 0) {
        throw const FormatException(
          'persistent web_ed25519 key must have expires_unix_ms == 0',
        );
      }
      if (!verifyWebKeyIdMatchesPub(
        declaredKeyId: keyId,
        ed25519PubB64: edPub,
      )) {
        throw const FormatException(
          'Web key record key_id does not match canonical SHA-256 derivation',
        );
      }
      return DeviceKeyRecord(
        keyId: keyId,
        keyLabel: keyLabel,
        ed25519PubB64: edPub,
        mldsa65PubB64: null,
        createdUnixMs: created,
        keyKind: keyKind,
        scope: scopeRaw,
        ttlMode: ttlModeRaw,
        expiresUnixMs: expiresRaw,
      );
    }

    throw FormatException('Unknown key_kind in device key record: $keyKind');
  }
}

/// Read-only browser share link metadata from `/drive/v1/shares`.
///
/// Note: `share_url_path` is emitted strictly at creation time (`POST /drive/v1/shares`)
/// and omitted by stored records returned from `GET /drive/v1/shares` (`store.go:69-82`).
@immutable
final class ShareLinkRecord {
  const ShareLinkRecord({
    required this.shareId,
    this.shareUrlPath,
    this.targetPath,
    this.fileName,
    this.fileSize,
    required this.expiresUnixMs,
    required this.remainingDownloads,
    this.maxDownloads,
  });

  final String shareId;
  final String? shareUrlPath;
  final String? targetPath;
  final String? fileName;
  final int? fileSize;
  final int expiresUnixMs;
  final int remainingDownloads;
  final int? maxDownloads;

  static ShareLinkRecord fromJson(
    Map<String, dynamic> json, {
    bool requireShareUrlPath = false,
  }) {
    final shareId = json['share_id'];
    final shareUrlPath = json['share_url_path'];
    final expires = json['expires_unix_ms'];
    final remaining = json['remaining_downloads'];
    if (shareId is! String ||
        shareId.isEmpty ||
        expires is! int ||
        remaining is! int ||
        remaining < 0) {
      throw const FormatException('Malformed share link record');
    }
    if (requireShareUrlPath &&
        (shareUrlPath is! String || !shareUrlPath.startsWith('/drive/s/'))) {
      throw const FormatException('Missing share_url_path in create share response');
    }
    if (shareUrlPath != null && shareUrlPath is! String) {
      throw const FormatException('Invalid share_url_path type');
    }
    final targetPath = json['target_path'];
    final fileName = json['file_name'];
    final fileSize = json['file_size'];
    final maxDl = json['max_downloads'];
    return ShareLinkRecord(
      shareId: shareId,
      shareUrlPath: shareUrlPath as String?,
      targetPath: targetPath is String ? targetPath : null,
      fileName: fileName is String ? fileName : null,
      fileSize: fileSize is int ? fileSize : null,
      expiresUnixMs: expires,
      remainingDownloads: remaining,
      maxDownloads: maxDl is int ? maxDl : null,
    );
  }
}

enum OfflineDownloadSourceKind {
  uri('uri'),
  torrent('torrent');

  const OfflineDownloadSourceKind(this.wireValue);
  final String wireValue;
}

@immutable
final class OfflineDownloadRequest {
  const OfflineDownloadRequest({
    required this.sourceKind,
    required this.targetDir,
    this.uri,
    this.torrentBase64,
    this.optionalFilename,
  });

  final OfflineDownloadSourceKind sourceKind;
  final String targetDir;
  final String? uri;
  final String? torrentBase64;
  final String? optionalFilename;

  Map<String, Object?> toJson() => <String, Object?>{
        'source_kind': sourceKind.wireValue,
        if (uri != null && uri!.isNotEmpty) 'uri': uri,
        if (torrentBase64 != null && torrentBase64!.isNotEmpty)
          'torrent_base64': torrentBase64,
        'target_dir': targetDir,
        if (optionalFilename != null && optionalFilename!.isNotEmpty)
          'optional_filename': optionalFilename,
      };
}

enum ServerTaskKind {
  clientUpload('client_upload'),
  offlineDownload('offline_download');

  const ServerTaskKind(this.wireValue);
  final String wireValue;

  static ServerTaskKind parse(String raw) {
    return switch (raw) {
      'client_upload' => ServerTaskKind.clientUpload,
      'offline_download' => ServerTaskKind.offlineDownload,
      _ => throw FormatException('Unknown task_kind: $raw'),
    };
  }
}

enum ServerTaskStatus {
  active('active'),
  paused('paused'),
  failed('failed');

  const ServerTaskStatus(this.wireValue);
  final String wireValue;

  static ServerTaskStatus parse(String raw) {
    return switch (raw) {
      'active' => ServerTaskStatus.active,
      'paused' => ServerTaskStatus.paused,
      'failed' => ServerTaskStatus.failed,
      _ => throw FormatException('Unknown task status: $raw'),
    };
  }
}

/// Unified task ledger entry returned by `GET /drive/v1/tasks`.
/// Preserves nullable byte counts rather than fabricating 0 or 0%.
/// Offline download tasks emit `chunk_bytes: 0` on the Go server, which maps to `null`.
@immutable
final class ServerTaskRecord {
  const ServerTaskRecord({
    required this.taskId,
    required this.taskKind,
    required this.keyId,
    required this.keyLabel,
    required this.targetPath,
    required this.totalBytes,
    required this.transferredBytes,
    this.chunkBytes,
    this.receivedBitmapB64,
    required this.status,
    this.errorMessage,
    required this.updatedUnixMs,
  });

  final String taskId;
  final ServerTaskKind taskKind;
  final String keyId;
  final String keyLabel;
  final String targetPath;
  final int? totalBytes;
  final int? transferredBytes;
  final int? chunkBytes;
  final String? receivedBitmapB64;
  final ServerTaskStatus status;
  final String? errorMessage;
  final int updatedUnixMs;

  static ServerTaskRecord fromJson(Map<String, dynamic> json) {
    final taskId = json['task_id'];
    final taskKindRaw = json['task_kind'];
    final keyId = json['key_id'];
    final keyLabel = json['key_label'];
    final targetPath = json['target_path'];
    final statusRaw = json['status'];
    final updated = json['updated_unix_ms'];
    if (taskId is! String ||
        taskKindRaw is! String ||
        keyId is! String ||
        keyLabel is! String ||
        targetPath is! String ||
        statusRaw is! String ||
        updated is! int) {
      throw const FormatException('Malformed server task record');
    }
    final kind = ServerTaskKind.parse(taskKindRaw);
    final total = json['total_bytes'];
    final transferred = json['transferred_bytes'];
    final chunkRaw = json['chunk_bytes'];
    if (total != null && (total is! int || total < 0)) {
      throw const FormatException('Invalid total_bytes in task record');
    }
    if (transferred != null && (transferred is! int || transferred < 0)) {
      throw const FormatException('Invalid transferred_bytes in task record');
    }
    int? parsedChunk;
    if (chunkRaw != null) {
      if (chunkRaw is! int || chunkRaw < 0) {
        throw const FormatException('Invalid chunk_bytes in task record');
      }
      if (chunkRaw == 0) {
        if (kind == ServerTaskKind.clientUpload) {
          throw const FormatException('client_upload task must have positive chunk_bytes');
        }
        parsedChunk = null;
      } else {
        parsedChunk = chunkRaw;
      }
    }
    final bitmapRaw = json['received_bitmap_b64'];
    if (bitmapRaw != null && bitmapRaw is! String) {
      throw const FormatException(
        'Invalid received_bitmap_b64 type in task record',
      );
    }
    return ServerTaskRecord(
      taskId: taskId,
      taskKind: kind,
      keyId: keyId,
      keyLabel: keyLabel,
      targetPath: targetPath,
      totalBytes: total as int?,
      transferredBytes: transferred as int?,
      chunkBytes: parsedChunk,
      receivedBitmapB64: bitmapRaw as String?,
      status: ServerTaskStatus.parse(statusRaw),
      errorMessage:
          json['error_message'] is String ? json['error_message'] as String : null,
      updatedUnixMs: updated,
    );
  }
}

/// Device dual-key bundle generated by Rust core (`Ed25519` + `ML-DSA-65`).
/// `toString()` never leaks seed bytes.
@immutable
final class DevicePqcKeyBundle {
  const DevicePqcKeyBundle({
    required this.keyId,
    required this.ed25519SeedB64,
    required this.ed25519PubB64,
    required this.mldsa65SeedB64,
    required this.mldsa65PubB64,
  });

  final String keyId;
  final String ed25519SeedB64;
  final String ed25519PubB64;
  final String mldsa65SeedB64;
  final String mldsa65PubB64;

  @override
  String toString() => 'DevicePqcKeyBundle(keyId: $keyId)';
}

/// Descriptor returned for safe `127.0.0.1` loopback media preview streaming.
@immutable
final class GatewayPreviewStreamHandle {
  const GatewayPreviewStreamHandle({
    required this.token,
    required this.url,
    required this.remotePath,
    required this.sizeBytes,
    required this.contentType,
  });

  final String token;
  final Uri url;
  final String remotePath;
  final int sizeBytes;
  final String contentType;
}

/// Result of a single HTTP `Range` / `If-Range` read.
@immutable
final class GatewayRangeReadResult {
  GatewayRangeReadResult({
    required this.statusCode,
    this.bytes,
    this.strongEtag,
    this.contentRange,
    this.contentSha256,
    this.snapshotReliable = true,
    this.totalSizeBytes,
    this.bodySkippedOversized = false,
  }) {
    if (!bodySkippedOversized && bytes == null) {
      throw ArgumentError('bytes must be non-null unless bodySkippedOversized is true');
    }
    if (bodySkippedOversized && bytes != null) {
      throw ArgumentError('bytes must be null when bodySkippedOversized is true');
    }
  }

  final int statusCode;
  final Uint8List? bytes;
  final String? strongEtag;
  final String? contentRange;
  final String? contentSha256;
  final bool snapshotReliable;
  final int? totalSizeBytes;
  final bool bodySkippedOversized;

  Uint8List requireBytes() {
    final data = bytes;
    if (data == null || bodySkippedOversized) {
      throw StateError('Range read payload was skipped (oversized If-Range 200)');
    }
    return data;
  }
}

/// Result of `POST /drive/v1/uploads`.
@immutable
final class UploadSessionInit {
  const UploadSessionInit({
    required this.uploadId,
    required this.chunkBytes,
    required this.totalChunks,
    required this.receivedBitmapB64,
  });

  final String uploadId;
  final int chunkBytes;
  final int totalChunks;
  final String receivedBitmapB64;
}

/// Response returned by `GET /drive/v1/fs/thumbnail` carrying verifiable
/// source-version headers alongside compressed JPEG bytes.
@immutable
final class GatewayThumbnailResult {
  const GatewayThumbnailResult({
    required this.bytes,
    this.strongEtag,
    this.snapshotReliable = false,
  });

  final Uint8List bytes;
  final String? strongEtag;
  final bool snapshotReliable;
}

/// Outcome of an atomic crash-safe `rotateOwnDeviceKey` execution (`wire_protocol_v1.md` §5.1).
@immutable
final class DeviceKeyRotationResult {
  const DeviceKeyRotationResult({
    required this.oldKeyId,
    required this.newBundle,
    required this.newKeyRecord,
    required this.oldKeyDeleted,
    required this.routeSnapshot,
    this.oldKeyDeletionDeferred = false,
  });

  final String oldKeyId;
  final DevicePqcKeyBundle newBundle;
  final DeviceKeyRecord newKeyRecord;
  final bool oldKeyDeleted;
  final bool oldKeyDeletionDeferred;
  final GatewayRouteSnapshot routeSnapshot;
}
