import 'dart:io';
import 'dart:typed_data';

import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';

/// Protocol-agnostic facade exposed to presentation layer.
/// Presentation widgets must depend solely on this interface and never import
/// `dartssh2`, `sftp_transport.dart`, or raw HTTP route literals.
abstract interface class DriveGatewayAdapter {
  // ---- Read-only route & identity state ----
  GatewayRouteSnapshot get routeSnapshot;
  Stream<GatewayRouteSnapshot> get routeSnapshots;
  /// Emits `(oldIdentityKey, newIdentityKey)` strictly after a verified
  /// same-server `rotateOwnDeviceKey` swap so queued/paused transfers rebind.
  Stream<({String oldIdentityKey, String newIdentityKey})> get identityRotations;
  AuthPrincipal? get currentPrincipal;
  PinnedPqChannel? get activeChannel;

  // ---- Connection & security lifecycle ----
  Future<GatewayRouteSnapshot> connect({
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  });

  /// Connects using an in-memory temporary handshake key bundle strictly for QR
  /// onboarding (`wire_protocol_v1.md` §5.4). Never persists the temporary bundle
  /// to `SecureKeyStore`, and requires both `serverSpkiSha256` and
  /// `expectedServerMldsa65Sha256`.
  Future<GatewayRouteSnapshot> connectWithTemporaryBundle({
    required DevicePqcKeyBundle temporaryBundle,
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    required String expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  });

  /// Atomic crash-safe key rotation (`wire_protocol_v1.md` §5.1):
  /// generate new dual key in Rust -> POST new key -> handshake-verify new key ->
  /// invoke [persistNewBundle] atomically -> smoothly swap active session/leases ->
  /// DELETE old key (404 treated as idempotent success).
  Future<DeviceKeyRotationResult> rotateOwnDeviceKey({
    required String keyLabel,
    required Future<void> Function(DevicePqcKeyBundle newBundle) persistNewBundle,
    Future<void> Function(DevicePqcKeyBundle newBundle)? rollbackPersistedBundle,
    void Function(String spkiSha256, String oldKeyId, String newKeyId)?
        onRotationPairReady,
  });

  Future<GatewayRouteSnapshot> handleNetworkOrIpChange();

  Future<PinnedPqChannel?> failoverAndReconnect();

  /// Immediately stops the loopback range proxy, closes all TLS/TCP sockets,
  /// and calls Rust `pcd_zeroize_all()`.
  Future<void> lockAndZeroize();

  Future<void> dispose();

  // ---- System discovery ----
  /// Reads `/drive/v1/system/endpoints`.
  /// Pass [persistLanCache] = `true` strictly at the two minimal refresh
  /// triggers: WAN_FRP connect/reconnect and before opening pairing QR.
  Future<SystemEndpointsInfo> fetchSystemEndpoints({
    bool persistLanCache = false,
  });

  // ---- Directory & file CRUD ----
  Future<List<GatewayFileEntry>> listDirectory(String path);
  Future<GatewayFileEntry> stat(String path);

  /// Fetches a server-compressed JPEG thumbnail (`max_px=480&q=72`) along with
  /// source-version binding headers.
  /// Returns `null` strictly when unsupported (`415`) or absent (`404`) so
  /// callers can fall back to size-bounded local downsampling.
  Future<GatewayThumbnailResult?> fetchThumbnail(
    String path, {
    int maxPx = 480,
    int quality = 72,
  });

  Future<void> createDirectory(String path);
  Future<void> renameEntry(String fromPath, String toPath);
  Future<void> deleteEntry(String path);

  // ---- Content, safe loopback preview & cross-net resumable transfer ----
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  });

  Future<void> uploadSmallFile({
    required String path,
    required Uint8List bytes,
    required String contentSha256Hex,
  });

  Future<UploadSessionInit> initChunkedUpload({
    required String targetPath,
    required int totalBytes,
    required int chunkBytes,
    required String expectedSha256Hex,
  });

  Future<void> uploadChunk({
    required String uploadId,
    required int chunkIndex,
    required Uint8List bytes,
    required String chunkSha256Hex,
  });

  Future<void> completeChunkedUpload(String uploadId);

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
  });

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
  });

  Future<GatewayPreviewStreamHandle> registerPreviewStream({
    required String remotePath,
    required String filename,
    required int sizeBytes,
    String? contentType,
    String? expectedStrongEtag,
    String? expectedContentSha256,
  });

  void revokePreviewStream(String token);
  Future<void> stopAllPreviewStreams();

  // ---- Offline downloads (`POST /drive/v1/downloads`) ----
  Future<ServerTaskRecord> submitOfflineDownload(OfflineDownloadRequest request);

  // ---- Cross-device incomplete tasks (`/drive/v1/tasks`) ----
  Future<List<ServerTaskRecord>> listTasks();
  Future<void> pauseTask(String taskId);
  Future<void> resumeTask(String taskId);
  Future<void> deleteTask(String taskId);

  // ---- Read-only browser share links (`/drive/v1/shares`) ----
  Future<ShareLinkRecord> createShare({
    required String targetPath,
    required int ttlSeconds,
    required int maxDownloads,
  });
  Future<List<ShareLinkRecord>> listShares();
  Future<void> revokeShare(String shareId);

  // ---- Peer device keys & web keys (`/drive/v1/keys`) ----
  Future<List<DeviceKeyRecord>> listDeviceKeys({bool includeWeb = false});
  Future<DeviceKeyRecord> addDeviceKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String mldsa65PubB64,
  });
  Future<DeviceKeyRecord> addWebKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String scope,
    required String ttlMode,
  });
  Future<void> deleteDeviceKey(String keyId);
}
