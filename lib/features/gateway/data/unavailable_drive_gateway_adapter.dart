import 'dart:io';
import 'dart:typed_data';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';

/// Fail-closed fallback [DriveGatewayAdapter] used strictly when the native
/// `libpcd_pqc_core.so` library is unavailable on the current host platform
/// (for example, desktop widget test runs without `PCD_PQC_CORE_LIB`).
///
/// Never fabricates dummy data or fake success responses.
final class UnavailableDriveGatewayAdapter implements DriveGatewayAdapter {
  const UnavailableDriveGatewayAdapter([
    this.reason = '安全传输核心尚未在当前环境加载',
  ]);

  final String reason;

  Never _fail() => throw PqcCoreException(
        errorCode: 'CORE_UNAVAILABLE',
        message: reason,
      );

  @override
  GatewayRouteSnapshot get routeSnapshot => GatewayRouteSnapshot(
        state: GatewayConnectionState.disconnected,
        epoch: 0,
        lastError: reason,
      );

  @override
  Stream<GatewayRouteSnapshot> get routeSnapshots =>
      const Stream<GatewayRouteSnapshot>.empty();

  @override
  Stream<({String oldIdentityKey, String newIdentityKey})>
      get identityRotations =>
          const Stream<({String oldIdentityKey, String newIdentityKey})>.empty();

  @override
  AuthPrincipal? get currentPrincipal => null;

  @override
  PinnedPqChannel? get activeChannel => null;

  @override
  Future<GatewayRouteSnapshot> connect({
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  }) async =>
      _fail();

  @override
  Future<GatewayRouteSnapshot> connectWithTemporaryBundle({
    required DevicePqcKeyBundle temporaryBundle,
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    required String expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  }) async =>
      _fail();

  @override
  Future<DeviceKeyRotationResult> rotateOwnDeviceKey({
    required String keyLabel,
    required Future<void> Function(DevicePqcKeyBundle newBundle) persistNewBundle,
    Future<void> Function(DevicePqcKeyBundle newBundle)? rollbackPersistedBundle,
    void Function(String spkiSha256, String oldKeyId, String newKeyId)?
        onRotationPairReady,
  }) async =>
      _fail();

  @override
  Future<GatewayRouteSnapshot> handleNetworkOrIpChange() async => routeSnapshot;

  @override
  Future<PinnedPqChannel?> failoverAndReconnect() async => null;

  @override
  Future<void> lockAndZeroize() async {}

  @override
  Future<void> dispose() async {}

  @override
  Future<SystemEndpointsInfo> fetchSystemEndpoints({
    bool persistLanCache = false,
  }) async =>
      _fail();

  @override
  Future<List<GatewayFileEntry>> listDirectory(String path) async => _fail();

  @override
  Future<GatewayFileEntry> stat(String path) async => _fail();

  @override
  Future<GatewayThumbnailResult?> fetchThumbnail(
    String path, {
    int maxPx = 480,
    int quality = 72,
  }) async =>
      _fail();

  @override
  Future<void> createDirectory(String path) async => _fail();

  @override
  Future<void> renameEntry(String fromPath, String toPath) async => _fail();

  @override
  Future<void> deleteEntry(String path) async => _fail();

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async =>
      _fail();

  @override
  Future<void> uploadSmallFile({
    required String path,
    required Uint8List bytes,
    required String contentSha256Hex,
  }) async =>
      _fail();

  @override
  Future<UploadSessionInit> initChunkedUpload({
    required String targetPath,
    required int totalBytes,
    required int chunkBytes,
    required String expectedSha256Hex,
  }) async =>
      _fail();

  @override
  Future<void> uploadChunk({
    required String uploadId,
    required int chunkIndex,
    required Uint8List bytes,
    required String chunkSha256Hex,
  }) async =>
      _fail();

  @override
  Future<void> completeChunkedUpload(String uploadId) async => _fail();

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
  }) async =>
      _fail();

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
  }) async =>
      _fail();

  @override
  Future<GatewayPreviewStreamHandle> registerPreviewStream({
    required String remotePath,
    required String filename,
    required int sizeBytes,
    String? contentType,
    String? expectedStrongEtag,
    String? expectedContentSha256,
  }) async =>
      _fail();

  @override
  void revokePreviewStream(String token) {}

  @override
  Future<void> stopAllPreviewStreams() async {}

  @override
  Future<ServerTaskRecord> submitOfflineDownload(
    OfflineDownloadRequest request,
  ) async =>
      _fail();

  @override
  Future<List<ServerTaskRecord>> listTasks() async => _fail();

  @override
  Future<void> pauseTask(String taskId) async => _fail();

  @override
  Future<void> resumeTask(String taskId) async => _fail();

  @override
  Future<void> deleteTask(String taskId) async => _fail();

  @override
  Future<ShareLinkRecord> createShare({
    required String targetPath,
    required int ttlSeconds,
    required int maxDownloads,
  }) async =>
      _fail();

  @override
  Future<List<ShareLinkRecord>> listShares() async => _fail();

  @override
  Future<void> revokeShare(String shareId) async => _fail();

  @override
  Future<List<DeviceKeyRecord>> listDeviceKeys({bool includeWeb = false}) async =>
      _fail();

  @override
  Future<DeviceKeyRecord> addDeviceKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String mldsa65PubB64,
  }) async =>
      _fail();

  @override
  Future<DeviceKeyRecord> addWebKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String scope,
    required String ttlMode,
  }) async =>
      _fail();

  @override
  Future<void> deleteDeviceKey(String keyId) async => _fail();
}
