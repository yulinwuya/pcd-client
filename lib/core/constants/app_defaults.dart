/// Default configuration constants for personal private cloud drive.
final class AppDefaults {
  const AppDefaults._();

  static const String appName = '私有云盘';
  static const String packageName = 'com.junlin.sftp_cloud_drive';

  /// Default username for legacy upgrade compatibility only.
  static const String defaultUsername = 'junlin';

  /// Legacy expected server Ed25519 host key fingerprint (SHA256 without '=').
  /// Empty by default so legacy connections fail closed until explicitly configured.
  /// New PQC channels verify `SERVER_SPKI_SHA256` and `ML-DSA-65` exclusively.
  static const String defaultHostKeyFingerprint = '';

  /// Root directory inside virtual sandbox.
  static const String remoteRootPath = '/';

  /// Legacy metadata file path kept for backwards compatibility tests.
  static const String endpointsManifestPath = '/.sftp_endpoints.json';

  /// Timeout for probing cached LAN endpoints (Step A).
  static const Duration cachedLanProbeTimeout = Duration(milliseconds: 350);

  /// Timeout for probing newly discovered LAN endpoints (Step D).
  static const Duration discoveredLanProbeTimeout = Duration(milliseconds: 400);

  /// Timeout for FRP bootstrap relay handshake (Step B).
  static const Duration frpConnectTimeout = Duration(seconds: 8);

  /// Timeout for silent manifest fetch and metadata reads.
  static const Duration metadataReadTimeout = Duration(seconds: 4);

  /// Debounce window before re-running connection discovery after network change.
  static const Duration networkChangeDebounce = Duration(milliseconds: 600);

  /// Streaming read chunk size for the loopback HTTP Range proxy (256 KiB).
  static const int proxyChunkSizeBytes = 256 * 1024;

  /// Streaming upload/download chunk size for transfer queue (256 KiB).
  static const int transferChunkSizeBytes = 256 * 1024;

  /// Maximum bytes loaded into the in-app text/code/Markdown previewer (2 MiB).
  static const int maxTextPreviewBytes = 2 * 1024 * 1024;

  /// Default disk cache budget for previewed images (128 MiB).
  static const int imagePreviewCacheMaxBytes = 128 * 1024 * 1024;

  /// Maximum simultaneous active transfer tasks.
  static const int maxConcurrentTransfers = 2;

  /// Responsive layout breakpoint separating mobile portrait and tablet landscape.
  static const double tabletBreakpointDp = 600.0;

  /// Maximum image size eligible for automatic directory thumbnail fetch (20 MiB).
  static const int maxAutoThumbnailBytes = 20 * 1024 * 1024;

  /// Maximum text/Markdown size eligible for miniature card text snippet (256 KiB).
  static const int maxTextSnippetBytes = 256 * 1024;

  /// Maximum bytes read from the head of a small text/Markdown file for card preview.
  static const int textSnippetPreviewBytes = 160;

  /// Decoded pixel width cap for directory image thumbnails to prevent OOM.
  static const int thumbnailDecodeWidth = 480;

  /// JPEG compression quality requested from server thumbnail endpoint.
  static const int thumbnailQuality = 72;

  /// Maximum concurrent SFTP thumbnail / text snippet reads.
  static const int maxConcurrentThumbnails = 3;

  /// Local App Lock PBKDF2-HMAC-SHA256 parameters and brute-force cooldown.
  static const int appLockPbkdf2Iterations = 120000;
  static const int appLockMinLength = 4;
  static const int appLockMaxFailedAttempts = 5;
  static const Duration appLockCooldown = Duration(seconds: 15);
  static const Duration appLockBackgroundRelockDuration = Duration(minutes: 1);

  /// Android MethodChannel used to receive ACTION_SEND / ACTION_SEND_MULTIPLE files.
  static const String shareChannelName = 'com.junlin.sftp_cloud_drive/share_intent';

  /// Android MethodChannel used to bind direct TCP tunnels to non-VPN physical networks.
  static const String directSocketChannelName =
      'com.junlin.sftp_cloud_drive/direct_socket';

  /// Android MethodChannel for FLAG_SECURE screen protection, camera QR scan,
  /// and sensitive clipboard copies during device pairing.
  static const String deviceSecurityChannelName =
      'com.junlin.sftp_cloud_drive/device_security';

  /// Android MethodChannel for Scoped Storage download directory selection and export.
  static const String downloadStorageChannelName =
      'com.junlin.sftp_cloud_drive/download_storage';

  /// Allowed SFTPGo virtual checksum commands (strictly no shell probing).
  static const Set<String> allowedRemoteHashCommands = <String>{
    'sha256sum',
    'md5sum',
  };
}
