/// Domain error types used across the app.
///
/// Security invariant: error messages MUST NEVER include raw private key PEM
/// contents, decoded private scalar bytes, or secret session tokens.
sealed class CloudDriveException implements Exception {
  const CloudDriveException(this.message, {this.cause});

  final String message;
  final Object? cause;

  @override
  String toString() => message;
}

final class InvalidKeyFormatException extends CloudDriveException {
  const InvalidKeyFormatException(super.message, {super.cause});
}

final class EncryptedKeyNotSupportedException extends CloudDriveException {
  const EncryptedKeyNotSupportedException()
      : super('暂不支持带口令加密的私钥，请导入无口令的 OpenSSH Ed25519 私钥');
}

final class UnsupportedKeyTypeException extends CloudDriveException {
  const UnsupportedKeyTypeException(String keyType)
      : super('仅支持 ssh-ed25519 密钥类型，检测到：$keyType');
}

final class HostKeyVerificationException extends CloudDriveException {
  const HostKeyVerificationException({
    required this.expectedFingerprint,
    required this.actualFingerprint,
    required this.hostKeyType,
    required this.endpoint,
  }) : super(
          '主机密钥指纹校验失败（$endpoint）：类型=$hostKeyType，期望=$expectedFingerprint，实际=$actualFingerprint',
        );

  final String expectedFingerprint;
  final String actualFingerprint;
  final String hostKeyType;
  final String endpoint;
}

final class ConnectionFailedException extends CloudDriveException {
  const ConnectionFailedException(super.message, {super.cause});
}

final class InvalidEndpointException extends CloudDriveException {
  const InvalidEndpointException(super.message, {super.cause});
}

final class InvalidRemotePathException extends CloudDriveException {
  const InvalidRemotePathException(super.message, {super.cause});
}

final class TransferCancelledException extends CloudDriveException {
  const TransferCancelledException([
    super.message = '传输已取消',
    this.remoteCleanupAttempted = false,
  ]);

  final bool remoteCleanupAttempted;
}

final class TransferPausedException extends CloudDriveException {
  const TransferPausedException([super.message = '传输已暂停']);
}

final class RemoteHashCommandException extends CloudDriveException {
  const RemoteHashCommandException(super.message, {super.cause});
}

final class SftpMetadataException extends CloudDriveException {
  const SftpMetadataException(super.message, {super.cause});
}

final class PreviewSizeLimitException extends SftpMetadataException {
  const PreviewSizeLimitException(super.message, {super.cause});
}

final class KeyStorageException extends CloudDriveException {
  const KeyStorageException(super.message, {super.cause});
}

final class IdentityChangedException extends CloudDriveException {
  const IdentityChangedException([super.message = '连接身份或服务端配置已变更，旧操作已取消']);
}

final class AppLockStorageException extends CloudDriveException {
  const AppLockStorageException(super.message, {super.cause});
}

/// Raised when the Rust PQC native core rejects a connection or returns an error.
/// Error messages never contain private keys, seeds, or session tokens.
final class PqcCoreException extends CloudDriveException {
  const PqcCoreException({
    required this.errorCode,
    required String message,
    this.negotiatedKexGroup,
    this.httpStatus,
    super.cause,
  }) : super(message);

  final String errorCode;
  final String? negotiatedKexGroup;
  final int? httpStatus;
}
