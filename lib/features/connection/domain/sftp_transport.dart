import 'dart:async';
import 'dart:typed_data';

import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';

enum ActiveRouteKind {
  disconnected,
  connecting,
  lanDirect,
  frpRelay,
}

enum RemoteHashAlgorithm {
  sha256('sha256sum'),
  md5('md5sum');

  const RemoteHashAlgorithm(this.command);
  final String command;
}

enum SftpOpenMode {
  read,
  writeTruncate,
  writeExistingOrCreate,
  writeAppend,
}

/// Parameters required to establish a verified SSH2/SFTP connection.
final class SftpConnectParams {
  const SftpConnectParams({
    required this.endpoint,
    required this.username,
    required this.expectedHostKeyFingerprint,
    required this.timeout,
    this.identityKey = '',
    this.proxyMode = NetworkProxyMode.bypassVpnForLan,
    this.customProxy = '',
    this.isLanRoute = false,
  });

  final EndpointAddress endpoint;
  final String username;
  final String expectedHostKeyFingerprint;
  final Duration timeout;
  final String identityKey;
  final NetworkProxyMode proxyMode;
  final String customProxy;
  final bool isLanRoute;
}

/// Abstract random-access remote file handle for streaming I/O and HTTP Range.
abstract interface class SftpFileHandle {
  /// Returns the remote file size in bytes, or `null` when omitted by server.
  Future<int?> getSize();

  /// Reads up to [length] bytes starting at byte [offset].
  /// Returns an empty list at EOF.
  Future<Uint8List> read({required int length, required int offset});

  /// Writes [bytes] starting at [offset] (or sequential position when null).
  Future<void> write(Uint8List bytes, {int? offset});

  Future<void> flush();

  Future<void> close();
}

/// Abstract SFTP session bound to one verified SSH2 connection.
abstract interface class SftpSession {
  EndpointAddress get endpoint;

  bool get isClosed;

  Future<List<RemoteFileEntry>> listDirectory(String path);

  Future<RemoteFileEntry> stat(String path);

  Future<SftpFileHandle> openFile(String path, SftpOpenMode mode);

  Future<void> createDirectory(String path);

  Future<void> rename(String oldPath, String newPath);

  Future<void> removeFile(String path);

  Future<void> removeDirectory(String path);

  /// Optional SFTPGo allowlisted virtual command (`sha256sum` or `md5sum`).
  /// Must never execute arbitrary shell commands (`echo`, `ls`, `pwd`, etc.).
  Future<String> computeRemoteHash(String path, RemoteHashAlgorithm algorithm);

  Future<void> close();
}

/// Pluggable factory enabling deterministic unit testing alongside `dartssh2`.
abstract interface class SftpTransportConnector {
  Future<SftpSession> connect(SftpConnectParams params);
}

/// Reference-counted wrapper around an active [SftpSession] so atomic hot-swap
/// waits for in-flight reads/writes to finish before closing the old session.
final class SftpSessionHandle {
  SftpSessionHandle({
    required this.session,
    required this.routeKind,
    required this.epoch,
    this.identityKey = '',
  });

  final SftpSession session;
  final ActiveRouteKind routeKind;
  final int epoch;
  final String identityKey;

  int _activeLeases = 0;
  bool _retired = false;
  bool _closeStarted = false;
  Completer<void>? _closedCompleter;

  int get activeLeases => _activeLeases;
  bool get isRetired => _retired;
  bool get isClosed => _closeStarted || session.isClosed;
  EndpointAddress get endpoint => session.endpoint;

  /// Acquires an operation lease. Throws [StateError] if already retired.
  SftpSessionLease acquireLease() {
    if (_retired || _closeStarted) {
      throw StateError('无法从已退役的 SFTP 会话获取租约');
    }
    _activeLeases++;
    return SftpSessionLease._(this);
  }

  /// Marks this handle as retired and closes the underlying session immediately
  /// if no leases are active, otherwise defers close until leases hit zero.
  Future<void> retireAndCloseWhenIdle() {
    _retired = true;
    if (_activeLeases == 0) {
      return _closeUnderlying();
    }
    _closedCompleter ??= Completer<void>();
    return _closedCompleter!.future;
  }

  /// Marks this handle as retired and forces the underlying session to close
  /// immediately regardless of active leases (used for app lock and identity
  /// changes).
  Future<void> forceCloseImmediately() {
    _retired = true;
    return _closeUnderlying();
  }

  void _releaseLease() {
    if (_activeLeases <= 0) return;
    _activeLeases--;
    if (_retired && _activeLeases == 0) {
      unawaited(_closeUnderlying());
    }
  }

  Future<void> _closeUnderlying() async {
    if (_closeStarted) {
      return _closedCompleter?.future ?? Future<void>.value();
    }
    _closeStarted = true;
    final completer = _closedCompleter ??= Completer<void>();
    try {
      await session.close();
    } finally {
      if (!completer.isCompleted) {
        completer.complete();
      }
    }
    return completer.future;
  }
}

final class SftpSessionLease {
  SftpSessionLease._(this._owner);

  final SftpSessionHandle _owner;
  bool _released = false;

  SftpSession get session => _owner.session;
  ActiveRouteKind get routeKind => _owner.routeKind;
  EndpointAddress get endpoint => _owner.endpoint;
  String get identityKey => _owner.identityKey;

  void release() {
    if (_released) return;
    _released = true;
    _owner._releaseLease();
  }
}
