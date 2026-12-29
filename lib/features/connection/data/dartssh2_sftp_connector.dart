import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';
import 'package:sftp_cloud_drive/features/connection/data/proxy_socket_dialer.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';

typedef IdentityProvider = ClientEd25519Identity? Function();

/// Production `dartssh2` transport connector enforcing:
/// - Host key algorithm negotiation restricted strictly to `ssh-ed25519`;
/// - Independent raw wire-blob SHA-256 verification with constant-time compare;
/// - Strictly Ed25519 public-key client authentication (zero password fallback);
/// - No-shell sandbox compliance (zero `exec` probes on connect);
/// - Single absolute deadline covering socket, handshake, auth, and SFTP open.
final class Dartssh2SftpConnector implements SftpTransportConnector {
  Dartssh2SftpConnector({
    required this._identityProvider,
    SftpSocketDialer? socketDialer,
  }) : _socketDialer = socketDialer ?? SftpSocketDialer();

  final IdentityProvider _identityProvider;
  final SftpSocketDialer _socketDialer;

  Duration _remainingBudget(DateTime deadline, EndpointAddress endpoint) {
    final remaining = deadline.difference(DateTime.now());
    if (remaining <= Duration.zero) {
      throw ConnectionFailedException('连接超时（${endpoint.toAddressString()}）');
    }
    return remaining;
  }

  @override
  Future<SftpSession> connect(SftpConnectParams params) async {
    final identity = _identityProvider();
    if (identity == null) {
      throw const ConnectionFailedException('尚未配置本机 Ed25519 私钥');
    }

    final normalizedExpected =
        Ed25519KeyService.normalizeExpectedFingerprint(
      params.expectedHostKeyFingerprint,
    );
    if (normalizedExpected == null) {
      throw const ConnectionFailedException(
        '主机密钥指纹格式非法，应为 SHA256:<43位无填充Base64>',
      );
    }

    final deadline = DateTime.now().add(params.timeout);
    final keyPair = identity.toDartSshKeyPair();
    SSHSocket? socket;
    SSHClient? client;
    SftpClient? sftp;
    HostKeyVerificationException? hostKeyError;

    try {
      socket = await _socketDialer.dial(
        target: params.endpoint,
        proxyMode: params.proxyMode,
        customProxyRaw: params.customProxy,
        timeout: _remainingBudget(deadline, params.endpoint),
        isLanRoute: params.isLanRoute,
      );

      final handshakeBudget = _remainingBudget(deadline, params.endpoint);
      client = SSHClient(
        socket,
        username: params.username,
        identities: <SSHIdentity>[keyPair],
        preferredAuthMethods: const <SSHAuthMethod>[SSHAuthMethod.publicKey],
        algorithms: const SSHAlgorithms(
          hostkey: <SSHHostkeyType>[SSHHostkeyType.ed25519],
        ),
        handshakeTimeout: handshakeBudget,
        authTimeout: handshakeBudget,
        keepAliveInterval: const Duration(seconds: 20),
        disableHostkeyVerification: false,
        onVerifyHostKeyBlob:
            (String type, Uint8List fingerprint, Uint8List hostKeyBlob) {
          final verdict = Ed25519KeyService.verifyServerHostKey(
            negotiatedType: type,
            hostKeyWireBlob: hostKeyBlob,
            callbackFingerprintUtf8: fingerprint,
            expectedFingerprint: normalizedExpected,
          );
          if (!verdict.accepted) {
            hostKeyError = HostKeyVerificationException(
              expectedFingerprint: normalizedExpected,
              actualFingerprint: verdict.actualFingerprint,
              hostKeyType: type,
              endpoint: params.endpoint.toAddressString(),
            );
          }
          return verdict.accepted;
        },
      );

      await client.authenticated
          .timeout(_remainingBudget(deadline, params.endpoint));
      sftp = await client
          .sftp()
          .timeout(_remainingBudget(deadline, params.endpoint));
      return _Dartssh2SftpSession(
        endpoint: params.endpoint,
        client: client,
        sftp: sftp,
      );
    } on HostKeyVerificationException {
      unawaited(sftp?.close());
      unawaited(client?.close());
      await socket?.close();
      rethrow;
    } on Object catch (err) {
      unawaited(sftp?.close());
      unawaited(client?.close());
      await socket?.close();
      if (hostKeyError != null) {
        throw hostKeyError!;
      }
      if (err is SSHHostkeyError) {
        throw ConnectionFailedException(
          '主机密钥校验被拒绝（${params.endpoint.toAddressString()}）',
          cause: err,
        );
      }
      if (err is TimeoutException) {
        throw ConnectionFailedException(
          '连接超时（${params.endpoint.toAddressString()}）',
          cause: err,
        );
      }
      throw ConnectionFailedException(
        'SSH/SFTP 建连失败（${params.endpoint.toAddressString()}）：$err',
        cause: err,
      );
    }
  }
}

final class _Dartssh2SftpSession implements SftpSession {
  _Dartssh2SftpSession({
    required this.endpoint,
    required this._client,
    required this._sftp,
  });

  @override
  final EndpointAddress endpoint;
  final SSHClient _client;
  final SftpClient _sftp;
  bool _closed = false;

  @override
  bool get isClosed => _closed || _client.isClosed;

  @override
  Future<List<RemoteFileEntry>> listDirectory(String path) async {
    final norm = normalizeRemotePath(path);
    final items = await _sftp.listdir(norm);
    final entries = <RemoteFileEntry>[];
    for (final item in items) {
      final name = item.filename;
      if (name == '.' || name == '..') continue;
      // Preserve raw filename characters including leading/trailing spaces.
      final fullPath = joinRemoteRawChild(norm, name);
      entries.add(_entryFromAttrs(name: name, fullPath: fullPath, attrs: item.attr));
    }
    return entries;
  }

  @override
  Future<RemoteFileEntry> stat(String path) async {
    final norm = normalizeRemotePath(path);
    final attrs = await _sftp.stat(norm);
    return _entryFromAttrs(
      name: remoteBaseName(norm),
      fullPath: norm,
      attrs: attrs,
    );
  }

  @override
  Future<SftpFileHandle> openFile(String path, SftpOpenMode mode) async {
    final norm = normalizeRemotePath(path);
    final sftpMode = switch (mode) {
      SftpOpenMode.read => SftpFileOpenMode.read,
      SftpOpenMode.writeTruncate =>
        SftpFileOpenMode.write | SftpFileOpenMode.create | SftpFileOpenMode.truncate,
      SftpOpenMode.writeExistingOrCreate =>
        SftpFileOpenMode.write | SftpFileOpenMode.create,
      SftpOpenMode.writeAppend =>
        SftpFileOpenMode.write | SftpFileOpenMode.create | SftpFileOpenMode.append,
    };
    final file = await _sftp.open(norm, mode: sftpMode);
    return _Dartssh2SftpFileHandle(file);
  }

  @override
  Future<void> createDirectory(String path) async {
    await _sftp.mkdir(normalizeRemotePath(path));
  }

  @override
  Future<void> rename(String oldPath, String newPath) async {
    await _sftp.rename(
      normalizeRemotePath(oldPath),
      normalizeRemotePath(newPath),
    );
  }

  @override
  Future<void> removeFile(String path) async {
    await _sftp.remove(normalizeRemotePath(path));
  }

  @override
  Future<void> removeDirectory(String path) async {
    await _sftp.rmdir(normalizeRemotePath(path));
  }

  @override
  Future<String> computeRemoteHash(
    String path,
    RemoteHashAlgorithm algorithm,
  ) async {
    final normPath = normalizeRemotePath(path);
    final cmd = buildSafeRemoteHashCommand(
      command: algorithm.command,
      remotePath: normPath,
    );
    final result = await _client
        .runWithResult(cmd)
        .timeout(const Duration(seconds: 20));
    if (result.exitCode != 0 || result.exitSignal != null) {
      final errText = utf8.decode(result.stderr, allowMalformed: true).trim();
      throw RemoteHashCommandException(
        errText.isNotEmpty
            ? '远端哈希校验失败：$errText'
            : '远端哈希校验失败（退出码=${result.exitCode}，信号=${result.exitSignal}）',
      );
    }
    final out = utf8.decode(result.stdout, allowMalformed: true);
    return parseAndValidateRemoteHashOutput(
      stdoutText: out,
      command: algorithm.command,
      expectedRemotePath: normPath,
    );
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    try {
      await _sftp.close();
    } on Object {
      // Best-effort close.
    }
    await _client.close();
  }

  RemoteFileEntry _entryFromAttrs({
    required String name,
    required String fullPath,
    required SftpFileAttrs attrs,
  }) {
    final mtime = attrs.modifyTime;
    final atime = attrs.accessTime;
    final modeVal = attrs.mode?.value;
    final permOctal = modeVal != null
        ? (modeVal & 0x0fff).toRadixString(8).padLeft(4, '0')
        : null;
    return RemoteFileEntry(
      name: name,
      fullPath: fullPath,
      isDirectory: attrs.isDirectory,
      // Never fabricate 0 when the server omits file size metadata.
      sizeBytes: attrs.size,
      modifiedAt: mtime != null
          ? DateTime.fromMillisecondsSinceEpoch(mtime * 1000, isUtc: true)
          : null,
      accessedAt: atime != null
          ? DateTime.fromMillisecondsSinceEpoch(atime * 1000, isUtc: true)
          : null,
      permissionsOctal: permOctal,
      isSymlink: attrs.isSymbolicLink,
    );
  }
}

final class _Dartssh2SftpFileHandle implements SftpFileHandle {
  _Dartssh2SftpFileHandle(this._file);

  final SftpFile _file;
  int _sequentialOffset = 0;

  @override
  Future<int?> getSize() async {
    final attrs = await _file.stat();
    return attrs.size;
  }

  @override
  Future<Uint8List> read({required int length, required int offset}) async {
    if (length <= 0) return Uint8List(0);
    final chunk = await _file.readBytes(length: length, offset: offset);
    return chunk;
  }

  @override
  Future<void> write(Uint8List bytes, {int? offset}) async {
    final targetOffset = offset ?? _sequentialOffset;
    await _file.write(Stream<Uint8List>.value(bytes), offset: targetOffset).done;
    _sequentialOffset = targetOffset + bytes.length;
  }

  @override
  Future<void> flush() async {}

  @override
  Future<void> close() async {
    await _file.close();
  }
}
