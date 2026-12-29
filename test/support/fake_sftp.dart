import 'dart:async';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';

/// In-memory random-access SFTP file handle used across unit/widget tests.
final class InMemorySftpFileHandle implements SftpFileHandle {
  InMemorySftpFileHandle({
    required this.path,
    required List<int> initialBytes,
    required this.mode,
    this.reportedSizeOverride,
    this.omitSize = false,
    this.onClose,
    this.onRead,
    this.onWrite,
    this.readDelay = Duration.zero,
  }) : _bytes = List<int>.from(initialBytes);

  final String path;
  final SftpOpenMode mode;
  final List<int> _bytes;
  final int? reportedSizeOverride;
  final bool omitSize;
  final VoidCallback? onClose;
  final void Function(int offset, int length)? onRead;
  final void Function(int offset, int length)? onWrite;
  final Duration readDelay;

  bool isClosed = false;
  int closeCount = 0;

  Uint8List snapshotBytes() => Uint8List.fromList(_bytes);

  @override
  Future<int?> getSize() async {
    if (omitSize) return null;
    return reportedSizeOverride ?? _bytes.length;
  }

  @override
  Future<Uint8List> read({required int length, required int offset}) async {
    if (isClosed) {
      throw StateError('Handle already closed: $path');
    }
    onRead?.call(offset, length);
    if (readDelay > Duration.zero) {
      await Future<void>.delayed(readDelay);
    }
    if (offset >= _bytes.length || length <= 0) {
      return Uint8List(0);
    }
    final end = (offset + length) > _bytes.length ? _bytes.length : offset + length;
    return Uint8List.fromList(_bytes.sublist(offset, end));
  }

  @override
  Future<void> write(Uint8List bytes, {int? offset}) async {
    if (isClosed) {
      throw StateError('Handle already closed: $path');
    }
    final writeOffset = offset ?? _bytes.length;
    onWrite?.call(writeOffset, bytes.length);
    final requiredLen = writeOffset + bytes.length;
    if (requiredLen > _bytes.length) {
      _bytes.addAll(List<int>.filled(requiredLen - _bytes.length, 0));
    }
    _bytes.setRange(writeOffset, writeOffset + bytes.length, bytes);
  }

  @override
  Future<void> flush() async {}

  @override
  Future<void> close() async {
    if (!isClosed) {
      isClosed = true;
      closeCount++;
      onClose?.call();
    }
  }
}

typedef VoidCallback = void Function();

/// In-memory SFTP session backing deterministic connection/UI/transfer tests.
class InMemorySftpSession implements SftpSession {
  InMemorySftpSession({
    required this.endpoint,
    Map<String, Uint8List>? files,
    Set<String>? directories,
    this.onClose,
    this.omitFileSizes = false,
  })  : files = files ?? <String, Uint8List>{},
        directories = directories ?? <String>{'/'};

  @override
  final EndpointAddress endpoint;
  final Map<String, Uint8List> files;
  final Set<String> directories;
  final VoidCallback? onClose;
  final bool omitFileSizes;

  bool _closed = false;
  int closeCount = 0;
  final List<InMemorySftpFileHandle> openedHandles = <InMemorySftpFileHandle>[];

  @override
  bool get isClosed => _closed;

  @override
  Future<List<RemoteFileEntry>> listDirectory(String path) async {
    final norm = normalizeRemotePath(path);
    final prefix = norm == '/' ? '/' : '$norm/';
    final result = <RemoteFileEntry>[];
    final seenNames = <String>{};

    for (final dir in directories) {
      if (dir == norm || !dir.startsWith(prefix)) continue;
      final rest = dir.substring(prefix.length);
      if (rest.isEmpty || rest.contains('/')) continue;
      if (seenNames.add(rest)) {
        result.add(
          RemoteFileEntry(
            name: rest,
            fullPath: dir,
            isDirectory: true,
            sizeBytes: null,
            modifiedAt: DateTime.utc(2026, 12, 25),
          ),
        );
      }
    }

    for (final entry in files.entries) {
      if (!entry.key.startsWith(prefix)) continue;
      final rest = entry.key.substring(prefix.length);
      if (rest.isEmpty || rest.contains('/')) continue;
      if (seenNames.add(rest)) {
        result.add(
          RemoteFileEntry(
            name: rest,
            fullPath: entry.key,
            isDirectory: false,
            sizeBytes: omitFileSizes ? null : entry.value.length,
            modifiedAt: DateTime.utc(2026, 12, 25, 12),
          ),
        );
      }
    }

    return result;
  }

  @override
  Future<RemoteFileEntry> stat(String path) async {
    final norm = normalizeRemotePath(path);
    if (directories.contains(norm)) {
      return RemoteFileEntry(
        name: remoteBaseName(norm),
        fullPath: norm,
        isDirectory: true,
        sizeBytes: null,
      );
    }
    final data = files[norm];
    if (data == null) {
      throw StateError('No such file: $norm');
    }
    return RemoteFileEntry(
      name: remoteBaseName(norm),
      fullPath: norm,
      isDirectory: false,
      sizeBytes: omitFileSizes ? null : data.length,
    );
  }

  @override
  Future<SftpFileHandle> openFile(String path, SftpOpenMode mode) async {
    final norm = normalizeRemotePath(path);
    final existing = files[norm];
    if (mode == SftpOpenMode.read && existing == null) {
      throw StateError('No such file: $norm');
    }
    final initial = switch (mode) {
      SftpOpenMode.read => existing!,
      SftpOpenMode.writeTruncate => Uint8List(0),
      SftpOpenMode.writeExistingOrCreate => existing ?? Uint8List(0),
      SftpOpenMode.writeAppend => existing ?? Uint8List(0),
    };

    late final InMemorySftpFileHandle handle;
    handle = InMemorySftpFileHandle(
      path: norm,
      initialBytes: initial,
      mode: mode,
      omitSize: omitFileSizes,
      onClose: () {
        if (mode != SftpOpenMode.read) {
          files[norm] = handle.snapshotBytes();
        }
      },
    );
    openedHandles.add(handle);
    return handle;
  }

  @override
  Future<void> createDirectory(String path) async {
    directories.add(normalizeRemotePath(path));
  }

  @override
  Future<void> rename(String oldPath, String newPath) async {
    final oldNorm = normalizeRemotePath(oldPath);
    final newNorm = normalizeRemotePath(newPath);
    if (files.containsKey(oldNorm)) {
      files[newNorm] = files.remove(oldNorm)!;
      return;
    }
    if (directories.contains(oldNorm)) {
      directories.remove(oldNorm);
      directories.add(newNorm);
    }
  }

  @override
  Future<void> removeFile(String path) async {
    files.remove(normalizeRemotePath(path));
  }

  @override
  Future<void> removeDirectory(String path) async {
    directories.remove(normalizeRemotePath(path));
  }

  @override
  Future<String> computeRemoteHash(String path, RemoteHashAlgorithm algorithm) async {
    final norm = normalizeRemotePath(path);
    buildSafeRemoteHashCommand(command: algorithm.command, remotePath: norm);
    final data = files[norm];
    if (data == null) {
      throw StateError('No such file: $norm');
    }
    final digest = algorithm == RemoteHashAlgorithm.sha256
        ? sha256.convert(data).toString()
        : md5.convert(data).toString();
    return parseAndValidateRemoteHashOutput(
      stdoutText: '$digest  $norm\n',
      command: algorithm.command,
      expectedRemotePath: norm,
    );
  }

  @override
  Future<void> close() async {
    if (!_closed) {
      _closed = true;
      closeCount++;
      onClose?.call();
    }
  }
}
