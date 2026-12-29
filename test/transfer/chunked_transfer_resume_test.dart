import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/chunked_transfer_engine.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/fake_sftp.dart';

final class _OffsetRecordingSession extends InMemorySftpSession {
  _OffsetRecordingSession({
    required super.endpoint,
    super.files,
    super.omitFileSizes,
    this.dropReadAfterOffset,
    this.dropWriteAfterOffset,
    this.returnEarlyEofAfterOffset,
    this.hangReadAfterOffset,
    this.modifiedAtMsByPath,
  });

  final int? dropReadAfterOffset;
  final int? dropWriteAfterOffset;
  final int? returnEarlyEofAfterOffset;
  final int? hangReadAfterOffset;
  final Map<String, int>? modifiedAtMsByPath;

  bool _droppedRead = false;
  bool _droppedWrite = false;
  bool _earlyEofSent = false;
  bool _hungRead = false;

  final List<int> readOffsets = <int>[];
  final List<int> writeLengths = <int>[];
  final List<String> openedWritePaths = <String>[];
  final List<SftpOpenMode> openedWriteModes = <SftpOpenMode>[];

  @override
  Future<RemoteFileEntry> stat(String path) async {
    final base = await super.stat(path);
    final mtimeMs = modifiedAtMsByPath?[path];
    if (mtimeMs == null) return base;
    return RemoteFileEntry(
      name: base.name,
      fullPath: base.fullPath,
      isDirectory: base.isDirectory,
      sizeBytes: base.sizeBytes,
      modifiedAt: DateTime.fromMillisecondsSinceEpoch(mtimeMs, isUtc: true),
    );
  }

  @override
  Future<SftpFileHandle> openFile(String path, SftpOpenMode mode) async {
    if (mode != SftpOpenMode.read) {
      openedWritePaths.add(path);
      openedWriteModes.add(mode);
    }
    final existing = files[path];
    final initial = switch (mode) {
      SftpOpenMode.read => existing!,
      SftpOpenMode.writeTruncate => Uint8List(0),
      SftpOpenMode.writeExistingOrCreate => existing ?? Uint8List(0),
      SftpOpenMode.writeAppend => existing ?? Uint8List(0),
    };

    late final InMemorySftpFileHandle inner;
    inner = InMemorySftpFileHandle(
      path: path,
      initialBytes: initial,
      mode: mode,
      omitSize: omitFileSizes,
      onRead: (offset, _) {
        readOffsets.add(offset);
        if (dropReadAfterOffset != null && !_droppedRead && offset >= dropReadAfterOffset!) {
          _droppedRead = true;
          throw const ConnectionFailedException('LAN socket dropped during read');
        }
      },
      onWrite: (offset, length) {
        writeLengths.add(length);
        if (dropWriteAfterOffset != null && !_droppedWrite && offset >= dropWriteAfterOffset!) {
          _droppedWrite = true;
          files[path] = inner.snapshotBytes();
          throw const ConnectionFailedException('LAN socket dropped during write');
        }
      },
      onClose: () {
        if (mode != SftpOpenMode.read) {
          files[path] = inner.snapshotBytes();
        }
      },
    );
    late final _ScriptedHandle handle;
    handle = _ScriptedHandle(
      inner: inner,
      interceptRead: (offset) async {
        if (returnEarlyEofAfterOffset != null &&
            !_earlyEofSent &&
            offset >= returnEarlyEofAfterOffset!) {
          _earlyEofSent = true;
          return Uint8List(0);
        }
        if (hangReadAfterOffset != null &&
            !_hungRead &&
            offset >= hangReadAfterOffset!) {
          _hungRead = true;
          await Completer<void>().future;
        }
        return null;
      },
    );
    openedHandles.add(inner);
    return handle;
  }
}

final class _ScriptedHandle implements SftpFileHandle {
  _ScriptedHandle({
    required this.inner,
    this.interceptRead,
  });

  final InMemorySftpFileHandle inner;
  final Future<Uint8List?> Function(int offset)? interceptRead;

  @override
  Future<void> close() => inner.close();

  @override
  Future<void> flush() => inner.flush();

  @override
  Future<int?> getSize() => inner.getSize();

  @override
  Future<Uint8List> read({required int length, required int offset}) async {
    if (interceptRead != null) {
      final overridden = await interceptRead!(offset);
      if (overridden != null) return overridden;
    }
    return inner.read(length: length, offset: offset);
  }

  @override
  Future<void> write(Uint8List bytes, {int? offset}) =>
      inner.write(bytes, offset: offset);
}

void main() {
  group('ChunkedTransferEngine', () {
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('sftp_transfer_test_');
    });

    tearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    test('downloadFileWithResume resumes from 40% .part with matching .part.meta.json and matches SHA-256 exactly', () async {
      const totalLen = 100 * 1024;
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 17 + 3) & 0xFF),
      );
      final expectedSha = sha256.convert(sourceBytes).toString();

      final targetFile = File(p.join(tempDir.path, 'archive.bin'));
      final partFile = File('${targetFile.path}.part');
      final metaFile = File('${targetFile.path}.part.meta.json');
      const existingLength = (totalLen * 40) ~/ 100;
      await partFile.writeAsBytes(
        sourceBytes.sublist(0, existingLength),
        flush: true,
      );
      await metaFile.writeAsString(
        jsonEncode(<String, Object?>{
          'schema_version': 1,
          'remote_path': '/archive.bin',
          'expected_size': totalLen,
          'remote_modified_at_ms': 1700000000000,
          'identity_key': 'junlin|id1',
        }),
        flush: true,
      );

      final session = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/archive.bin': sourceBytes},
        modifiedAtMsByPath: const <String, int>{'/archive.bin': 1700000000000},
      );
      final engine = ChunkedTransferEngine(chunkSizeBytes: 8 * 1024);

      final finalSize = await engine.downloadFileWithResume(
        session: session,
        remotePath: '/archive.bin',
        targetFile: targetFile,
        identityKey: 'junlin|id1',
        expectedModifiedAtMillis: 1700000000000,
        cancelToken: TransferCancelToken(),
      );

      expect(finalSize, totalLen);
      expect(await partFile.exists(), isFalse);
      expect(await metaFile.exists(), isFalse);
      expect(await targetFile.exists(), isTrue);
      expect(session.readOffsets.first, existingLength);
      expect(sha256.convert(await targetFile.readAsBytes()).toString(), expectedSha);
    });

    test('downloadFileWithResume restarts from offset 0 when .part.meta.json version mismatches', () async {
      final sourceBytes = Uint8List.fromList(List<int>.generate(4096, (i) => (i + 5) & 0xFF));
      final targetFile = File(p.join(tempDir.path, 'replaced.bin'));
      final partFile = File('${targetFile.path}.part');
      final metaFile = File('${targetFile.path}.part.meta.json');
      await partFile.writeAsBytes(Uint8List(1024), flush: true);
      await metaFile.writeAsString(
        jsonEncode(<String, Object?>{
          'schema_version': 1,
          'remote_path': '/replaced.bin',
          'expected_size': 4096,
          'remote_modified_at_ms': 1111111111111,
          'identity_key': 'junlin|id1',
        }),
        flush: true,
      );

      final session = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/replaced.bin': sourceBytes},
      );
      final engine = ChunkedTransferEngine(chunkSizeBytes: 1024);

      await engine.downloadFileWithResume(
        session: session,
        remotePath: '/replaced.bin',
        targetFile: targetFile,
        identityKey: 'junlin|id1',
        expectedModifiedAtMillis: 2222222222222,
        cancelToken: TransferCancelToken(),
      );

      expect(session.readOffsets.first, 0);
      expect(await targetFile.readAsBytes(), sourceBytes);
    });

    test('new upload with broker defaults to writeTruncate so stale leftover temp files are never stitched', () async {
      final sourceBytes = Uint8List.fromList(List<int>.generate(64 * 1024, (i) => (i * 7 + 1) & 0xFF));
      final localFile = File(p.join(tempDir.path, 'fresh.bin'));
      await localFile.writeAsBytes(sourceBytes, flush: true);

      const staleTempPath = '/uploads/.fresh.bin.uploading.tx_stale.part';
      final session = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{
          staleTempPath: Uint8List.fromList(List<int>.filled(16 * 1024, 0xEE)),
        },
      );
      final handle = SftpSessionHandle(
        session: session,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
      );
      final broker = TransferSessionBroker(
        acquireCurrentHandle: () => handle,
        tryReconnectOrFailover: (_) async => handle,
      );
      final engine = ChunkedTransferEngine(chunkSizeBytes: 16 * 1024);

      await engine.uploadFile(
        sessionBroker: broker,
        localFile: localFile,
        remotePath: '/uploads/fresh.bin',
        taskId: 'tx_stale',
        cancelToken: TransferCancelToken(),
      );

      expect(session.openedWriteModes.first, SftpOpenMode.writeTruncate);
      expect(
        sha256.convert(session.files['/uploads/fresh.bin']!).toString(),
        sha256.convert(sourceBytes).toString(),
      );
    });

    test('download restarts cleanly from 0 when remote mtime changes across network failover', () async {
      const totalLen = 64 * 1024;
      final oldBytes = Uint8List.fromList(List<int>.filled(totalLen, 0x11));
      final newBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 23 + 9) & 0xFF),
      );
      final expectedNewSha = sha256.convert(newBytes).toString();

      final lanSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/doc.bin': oldBytes},
        modifiedAtMsByPath: <String, int>{'/doc.bin': 1700000000000},
        dropReadAfterOffset: 32 * 1024,
      );
      final frpSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: 'frp.example.com', port: 7022),
        files: <String, Uint8List>{'/doc.bin': newBytes},
        modifiedAtMsByPath: <String, int>{'/doc.bin': 1700000099999},
      );
      final lanHandle = SftpSessionHandle(
        session: lanSession,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
      );
      final frpHandle = SftpSessionHandle(
        session: frpSession,
        routeKind: ActiveRouteKind.frpRelay,
        epoch: 2,
      );
      var current = lanHandle;
      final broker = TransferSessionBroker(
        acquireCurrentHandle: () => current,
        tryReconnectOrFailover: (_) async {
          current = frpHandle;
          return frpHandle;
        },
      );
      final targetFile = File(p.join(tempDir.path, 'doc.bin'));
      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 16 * 1024,
        reconnectDelays: const <Duration>[Duration(milliseconds: 5)],
      );

      final finalSize = await engine.downloadFileWithResume(
        sessionBroker: broker,
        remotePath: '/doc.bin',
        targetFile: targetFile,
        expectedModifiedAtMillis: 1700000000000,
        cancelToken: TransferCancelToken(),
      );

      expect(finalSize, totalLen);
      expect(frpSession.readOffsets.first, 0);
      expect(sha256.convert(await targetFile.readAsBytes()).toString(), expectedNewSha);
    });

    test('download recovers cleanly from premature EOF and ioTimeout without null crash', () async {
      const totalLen = 64 * 1024;
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 5 + 13) & 0xFF),
      );
      final expectedSha = sha256.convert(sourceBytes).toString();
      final sharedFiles = <String, Uint8List>{'/eof.bin': sourceBytes};

      // Case 1: premature EOF
      final eofSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/eof.bin': 1700000000000},
        returnEarlyEofAfterOffset: 16 * 1024,
      );
      final okSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: 'frp.example.com', port: 7022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/eof.bin': 1700000000000},
      );
      final h1 = SftpSessionHandle(session: eofSession, routeKind: ActiveRouteKind.lanDirect, epoch: 1);
      final h2 = SftpSessionHandle(session: okSession, routeKind: ActiveRouteKind.frpRelay, epoch: 2);
      var cur = h1;
      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 16 * 1024,
        reconnectDelays: const <Duration>[Duration(milliseconds: 5)],
        ioTimeout: const Duration(milliseconds: 80),
      );

      final out1 = File(p.join(tempDir.path, 'eof_out.bin'));
      await engine.downloadFileWithResume(
        sessionBroker: TransferSessionBroker(
          acquireCurrentHandle: () => cur,
          tryReconnectOrFailover: (_) async {
            cur = h2;
            return h2;
          },
        ),
        remotePath: '/eof.bin',
        targetFile: out1,
        cancelToken: TransferCancelToken(),
      );
      expect(okSession.readOffsets.first, 16 * 1024);
      expect(sha256.convert(await out1.readAsBytes()).toString(), expectedSha);

      // Case 2: hanging black-hole read triggers ioTimeout and fails over
      final hangSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/eof.bin': 1700000000000},
        hangReadAfterOffset: 16 * 1024,
      );
      final okSession2 = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: 'frp.example.com', port: 7022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/eof.bin': 1700000000000},
      );
      final hh1 = SftpSessionHandle(session: hangSession, routeKind: ActiveRouteKind.lanDirect, epoch: 1);
      final hh2 = SftpSessionHandle(session: okSession2, routeKind: ActiveRouteKind.frpRelay, epoch: 2);
      var cur2 = hh1;

      final out2 = File(p.join(tempDir.path, 'timeout_out.bin'));
      await engine.downloadFileWithResume(
        sessionBroker: TransferSessionBroker(
          acquireCurrentHandle: () => cur2,
          tryReconnectOrFailover: (_) async {
            cur2 = hh2;
            return hh2;
          },
        ),
        remotePath: '/eof.bin',
        targetFile: out2,
        cancelToken: TransferCancelToken(),
      );
      expect(okSession2.readOffsets.first, 16 * 1024);
      expect(sha256.convert(await out2.readAsBytes()).toString(), expectedSha);
    });

    test('fail-closed: download refuses omitted server size without modifying local target or .part', () async {
      final targetFile = File(p.join(tempDir.path, 'keep.bin'));
      final partFile = File('${targetFile.path}.part');
      await targetFile.writeAsBytes(<int>[9, 8, 7], flush: true);
      await partFile.writeAsBytes(<int>[1, 2], flush: true);

      final session = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/keep.bin': Uint8List.fromList(<int>[4, 5, 6])},
        omitFileSizes: true,
      );
      final engine = ChunkedTransferEngine(chunkSizeBytes: 1024);

      await expectLater(
        () => engine.downloadFileWithResume(
          session: session,
          remotePath: '/keep.bin',
          targetFile: targetFile,
          cancelToken: TransferCancelToken(),
        ),
        throwsA(isA<SftpMetadataException>()),
      );
      expect(await targetFile.readAsBytes(), <int>[9, 8, 7]);
      expect(await partFile.readAsBytes(), <int>[1, 2]);
    });

    test('uploadFile streams via isolated temp file and preserves original target on cancellation', () async {
      const totalLen = 200 * 1024;
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 29 + 11) & 0xFF),
      );
      final localFile = File(p.join(tempDir.path, 'upload.dat'));
      await localFile.writeAsBytes(sourceBytes, flush: true);

      final originalRemote = Uint8List.fromList(<int>[42, 43, 44]);
      final session = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: <String, Uint8List>{'/uploads/upload.dat': originalRemote},
      );
      final engine = ChunkedTransferEngine(chunkSizeBytes: 16 * 1024);

      final cancelToken = TransferCancelToken();
      await expectLater(
        () => engine.uploadFile(
          session: session,
          localFile: localFile,
          remotePath: '/uploads/upload.dat',
          taskId: 'tx_cancel',
          cancelToken: cancelToken,
          onProgress: (transferred, _, _) {
            if (transferred >= 32 * 1024) {
              cancelToken.cancel();
            }
          },
        ),
        throwsA(isA<TransferCancelledException>()),
      );
      expect(session.files['/uploads/upload.dat'], originalRemote);
      expect(session.files.keys.where((k) => k.contains('.uploading.')), isEmpty);

      await engine.uploadFile(
        session: session,
        localFile: localFile,
        remotePath: '/uploads/upload.dat',
        taskId: 'tx_ok',
        cancelToken: TransferCancelToken(),
      );
      expect(session.openedWritePaths.last, '/uploads/.upload.dat.uploading.tx_ok.part');
      expect(session.writeLengths.every((len) => len <= 16 * 1024), isTrue);
      expect(
        sha256.convert(session.files['/uploads/upload.dat']!).toString(),
        sha256.convert(sourceBytes).toString(),
      );
    });

    test('download seamlessly fails over LAN -> FRP at 40% without interruption and matches SHA-256', () async {
      const totalLen = 160 * 1024;
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 31 + 7) & 0xFF),
      );
      final expectedSha = sha256.convert(sourceBytes).toString();
      final sharedFiles = <String, Uint8List>{'/big.bin': sourceBytes};

      final lanSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/big.bin': 1700000000000},
        dropReadAfterOffset: 64 * 1024,
      );
      final frpSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: 'frp.example.com', port: 7022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/big.bin': 1700000000000},
      );
      final lanHandle = SftpSessionHandle(
        session: lanSession,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
      );
      final frpHandle = SftpSessionHandle(
        session: frpSession,
        routeKind: ActiveRouteKind.frpRelay,
        epoch: 2,
      );
      var current = lanHandle;
      var failoverCalls = 0;

      final broker = TransferSessionBroker(
        acquireCurrentHandle: () => current,
        tryReconnectOrFailover: (_) async {
          failoverCalls++;
          current = frpHandle;
          return frpHandle;
        },
      );

      final targetFile = File(p.join(tempDir.path, 'big_dl.bin'));
      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 16 * 1024,
        reconnectDelays: const <Duration>[Duration(milliseconds: 10)],
      );

      final finalLen = await engine.downloadFileWithResume(
        sessionBroker: broker,
        remotePath: '/big.bin',
        targetFile: targetFile,
        cancelToken: TransferCancelToken(),
      );

      expect(failoverCalls, 1);
      expect(finalLen, totalLen);
      expect(frpSession.readOffsets.first, 64 * 1024);
      expect(sha256.convert(await targetFile.readAsBytes()).toString(), expectedSha);
    });

    test('upload seamlessly fails over LAN -> FRP at 40% using writeExistingOrCreate and matches SHA-256', () async {
      const totalLen = 160 * 1024;
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 19 + 5) & 0xFF),
      );
      final expectedSha = sha256.convert(sourceBytes).toString();
      final localFile = File(p.join(tempDir.path, 'big_ul.bin'));
      await localFile.writeAsBytes(sourceBytes, flush: true);

      final sharedFiles = <String, Uint8List>{};
      final lanSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: sharedFiles,
        dropWriteAfterOffset: 64 * 1024,
      );
      final frpSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: 'frp.example.com', port: 7022),
        files: sharedFiles,
      );
      final lanHandle = SftpSessionHandle(
        session: lanSession,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 1,
      );
      final frpHandle = SftpSessionHandle(
        session: frpSession,
        routeKind: ActiveRouteKind.frpRelay,
        epoch: 2,
      );
      var current = lanHandle;
      var failoverCalls = 0;

      final broker = TransferSessionBroker(
        acquireCurrentHandle: () => current,
        tryReconnectOrFailover: (_) async {
          failoverCalls++;
          current = frpHandle;
          return frpHandle;
        },
      );

      final engine = ChunkedTransferEngine(
        chunkSizeBytes: 16 * 1024,
        reconnectDelays: const <Duration>[Duration(milliseconds: 10)],
      );

      await engine.uploadFile(
        sessionBroker: broker,
        localFile: localFile,
        remotePath: '/uploads/big_ul.bin',
        taskId: 'tx_failover',
        cancelToken: TransferCancelToken(),
      );

      expect(failoverCalls, 1);
      expect(lanSession.openedWriteModes.first, SftpOpenMode.writeTruncate);
      expect(frpSession.openedWriteModes.first, SftpOpenMode.writeExistingOrCreate);
      expect(
        sha256.convert(sharedFiles['/uploads/big_ul.bin']!).toString(),
        expectedSha,
      );
    });

    test('download and upload transparently hot-swap FRP -> LAN at 30% with exact SHA-256', () async {
      const totalLen = 160 * 1024;
      final sourceBytes = Uint8List.fromList(
        List<int>.generate(totalLen, (i) => (i * 13 + 9) & 0xFF),
      );
      final expectedSha = sha256.convert(sourceBytes).toString();
      final sharedFiles = <String, Uint8List>{'/hot.bin': sourceBytes};

      final frpSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: 'frp.example.com', port: 7022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/hot.bin': 1700000000000},
      );
      final lanSession = _OffsetRecordingSession(
        endpoint: const EndpointAddress(host: '192.168.1.6', port: 2022),
        files: sharedFiles,
        modifiedAtMsByPath: const <String, int>{'/hot.bin': 1700000000000},
      );
      final frpHandle = SftpSessionHandle(
        session: frpSession,
        routeKind: ActiveRouteKind.frpRelay,
        epoch: 1,
      );
      final lanHandle = SftpSessionHandle(
        session: lanSession,
        routeKind: ActiveRouteKind.lanDirect,
        epoch: 2,
      );

      var currentDl = frpHandle;
      final dlBroker = TransferSessionBroker(
        acquireCurrentHandle: () => currentDl,
        tryReconnectOrFailover: (_) async => currentDl,
      );
      final dlTarget = File(p.join(tempDir.path, 'hot_dl.bin'));
      final engine = ChunkedTransferEngine(chunkSizeBytes: 16 * 1024);

      await engine.downloadFileWithResume(
        sessionBroker: dlBroker,
        remotePath: '/hot.bin',
        targetFile: dlTarget,
        cancelToken: TransferCancelToken(),
        onProgress: (transferred, _, _) {
          if (transferred >= 48 * 1024 && identical(currentDl, frpHandle)) {
            currentDl = lanHandle;
          }
        },
      );
      expect(frpSession.readOffsets, isNotEmpty);
      expect(lanSession.readOffsets.first, 48 * 1024);
      expect(sha256.convert(await dlTarget.readAsBytes()).toString(), expectedSha);

      final localFile = File(p.join(tempDir.path, 'hot_ul.bin'));
      await localFile.writeAsBytes(sourceBytes, flush: true);
      var currentUl = frpHandle;
      final ulBroker = TransferSessionBroker(
        acquireCurrentHandle: () => currentUl,
        tryReconnectOrFailover: (_) async => currentUl,
      );
      await engine.uploadFile(
        sessionBroker: ulBroker,
        localFile: localFile,
        remotePath: '/uploads/hot_ul.bin',
        taskId: 'tx_hotswap',
        cancelToken: TransferCancelToken(),
        onProgress: (transferred, _, _) {
          if (transferred >= 48 * 1024 && identical(currentUl, frpHandle)) {
            currentUl = lanHandle;
          }
        },
      );
      expect(lanSession.openedWriteModes.first, SftpOpenMode.writeExistingOrCreate);
      expect(
        sha256.convert(sharedFiles['/uploads/hot_ul.bin']!).toString(),
        expectedSha,
      );
    });

    test('TransferController generates high-entropy taskIds and clears reservedTargets on invalidateForIdentityChange', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final localFile = File(p.join(tempDir.path, 'hello.txt'));
      await localFile.writeAsBytes(utf8.encode('hello'), flush: true);

      final fakeGateway = FakeDriveGatewayAdapter()
        ..uploadDelay = const Duration(milliseconds: 15);
      addTearDown(fakeGateway.dispose);
      final container = ProviderContainer(
        retry: (_, _) => null,
        overrides: [
          settingsRepositoryProvider.overrideWithValue(SettingsRepository(prefs)),
          driveGatewayAdapterProvider.overrideWithValue(fakeGateway),
        ],
      );
      addTearDown(container.dispose);

      final ctrl = container.read(transferControllerProvider.notifier);
      await ctrl.enqueueUpload(
        localPath: localFile.path,
        targetRemoteDir: '/',
      );
      final firstId = container.read(transferControllerProvider).first.id;
      expect(RegExp(r'^[0-9a-f]{32}$').hasMatch(firstId), isTrue);

      ctrl.invalidateForIdentityChange();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(container.read(transferControllerProvider), isEmpty);

      // Re-enqueueing exact same path after invalidation MUST succeed (reservation released).
      await ctrl.enqueueUpload(
        localPath: localFile.path,
        targetRemoteDir: '/',
      );
      final secondId = container.read(transferControllerProvider).first.id;
      expect(secondId, isNot(equals(firstId)));
      ctrl.invalidateForIdentityChange();
      await Future<void>.delayed(const Duration(milliseconds: 30));
    });
  });
}
