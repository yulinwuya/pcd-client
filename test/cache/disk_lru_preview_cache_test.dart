import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';

void main() {
  group('DiskLruPreviewCache, safe remote hash validation & classifier', () {
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('sftp_lru_test_');
    });

    tearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    test('evicts least-recently-used image entries and isolates cache keys by identityKey', () async {
      final cache = DiskLruPreviewCache(
        cacheDirectory: tempDir,
        maxBytes: 2500,
      );
      final keyA = cache.buildCacheKey(
        remotePath: '/a.png',
        sizeBytes: 100,
        identityKey: 'userA',
      );
      final keyB = cache.buildCacheKey(
        remotePath: '/a.png',
        sizeBytes: 100,
        identityKey: 'userB',
      );
      expect(keyA, isNot(equals(keyB)));

      Future<void> put(String key, Uint8List bytes) async {
        final tmp = await cache.allocateTempFile(key);
        await tmp.writeAsBytes(bytes, flush: true);
        await cache.commitTempFile(key, tmp);
      }

      await put('k1', Uint8List(1000));
      await Future<void>.delayed(const Duration(milliseconds: 15));
      await put('k2', Uint8List(1000));
      await Future<void>.delayed(const Duration(milliseconds: 15));
      expect(await cache.getFile('k1'), isNotNull);
      await Future<void>.delayed(const Duration(milliseconds: 15));
      await put('k3', Uint8List(1000));

      expect(cache.currentBytes, lessThanOrEqualTo(2500));
      expect(await cache.getFile('k1'), isNotNull);
      expect(await cache.getFile('k2'), isNull);
      expect(await cache.getFile('k3'), isNotNull);
    });

    test('validates safe remote hash commands and strict stdout digest/path checks', () {
      expect(
        buildSafeRemoteHashCommand(
          command: 'sha256sum',
          remotePath: "/docs/it's a test; rm -rf.bin",
        ),
        "sha256sum '/docs/it'\\''s a test; rm -rf.bin'",
      );
      expect(
        () => buildSafeRemoteHashCommand(command: 'ls', remotePath: '/'),
        throwsA(isA<RemoteHashCommandException>()),
      );
      expect(
        () => buildSafeRemoteHashCommand(command: 'echo', remotePath: '/'),
        throwsA(isA<RemoteHashCommandException>()),
      );
      expect(
        () => buildSafeRemoteHashCommand(
          command: 'sha256sum',
          remotePath: '/bad\npath.bin',
        ),
        throwsA(isA<RemoteHashCommandException>()),
      );

      final validDigest = 'a1' * 32;
      expect(
        parseAndValidateRemoteHashOutput(
          stdoutText: '$validDigest  /docs/report.pdf\n',
          command: 'sha256sum',
          expectedRemotePath: '/docs/report.pdf',
        ),
        validDigest,
      );
      expect(
        () => parseAndValidateRemoteHashOutput(
          stdoutText: 'abcd  /docs/report.pdf\n',
          command: 'sha256sum',
          expectedRemotePath: '/docs/report.pdf',
        ),
        throwsA(isA<RemoteHashCommandException>()),
      );
      expect(
        () => parseAndValidateRemoteHashOutput(
          stdoutText: '$validDigest  /docs/other.pdf\n',
          command: 'sha256sum',
          expectedRemotePath: '/docs/report.pdf',
        ),
        throwsA(isA<RemoteHashCommandException>()),
      );
    });

    test('preserves raw trailing spaces in POSIX child path and classifies .ts as code/text', () {
      expect(joinRemoteRawChild('/', 'report.txt '), '/report.txt ');
      expect(normalizeRemotePath('/docs/report.txt '), '/docs/report.txt ');
      expect(
        classifyPreviewKind(
          const RemoteFileEntry(
            name: 'index.ts',
            fullPath: '/src/index.ts',
            isDirectory: false,
            sizeBytes: 120,
          ),
        ),
        PreviewKind.text,
      );
    });
  });
}
