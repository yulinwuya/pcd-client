import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/domain/desktop_file_type.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/widgets/desktop_file_type_icon.dart';

import '../support/fake_drive_gateway_adapter.dart';

final class _CountingReadGateway extends FakeDriveGatewayAdapter {
  _CountingReadGateway({
    super.files,
    this.readDelay = Duration.zero,
  });

  final Duration readDelay;
  int readRangeCalls = 0;

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    readRangeCalls++;
    if (readDelay > Duration.zero) {
      await Future<void>.delayed(readDelay);
    }
    return super.readRange(
      path: path,
      offset: offset,
      length: length,
      ifRange: ifRange,
    );
  }
}

RemoteFileEntry _file(
  String name, {
  int? sizeBytes = 1024,
  bool isDir = false,
  bool snapshotReliable = false,
  String? strongEtag,
}) {
  return RemoteFileEntry(
    name: name,
    fullPath: '/$name',
    isDirectory: isDir,
    sizeBytes: isDir ? null : sizeBytes,
    modifiedAt: DateTime.utc(2026, 12, 27),
    snapshotReliable: snapshotReliable,
    strongEtag: strongEtag,
  );
}

void main() {
  group('DesktopFileType classification', () {
    test('maps every desktop file extension to its dedicated category and badge', () {
      expect(
        classifyDesktopFileType(_file('Photos', isDir: true)).category,
        DesktopFileCategory.folder,
      );
      expect(
        classifyDesktopFileType(_file('sample.wbmp')).category,
        DesktopFileCategory.image,
      );
      expect(classifyPreviewKind(_file('sample.wbmp')), PreviewKind.image);

      final expectations = <(String, DesktopFileCategory, String)>[
        ('notes.txt', DesktopFileCategory.text, 'TXT'),
        ('readme.md', DesktopFileCategory.markdown, 'MD'),
        ('contract.docx', DesktopFileCategory.word, 'DOC'),
        ('manual.pdf', DesktopFileCategory.pdf, 'PDF'),
        ('budget.xlsx', DesktopFileCategory.excel, 'XLSX'),
        ('data.csv', DesktopFileCategory.excel, 'CSV'),
        ('deck.pptx', DesktopFileCategory.ppt, 'PPT'),
        ('main.dart', DesktopFileCategory.code, 'DART'),
        ('app.py', DesktopFileCategory.code, 'PY'),
        ('clip.mp4', DesktopFileCategory.video, 'VIDEO'),
        ('song.flac', DesktopFileCategory.audio, 'FLAC'),
        ('backup.zip', DesktopFileCategory.archive, 'ZIP'),
        ('app.apk', DesktopFileCategory.androidPackage, 'APK'),
        ('ubuntu.iso', DesktopFileCategory.executableOrImage, 'ISO'),
      ];

      for (final (name, expectedCategory, expectedBadge) in expectations) {
        final spec = classifyDesktopFileType(_file(name));
        expect(spec.category, expectedCategory, reason: 'Mismatch for $name');
        expect(spec.badgeLabel, expectedBadge, reason: 'Badge mismatch for $name');
      }

      expect(classifyDesktopFileType(_file('small.txt', sizeBytes: 120)).isTextSnippetEligible, isTrue);
      expect(classifyDesktopFileType(_file('huge.txt', sizeBytes: 300 * 1024)).isTextSnippetEligible, isFalse);
    });

    testWidgets('DesktopFileTypeIcon renders crisp type badges', (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: Wrap(
              children: <Widget>[
                DesktopFileTypeIcon(entry: _file('a.pdf'), size: 64),
                DesktopFileTypeIcon(entry: _file('b.docx'), size: 64),
                DesktopFileTypeIcon(entry: _file('c.xlsx'), size: 64),
                DesktopFileTypeIcon(entry: _file('d.pptx'), size: 64),
                DesktopFileTypeIcon(entry: _file('e.mp4'), size: 64),
                DesktopFileTypeIcon(entry: _file('f.zip'), size: 64),
                DesktopFileTypeIcon(entry: _file('g.apk'), size: 64),
                DesktopFileTypeIcon(entry: _file('h.txt'), size: 64, textSnippet: 'Hello world\nLine 2'),
              ],
            ),
          ),
        ),
      );

      for (final badge in <String>['PDF', 'DOC', 'XLSX', 'PPT', 'VIDEO', 'ZIP', 'APK', 'TXT']) {
        expect(find.text(badge), findsOneWidget);
      }
      expect(find.text('Hello world\nLine 2'), findsOneWidget);
    });
  });

  group('ThumbnailLoader concurrency, cache reuse, and cancellation', () {
    late Directory tmpDir;
    late DiskLruPreviewCache cache;

    setUp(() async {
      tmpDir = await Directory.systemTemp.createTemp('sftp_thumb_test_');
      cache = DiskLruPreviewCache(cacheDirectory: tmpDir);
      await cache.init();
    });

    tearDown(() async {
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    });

    test('caches image thumbnails on disk, guards >20MB images, caps concurrency at 3, and cancels on dir switch', () async {
      final pngBytes = Uint8List.fromList(
        List<int>.generate(128, (i) => i % 255),
      );
      final files = <String, Uint8List>{
        for (var i = 0; i < 8; i++) '/img_$i.png': pngBytes,
        '/notes.txt': Uint8List.fromList(utf8.encode('First line of cloud note\nSecond line')),
      };
      final gateway = _CountingReadGateway(
        files: files,
        readDelay: const Duration(milliseconds: 40),
      );
      final loader = ThumbnailLoader(
        cacheLoader: () async => cache,
        gateway: gateway,
        maxConcurrentLoads: 3,
      );
      addTearDown(loader.dispose);

      // Oversized image (>20 MiB) must return oversized without reading gateway.
      final oversized = await loader.loadImageThumbnail(
        _file('raw_huge.jpg', sizeBytes: 25 * 1024 * 1024),
        identityKey: 'id-1',
      );
      expect(oversized.status, ThumbnailStatus.oversized);
      expect(gateway.readRangeCalls, 0);

      // First fetch reads from gateway; second fetch hits disk cache with 0 extra reads.
      final imgEtag = '"v1-1-100-${pngBytes.length}-1700000000-1700000000"';
      final entry0 = _file(
        'img_0.png',
        sizeBytes: pngBytes.length,
        snapshotReliable: true,
        strongEtag: imgEtag,
      );
      final first = await loader.loadImageThumbnail(entry0, identityKey: 'id-1');
      expect(first.status, ThumbnailStatus.loaded);
      expect(gateway.readRangeCalls, 1);

      final second = await loader.loadImageThumbnail(entry0, identityKey: 'id-1');
      expect(second.status, ThumbnailStatus.loaded);
      expect(second.file!.path, first.file!.path);
      expect(gateway.readRangeCalls, 1);

      // Text snippet reads leading bytes cleanly.
      final snippet = await loader.loadTextSnippet(
        _file(
          'notes.txt',
          sizeBytes: files['/notes.txt']!.length,
          snapshotReliable: true,
          strongEtag:
              '"v1-1-100-${files['/notes.txt']!.length}-1700000000-1700000000"',
        ),
        identityKey: 'id-1',
      );
      expect(snippet, contains('First line of cloud note'));

      // Fan out 7 concurrent image loads -> peak concurrency <= 3, then cancel pending on dir switch.
      loader.setActiveScope(directoryPath: '/album-a', identityKey: 'id-1');
      final batch = <Future<ThumbnailResult>>[
        for (var i = 1; i <= 7; i++)
          loader.loadImageThumbnail(
            _file(
              'img_$i.png',
              sizeBytes: pngBytes.length,
              snapshotReliable: true,
              strongEtag: imgEtag,
            ),
            identityKey: 'id-1',
          ),
      ];
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(loader.peakConcurrentLoads, lessThanOrEqualTo(3));

      loader.setActiveScope(directoryPath: '/album-b', identityKey: 'id-1');
      final results = await Future.wait(batch);
      expect(
        results.any((r) => r.status == ThumbnailStatus.cancelled),
        isTrue,
      );
    });
  });
}
