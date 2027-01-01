import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/widgets/file_preview_tile.dart';

import '../support/fake_drive_gateway_adapter.dart';

final class _InstrumentedThumbGateway extends FakeDriveGatewayAdapter {
  _InstrumentedThumbGateway({
    super.files,
    this.thumbDelay = Duration.zero,
    this.readDelay = Duration.zero,
    this.weakPaths = const <String>{},
  });

  final Duration thumbDelay;
  final Duration readDelay;
  final Set<String> weakPaths;
  Completer<void>? readGate;
  final List<String> thumbCalls = <String>[];
  int activeReads = 0;
  int peakReads = 0;
  int totalReads = 0;

  @override
  Future<GatewayThumbnailResult?> fetchThumbnail(
    String path, {
    int maxPx = 480,
    int quality = 72,
  }) async {
    thumbCalls.add(path);
    if (thumbnailErrorStatuses[path] == 415 ||
        thumbnailErrorStatuses[path] == 404) {
      return null;
    }
    if (thumbDelay > Duration.zero) {
      await Future<void>.delayed(thumbDelay);
    }
    return thumbnailResults[path];
  }

  @override
  Future<GatewayFileEntry> stat(String path) async {
    final data = files[path];
    if (data == null) {
      throw const FileSystemException('missing');
    }
    if (weakPaths.contains(path)) {
      return GatewayFileEntry(
        name: path.split('/').last,
        relPath: path,
        isDir: false,
        sizeBytes: data.length,
        strongEtag: null,
        contentSha256: sha256.convert(data).toString(),
        snapshotReliable: false,
      );
    }
    return super.stat(path);
  }

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    activeReads++;
    totalReads++;
    if (activeReads > peakReads) peakReads = activeReads;
    try {
      if (readGate != null) {
        await readGate!.future;
      } else if (readDelay > Duration.zero) {
        await Future<void>.delayed(readDelay);
      }
      if (weakPaths.contains(path)) {
        final data = files[path]!;
        final end = (offset + length) > data.length ? data.length : (offset + length);
        final slice = Uint8List.sublistView(data, offset, end);
        return GatewayRangeReadResult(
          statusCode: 206,
          bytes: slice,
          strongEtag: null,
          contentRange: 'bytes $offset-${end - 1}/${data.length}',
          contentSha256: sha256.convert(data).toString(),
          snapshotReliable: false,
          totalSizeBytes: data.length,
        );
      }
      return await super.readRange(
        path: path,
        offset: offset,
        length: length,
        ifRange: ifRange,
      );
    } finally {
      activeReads--;
    }
  }
}

RemoteFileEntry _strongImg(String name, int sizeBytes, int ino) => RemoteFileEntry(
      name: name,
      fullPath: '/$name',
      isDirectory: false,
      sizeBytes: sizeBytes,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-$ino-$sizeBytes-100-100"',
    );

RemoteFileEntry _weakImg(String name, Uint8List bytes) => RemoteFileEntry(
      name: name,
      fullPath: '/$name',
      isDirectory: false,
      sizeBytes: bytes.length,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: false,
      contentSha256: sha256.convert(bytes).toString(),
    );

void main() {
  late Directory tmpDir;
  late DiskLruPreviewCache cache;

  setUp(() async {
    tmpDir = await Directory.systemTemp.createTemp('thumb_cancel_test_');
    cache = DiskLruPreviewCache(cacheDirectory: tmpDir);
    await cache.init();
  });

  tearDown(() async {
    if (await tmpDir.exists()) {
      await tmpDir.delete(recursive: true);
    }
  });

  test('AppDefaults enables 6 concurrent thumbnails', () {
    expect(AppDefaults.maxConcurrentThumbnails, 6);
  });

  test('dual subscribers only cancel queued job when every token is cancelled and immediate resubscribe starts fresh', () async {
    final bytes = Uint8List.fromList(<int>[0xff, 0xd8, 0xff, 0xd9]);
    final gateway = _InstrumentedThumbGateway(thumbDelay: const Duration(milliseconds: 60));
    for (var i = 0; i < 3; i++) {
      gateway.thumbnailResults['/img_$i.jpg'] = GatewayThumbnailResult(
        bytes: bytes,
        strongEtag: '"v1thumb-1-${10 + i}-${bytes.length}-100-100-w480-q72"',
        snapshotReliable: true,
      );
    }
    final loader = ThumbnailLoader(
      cacheLoader: () async => cache,
      gateway: gateway,
      maxConcurrentLoads: 1,
    );
    addTearDown(loader.dispose);

    final blocker = loader.loadImageThumbnail(
      _strongImg('img_0.jpg', bytes.length, 10),
      identityKey: 'id-1',
    );
    await Future<void>.delayed(const Duration(milliseconds: 10));

    final sharedTokenA = ThumbnailCancelToken();
    final sharedTokenB = ThumbnailCancelToken();
    final sharedA = loader.loadImageThumbnail(
      _strongImg('img_1.jpg', bytes.length, 11),
      identityKey: 'id-1',
      cancelToken: sharedTokenA,
    );
    final sharedB = loader.loadImageThumbnail(
      _strongImg('img_1.jpg', bytes.length, 11),
      identityKey: 'id-1',
      cancelToken: sharedTokenB,
    );

    final singleToken = ThumbnailCancelToken();
    final single = loader.loadImageThumbnail(
      _strongImg('img_2.jpg', bytes.length, 12),
      identityKey: 'id-1',
      cancelToken: singleToken,
    );

    await Future<void>.delayed(const Duration(milliseconds: 10));
    sharedTokenA.cancel();
    singleToken.cancel();

    // Immediately resubscribe synchronously to img_2 before microtasks flush:
    // must NOT attach to the already-cancelled future.
    final immediateReload = loader.loadImageThumbnail(
      _strongImg('img_2.jpg', bytes.length, 12),
      identityKey: 'id-1',
    );

    expect((await single).status, ThumbnailStatus.cancelled);
    expect((await blocker).status, ThumbnailStatus.loaded);
    expect((await sharedA).status, ThumbnailStatus.loaded);
    expect((await sharedB).status, ThumbnailStatus.loaded);
    expect((await immediateReload).status, ThumbnailStatus.loaded);
    expect(gateway.thumbCalls, contains('/img_2.jpg'));
  });

  test('cancelling during cacheLoader await prevents queueing', () async {
    final cacheReady = Completer<DiskLruPreviewCache>();
    final gateway = _InstrumentedThumbGateway();
    final loader = ThumbnailLoader(
      cacheLoader: () => cacheReady.future,
      gateway: gateway,
    );
    addTearDown(loader.dispose);

    final token = ThumbnailCancelToken();
    final future = loader.loadImageThumbnail(
      _strongImg('gap.jpg', 100, 99),
      identityKey: 'id-1',
      cancelToken: token,
    );
    token.cancel();
    cacheReady.complete(cache);

    final result = await future;
    expect(result.status, ThumbnailStatus.cancelled);
    expect(gateway.thumbCalls, isEmpty);
    expect(loader.pendingQueueLength, 0);
  });

  test('weak filesystem 415 fallback executes real weak reads capped at 2 while strong fast path reaches 6', () async {
    final payload = Uint8List.fromList(List<int>.generate(64, (i) => i));
    final weakPaths = <String>{for (var i = 0; i < 6; i++) '/w_$i.heic'};
    final gateway = _InstrumentedThumbGateway(
      files: <String, Uint8List>{
        for (final path in weakPaths) path: payload,
      },
      weakPaths: weakPaths,
      readDelay: const Duration(milliseconds: 50),
      thumbDelay: const Duration(milliseconds: 50),
    );
    for (var i = 0; i < 6; i++) {
      gateway.thumbnailErrorStatuses['/w_$i.heic'] = 415;
      gateway.thumbnailResults['/s_$i.jpg'] = GatewayThumbnailResult(
        bytes: payload,
        strongEtag: '"v1thumb-1-${200 + i}-${payload.length}-100-100-w480-q72"',
        snapshotReliable: true,
      );
    }

    final loader = ThumbnailLoader(
      cacheLoader: () async => cache,
      gateway: gateway,
      maxConcurrentLoads: 6,
      maxConcurrentFallbacks: 2,
    );
    addTearDown(loader.dispose);

    final strongResults = await Future.wait(<Future<ThumbnailResult>>[
      for (var i = 0; i < 6; i++)
        loader.loadImageThumbnail(
          _strongImg('s_$i.jpg', payload.length, 200 + i),
          identityKey: 'id-1',
        ),
    ]);
    expect(strongResults.every((r) => r.status == ThumbnailStatus.loaded), isTrue);
    expect(loader.peakConcurrentLoads, 6);

    final weakResults = await Future.wait(<Future<ThumbnailResult>>[
      for (var i = 0; i < 6; i++)
        loader.loadImageThumbnail(
          _weakImg('w_$i.heic', payload),
          identityKey: 'id-1',
        ),
    ]);
    expect(weakResults.every((r) => r.status == ThumbnailStatus.loaded), isTrue);
    expect(gateway.totalReads, 6);
    expect(loader.peakConcurrentFallbacks, 2);
    expect(gateway.peakReads, 2);
  });

  test('cancelling queued weak fallback waiter frees concurrency slot immediately', () async {
    final payload = Uint8List.fromList(List<int>.generate(64, (i) => i));
    final weakPaths = <String>{for (var i = 0; i < 4; i++) '/fb_$i.heic'};
    final readGate = Completer<void>();
    final gateway = _InstrumentedThumbGateway(
      files: <String, Uint8List>{for (final path in weakPaths) path: payload},
      weakPaths: weakPaths,
    )..readGate = readGate;
    for (var i = 0; i < 4; i++) {
      gateway.thumbnailErrorStatuses['/fb_$i.heic'] = 415;
    }
    gateway.thumbnailResults['/fast.jpg'] = GatewayThumbnailResult(
      bytes: payload,
      strongEtag: '"v1thumb-1-500-${payload.length}-100-100-w480-q72"',
      snapshotReliable: true,
    );

    final loader = ThumbnailLoader(
      cacheLoader: () async => cache,
      gateway: gateway,
      maxConcurrentLoads: 3,
      maxConcurrentFallbacks: 1,
    );
    addTearDown(loader.dispose);

    // Block the single fallback slot with fb_0; fb_1 and fb_2 occupy the other 2 loader slots.
    final slow = loader.loadImageThumbnail(_weakImg('fb_0.heic', payload), identityKey: 'id-1');
    final t1 = ThumbnailCancelToken();
    final t2 = ThumbnailCancelToken();
    final f1 = loader.loadImageThumbnail(_weakImg('fb_1.heic', payload), identityKey: 'id-1', cancelToken: t1);
    final f2 = loader.loadImageThumbnail(_weakImg('fb_2.heic', payload), identityKey: 'id-1', cancelToken: t2);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    t1.cancel();
    t2.cancel();
    expect((await f1).status, ThumbnailStatus.cancelled);
    expect((await f2).status, ThumbnailStatus.cancelled);
    // fast.jpg must load IMMEDIATELY while fb_0.heic is still blocked!
    final fast = await loader
        .loadImageThumbnail(
          _strongImg('fast.jpg', payload.length, 500),
          identityKey: 'id-1',
        )
        .timeout(const Duration(seconds: 1));
    expect(fast.status, ThumbnailStatus.loaded);
    readGate.complete();
    expect((await slow).status, ThumbnailStatus.loaded);
  });

  testWidgets('FilePreviewTile without Key cancels previous token on didUpdateWidget and dispose', (tester) async {
    final cacheReady = Completer<DiskLruPreviewCache>();
    final gateway = _InstrumentedThumbGateway();
    final loader = ThumbnailLoader(
      cacheLoader: () => cacheReady.future,
      gateway: gateway,
    );
    addTearDown(loader.dispose);

    final entryA = _strongImg('a.jpg', 100, 1);
    final entryB = _strongImg('b.jpg', 100, 2);
    gateway.thumbnailResults['/a.jpg'] = GatewayThumbnailResult(
      bytes: Uint8List.fromList(<int>[0xff, 0xd8, 0xff, 0xd9]),
      strongEtag: '"v1thumb-1-1-100-100-100-w480-q72"',
      snapshotReliable: true,
    );
    gateway.thumbnailResults['/b.jpg'] = GatewayThumbnailResult(
      bytes: Uint8List.fromList(<int>[0xff, 0xd8, 0xff, 0xd9]),
      strongEtag: '"v1thumb-1-2-100-100-100-w480-q72"',
      snapshotReliable: true,
    );

    final testCache = await tester.runAsync(() async {
      final dir = await Directory.systemTemp.createTemp('tile_cancel_test_');
      final c = DiskLruPreviewCache(cacheDirectory: dir);
      await c.init();
      return (dir, c);
    });
    addTearDown(() async {
      if (testCache != null && await testCache.$1.exists()) {
        await testCache.$1.delete(recursive: true);
      }
    });

    await tester.pumpWidget(
      ProviderScope(
        overrides: [thumbnailLoaderProvider.overrideWithValue(loader)],
        child: MaterialApp(
          home: Scaffold(
            body: FilePreviewTile(entry: entryA, identityKey: 'id-1'),
          ),
        ),
      ),
    );
    await tester.pumpWidget(
      ProviderScope(
        overrides: [thumbnailLoaderProvider.overrideWithValue(loader)],
        child: MaterialApp(
          home: Scaffold(
            body: FilePreviewTile(entry: entryB, identityKey: 'id-1'),
          ),
        ),
      ),
    );

    cacheReady.complete(testCache!.$2);
    for (var i = 0; i < 40 && !gateway.thumbCalls.contains('/b.jpg'); i++) {
      await tester.pump(const Duration(milliseconds: 10));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
    }
    expect(gateway.thumbCalls, isNot(contains('/a.jpg')));
    expect(gateway.thumbCalls, contains('/b.jpg'));

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump();
  });

  test('cancelled image and snippet failing in flight do not poison failed set and reload cleanly', () async {
    final imgErrGate = Completer<void>();
    var failImg = true;
    final snippetErrGate = Completer<void>();
    var failSnippet = true;
    final bytes = Uint8List.fromList('hello snippet'.codeUnits);
    final gateway = _FlakyCancelGateway(
      imgFailGate: imgErrGate,
      shouldFailImg: () => failImg,
      snippetFailGate: snippetErrGate,
      shouldFailSnippet: () => failSnippet,
      payload: bytes,
    );
    final loader = ThumbnailLoader(
      cacheLoader: () async => cache,
      gateway: gateway,
      maxConcurrentLoads: 6,
    );
    addTearDown(loader.dispose);

    final img = _strongImg('cancel_err.jpg', bytes.length, 777);
    final tok = ThumbnailCancelToken();
    final f1 = loader.loadImageThumbnail(img, identityKey: 'id-1', cancelToken: tok);
    await Future<void>.delayed(const Duration(milliseconds: 10));
    tok.cancel();
    imgErrGate.complete();
    expect((await f1).status, ThumbnailStatus.cancelled);

    failImg = false;
    final f2 = await loader.loadImageThumbnail(img, identityKey: 'id-1');
    expect(f2.status, ThumbnailStatus.loaded);

    final txt = _strongImg('cancel_err.txt', bytes.length, 778);
    final sTok = ThumbnailCancelToken();
    final s1 = loader.loadTextSnippet(txt, identityKey: 'id-1', cancelToken: sTok);
    await Future<void>.delayed(const Duration(milliseconds: 10));
    sTok.cancel();
    snippetErrGate.complete();
    expect(await s1, isNull);

    failSnippet = false;
    final s2 = await loader.loadTextSnippet(txt, identityKey: 'id-1');
    expect(s2, 'hello snippet');
  });

  test('immediate resubscribe after cancelling fallback waiter gets fresh loaded result', () async {
    final payload = Uint8List.fromList(List<int>.generate(64, (i) => i));
    final readGate = Completer<void>();
    final weakPaths = <String>{'/rfb_0.heic', '/rfb_1.heic'};
    final gateway = _InstrumentedThumbGateway(
      files: <String, Uint8List>{for (final path in weakPaths) path: payload},
      weakPaths: weakPaths,
    )..readGate = readGate;
    for (final path in weakPaths) {
      gateway.thumbnailErrorStatuses[path] = 415;
    }

    final loader = ThumbnailLoader(
      cacheLoader: () async => cache,
      gateway: gateway,
      maxConcurrentLoads: 4,
      maxConcurrentFallbacks: 1,
    );
    addTearDown(loader.dispose);

    final blocker = loader.loadImageThumbnail(_weakImg('rfb_0.heic', payload), identityKey: 'id-1');
    final tok = ThumbnailCancelToken();
    final waiting = loader.loadImageThumbnail(
      _weakImg('rfb_1.heic', payload),
      identityKey: 'id-1',
      cancelToken: tok,
    );
    await Future<void>.delayed(const Duration(milliseconds: 15));
    tok.cancel();
    // Resubscribe synchronously before microtasks flush.
    final resub = loader.loadImageThumbnail(
      _weakImg('rfb_1.heic', payload),
      identityKey: 'id-1',
    );
    readGate.complete();
    expect((await blocker).status, ThumbnailStatus.loaded);
    expect((await waiting).status, ThumbnailStatus.cancelled);
    expect((await resub).status, ThumbnailStatus.loaded);
  });
}

final class _FlakyCancelGateway extends FakeDriveGatewayAdapter {
  _FlakyCancelGateway({
    required this.imgFailGate,
    required this.shouldFailImg,
    required this.snippetFailGate,
    required this.shouldFailSnippet,
    required this.payload,
  });

  final Completer<void> imgFailGate;
  final bool Function() shouldFailImg;
  final Completer<void> snippetFailGate;
  final bool Function() shouldFailSnippet;
  final Uint8List payload;

  @override
  Future<GatewayThumbnailResult?> fetchThumbnail(
    String path, {
    int maxPx = 480,
    int quality = 72,
  }) async {
    await imgFailGate.future;
    if (shouldFailImg()) {
      throw const SocketException('transient error after cancel');
    }
    return GatewayThumbnailResult(
      bytes: payload,
      strongEtag: '"v1thumb-1-777-${payload.length}-100-100-w480-q72"',
      snapshotReliable: true,
    );
  }

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) async {
    await snippetFailGate.future;
    if (shouldFailSnippet()) {
      throw const SocketException('transient snippet error after cancel');
    }
    final end = (offset + length) > payload.length ? payload.length : (offset + length);
    return GatewayRangeReadResult(
      statusCode: 206,
      bytes: Uint8List.sublistView(payload, offset, end),
      strongEtag: '"v1-1-778-${payload.length}-100-100"',
      contentRange: 'bytes $offset-${end - 1}/${payload.length}',
      snapshotReliable: true,
      totalSizeBytes: payload.length,
    );
  }
}
