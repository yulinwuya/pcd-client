import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/application/preview_providers.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/data/preview_stream_fetcher.dart';
import 'package:sftp_cloud_drive/features/preview/domain/desktop_file_type.dart';

enum ThumbnailStatus {
  loaded,
  oversized,
  unavailable,
  cancelled,
}

@immutable
final class ThumbnailResult {
  const ThumbnailResult._({
    required this.status,
    this.file,
  });

  const ThumbnailResult.loaded(File file)
      : this._(status: ThumbnailStatus.loaded, file: file);
  const ThumbnailResult.oversized()
      : this._(status: ThumbnailStatus.oversized);
  const ThumbnailResult.unavailable()
      : this._(status: ThumbnailStatus.unavailable);
  const ThumbnailResult.cancelled()
      : this._(status: ThumbnailStatus.cancelled);

  final ThumbnailStatus status;
  final File? file;
}

/// Lightweight cancellation handle for viewport thumbnail and snippet loads.
final class ThumbnailCancelToken {
  bool _cancelled = false;
  final List<VoidCallback> _listeners = <VoidCallback>[];

  bool get isCancelled => _cancelled;

  void addListener(VoidCallback listener) {
    if (_cancelled) {
      listener();
      return;
    }
    _listeners.add(listener);
  }

  void removeListener(VoidCallback listener) {
    _listeners.remove(listener);
  }

  void cancel() {
    if (_cancelled) return;
    _cancelled = true;
    final snapshot = List<VoidCallback>.from(_listeners);
    _listeners.clear();
    for (final cb in snapshot) {
      cb();
    }
  }
}

final class _QueuedJob {
  _QueuedJob({
    required this.generation,
    required this.run,
    required this.onCancelled,
  });

  final int generation;
  final Future<void> Function() run;
  final void Function() onCancelled;
  bool started = false;
}

final class _FallbackWaiter {
  _FallbackWaiter(this.completer);

  final Completer<bool> completer;
  bool cancelled = false;
}

final class _InFlightEntry<T> {
  _InFlightEntry({
    required this.generation,
    required this.reqKey,
  });

  final int generation;
  final String reqKey;
  late final Future<T> future;
  _QueuedJob? job;
  _FallbackWaiter? fallbackWaiter;
  final Set<ThumbnailCancelToken> tokens = <ThumbnailCancelToken>{};
  final Map<ThumbnailCancelToken, VoidCallback> listeners =
      <ThumbnailCancelToken, VoidCallback>{};
  int anonymousSubscribers = 0;
  bool settled = false;

  bool get allCancelled => tokens.isEmpty && anonymousSubscribers == 0;

  void detachAll() {
    settled = true;
    for (final entry in listeners.entries) {
      entry.key.removeListener(entry.value);
    }
    listeners.clear();
    tokens.clear();
  }
}

final RegExp _kThumbSha256Hex = RegExp(r'^[0-9a-f]{64}$');

/// Verifies that a server-compressed thumbnail's strong `ETag` strictly matches
/// the listing entry's canonical 5-tuple source `ETag` and requested clamped
/// `(maxPx, quality)` per `wire_protocol_v1.md` §4.1 (`pcd_server` `a46ec99`):
/// `"v1-<dev>-<ino>-<size>-<mtime_ns>-<ctime_ns>"` ->
/// `"v1thumb-<same-5-tuple>-w<128..1024>-q<40..90>"`.
bool matchesThumbnailStrongEtag({
  required String sourceEtag,
  required String thumbEtag,
  required int maxPx,
  required int quality,
}) {
  final match = kCanonicalStrongEtagPattern.firstMatch(sourceEtag.trim());
  if (match == null) return false;
  final inner = match.group(1)!;
  final clampedPx = maxPx.clamp(128, 1024);
  final clampedQ = quality.clamp(40, 90);
  return thumbEtag.trim() == '"v1thumb-$inner-w$clampedPx-q$clampedQ"';
}

bool _hasCanonicalStrongEtag(RemoteFileEntry entry) =>
    !entry.snapshotReliable ||
    (entry.strongEtag != null && isCanonicalSourceStrongEtag(entry.strongEtag!));

bool _hasReliableThumbValidator(RemoteFileEntry entry) => entry.snapshotReliable
    ? entry.strongEtag != null && isCanonicalSourceStrongEtag(entry.strongEtag!)
    : entry.contentSha256 != null && _kThumbSha256Hex.hasMatch(entry.contentSha256!);

/// Bounded-concurrency directory thumbnail and miniature text snippet loader
/// strictly backed by the protocol-agnostic [DriveGatewayAdapter] facade.
final class ThumbnailLoader {
  ThumbnailLoader({
    required this._cacheLoader,
    required this._gateway,
    this._isRelayRoute,
    this.maxConcurrentLoads = AppDefaults.maxConcurrentThumbnails,
    this.maxConcurrentFallbacks = 2,
    this.maxAutoThumbnailBytes = AppDefaults.maxAutoThumbnailBytes,
    this.maxRelayThumbnailBytes = 4 * 1024 * 1024,
    this.maxSnippetSourceBytes = AppDefaults.maxTextSnippetBytes,
    this.snippetReadBytes = AppDefaults.textSnippetPreviewBytes,
    this.maxSnippetCacheEntries = 200,
  })  : assert(maxConcurrentLoads >= 1),
        assert(maxConcurrentFallbacks >= 1);

  final Future<DiskLruPreviewCache> Function() _cacheLoader;
  final DriveGatewayAdapter _gateway;
  final bool Function()? _isRelayRoute;
  final int maxConcurrentLoads;
  final int maxConcurrentFallbacks;
  final int maxAutoThumbnailBytes;
  final int maxRelayThumbnailBytes;
  final int maxSnippetSourceBytes;
  final int snippetReadBytes;
  final int maxSnippetCacheEntries;

  int get _effectiveMaxThumbnailBytes =>
      (_isRelayRoute?.call() == true) ? maxRelayThumbnailBytes : maxAutoThumbnailBytes;

  int _generation = 0;
  String _activeScopeKey = '';
  int _activeLoads = 0;
  int _peakConcurrentLoads = 0;
  int _activeFallbacks = 0;
  int _peakConcurrentFallbacks = 0;
  final Queue<_QueuedJob> _queue = Queue<_QueuedJob>();
  final Queue<_FallbackWaiter> _fallbackWaitQueue = Queue<_FallbackWaiter>();

  final Map<String, _InFlightEntry<ThumbnailResult>> _inFlightImages =
      <String, _InFlightEntry<ThumbnailResult>>{};
  final Map<String, _InFlightEntry<String?>> _inFlightSnippets =
      <String, _InFlightEntry<String?>>{};
  final LinkedHashMap<String, String> _snippetCache =
      LinkedHashMap<String, String>();
  final Set<String> _failedInGeneration = <String>{};
  final LinkedHashMap<String, File> _ephemeralFiles =
      LinkedHashMap<String, File>();
  static const int _maxEphemeralThumbnails = 64;
  Directory? _ephemeralDir;
  int _ephemeralSeq = 0;
  int _ephemeralSessionSeq = 0;
  int _ephemeralGen = 0;
  Future<void>? _staleSweepFuture;
  Future<void> _ephemeralSerial = Future<void>.value();
  bool _disposed = false;

  Future<T> _runEphemeralSerialized<T>(Future<T> Function() action) {
    final prev = _ephemeralSerial;
    final completer = Completer<void>();
    _ephemeralSerial = completer.future;
    return prev.then((_) => action()).whenComplete(completer.complete);
  }

  int get activeGeneration => _generation;
  int get peakConcurrentLoads => _peakConcurrentLoads;
  int get activeFallbacks => _activeFallbacks;
  int get peakConcurrentFallbacks => _peakConcurrentFallbacks;
  int get pendingQueueLength => _queue.length;
  int get activeLoads => _activeLoads;

  void setActiveScope({
    required String directoryPath,
    required String identityKey,
  }) {
    final nextScope = '$identityKey|$directoryPath';
    if (nextScope == _activeScopeKey) return;
    _activeScopeKey = nextScope;
    _cleanupEphemeralDir();
    _cancelPendingJobs();
  }

  void invalidateForIdentityChange() {
    _activeScopeKey = '';
    _snippetCache.clear();
    _cleanupEphemeralDir();
    _cancelPendingJobs();
  }

  void _cleanupEphemeralDir() {
    _ephemeralGen++;
    _ephemeralFiles.clear();
    final dir = _ephemeralDir;
    _ephemeralDir = null;
    if (dir != null) {
      unawaited(
        dir.exists().then((exists) async {
          if (exists) {
            await dir.delete(recursive: true);
          }
        }).catchError((_) {}),
      );
    }
  }

  void _cancelPendingJobs() {
    _generation++;
    _failedInGeneration.clear();
    for (final entry in _inFlightImages.values) {
      entry.detachAll();
    }
    for (final entry in _inFlightSnippets.values) {
      entry.detachAll();
    }
    _inFlightImages.clear();
    _inFlightSnippets.clear();
    while (_queue.isNotEmpty) {
      final job = _queue.removeFirst();
      job.onCancelled();
    }
    while (_fallbackWaitQueue.isNotEmpty) {
      final waiter = _fallbackWaitQueue.removeFirst();
      waiter.cancelled = true;
      if (!waiter.completer.isCompleted) {
        waiter.completer.complete(false);
      }
    }
  }

  void _attachCancelToken<T>(
    _InFlightEntry<T> entryState,
    ThumbnailCancelToken? cancelToken,
  ) {
    if (cancelToken == null) {
      entryState.anonymousSubscribers++;
      return;
    }
    if (entryState.listeners.containsKey(cancelToken)) return;
    entryState.tokens.add(cancelToken);
    void onCancel() {
      entryState.tokens.remove(cancelToken);
      entryState.listeners.remove(cancelToken);
      if (!entryState.settled && entryState.allCancelled) {
        final fbWaiter = entryState.fallbackWaiter;
        if (fbWaiter != null && !fbWaiter.cancelled) {
          fbWaiter.cancelled = true;
          _fallbackWaitQueue.remove(fbWaiter);
          entryState.fallbackWaiter = null;
          entryState.detachAll();
          if (identical(_inFlightImages[entryState.reqKey], entryState)) {
            _inFlightImages.remove(entryState.reqKey);
          }
          if (!fbWaiter.completer.isCompleted) {
            fbWaiter.completer.complete(false);
          }
        }
        final job = entryState.job;
        if (job != null && !job.started && _queue.remove(job)) {
          entryState.detachAll();
          if (identical(_inFlightImages[entryState.reqKey], entryState)) {
            _inFlightImages.remove(entryState.reqKey);
          }
          if (identical(_inFlightSnippets[entryState.reqKey], entryState)) {
            _inFlightSnippets.remove(entryState.reqKey);
          }
          job.onCancelled();
        }
      }
    }
    entryState.listeners[cancelToken] = onCancel;
    cancelToken.addListener(onCancel);
  }

  Future<bool> _acquireFallbackSlot(
    int myGen,
    _InFlightEntry<ThumbnailResult> entryState,
  ) async {
    if (_disposed || myGen != _generation || entryState.allCancelled) {
      return false;
    }
    if (_activeFallbacks < maxConcurrentFallbacks) {
      _activeFallbacks++;
      if (_activeFallbacks > _peakConcurrentFallbacks) {
        _peakConcurrentFallbacks = _activeFallbacks;
      }
      return true;
    }
    final waiter = _FallbackWaiter(Completer<bool>());
    entryState.fallbackWaiter = waiter;
    _fallbackWaitQueue.addLast(waiter);
    final granted = await waiter.completer.future;
    if (identical(entryState.fallbackWaiter, waiter)) {
      entryState.fallbackWaiter = null;
    }
    return granted;
  }

  void _releaseFallbackSlot() {
    while (_fallbackWaitQueue.isNotEmpty) {
      final next = _fallbackWaitQueue.removeFirst();
      if (_disposed || next.cancelled || next.completer.isCompleted) {
        next.cancelled = true;
        if (!next.completer.isCompleted) {
          next.completer.complete(false);
        }
        continue;
      }
      if (_activeFallbacks > _peakConcurrentFallbacks) {
        _peakConcurrentFallbacks = _activeFallbacks;
      }
      next.completer.complete(true);
      return;
    }
    if (_activeFallbacks > 0) {
      _activeFallbacks--;
    }
  }

  void dispose() {
    _disposed = true;
    _cancelPendingJobs();
    _snippetCache.clear();
    _cleanupEphemeralDir();
  }

  String _entryKey(
    RemoteFileEntry entry,
    String identityKey, {
    int refreshEpoch = 0,
  }) {
    final epochPart = _hasReliableThumbValidator(entry) ? '' : '$refreshEpoch';
    return '$identityKey|${entry.fullPath}|${entry.sizeBytes ?? 'unknown'}|'
        '${entry.modifiedAt?.millisecondsSinceEpoch ?? 0}|'
        '${entry.snapshotReliable ? (entry.strongEtag ?? '') : ''}|'
        '${entry.contentSha256 ?? ''}|$epochPart';
  }

  Future<ThumbnailResult> loadImageThumbnail(
    RemoteFileEntry entry, {
    required String identityKey,
    int refreshEpoch = 0,
    ThumbnailCancelToken? cancelToken,
  }) async {
    if (_disposed || entry.isDirectory || !_hasCanonicalStrongEtag(entry)) {
      return const ThumbnailResult.unavailable();
    }
    if (cancelToken?.isCancelled == true) {
      return const ThumbnailResult.cancelled();
    }

    final knownSize = entry.sizeBytes;
    if (knownSize != null && knownSize <= 0) {
      return const ThumbnailResult.unavailable();
    }

    final hasValidator = _hasReliableThumbValidator(entry);
    final reqKey = _entryKey(entry, identityKey, refreshEpoch: refreshEpoch);
    if (_failedInGeneration.contains(reqKey)) {
      return const ThumbnailResult.unavailable();
    }

    final existing = hasValidator ? _inFlightImages[reqKey] : null;
    if (existing != null && !existing.settled) {
      _attachCancelToken(existing, cancelToken);
      return existing.future;
    }

    final myGen = _generation;
    final entryState = _InFlightEntry<ThumbnailResult>(
      generation: myGen,
      reqKey: reqKey,
    );
    _attachCancelToken(entryState, cancelToken);
    final future = _loadImageInternal(
      entry: entry,
      identityKey: identityKey,
      reqKey: reqKey,
      myGen: myGen,
      entryState: entryState,
    );
    entryState.future = future;
    if (hasValidator) {
      _inFlightImages[reqKey] = entryState;
    }
    return future.whenComplete(() {
      entryState.detachAll();
      if (_inFlightImages[reqKey] == entryState) {
        _inFlightImages.remove(reqKey);
      }
    });
  }

  String _thumbnailCachePath(String fullPath) =>
      '$fullPath#thumb:${AppDefaults.thumbnailDecodeWidth}:q${AppDefaults.thumbnailQuality}';

  Future<ThumbnailResult> _loadImageInternal({
    required RemoteFileEntry entry,
    required String identityKey,
    required String reqKey,
    required int myGen,
    required _InFlightEntry<ThumbnailResult> entryState,
  }) async {
    final DiskLruPreviewCache cache;
    try {
      cache = await _cacheLoader();
    } on Object {
      return const ThumbnailResult.unavailable();
    }

    if (_disposed || myGen != _generation || entryState.allCancelled) {
      return const ThumbnailResult.cancelled();
    }

    final knownSize = entry.sizeBytes;
    if (knownSize != null && _hasReliableThumbValidator(entry)) {
      final thumbKey = cache.buildCacheKey(
        remotePath: _thumbnailCachePath(entry.fullPath),
        sizeBytes: knownSize,
        modifiedAt: entry.modifiedAt,
        identityKey: identityKey,
        strongEtag: entry.snapshotReliable ? entry.strongEtag : null,
        contentSha256: entry.contentSha256,
      );
      final hit = await cache.getSelfHashedFile(thumbKey);
      if (_disposed || myGen != _generation || entryState.allCancelled) {
        return const ThumbnailResult.cancelled();
      }
      if (hit != null) {
        return ThumbnailResult.loaded(hit);
      }
    }

    if (_disposed || myGen != _generation || entryState.allCancelled) {
      return const ThumbnailResult.cancelled();
    }

    final completer = Completer<ThumbnailResult>();
    final job = _QueuedJob(
      generation: myGen,
      onCancelled: () {
        if (!completer.isCompleted) {
          completer.complete(const ThumbnailResult.cancelled());
        }
      },
      run: () async {
        final result = await _fetchAndCacheImage(
          entry: entry,
          cache: cache,
          identityKey: identityKey,
          reqKey: reqKey,
          myGen: myGen,
          entryState: entryState,
        );
        if (!completer.isCompleted) {
          completer.complete(result);
        }
      },
    );
    entryState.job = job;
    _enqueue(job);
    return completer.future;
  }

  Future<ThumbnailResult> _fetchAndCacheImage({
    required RemoteFileEntry entry,
    required DiskLruPreviewCache cache,
    required String identityKey,
    required String reqKey,
    required int myGen,
    required _InFlightEntry<ThumbnailResult> entryState,
  }) async {
    bool isAllCancelled() => entryState.allCancelled;
    try {
      if (_disposed || myGen != _generation || isAllCancelled()) {
        return const ThumbnailResult.cancelled();
      }
      final knownSize = entry.sizeBytes;
      final thumbKey = (knownSize != null && _hasReliableThumbValidator(entry))
          ? cache.buildCacheKey(
              remotePath: _thumbnailCachePath(entry.fullPath),
              sizeBytes: knownSize,
              modifiedAt: entry.modifiedAt,
              identityKey: identityKey,
              strongEtag: entry.snapshotReliable ? entry.strongEtag : null,
              contentSha256: entry.contentSha256,
            )
          : null;

      // Fast path: server-compressed JPEG thumbnail (~25-40 KB even for 10 MB photos).
      // Only explicit 404/415 outcomes return `null` and trigger full-file fallback;
      // auth, server, and transport errors propagate cleanly to `unavailable()`.
      final GatewayThumbnailResult? serverThumb = await _gateway.fetchThumbnail(
        entry.fullPath,
        maxPx: AppDefaults.thumbnailDecodeWidth,
        quality: AppDefaults.thumbnailQuality,
      );
      if (_disposed || myGen != _generation || isAllCancelled()) {
        return const ThumbnailResult.cancelled();
      }
      if (serverThumb != null) {
        final strongValid = !entry.snapshotReliable ||
            (serverThumb.strongEtag != null &&
                matchesThumbnailStrongEtag(
                  sourceEtag: entry.strongEtag!,
                  thumbEtag: serverThumb.strongEtag!,
                  maxPx: AppDefaults.thumbnailDecodeWidth,
                  quality: AppDefaults.thumbnailQuality,
                ));
        if (serverThumb.bytes.isEmpty ||
            serverThumb.snapshotReliable != entry.snapshotReliable ||
            !strongValid) {
          _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
          return const ThumbnailResult.unavailable();
        }
        if (entry.snapshotReliable && thumbKey != null) {
          return ThumbnailResult.loaded(
            await cache.putSelfHashedBytes(thumbKey, serverThumb.bytes),
          );
        }
        // Weak snapshots or entries missing size metadata are NEVER bound to
        // source digests or cached persistently with fabricated thumbnail length.
        final ephemeral = await _writeEphemeralThumbnail(
          cache: cache,
          ephemeralKey: reqKey,
          bytes: serverThumb.bytes,
          expectedEphemeralGen: _ephemeralGen,
        );
        if (ephemeral == null || _disposed || myGen != _generation) {
          return const ThumbnailResult.cancelled();
        }
        return ThumbnailResult.loaded(ephemeral);
      }

      // Fallback strictly for explicit HTTP 415/404 (e.g. WebP/HEIC or legacy
      // server): enforce size cap, source-version binding, and
      // 2D-bounded pixel-budget check even when `thumbKey == null`.
      if (knownSize != null && knownSize > _effectiveMaxThumbnailBytes) {
        return const ThumbnailResult.oversized();
      }
      final needsWeakFallbackLimit = !entry.snapshotReliable;
      var acquiredFallback = false;
      if (needsWeakFallbackLimit) {
        acquiredFallback = await _acquireFallbackSlot(myGen, entryState);
        if (!acquiredFallback) {
          return const ThumbnailResult.cancelled();
        }
      }
      try {
        if (_disposed || myGen != _generation || isAllCancelled()) {
          return const ThumbnailResult.cancelled();
        }
        final file = await fetchGatewayFileToPreviewCache(
          entry: entry,
          cache: cache,
          gateway: _gateway,
          identityKey: identityKey,
          maxBytes: _effectiveMaxThumbnailBytes,
          requireMatchingEntryValidators: true,
          isCancelled: () => _disposed || myGen != _generation || isAllCancelled(),
        );
        if (_disposed || myGen != _generation) {
          return const ThumbnailResult.cancelled();
        }
        final downsampled = await _tryDownsampleToCache(
          sourceFile: file,
          cache: cache,
          targetKey: thumbKey,
          maxDimension: AppDefaults.thumbnailDecodeWidth,
        );
        return ThumbnailResult.loaded(downsampled ?? file);
      } finally {
        if (acquiredFallback) {
          _releaseFallbackSlot();
        }
      }
    } on PreviewSizeLimitException {
      return const ThumbnailResult.oversized();
    } on TransferCancelledException {
      return const ThumbnailResult.cancelled();
    } on Object {
      if (_disposed || myGen != _generation || isAllCancelled()) {
        return const ThumbnailResult.cancelled();
      }
      _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
      return const ThumbnailResult.unavailable();
    }
  }

  Future<void> _sweepStaleEphemeralDirsOnce(Directory parentDir) =>
      _staleSweepFuture ??= () async {
        try {
          if (!await parentDir.exists()) return;
          final active = _ephemeralDir == null ? '' : p.basename(_ephemeralDir!.path);
          await for (final entity in parentDir.list(followLinks: false)) {
            if (entity is Directory) {
              final name = p.basename(entity.path);
              if (name.startsWith('ephemeral_thumbs_') && name != active) {
                await entity.delete(recursive: true).catchError((_) => entity);
              }
            }
          }
        } on Object {
          // Non-fatal sweep failure.
        }
      }();

  /// Serializes ephemeral weak-thumbnail writes and enforces the 64-entry cap.
  Future<File?> _writeEphemeralThumbnail({
    required DiskLruPreviewCache cache,
    required String ephemeralKey,
    required Uint8List bytes,
    required int expectedEphemeralGen,
  }) =>
      _runEphemeralSerialized(() async {
        bool stale() => _disposed || expectedEphemeralGen != _ephemeralGen;
        await _sweepStaleEphemeralDirsOnce(cache.directory.parent);
        if (stale()) return null;
        final existing = _ephemeralFiles.remove(ephemeralKey);
        if (existing != null && await existing.exists()) {
          if (stale()) return null;
          return _ephemeralFiles[ephemeralKey] = existing;
        }
        final dir = _ephemeralDir ??= Directory(
          p.join(cache.directory.parent.path, 'ephemeral_thumbs_${++_ephemeralSessionSeq}'),
        );
        if (!await dir.exists() && !stale()) await dir.create(recursive: true);
        if (stale()) return null;
        final file = File(p.join(dir.path, 't_${++_ephemeralSeq}.jpg'));
        try {
          await file.writeAsBytes(bytes, flush: true);
          if (stale()) {
            await file.delete().catchError((_) => file);
            return null;
          }
        } on Object {
          if (await file.exists()) await file.delete().catchError((_) => file);
          rethrow;
        }
        while (_ephemeralFiles.length >= _maxEphemeralThumbnails) {
          final old = _ephemeralFiles.remove(_ephemeralFiles.keys.first);
          if (old != null && await old.exists()) await old.delete().catchError((_) => old);
        }
        return _ephemeralFiles[ephemeralKey] = file;
      });

  static const int _maxFallbackDimensionPx = 16384;
  static const int _maxFallbackPixelBudget = 64 * 1024 * 1024;

  Future<File?> _tryDownsampleToCache({
    required File sourceFile,
    required DiskLruPreviewCache cache,
    required String? targetKey,
    required int maxDimension,
  }) async {
    ui.ImmutableBuffer? buffer;
    ui.ImageDescriptor? descriptor;
    ui.Codec? codec;
    ui.Image? image;
    try {
      final rawBytes = await sourceFile.readAsBytes();
      buffer = await ui.ImmutableBuffer.fromUint8List(rawBytes);
      descriptor = await ui.ImageDescriptor.encoded(buffer);
      final srcW = descriptor.width, srcH = descriptor.height;
      if (srcW <= 0 || srcH <= 0 || srcW > _maxFallbackDimensionPx || srcH > _maxFallbackDimensionPx ||
          srcW * srcH > _maxFallbackPixelBudget) {
        throw const PreviewSizeLimitException('图片像素尺寸超出自动缩略图安全上限');
      }
      if (targetKey == null) return null;
      final longest = srcW >= srcH ? srcW : srcH;
      final scale = longest <= maxDimension ? 1.0 : maxDimension / longest;
      codec = await descriptor.instantiateCodec(
        targetWidth: (srcW * scale).round().clamp(1, maxDimension),
        targetHeight: (srcH * scale).round().clamp(1, maxDimension),
      );
      image = (await codec.getNextFrame()).image;
      final encoded = (await image.toByteData(format: ui.ImageByteFormat.png))?.buffer.asUint8List();
      if (encoded == null || encoded.isEmpty || encoded.length >= rawBytes.length) return null;
      return await cache.putSelfHashedBytes(targetKey, encoded);
    } on PreviewSizeLimitException {
      rethrow;
    } on Object {
      return null;
    } finally {
      image?.dispose();
      codec?.dispose();
      descriptor?.dispose();
      buffer?.dispose();
    }
  }

  Future<String?> loadTextSnippet(
    RemoteFileEntry entry, {
    required String identityKey,
    int refreshEpoch = 0,
    ThumbnailCancelToken? cancelToken,
  }) async {
    if (_disposed || entry.isDirectory) return null;
    if (cancelToken?.isCancelled == true) return null;
    final spec = classifyDesktopFileType(entry);
    if (!spec.isTextSnippetEligible) return null;
    final knownSize = entry.sizeBytes;
    if (knownSize == null || knownSize <= 0 || knownSize > maxSnippetSourceBytes) {
      return null;
    }

    final reqKey = _entryKey(entry, identityKey, refreshEpoch: refreshEpoch);
    final hasValidator = _hasReliableThumbValidator(entry);
    if (hasValidator) {
      final cached = _snippetCache.remove(reqKey);
      if (cached != null) {
        _snippetCache[reqKey] = cached;
        return cached;
      }
    }
    if (_failedInGeneration.contains(reqKey)) return null;

    final existing = hasValidator ? _inFlightSnippets[reqKey] : null;
    if (existing != null && !existing.settled) {
      _attachCancelToken(existing, cancelToken);
      return existing.future;
    }

    final myGen = _generation;
    final completer = Completer<String?>();
    final future = completer.future;
    final entryState = _InFlightEntry<String?>(
      generation: myGen,
      reqKey: reqKey,
    )..future = future;
    _attachCancelToken(entryState, cancelToken);
    if (hasValidator) {
      _inFlightSnippets[reqKey] = entryState;
    }

    final job = _QueuedJob(
      generation: myGen,
      onCancelled: () {
        if (!completer.isCompleted) completer.complete(null);
      },
      run: () async {
        final text = await _fetchTextSnippet(
          entry: entry,
          reqKey: reqKey,
          myGen: myGen,
          entryState: entryState,
        );
        if (!completer.isCompleted) completer.complete(text);
      },
    );
    entryState.job = job;
    _enqueue(job);

    return future.whenComplete(() {
      entryState.detachAll();
      if (_inFlightSnippets[reqKey] == entryState) {
        _inFlightSnippets.remove(reqKey);
      }
    });
  }

  Future<String?> _fetchTextSnippet({
    required RemoteFileEntry entry,
    required String reqKey,
    required int myGen,
    required _InFlightEntry<String?> entryState,
  }) async {
    bool isAllCancelled() => entryState.allCancelled;
    try {
      if (_disposed || myGen != _generation || isAllCancelled()) return null;
      final res = await _gateway.readRange(
        path: entry.fullPath,
        offset: 0,
        length: snippetReadBytes,
      );
      if (_disposed || myGen != _generation || isAllCancelled()) return null;
      if (res.bodySkippedOversized) return null;
      // Enforce snapshot mode agreement, size bounds, and validators
      // unconditionally BEFORE branching.
      if (res.snapshotReliable != entry.snapshotReliable) {
        _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
        return null;
      }
      if (entry.sizeBytes != null &&
          res.totalSizeBytes != null &&
          res.totalSizeBytes != entry.sizeBytes) {
        _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
        return null;
      }
      final bytes = res.requireBytes();
      if (bytes.isEmpty || bytes.contains(0)) {
        _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
        return null;
      }
      if (entry.sizeBytes != null && bytes.length > entry.sizeBytes!) {
        _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
        return null;
      }
      // Enforce declared SHA-256 agreement unconditionally across BOTH strong
      // and weak snapshots.
      final entrySha = entry.contentSha256?.toLowerCase();
      final resSha = res.contentSha256?.toLowerCase();
      if (entrySha != null && resSha != null && entrySha != resSha) {
        _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
        return null;
      }
      final declaredSha = entrySha ?? resSha;
      final isFullBody =
          entry.sizeBytes != null && bytes.length == entry.sizeBytes;
      var canCacheSnippet = false;
      if (entry.snapshotReliable) {
        if (entry.strongEtag == null ||
            entry.strongEtag!.isEmpty ||
            res.strongEtag != entry.strongEtag) {
          _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
          return null;
        }
        if (isFullBody && declaredSha != null) {
          if (!_kThumbSha256Hex.hasMatch(declaredSha) ||
              sha256.convert(bytes).toString() != declaredSha) {
            _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
            return null;
          }
        }
        canCacheSnippet = true;
      } else {
        if (declaredSha == null || !_kThumbSha256Hex.hasMatch(declaredSha)) {
          _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
          return null;
        }
        if (isFullBody) {
          final actualSha = sha256.convert(bytes).toString();
          if (actualSha != declaredSha) {
            _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
            return null;
          }
          canCacheSnippet =
              entrySha != null && _kThumbSha256Hex.hasMatch(entrySha);
        } else {
          // Partial prefix without range-level hash proof is never cached.
          canCacheSnippet = false;
        }
      }
      final decoded = utf8
          .decode(bytes, allowMalformed: true)
          .replaceAll('\uFFFD', '')
          .replaceAll('\r\n', '\n')
          .trim();
      if (decoded.isEmpty) return null;
      if (canCacheSnippet) {
        if (_snippetCache.length >= maxSnippetCacheEntries) {
          _snippetCache.remove(_snippetCache.keys.first);
        }
        _snippetCache[reqKey] = decoded;
      }
      return decoded;
    } on Object {
      _markFailed(reqKey, myGen, isCancelled: isAllCancelled());
      return null;
    }
  }

  void _markFailed(String reqKey, int myGen, {bool isCancelled = false}) {
    if (!_disposed && myGen == _generation && !isCancelled) {
      _failedInGeneration.add(reqKey);
    }
  }

  void _enqueue(_QueuedJob job) {
    if (_disposed || job.generation != _generation) {
      job.onCancelled();
      return;
    }
    _queue.addLast(job);
    _pumpQueue();
  }

  void _pumpQueue() {
    while (!_disposed && _activeLoads < maxConcurrentLoads && _queue.isNotEmpty) {
      final job = _queue.removeFirst();
      if (job.generation != _generation) {
        job.onCancelled();
        continue;
      }
      job.started = true;
      _activeLoads++;
      if (_activeLoads > _peakConcurrentLoads) {
        _peakConcurrentLoads = _activeLoads;
      }
      unawaited(
        job.run().whenComplete(() {
          _activeLoads--;
          _pumpQueue();
        }),
      );
    }
  }
}

final Provider<ThumbnailLoader> thumbnailLoaderProvider =
    Provider<ThumbnailLoader>((ref) {
  final gateway = ref.watch(driveGatewayAdapterProvider);
  final loader = ThumbnailLoader(
    cacheLoader: () => ref.read(imagePreviewCacheProvider.future),
    gateway: gateway,
    isRelayRoute: () =>
        gateway.routeSnapshot.state == GatewayConnectionState.wanFrp,
  );
  ref.onDispose(loader.dispose);
  return loader;
});
