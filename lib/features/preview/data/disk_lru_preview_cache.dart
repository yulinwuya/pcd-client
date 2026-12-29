import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:path/path.dart' as p;

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';

final class _CacheEntryMeta {
  _CacheEntryMeta({
    required this.file,
    required this.sizeBytes,
    required this.lastAccessedMs,
  });

  final File file;
  final int sizeBytes;
  int lastAccessedMs;
}

/// Disk-backed LRU cache for previewed images with a strict byte budget,
/// serialized mutations, and collision-free temporary write paths.
final class DiskLruPreviewCache {
  DiskLruPreviewCache({
    required Directory cacheDirectory,
    this.maxBytes = AppDefaults.imagePreviewCacheMaxBytes,
  })  : _dir = cacheDirectory,
        assert(maxBytes > 0);

  final Directory _dir;
  final int maxBytes;
  final Map<String, _CacheEntryMeta> _entries = <String, _CacheEntryMeta>{};
  int _totalBytes = 0;
  int _tmpCounter = 0;
  bool _initialized = false;
  Future<void> _serial = Future<void>.value();

  int get currentBytes => _totalBytes;
  int get entryCount => _entries.length;
  Directory get directory => _dir;

  Future<T> _runSerialized<T>(Future<T> Function() action) {
    final prev = _serial;
    final completer = Completer<void>();
    _serial = completer.future;
    return prev.then((_) => action()).whenComplete(completer.complete);
  }

  Future<void> init() => _runSerialized(_initUnlocked);

  Future<void> _initUnlocked() async {
    if (_initialized) return;
    if (!await _dir.exists()) {
      await _dir.create(recursive: true);
    }
    _entries.clear();
    _totalBytes = 0;
    await for (final entity in _dir.list(followLinks: false)) {
      if (entity is! File) continue;
      final name = p.basename(entity.path);
      if (name.endsWith('.tmp') || name.endsWith('.meta')) {
        try {
          await entity.delete();
        } on Object {
          // Best-effort cleanup of interrupted temp writes or legacy .meta files.
        }
        continue;
      }
      final stat = await entity.stat();
      final hashedMatch = _kSelfHashedName.firstMatch(name);
      final mapKey = hashedMatch != null ? hashedMatch.group(1)! : name;
      final prev = _entries.remove(mapKey);
      if (prev != null) _totalBytes -= prev.sizeBytes;
      _entries[mapKey] = _CacheEntryMeta(
        file: entity,
        sizeBytes: stat.size,
        lastAccessedMs: stat.modified.millisecondsSinceEpoch,
      );
      _totalBytes += stat.size;
    }
    _initialized = true;
    await _evictIfNeededUnlocked();
  }

  /// Derives a collision-resistant cache key bound to connection identity,
  /// remote path, size, modification timestamp, and strong/weak validators.
  String buildCacheKey({
    required String remotePath,
    required int sizeBytes,
    DateTime? modifiedAt,
    String identityKey = '',
    String? strongEtag,
    String? contentSha256,
  }) {
    final material =
        '$identityKey|$remotePath|$sizeBytes|${modifiedAt?.millisecondsSinceEpoch ?? 0}|${strongEtag ?? ''}|${contentSha256 ?? ''}';
    return sha256.convert(utf8.encode(material)).toString();
  }

  /// Allocates a unique temporary file path for streaming downloads into cache.
  Future<File> allocateTempFile(String cacheKey) async {
    await init();
    final id = ++_tmpCounter;
    return File(p.join(_dir.path, '$cacheKey.$id.tmp'));
  }

  Future<File?> getFile(String cacheKey) {
    return _runSerialized(() async {
      await _initUnlocked();
      final meta = _entries[cacheKey];
      if (meta == null) return null;
      if (!await meta.file.exists()) {
        _entries.remove(cacheKey);
        _totalBytes -= meta.sizeBytes;
        if (_totalBytes < 0) _totalBytes = 0;
        return null;
      }
      final now = DateTime.now();
      meta.lastAccessedMs = now.millisecondsSinceEpoch;
      try {
        await meta.file.setLastModified(now);
      } on Object {
        // Touch failure is non-fatal.
      }
      _entries.remove(cacheKey);
      _entries[cacheKey] = meta;
      return meta.file;
    });
  }

  /// Writes [bytes] atomically into the LRU cache under [cacheKey].
  Future<File> putBytes(String cacheKey, Uint8List bytes) async {
    final temp = await allocateTempFile(cacheKey);
    try {
      await temp.writeAsBytes(bytes, flush: true);
      return await commitTempFile(cacheKey, temp);
    } on Object {
      if (await temp.exists()) {
        try {
          await temp.delete();
        } on Object {
          // Best-effort cleanup.
        }
      }
      rethrow;
    }
  }

  static final RegExp _kSelfHashedName = RegExp(r'^([0-9a-f]{64})\.([0-9a-f]{64})$');

  /// Single-file atomic write named `<cacheKey>.<sha256>` (no `.meta` sidecar).
  Future<File> putSelfHashedBytes(String cacheKey, Uint8List bytes) =>
      _runSerialized(() async {
        await _initUnlocked();
        final digest = sha256.convert(bytes).toString();
        final temp = File(p.join(_dir.path, '$cacheKey.${++_tmpCounter}.tmp'));
        try {
          await temp.writeAsBytes(bytes, flush: true);
          final target = File(p.join(_dir.path, '$cacheKey.$digest'));
          final renamed = await temp.rename(target.path);
          final prev = _entries.remove(cacheKey);
          if (prev != null) {
            _totalBytes -= prev.sizeBytes;
            if (prev.file.path != renamed.path && await prev.file.exists()) {
              await prev.file.delete().catchError((_) => prev.file);
            }
          }
          _entries[cacheKey] = _CacheEntryMeta(
            file: renamed, sizeBytes: bytes.length, lastAccessedMs: DateTime.now().millisecondsSinceEpoch,
          );
          _totalBytes += bytes.length;
          await _evictIfNeededUnlocked();
          return renamed;
        } on Object {
          if (await temp.exists()) await temp.delete().catchError((_) => temp);
          rethrow;
        }
      });

  /// Reads `<cacheKey>.<sha256>` and verifies raw file SHA-256 against filename.
  Future<File?> getSelfHashedFile(String cacheKey) =>
      _runSerialized(() async {
        await _initUnlocked();
        final meta = _entries[cacheKey];
        if (meta == null) return null;
        final m = _kSelfHashedName.firstMatch(p.basename(meta.file.path));
        if (m == null || m.group(1) != cacheKey || !await meta.file.exists()) {
          await _evictUnlocked(cacheKey);
          return null;
        }
        final actual = (await sha256.bind(meta.file.openRead()).first).toString();
        if (actual != m.group(2)) {
          await _evictUnlocked(cacheKey);
          return null;
        }
        final now = DateTime.now();
        meta.lastAccessedMs = now.millisecondsSinceEpoch;
        await meta.file.setLastModified(now).catchError((_) => meta.file);
        _entries.remove(cacheKey);
        return (_entries[cacheKey] = meta).file;
      });

  Future<void> _evictUnlocked(String cacheKey) async {
    final meta = _entries.remove(cacheKey);
    if (meta == null) return;
    _totalBytes -= meta.sizeBytes;
    if (_totalBytes < 0) _totalBytes = 0;
    try {
      if (await meta.file.exists()) {
        await meta.file.delete();
      }
    } on Object {
      // Best-effort corrupted cache cleanup.
    }
  }

  /// Removes a single entry from memory tracking and disk (e.g. on hash mismatch).
  Future<void> evict(String cacheKey) {
    return _runSerialized(() async {
      await _initUnlocked();
      await _evictUnlocked(cacheKey);
    });
  }

  /// Commits a completed temp file into the cache atomically and updates LRU.
  Future<File> commitTempFile(String cacheKey, File tempFile) {
    return _runSerialized(() async {
      await _initUnlocked();
      return _commitTempFileUnlocked(cacheKey, tempFile);
    });
  }

  Future<File> _commitTempFileUnlocked(String cacheKey, File tempFile) async {
    final size = await tempFile.length();
    final target = File(p.join(_dir.path, cacheKey));
    final backup = File('${target.path}.bak');

    try {
      if (await backup.exists()) {
        await backup.delete();
      }
      final hadTarget = await target.exists();
      if (hadTarget) {
        await target.rename(backup.path);
      }
      final renamed = await tempFile.rename(target.path);
      if (hadTarget && await backup.exists()) {
        await backup.delete();
      }
      final prev = _entries.remove(cacheKey);
      if (prev != null) {
        _totalBytes -= prev.sizeBytes;
      }
      _entries[cacheKey] = _CacheEntryMeta(
        file: renamed,
        sizeBytes: size,
        lastAccessedMs: DateTime.now().millisecondsSinceEpoch,
      );
      _totalBytes += size;
      await _evictIfNeededUnlocked();
      return renamed;
    } catch (_) {
      if (!await target.exists() && await backup.exists()) {
        try {
          await backup.rename(target.path);
        } on Object {
          // Best-effort restore.
        }
      }
      rethrow;
    }
  }

  Future<void> _evictIfNeededUnlocked() async {
    if (_totalBytes <= maxBytes) return;
    final orderedKeys = _entries.entries.toList()
      ..sort((a, b) => a.value.lastAccessedMs.compareTo(b.value.lastAccessedMs));

    for (final entry in orderedKeys) {
      if (_totalBytes <= maxBytes) break;
      final meta = entry.value;
      var removed = false;
      try {
        if (await meta.file.exists()) {
          await meta.file.delete();
        }
        removed = true;
      } on Object {
        // Do not decrement accounting when deletion fails.
        removed = false;
      }
      if (removed) {
        _entries.remove(entry.key);
        _totalBytes -= meta.sizeBytes;
      }
    }
    if (_totalBytes < 0) _totalBytes = 0;
  }
}
