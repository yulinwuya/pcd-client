import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';

@immutable
final class BatchMoveResult {
  const BatchMoveResult({
    required this.movedCount,
    required this.skippedSameDirCount,
    required this.failedDetails,
  });

  final int movedCount;
  final int skippedSameDirCount;
  final List<String> failedDetails;

  bool get hasFailures => failedDetails.isNotEmpty;
}

@immutable
final class DriveState {
  const DriveState({
    this.currentPath = AppDefaults.remoteRootPath,
    this.entries = const <RemoteFileEntry>[],
    this.isLoading = false,
    this.errorMessage,
    this.searchQuery = '',
    this.selectedPaths = const <String>{},
    this.inspectorPath,
    this.isInspectorVisible = false,
    this.remoteHashes = const <String, String>{},
    this.refreshEpoch = 0,
  });

  final String currentPath;
  final List<RemoteFileEntry> entries;
  final bool isLoading;
  final String? errorMessage;
  final String searchQuery;
  final Set<String> selectedPaths;
  final String? inspectorPath;

  /// Right-hand property panel visibility on wide layouts (`>= 600dp`).
  /// Defaults to `false` so preview grids occupy the full viewport.
  final bool isInspectorVisible;

  /// Keyed by `(identityKey, fullPath, sizeBytes, modifiedAtMs, validator)` so
  /// stale hashes never survive file replacement or key changes.
  final Map<String, String> remoteHashes;

  /// Incremented on every directory navigation/refresh so preview tiles for
  /// entries lacking strong/weak validators always re-fetch fresh snippets.
  final int refreshEpoch;

  bool get isSelectionMode => selectedPaths.isNotEmpty;

  static bool hasReliableValidator(RemoteFileEntry entry) {
    if (entry.snapshotReliable) {
      return entry.strongEtag != null && entry.strongEtag!.isNotEmpty;
    }
    return entry.contentSha256 != null &&
        RegExp(r'^[0-9a-f]{64}$').hasMatch(entry.contentSha256!);
  }

  RemoteFileEntry? get inspectorEntry {
    if (inspectorPath == null) return null;
    for (final entry in entries) {
      if (entry.fullPath == inspectorPath) return entry;
    }
    return null;
  }

  String? remoteHashFor(RemoteFileEntry entry, String identityKey) {
    if (!hasReliableValidator(entry)) {
      return remoteHashes['transient:${entry.fullPath}|$refreshEpoch'];
    }
    final key = buildHashCacheKey(entry, identityKey);
    return remoteHashes[key];
  }

  static String buildHashCacheKey(RemoteFileEntry entry, String identityKey) {
    return '$identityKey|${entry.fullPath}|${entry.sizeBytes ?? 'unknown'}|'
        '${entry.modifiedAt?.millisecondsSinceEpoch ?? 0}|'
        '${entry.snapshotReliable ? (entry.strongEtag ?? '') : ''}|'
        '${entry.contentSha256 ?? ''}';
  }

  DriveState copyWith({
    String? currentPath,
    List<RemoteFileEntry>? entries,
    bool? isLoading,
    String? errorMessage,
    bool clearError = false,
    String? searchQuery,
    Set<String>? selectedPaths,
    String? inspectorPath,
    bool clearInspector = false,
    bool? isInspectorVisible,
    Map<String, String>? remoteHashes,
    int? refreshEpoch,
  }) {
    return DriveState(
      currentPath: currentPath ?? this.currentPath,
      entries: entries ?? this.entries,
      isLoading: isLoading ?? this.isLoading,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
      searchQuery: searchQuery ?? this.searchQuery,
      selectedPaths: selectedPaths ?? this.selectedPaths,
      inspectorPath:
          clearInspector ? null : (inspectorPath ?? this.inspectorPath),
      isInspectorVisible: isInspectorVisible ?? this.isInspectorVisible,
      remoteHashes: remoteHashes ?? this.remoteHashes,
      refreshEpoch: refreshEpoch ?? this.refreshEpoch,
    );
  }
}

final NotifierProvider<DriveController, DriveState> driveControllerProvider =
    NotifierProvider<DriveController, DriveState>(DriveController.new);

/// Manages remote directory browsing state purely over the protocol-agnostic
/// [DriveGatewayAdapter] facade so `currentPath` survives same-identity
/// `WAN_FRP` <-> `LAN_DIRECT` hot-swaps while clearing caches on identity change.
final class DriveController extends Notifier<DriveState> {
  static const int _maxDeleteDepth = 64;
  int _requestSeq = 0;
  int _identityGen = 0;

  @override
  DriveState build() => const DriveState();

  String _currentIdentityKey() {
    final gateway = ref.read(driveGatewayAdapterProvider);
    final active = gateway.routeSnapshot.identityKey;
    if (active.isNotEmpty) return active;
    final settings = ref.read(settingsControllerProvider).value;
    final keyState = ref.read(authKeyControllerProvider).value;
    final keyId = keyState?.pqcBundle?.keyId ?? keyState?.identity?.fingerprintSha256;
    if (settings == null) return '';
    return composeConnectionIdentityKey(settings, keyId);
  }

  void resetForIdentityChange() {
    _identityGen++;
    _requestSeq++;
    state = const DriveState();
  }

  Future<void> navigateTo(String path) async {
    final norm = normalizeRemotePath(path);
    final reqId = ++_requestSeq;
    state = state.copyWith(
      currentPath: norm,
      entries: const <RemoteFileEntry>[],
      isLoading: true,
      clearError: true,
      selectedPaths: const <String>{},
      clearInspector: true,
      remoteHashes: const <String, String>{},
      refreshEpoch: state.refreshEpoch + 1,
    );
    await _loadDirectory(norm, reqId);
  }

  Future<void> refresh() async {
    final reqId = ++_requestSeq;
    state = state.copyWith(
      isLoading: true,
      clearError: true,
      remoteHashes: const <String, String>{},
      refreshEpoch: state.refreshEpoch + 1,
    );
    await _loadDirectory(state.currentPath, reqId);
  }

  /// Navigates one level up toward `/`. Returns `true` when navigation occurred.
  Future<bool> navigateUp() async {
    if (state.currentPath == AppDefaults.remoteRootPath) {
      return false;
    }
    final parent = remoteParentPath(state.currentPath);
    await navigateTo(parent);
    return true;
  }

  Future<List<RemoteFileEntry>> listDirectorySilently(String path) async {
    final gateway = ref.read(driveGatewayAdapterProvider);
    final norm = normalizeRemotePath(path);
    final items = await gateway.listDirectory(norm);
    return items
        .map((e) => e.toRemoteFileEntry(expectedParentDir: norm))
        .toList(growable: false);
  }

  void setSearchQuery(String query) {
    state = state.copyWith(searchQuery: query);
  }

  void toggleSelection(String fullPath) {
    final next = Set<String>.from(state.selectedPaths);
    if (!next.remove(fullPath)) {
      next.add(fullPath);
    }
    state = state.copyWith(selectedPaths: next);
  }

  void clearSelection() {
    state = state.copyWith(selectedPaths: const <String>{});
  }

  void selectInspector(RemoteFileEntry? entry) {
    state = state.copyWith(
      inspectorPath: entry?.fullPath,
      clearInspector: entry == null,
    );
  }

  void toggleInspector() {
    state = state.copyWith(isInspectorVisible: !state.isInspectorVisible);
  }

  void setInspectorVisible(bool visible) {
    if (state.isInspectorVisible == visible) return;
    state = state.copyWith(isInspectorVisible: visible);
  }

  void inspectAndShow(RemoteFileEntry entry) {
    state = state.copyWith(
      inspectorPath: entry.fullPath,
      isInspectorVisible: true,
    );
  }

  Future<void> createFolder(String folderName) async {
    final target = joinRemoteRawChild(state.currentPath, folderName);
    await ref.read(driveGatewayAdapterProvider).createDirectory(target);
    await refresh();
  }

  Future<void> renameEntry(RemoteFileEntry entry, String newName) async {
    final parent = remoteParentPath(entry.fullPath);
    final nextPath = joinRemoteRawChild(parent, newName);
    if (nextPath == entry.fullPath) return;
    await ref
        .read(driveGatewayAdapterProvider)
        .renameEntry(entry.fullPath, nextPath);
    await refresh();
  }

  Future<BatchMoveResult> moveEntries(
    List<RemoteFileEntry> entries,
    String targetDirectory,
  ) async {
    if (entries.isEmpty) {
      return const BatchMoveResult(
        movedCount: 0,
        skippedSameDirCount: 0,
        failedDetails: <String>[],
      );
    }
    final startGen = _identityGen;
    final gateway = ref.read(driveGatewayAdapterProvider);
    final normTarget = normalizeRemotePath(targetDirectory);
    final seenPaths = <String>{};
    final handledPaths = <String>{};
    final candidates = <({RemoteFileEntry entry, String dest})>[];
    final movedPaths = <String>{};
    final failedDetails = <String>[];
    var skippedSameDirCount = 0;

    for (final entry in entries) {
      final normEntry = normalizeRemotePath(entry.fullPath);
      if (entry.isDirectory && normEntry == '/') {
        if (seenPaths.add(normEntry)) {
          failedDetails.add('不能将「${entry.name}」移动到自身或其子目录');
        }
        continue;
      }
      handledPaths.add(entry.fullPath);
      if (!seenPaths.add(normEntry)) continue;
      final dest = joinRemoteRawChild(normTarget, entry.name);
      if (dest == normEntry) {
        skippedSameDirCount++;
        continue;
      }
      if (entry.isDirectory &&
          (normTarget == normEntry || normTarget.startsWith('$normEntry/'))) {
        failedDetails.add('不能将「${entry.name}」移动到自身或其子目录');
        continue;
      }
      candidates.add((entry: entry, dest: dest));
    }

    if (candidates.isNotEmpty) {
      final Set<String> existingNames;
      try {
        final existing = await listDirectorySilently(normTarget);
        if (_identityGen != startGen) {
          throw const IdentityChangedException();
        }
        existingNames = existing.map((e) => e.name).toSet();
      } on IdentityChangedException {
        rethrow;
      } on Object catch (err) {
        if (_identityGen != startGen) {
          throw const IdentityChangedException();
        }
        return BatchMoveResult(
          movedCount: 0,
          skippedSameDirCount: skippedSameDirCount,
          failedDetails: <String>['无法读取目标目录「$normTarget」：$err'],
        );
      }

      for (final item in candidates) {
        if (_identityGen != startGen) {
          throw const IdentityChangedException();
        }
        final entry = item.entry;
        if (existingNames.contains(entry.name)) {
          failedDetails.add('目标目录已存在同名项「${entry.name}」');
          continue;
        }
        try {
          await gateway.renameEntry(entry.fullPath, item.dest);
          existingNames.add(entry.name);
          movedPaths.add(entry.fullPath);
        } on IdentityChangedException {
          rethrow;
        } on Object catch (err) {
          if (_identityGen != startGen) {
            throw const IdentityChangedException();
          }
          failedDetails.add('移动「${entry.name}」失败：$err');
        }
      }
    }

    if (_identityGen != startGen) {
      throw const IdentityChangedException();
    }

    final pathsToRemove = failedDetails.isEmpty ? handledPaths : movedPaths;
    final nextSelected = Set<String>.from(state.selectedPaths)
      ..removeAll(pathsToRemove);
    final clearInspector = state.inspectorPath != null &&
        movedPaths.contains(state.inspectorPath);
    if (nextSelected.length != state.selectedPaths.length || clearInspector) {
      state = state.copyWith(
        selectedPaths: nextSelected,
        clearInspector: clearInspector,
      );
    }

    if (movedPaths.isNotEmpty) {
      await refresh();
      if (_identityGen != startGen) {
        throw const IdentityChangedException();
      }
    }

    return BatchMoveResult(
      movedCount: movedPaths.length,
      skippedSameDirCount: skippedSameDirCount,
      failedDetails: List<String>.unmodifiable(failedDetails),
    );
  }

  Future<void> moveEntry(RemoteFileEntry entry, String targetDirectory) async {
    final result = await moveEntries(<RemoteFileEntry>[entry], targetDirectory);
    if (result.hasFailures) {
      throw SftpMetadataException(result.failedDetails.first);
    }
  }

  Future<void> deleteEntries(List<RemoteFileEntry> entries) async {
    final gateway = ref.read(driveGatewayAdapterProvider);
    final visitedDirs = <String>{};
    for (final entry in entries) {
      await _deleteRecursively(gateway, entry, visitedDirs: visitedDirs, depth: 0);
    }
    state = state.copyWith(
      selectedPaths: const <String>{},
      clearInspector: true,
    );
    await refresh();
  }

  Future<String> computeRemoteSha256(RemoteFileEntry entry) async {
    if (state.isLoading) {
      throw const SftpMetadataException('目录刷新中，请完成后再计算摘要');
    }
    final startGen = _identityGen;
    final startEpoch = state.refreshEpoch;
    final identityKey = _currentIdentityKey();
    final meta = await ref.read(driveGatewayAdapterProvider).stat(entry.fullPath);
    if (startGen != _identityGen || _currentIdentityKey() != identityKey) {
      throw const IdentityChangedException();
    }
    if (state.isLoading || startEpoch != state.refreshEpoch) {
      throw const SftpMetadataException('目录已刷新，摘要计算已过期，请重试');
    }
    final stillCurrent = state.entries.any(
      (e) =>
          e.fullPath == entry.fullPath &&
          e.sizeBytes == entry.sizeBytes &&
          e.modifiedAt == entry.modifiedAt &&
          e.strongEtag == entry.strongEtag &&
          e.contentSha256 == entry.contentSha256 &&
          e.snapshotReliable == entry.snapshotReliable,
    );
    if (!stillCurrent) {
      throw const SftpMetadataException('目录条目已变更，摘要计算已过期，请重试');
    }
    final digest = meta.contentSha256;
    if (digest == null || digest.isEmpty) {
      throw const RemoteHashCommandException('服务端当前文件系统未返回内容 SHA-256 摘要');
    }
    final sizeMismatch =
        entry.sizeBytes != null && meta.sizeBytes != entry.sizeBytes;
    final modeMismatch = meta.snapshotReliable != entry.snapshotReliable &&
        (entry.strongEtag != null || entry.contentSha256 != null);
    final strongMismatch = entry.snapshotReliable &&
        entry.strongEtag != null &&
        meta.strongEtag != entry.strongEtag;
    final shaMismatch =
        entry.contentSha256 != null && meta.contentSha256 != entry.contentSha256;
    if (sizeMismatch || modeMismatch || strongMismatch || shaMismatch) {
      throw const SftpMetadataException('远端文件在计算摘要期间已发生变化，请刷新目录后重试');
    }
    final cacheKey = DriveState.hasReliableValidator(entry)
        ? DriveState.buildHashCacheKey(entry, identityKey)
        : 'transient:${entry.fullPath}|$startEpoch';
    final nextMap = Map<String, String>.from(state.remoteHashes)
      ..[cacheKey] = digest;
    state = state.copyWith(remoteHashes: nextMap);
    return digest;
  }

  Future<void> _deleteRecursively(
    DriveGatewayAdapter gateway,
    RemoteFileEntry entry, {
    required Set<String> visitedDirs,
    required int depth,
  }) async {
    if (!entry.isDirectory || entry.isSymlink) {
      await gateway.deleteEntry(entry.fullPath);
      return;
    }
    if (depth >= _maxDeleteDepth) {
      throw const SftpMetadataException('目录层级超过安全删除上限，已中止递归删除');
    }
    final normDir = normalizeRemotePath(entry.fullPath);
    if (!visitedDirs.add(normDir)) {
      throw const SftpMetadataException('检测到循环目录引用，已中止递归删除');
    }
    final children = await gateway.listDirectory(normDir);
    for (final child in children) {
      await _deleteRecursively(
        gateway,
        child.toRemoteFileEntry(expectedParentDir: normDir),
        visitedDirs: visitedDirs,
        depth: depth + 1,
      );
    }
    await gateway.deleteEntry(normDir);
  }

  Future<void> _loadDirectory(String path, int reqId) async {
    final gateway = ref.read(driveGatewayAdapterProvider);
    try {
      final rawList = await gateway.listDirectory(path);
      if (reqId != _requestSeq || state.currentPath != path) return;
      final list = rawList
          .map((e) => e.toRemoteFileEntry(expectedParentDir: path))
          .toList(growable: false);
      state = state.copyWith(
        entries: list,
        isLoading: false,
        clearError: true,
        remoteHashes: const <String, String>{},
        refreshEpoch: state.refreshEpoch + 1,
      );
    } on Object catch (err) {
      if (reqId != _requestSeq || state.currentPath != path) return;
      state = state.copyWith(
        isLoading: false,
        errorMessage: err.toString(),
      );
    }
  }
}
