import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:sftp_cloud_drive/features/drive/domain/drive_sort_filter.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/breadcrumb_bar.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/directory_picker_dialog.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/file_inspector_panel.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/route_status_pill.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/offline_download_sheet.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/shares_page.dart';
import 'package:sftp_cloud_drive/features/preview/application/preview_providers.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/archive_preview_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/image_gallery_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/media_preview_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/office_preview_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/pdf_preview_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/text_preview_page.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/widgets/file_preview_tile.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/data/download_directory_bridge.dart';

/// Main cloud drive browsing page directly rooted at `/`.
///
/// Features live image thumbnails, desktop-style file type icons, miniature
/// leading text previews in grid mode, default-collapsed sidebar trigger, and
/// default-collapsed right inspector panel for distraction-free viewing.
class DrivePage extends ConsumerStatefulWidget {
  const DrivePage({
    required this.onReconnect,
    this.isTablet = false,
    this.isSidebarExpanded = false,
    this.onToggleSidebar,
    this.onOpenTransfers,
    super.key,
  });

  final VoidCallback onReconnect;
  final bool isTablet;
  final bool isSidebarExpanded;
  final VoidCallback? onToggleSidebar;
  final VoidCallback? onOpenTransfers;

  @override
  ConsumerState<DrivePage> createState() => _DrivePageState();
}

class _DrivePageState extends ConsumerState<DrivePage> {
  final TextEditingController _searchCtrl = TextEditingController();
  bool _showSearchBar = false;

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  String _currentIdentityKey(SftpSettings settings) {
    final active = ref.read(driveGatewayAdapterProvider).routeSnapshot.identityKey;
    if (active.isNotEmpty) return active;
    final keyState = ref.read(authKeyControllerProvider).value;
    final keyId =
        keyState?.pqcBundle?.keyId ?? keyState?.identity?.fingerprintSha256;
    return composeConnectionIdentityKey(settings, keyId);
  }

  Future<void> _openEntry(
    RemoteFileEntry entry,
    List<RemoteFileEntry> visibleEntries,
    SftpSettings settings,
  ) async {
    if (entry.isDirectory) {
      await ref.read(driveControllerProvider.notifier).navigateTo(entry.fullPath);
      return;
    }

    final gateway = ref.read(driveGatewayAdapterProvider);
    final previewKind = classifyPreviewKind(entry);
    switch (previewKind) {
      case PreviewKind.image:
        final images = visibleEntries
            .where((e) => !e.isDirectory && classifyPreviewKind(e) == PreviewKind.image)
            .toList(growable: false);
        final initialIndex = images.indexWhere((e) => e.fullPath == entry.fullPath);
        final cache = await ref.read(imagePreviewCacheProvider.future);
        if (!mounted) return;
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => ImageGalleryPage(
              images: images,
              initialIndex: initialIndex < 0 ? 0 : initialIndex,
              gateway: gateway,
              cache: cache,
              identityKey: _currentIdentityKey(settings),
            ),
          ),
        );
      case PreviewKind.video:
      case PreviewKind.audio:
        if (!mounted) return;
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => MediaPreviewPage(
              entry: entry,
              isAudioOnly: previewKind == PreviewKind.audio,
              gateway: gateway,
            ),
          ),
        );
      case PreviewKind.pdf:
        final cache = await ref.read(imagePreviewCacheProvider.future);
        if (!mounted) return;
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => PdfPreviewPage(
              entry: entry,
              gateway: gateway,
              cache: cache,
              identityKey: _currentIdentityKey(settings),
              onDownloadFallback: () => unawaited(_confirmAndDownload(entry)),
            ),
          ),
        );
      case PreviewKind.docx:
      case PreviewKind.xlsx:
      case PreviewKind.csv:
      case PreviewKind.pptx:
      case PreviewKind.legacyOffice:
        final cache = await ref.read(imagePreviewCacheProvider.future);
        if (!mounted) return;
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => OfficePreviewPage(
              entry: entry,
              previewKind: previewKind,
              gateway: gateway,
              cache: cache,
              identityKey: _currentIdentityKey(settings),
              onDownloadFallback: () => unawaited(_confirmAndDownload(entry)),
            ),
          ),
        );
      case PreviewKind.archive:
        final cache = await ref.read(imagePreviewCacheProvider.future);
        if (!mounted) return;
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => ArchivePreviewPage(
              entry: entry,
              gateway: gateway,
              cache: cache,
              identityKey: _currentIdentityKey(settings),
            ),
          ),
        );
      case PreviewKind.markdown:
      case PreviewKind.text:
        if (!mounted) return;
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => TextPreviewPage(
              entry: entry,
              isMarkdown: previewKind == PreviewKind.markdown,
              gateway: gateway,
            ),
          ),
        );
      case PreviewKind.unsupported:
        await _showInspectorForEntry(
          entry,
          visibleEntries,
          settings,
          _currentIdentityKey(settings),
        );
    }
  }

  Future<void> _showInspectorForEntry(
    RemoteFileEntry entry,
    List<RemoteFileEntry> visibleEntries,
    SftpSettings settings,
    String identityKey,
  ) async {
    if (widget.isTablet) {
      ref.read(driveControllerProvider.notifier).inspectAndShow(entry);
      return;
    }

    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (sheetCtx) => Consumer(
        builder: (_, sheetRef, _) {
          final latestDrive = sheetRef.watch(driveControllerProvider);
          RemoteFileEntry? latestEntry;
          for (final item in latestDrive.entries) {
            if (item.fullPath == entry.fullPath) {
              latestEntry = item;
              break;
            }
          }
          final hash = latestEntry != null
              ? latestDrive.remoteHashFor(latestEntry, identityKey)
              : null;
          final currentEntry = latestEntry;
          return SizedBox(
            height: MediaQuery.sizeOf(sheetCtx).height * 0.72,
            child: FileInspectorPanel(
              entry: currentEntry,
              identityKey: identityKey,
              refreshEpoch: latestDrive.refreshEpoch,
              remoteHashResult: hash,
              onClose: () => Navigator.of(sheetCtx).pop(),
              onOpen: currentEntry == null
                  ? null
                  : () {
                      final latestVisible = filterAndSortEntries(
                        entries: latestDrive.entries,
                        showHiddenFiles: settings.showHiddenFiles,
                        searchQuery: latestDrive.searchQuery,
                        sortField: settings.sortField,
                        sortAscending: settings.sortAscending,
                      );
                      Navigator.of(sheetCtx).pop();
                      unawaited(_openEntry(currentEntry, latestVisible, settings));
                    },
              onDownload: currentEntry == null || currentEntry.isDirectory
                  ? null
                  : () {
                      Navigator.of(sheetCtx).pop();
                      unawaited(_confirmAndDownload(currentEntry));
                    },
              onShare: currentEntry == null || currentEntry.isDirectory
                  ? null
                  : () {
                      Navigator.of(sheetCtx).pop();
                      unawaited(
                        showCreateShareDialog(
                          context,
                          ref,
                          initialTargetPath: currentEntry.fullPath,
                        ),
                      );
                    },
              onRename: currentEntry == null
                  ? null
                  : () {
                      Navigator.of(sheetCtx).pop();
                      unawaited(_showRenameDialog(currentEntry));
                    },
              onMove: currentEntry == null
                  ? null
                  : () {
                      Navigator.of(sheetCtx).pop();
                      unawaited(
                        _showMoveEntriesDialog(
                          <RemoteFileEntry>[currentEntry],
                          settings.showHiddenFiles,
                        ),
                      );
                    },
              onDelete: currentEntry == null
                  ? null
                  : () {
                      Navigator.of(sheetCtx).pop();
                      unawaited(
                        _confirmDeleteEntries(<RemoteFileEntry>[currentEntry]),
                      );
                    },
              onComputeHash: currentEntry == null || currentEntry.isDirectory
                  ? null
                  : () async {
                      try {
                        await ref
                            .read(driveControllerProvider.notifier)
                            .computeRemoteSha256(currentEntry);
                      } on Object catch (err) {
                        if (!mounted) return;
                        _showError(err.toString());
                      }
                    },
            ),
          );
        },
      ),
    );
  }

  Future<DownloadDestination?> _pickDownloadDestination() async {
    final settingsRepo = ref.read(settingsRepositoryProvider);
    final bridge = ref.read(downloadDirectoryBridgeProvider);
    final initialTreeUri = await settingsRepo.loadLastDownloadTreeUri();
    final destination =
        await bridge.pickDirectory(initialTreeUri: initialTreeUri);
    if (destination != null && destination.isSafTree) {
      try {
        await settingsRepo.saveLastDownloadTreeUri(destination.uriOrPath);
      } on Object {
        // Non-fatal preference persistence error.
      }
      if (initialTreeUri != null &&
          initialTreeUri != destination.uriOrPath &&
          !_hasTaskUsingTreeUri(initialTreeUri)) {
        unawaited(bridge.releaseTreeUri(initialTreeUri));
      }
    }
    return destination;
  }

  bool _hasTaskUsingTreeUri(String treeUri) {
    return ref.read(transferControllerProvider).any(
          (t) => t.isActionableLocal && t.destinationTreeUri == treeUri,
        );
  }

  Future<void> _confirmAndDownload(RemoteFileEntry entry) async {
    final expectedIdentityKey = _currentIdentityKey(
      ref.read(settingsControllerProvider).value ?? const SftpSettings(),
    );
    DownloadDestination? destination;
    var enqueued = false;
    try {
      destination = await _pickDownloadDestination();
      if (destination == null || !mounted) return;
      await ref.read(transferControllerProvider.notifier).enqueueDownload(
            entry,
            expectedIdentityKey: expectedIdentityKey,
            destination: destination,
          );
      enqueued = true;
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('已加入下载队列：${entry.name} -> ${destination.displayName}'),
        ),
      );
    } on Object catch (err) {
      if (!enqueued &&
          destination != null &&
          destination.isSafTree &&
          !_hasTaskUsingTreeUri(destination.uriOrPath)) {
        unawaited(
          ref.read(downloadDirectoryBridgeProvider).releaseTreeUri(
                destination.uriOrPath,
              ),
        );
      }
      if (!mounted) return;
      _showError(err.toString());
    }
  }

  Future<void> _pickAndUploadFiles() async {
    final currentDir = ref.read(driveControllerProvider).currentPath;
    final expectedIdentityKey = _currentIdentityKey(
      ref.read(settingsControllerProvider).value ?? const SftpSettings(),
    );
    final files = await FilePicker.pickFiles();
    if (files.isEmpty || !mounted) return;
    final transferCtrl = ref.read(transferControllerProvider.notifier);
    final usedNames = <String>{};

    var stagedCount = 0;
    for (final picked in files) {
      final uniqueName = deduplicateFileName(picked.name, usedNames);
      try {
        final directPath = picked.path;
        if (directPath != null && directPath.isNotEmpty) {
          await transferCtrl.enqueueUpload(
            localPath: directPath,
            targetRemoteDir: currentDir,
            overrideFileName: uniqueName,
            expectedIdentityKey: expectedIdentityKey,
          );
          stagedCount++;
        } else {
          final tmpDir = await getTemporaryDirectory();
          final safeName = uniqueName.replaceAll(RegExp(r'[\\/:*?"<>|]'), '_');
          final stagedFile = File(
            p.join(
              tmpDir.path,
              'upload_${DateTime.now().microsecondsSinceEpoch}_$safeName',
            ),
          );
          final sink = stagedFile.openWrite();
          var copied = false;
          try {
            await for (final chunk in picked.readAsByteStream()) {
              sink.add(chunk);
            }
            await sink.flush();
            copied = true;
          } finally {
            await sink.close();
            if (!copied && await stagedFile.exists()) {
              await stagedFile.delete();
            }
          }
          if (!mounted) {
            if (await stagedFile.exists()) await stagedFile.delete();
            return;
          }
          final nowIdentity = _currentIdentityKey(
            ref.read(settingsControllerProvider).value ?? const SftpSettings(),
          );
          if (nowIdentity != expectedIdentityKey) {
            if (await stagedFile.exists()) await stagedFile.delete();
            throw const IdentityChangedException();
          }
          await transferCtrl.enqueueUpload(
            localPath: stagedFile.path,
            targetRemoteDir: currentDir,
            overrideFileName: uniqueName,
            deleteLocalSourceOnFinish: true,
            expectedIdentityKey: expectedIdentityKey,
          );
          stagedCount++;
        }
      } on Object catch (err) {
        if (mounted) _showError('加入上传队列失败（${picked.name}）：$err');
      }
    }

    if (!mounted || stagedCount == 0) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('已将 $stagedCount 个文件加入上传队列')),
    );
  }

  Future<void> _showCreateFolderDialog() async {
    final ctrl = TextEditingController();
    final name = await showDialog<String>(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        title: const Text('新建文件夹'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: '文件夹名称',
            border: OutlineInputBorder(),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogCtx).pop(),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogCtx).pop(ctrl.text.trim()),
            child: const Text('创建'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (name == null || name.isEmpty || !mounted) return;
    try {
      await ref.read(driveControllerProvider.notifier).createFolder(name);
    } on Object catch (err) {
      if (!mounted) return;
      _showError(err.toString());
    }
  }

  Future<void> _showRenameDialog(RemoteFileEntry entry) async {
    final ctrl = TextEditingController(text: entry.name);
    final newName = await showDialog<String>(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        title: const Text('重命名'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: '新名称',
            border: OutlineInputBorder(),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogCtx).pop(),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogCtx).pop(ctrl.text),
            child: const Text('确定'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (newName == null ||
        newName.trim().isEmpty ||
        newName == entry.name ||
        !mounted) {
      return;
    }
    try {
      await ref.read(driveControllerProvider.notifier).renameEntry(entry, newName);
    } on Object catch (err) {
      if (!mounted) return;
      _showError(err.toString());
    }
  }

  Future<void> _showMoveEntriesDialog(
    List<RemoteFileEntry> entries,
    bool showHiddenFiles,
  ) async {
    if (entries.isEmpty) return;
    final driveCtrl = ref.read(driveControllerProvider.notifier);
    final currentPath = ref.read(driveControllerProvider).currentPath;
    final excludedDirs = entries
        .where((e) => e.isDirectory)
        .map((e) => normalizeRemotePath(e.fullPath))
        .toSet();
    final title = entries.length == 1
        ? '移动「${entries.first.name}」到'
        : '移动已选 ${entries.length} 项到';
    final destDir = await showDialog<String>(
      context: context,
      builder: (_) => DirectoryPickerDialog(
        title: title,
        initialPath: currentPath,
        loadDirectory: driveCtrl.listDirectorySilently,
        showHiddenFiles: showHiddenFiles,
        confirmLabel: '移动到此处',
        excludedDirectoryPaths: excludedDirs,
      ),
    );
    if (destDir == null || !mounted) return;
    try {
      final result = await driveCtrl.moveEntries(entries, destDir);
      if (!mounted) return;
      final normTarget = normalizeRemotePath(destDir);
      if (result.hasFailures) {
        final detail = result.failedDetails.first;
        final message = result.movedCount > 0
            ? '已移动 ${result.movedCount} 项，${result.failedDetails.length} 项未移动：$detail'
            : result.failedDetails.length == 1
                ? '未移动：$detail'
                : '${result.failedDetails.length} 项未移动：$detail';
        _showError(message);
      } else if (result.movedCount == 0) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('所选项已在当前目录中')),
        );
      } else {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('已将 ${result.movedCount} 项移动到 $normTarget')),
        );
      }
    } on Object catch (err) {
      if (!mounted) return;
      _showError(err.toString());
    }
  }

  Future<void> _confirmDeleteEntries(List<RemoteFileEntry> entries) async {
    if (entries.isEmpty) return;
    final title = entries.length == 1
        ? '确认删除「${entries.first.name}」？'
        : '确认删除已选 ${entries.length} 项？';
    final hasDir = entries.any((e) => e.isDirectory);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        title: Text(title),
        content: Text(
          hasDir ? '文件夹及其全部子内容将被永久删除，此操作不可撤销。' : '删除后无法恢复。',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogCtx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(dialogCtx).colorScheme.error,
              foregroundColor: Theme.of(dialogCtx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(dialogCtx).pop(true),
            child: const Text('删除'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    try {
      await ref.read(driveControllerProvider.notifier).deleteEntries(entries);
    } on Object catch (err) {
      if (!mounted) return;
      _showError(err.toString());
    }
  }

  PopupMenuButton<String> _buildEntryActionMenu(
    RemoteFileEntry entry,
    List<RemoteFileEntry> visibleEntries,
    SftpSettings settings,
    String identityKey,
  ) {
    return PopupMenuButton<String>(
      iconSize: 20,
      onSelected: (action) {
        switch (action) {
          case 'inspector':
            unawaited(
              _showInspectorForEntry(entry, visibleEntries, settings, identityKey),
            );
          case 'download':
            unawaited(_confirmAndDownload(entry));
          case 'share':
            unawaited(
              showCreateShareDialog(
                context,
                ref,
                initialTargetPath: entry.fullPath,
              ),
            );
          case 'rename':
            unawaited(_showRenameDialog(entry));
          case 'move':
            unawaited(
              _showMoveEntriesDialog(
                <RemoteFileEntry>[entry],
                settings.showHiddenFiles,
              ),
            );
          case 'delete':
            unawaited(_confirmDeleteEntries(<RemoteFileEntry>[entry]));
        }
      },
      itemBuilder: (_) => <PopupMenuEntry<String>>[
        const PopupMenuItem<String>(
          value: 'inspector',
          child: Text('查看属性详情'),
        ),
        if (!entry.isDirectory)
          const PopupMenuItem<String>(
            value: 'download',
            child: Text('下载'),
          ),
        if (!entry.isDirectory)
          const PopupMenuItem<String>(
            value: 'share',
            child: Text('生成分享外链'),
          ),
        const PopupMenuItem<String>(
          value: 'rename',
          child: Text('重命名'),
        ),
        const PopupMenuItem<String>(
          value: 'move',
          child: Text('移动'),
        ),
        const PopupMenuItem<String>(
          value: 'delete',
          child: Text('删除'),
        ),
      ],
    );
  }

  void _showError(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor: Theme.of(context).colorScheme.error,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final drive = ref.watch(driveControllerProvider);
    final settings =
        ref.watch(settingsControllerProvider).value ?? const SftpSettings();
    final conn = ref.watch(gatewayRouteSnapshotProvider).value ??
        GatewayRouteSnapshot.initial;
    final activeTransferCount = ref.watch(transferControllerProvider).where(
          (t) => t.isActive,
        ).length;
    final identityKey = _currentIdentityKey(settings);

    // Cancel pending thumbnail queue jobs immediately when directory or identity changes.
    ref.read(thumbnailLoaderProvider).setActiveScope(
          directoryPath: drive.currentPath,
          identityKey: identityKey,
        );

    final visibleEntries = filterAndSortEntries(
      entries: drive.entries,
      showHiddenFiles: settings.showHiddenFiles,
      searchQuery: drive.searchQuery,
      sortField: settings.sortField,
      sortAscending: settings.sortAscending,
    );

    final selectedEntries = drive.entries
        .where((e) => drive.selectedPaths.contains(e.fullPath))
        .toList(growable: false);

    final showInspector = widget.isTablet && drive.isInspectorVisible;

    return Scaffold(
      appBar: AppBar(
        titleSpacing: widget.isTablet ? null : 0,
        title: drive.isSelectionMode
            ? Text('已选 ${drive.selectedPaths.length} 项')
            : Row(
                children: <Widget>[
                  Flexible(
                    child: Text(
                      AppDefaults.appName,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: widget.isTablet
                          ? null
                          : Theme.of(context).textTheme.titleMedium,
                    ),
                  ),
                  const SizedBox(width: 6),
                  Flexible(
                    child: LayoutBuilder(
                      builder: (context, rowConstraints) {
                        final capWidth = widget.isTablet
                            ? 220.0
                            : (rowConstraints.maxWidth.isFinite
                                ? rowConstraints.maxWidth.clamp(56.0, 118.0)
                                : 108.0);
                        return ConstrainedBox(
                          constraints: BoxConstraints(maxWidth: capWidth),
                          child: RouteStatusPill(
                            snapshot: conn,
                            showEndpointHost: widget.isTablet,
                          ),
                        );
                      },
                    ),
                  ),
                  if (conn.state == GatewayConnectionState.disconnected)
                    IconButton(
                      key: const Key('header_reconnect_button'),
                      tooltip: '重新连接',
                      visualDensity: VisualDensity.compact,
                      onPressed: widget.onReconnect,
                      icon: const Icon(Icons.refresh_rounded, size: 18),
                    ),
                ],
              ),
        leading: drive.isSelectionMode
            ? IconButton(
                tooltip: '取消多选',
                onPressed: () =>
                    ref.read(driveControllerProvider.notifier).clearSelection(),
                icon: const Icon(Icons.close_rounded),
              )
            : (widget.onToggleSidebar == null
                ? null
                : IconButton(
                    key: const Key('sidebar_toggle_button'),
                    tooltip: widget.isSidebarExpanded ? '收起侧边栏' : '展开侧边栏',
                    onPressed: widget.onToggleSidebar,
                    icon: Icon(
                      widget.isSidebarExpanded
                          ? Icons.menu_open_rounded
                          : Icons.menu_rounded,
                    ),
                  )),
        actions: drive.isSelectionMode
            ? <Widget>[
                IconButton(
                  key: const Key('selection_batch_move_button'),
                  tooltip: '批量移动',
                  onPressed: selectedEntries.isEmpty
                      ? null
                      : () => unawaited(
                            _showMoveEntriesDialog(
                              selectedEntries,
                              settings.showHiddenFiles,
                            ),
                          ),
                  icon: const Icon(Icons.drive_file_move_outlined),
                ),
                IconButton(
                  tooltip: '批量下载',
                  onPressed: () async {
                    final files = selectedEntries
                        .where((item) => !item.isDirectory)
                        .toList(growable: false);
                    if (files.isEmpty) return;
                    final expectedIdentityKey = _currentIdentityKey(
                      ref.read(settingsControllerProvider).value ??
                          const SftpSettings(),
                    );
                    final DownloadDestination? destination;
                    try {
                      destination = await _pickDownloadDestination();
                    } on Object catch (err) {
                      if (context.mounted) _showError(err.toString());
                      return;
                    }
                    if (destination == null || !context.mounted) return;
                    final transfer = ref.read(transferControllerProvider.notifier);
                    var count = 0;
                    for (final item in files) {
                      try {
                        await transfer.enqueueDownload(
                          item,
                          expectedIdentityKey: expectedIdentityKey,
                          destination: destination,
                        );
                        count++;
                      } on Object catch (err) {
                        if (context.mounted) _showError(err.toString());
                      }
                    }
                    if (count == 0 &&
                        destination.isSafTree &&
                        !_hasTaskUsingTreeUri(destination.uriOrPath)) {
                      unawaited(
                        ref.read(downloadDirectoryBridgeProvider).releaseTreeUri(
                              destination.uriOrPath,
                            ),
                      );
                    }
                    if (!context.mounted) return;
                    ref.read(driveControllerProvider.notifier).clearSelection();
                    if (count > 0) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text(
                            '已将 $count 个文件加入下载队列 -> ${destination.displayName}',
                          ),
                        ),
                      );
                    }
                  },
                  icon: const Icon(Icons.download_rounded),
                ),
                IconButton(
                  tooltip: '批量删除',
                  onPressed: () => _confirmDeleteEntries(selectedEntries),
                  icon: const Icon(Icons.delete_outline_rounded),
                ),
              ]
            : <Widget>[
                if (!widget.isTablet && widget.onOpenTransfers != null)
                  IconButton(
                    key: const Key('mobile_transfers_shortcut'),
                    tooltip: '传输队列',
                    onPressed: widget.onOpenTransfers,
                    icon: activeTransferCount > 0
                        ? Badge(
                            label: Text('$activeTransferCount'),
                            child: const Icon(Icons.swap_vert_rounded),
                          )
                        : const Icon(Icons.swap_vert_rounded),
                  ),
                IconButton(
                  tooltip: '搜索',
                  onPressed: () {
                    setState(() {
                      _showSearchBar = !_showSearchBar;
                      if (!_showSearchBar) {
                        _searchCtrl.clear();
                        ref
                            .read(driveControllerProvider.notifier)
                            .setSearchQuery('');
                      }
                    });
                  },
                  icon: Icon(
                    _showSearchBar
                        ? Icons.search_off_rounded
                        : Icons.search_rounded,
                  ),
                ),
                if (widget.isTablet) ...<Widget>[
                  IconButton(
                    tooltip: settings.viewMode == DriveViewMode.list
                        ? '切换网格视图'
                        : '切换列表视图',
                    onPressed: () {
                      final next = settings.viewMode == DriveViewMode.list
                          ? DriveViewMode.grid
                          : DriveViewMode.list;
                      unawaited(
                        ref
                            .read(settingsControllerProvider.notifier)
                            .setViewMode(next),
                      );
                    },
                    icon: Icon(
                      settings.viewMode == DriveViewMode.list
                          ? Icons.grid_view_rounded
                          : Icons.view_list_rounded,
                    ),
                  ),
                  IconButton(
                    key: const Key('inspector_toggle_button'),
                    tooltip: drive.isInspectorVisible ? '收起详情面板' : '显示详情面板',
                    onPressed: () => ref
                        .read(driveControllerProvider.notifier)
                        .toggleInspector(),
                    icon: Icon(
                      drive.isInspectorVisible
                          ? Icons.info_rounded
                          : Icons.info_outline_rounded,
                    ),
                  ),
                  PopupMenuButton<DriveSortField>(
                    tooltip: '排序方式',
                    onSelected: (field) {
                      unawaited(
                        ref
                            .read(settingsControllerProvider.notifier)
                            .setSort(field),
                      );
                    },
                    itemBuilder: (_) => <PopupMenuEntry<DriveSortField>>[
                      _sortMenuItem(settings, DriveSortField.name, '按名称'),
                      _sortMenuItem(
                        settings,
                        DriveSortField.modifiedTime,
                        '按修改时间',
                      ),
                      _sortMenuItem(settings, DriveSortField.size, '按文件大小'),
                    ],
                    icon: const Icon(Icons.sort_rounded),
                  ),
                ] else
                  PopupMenuButton<String>(
                    tooltip: '视图与排序',
                    onSelected: (action) {
                      switch (action) {
                        case 'toggle_view':
                          final next = settings.viewMode == DriveViewMode.list
                              ? DriveViewMode.grid
                              : DriveViewMode.list;
                          unawaited(
                            ref
                                .read(settingsControllerProvider.notifier)
                                .setViewMode(next),
                          );
                        case 'sort_name':
                          unawaited(
                            ref
                                .read(settingsControllerProvider.notifier)
                                .setSort(DriveSortField.name),
                          );
                        case 'sort_time':
                          unawaited(
                            ref
                                .read(settingsControllerProvider.notifier)
                                .setSort(DriveSortField.modifiedTime),
                          );
                        case 'sort_size':
                          unawaited(
                            ref
                                .read(settingsControllerProvider.notifier)
                                .setSort(DriveSortField.size),
                          );
                      }
                    },
                    itemBuilder: (_) => <PopupMenuEntry<String>>[
                      PopupMenuItem<String>(
                        value: 'toggle_view',
                        child: Text(
                          settings.viewMode == DriveViewMode.list
                              ? '切换网格视图'
                              : '切换列表视图',
                        ),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem<String>(
                        value: 'sort_name',
                        child: Text(
                          settings.sortField == DriveSortField.name
                              ? '按名称 ${settings.sortAscending ? '↑' : '↓'}'
                              : '按名称',
                        ),
                      ),
                      PopupMenuItem<String>(
                        value: 'sort_time',
                        child: Text(
                          settings.sortField == DriveSortField.modifiedTime
                              ? '按修改时间 ${settings.sortAscending ? '↑' : '↓'}'
                              : '按修改时间',
                        ),
                      ),
                      PopupMenuItem<String>(
                        value: 'sort_size',
                        child: Text(
                          settings.sortField == DriveSortField.size
                              ? '按文件大小 ${settings.sortAscending ? '↑' : '↓'}'
                              : '按文件大小',
                        ),
                      ),
                    ],
                    icon: const Icon(Icons.more_vert_rounded),
                  ),
              ],
      ),
      body: Column(
        children: <Widget>[
          if (_showSearchBar)
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 8),
              child: TextField(
                controller: _searchCtrl,
                onChanged: (q) =>
                    ref.read(driveControllerProvider.notifier).setSearchQuery(q),
                decoration: const InputDecoration(
                  isDense: true,
                  hintText: '过滤当前目录文件…',
                  prefixIcon: Icon(Icons.search_rounded),
                  border: OutlineInputBorder(),
                ),
              ),
            ),
          if (conn.rejectedLanEndpoints.isNotEmpty)
            Container(
              width: double.infinity,
              color: Theme.of(context).colorScheme.errorContainer,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              child: Text(
                switch (conn.state) {
                  GatewayConnectionState.lanDirect =>
                    '已拦截指纹不匹配的局域网端点（${conn.rejectedLanEndpoints.join(', ')}），当前安全连接已验证的 ${conn.activeEndpoint ?? '局域网'}。',
                  GatewayConnectionState.wanFrp =>
                    '已拦截指纹不匹配的局域网端点（${conn.rejectedLanEndpoints.join(', ')}），当前继续安全使用 FRP 远程通道。',
                  _ =>
                    '已拦截指纹不匹配的局域网端点（${conn.rejectedLanEndpoints.join(', ')}），当前未建立活跃连接。',
                },
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: Theme.of(context).colorScheme.onErrorContainer,
                    ),
              ),
            ),
          BreadcrumbBar(
            currentPath: drive.currentPath,
            onNavigate: (path) => unawaited(
              ref.read(driveControllerProvider.notifier).navigateTo(path),
            ),
          ),
          const Divider(height: 1),
          Expanded(
            child: Row(
              children: <Widget>[
                Expanded(
                  flex: 3,
                  child: _buildFileArea(
                    drive: drive,
                    conn: conn,
                    settings: settings,
                    visibleEntries: visibleEntries,
                    identityKey: identityKey,
                  ),
                ),
                if (showInspector) ...<Widget>[
                  const VerticalDivider(width: 1),
                  SizedBox(
                    width: 296,
                    child: FileInspectorPanel(
                      entry: drive.inspectorEntry,
                      identityKey: identityKey,
                      refreshEpoch: drive.refreshEpoch,
                      remoteHashResult: drive.inspectorEntry != null
                          ? drive.remoteHashFor(drive.inspectorEntry!, identityKey)
                          : null,
                      onClose: () => ref
                          .read(driveControllerProvider.notifier)
                          .setInspectorVisible(false),
                      onOpen: drive.inspectorEntry == null
                          ? null
                          : () => _openEntry(
                                drive.inspectorEntry!,
                                visibleEntries,
                                settings,
                              ),
                      onDownload: drive.inspectorEntry == null ||
                              drive.inspectorEntry!.isDirectory
                          ? null
                          : () => _confirmAndDownload(drive.inspectorEntry!),
                      onShare: drive.inspectorEntry == null ||
                              drive.inspectorEntry!.isDirectory
                          ? null
                          : () => unawaited(
                                showCreateShareDialog(
                                  context,
                                  ref,
                                  initialTargetPath:
                                      drive.inspectorEntry!.fullPath,
                                ),
                              ),
                      onRename: drive.inspectorEntry == null
                          ? null
                          : () => _showRenameDialog(drive.inspectorEntry!),
                      onMove: drive.inspectorEntry == null
                          ? null
                          : () => _showMoveEntriesDialog(
                                <RemoteFileEntry>[drive.inspectorEntry!],
                                settings.showHiddenFiles,
                              ),
                      onDelete: drive.inspectorEntry == null
                          ? null
                          : () => _confirmDeleteEntries(
                                <RemoteFileEntry>[drive.inspectorEntry!],
                              ),
                      onComputeHash: drive.inspectorEntry == null ||
                              drive.inspectorEntry!.isDirectory
                          ? null
                          : () async {
                              try {
                                await ref
                                    .read(driveControllerProvider.notifier)
                                    .computeRemoteSha256(drive.inspectorEntry!);
                              } on Object catch (err) {
                                if (!mounted) return;
                                _showError(err.toString());
                              }
                            },
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
      floatingActionButton: conn.isConnected
          ? Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                FloatingActionButton.small(
                  heroTag: 'offline_download',
                  tooltip: '新建离线下载',
                  onPressed: () async {
                    final messenger = ScaffoldMessenger.of(context);
                    final created = await showOfflineDownloadDialog(
                      context,
                      initialTargetDir: drive.currentPath,
                    );
                    if (created != null && mounted) {
                      messenger.showSnackBar(
                        SnackBar(
                          content: Text(
                            '已提交离线下载：${created.targetPath}（归属：${created.keyLabel}）',
                          ),
                        ),
                      );
                    }
                  },
                  child: const Icon(Icons.download_for_offline_outlined),
                ),
                const SizedBox(height: 10),
                FloatingActionButton.small(
                  heroTag: 'mkdir',
                  tooltip: '新建文件夹',
                  onPressed: _showCreateFolderDialog,
                  child: const Icon(Icons.create_new_folder_outlined),
                ),
                const SizedBox(height: 10),
                FloatingActionButton.extended(
                  heroTag: 'upload',
                  onPressed: _pickAndUploadFiles,
                  icon: const Icon(Icons.cloud_upload_rounded),
                  label: const Text('上传'),
                ),
              ],
            )
          : null,
    );
  }

  PopupMenuItem<DriveSortField> _sortMenuItem(
    SftpSettings settings,
    DriveSortField field,
    String label,
  ) {
    final selected = settings.sortField == field;
    final arrow = settings.sortAscending ? '↑' : '↓';
    return PopupMenuItem<DriveSortField>(
      value: field,
      child: Row(
        children: <Widget>[
          Icon(
            selected ? Icons.check_rounded : Icons.circle_outlined,
            size: 16,
          ),
          const SizedBox(width: 8),
          Text(selected ? '$label $arrow' : label),
        ],
      ),
    );
  }

  Widget _buildFileArea({
    required DriveState drive,
    required GatewayRouteSnapshot conn,
    required SftpSettings settings,
    required List<RemoteFileEntry> visibleEntries,
    required String identityKey,
  }) {
    if (drive.isLoading && visibleEntries.isEmpty) {
      return const Center(child: CircularProgressIndicator());
    }

    if (drive.errorMessage != null && visibleEntries.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(
                Icons.cloud_off_rounded,
                size: 48,
                color: Theme.of(context).colorScheme.error,
              ),
              const SizedBox(height: 12),
              Text(
                drive.errorMessage!,
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: widget.onReconnect,
                icon: const Icon(Icons.refresh_rounded),
                label: const Text('重新连接'),
              ),
            ],
          ),
        ),
      );
    }

    if (!conn.isConnected && visibleEntries.isEmpty) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Icon(
              Icons.cloud_queue_rounded,
              size: 48,
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
            const SizedBox(height: 12),
            Text(conn.lastError ?? '等待建立安全连接'),
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed: widget.onReconnect,
              icon: const Icon(Icons.link_rounded),
              label: const Text('立即连接'),
            ),
          ],
        ),
      );
    }

    if (visibleEntries.isEmpty) {
      return RefreshIndicator(
        onRefresh: () => ref.read(driveControllerProvider.notifier).refresh(),
        child: ListView(
          children: const <Widget>[
            SizedBox(height: 120),
            Center(child: Text('此目录为空')),
          ],
        ),
      );
    }

    if (settings.viewMode == DriveViewMode.grid) {
      return RefreshIndicator(
        onRefresh: () => ref.read(driveControllerProvider.notifier).refresh(),
        child: GridView.builder(
          padding: const EdgeInsets.all(12),
          gridDelegate: const SliverGridDelegateWithMaxCrossAxisExtent(
            maxCrossAxisExtent: 176,
            mainAxisSpacing: 10,
            crossAxisSpacing: 10,
            childAspectRatio: 0.74,
          ),
          itemCount: visibleEntries.length,
          itemBuilder: (context, index) => _buildGridCard(
            visibleEntries[index],
            drive,
            visibleEntries,
            settings,
            identityKey,
          ),
        ),
      );
    }

    return RefreshIndicator(
      onRefresh: () => ref.read(driveControllerProvider.notifier).refresh(),
      child: ListView.separated(
        itemCount: visibleEntries.length,
        separatorBuilder: (_, _) => const Divider(height: 1, indent: 72),
        itemBuilder: (context, index) => _buildListTile(
          visibleEntries[index],
          drive,
          visibleEntries,
          settings,
          identityKey,
        ),
      ),
    );
  }

  Widget _buildListTile(
    RemoteFileEntry entry,
    DriveState drive,
    List<RemoteFileEntry> visibleEntries,
    SftpSettings settings,
    String identityKey,
  ) {
    final selected = drive.selectedPaths.contains(entry.fullPath);
    final isInspected = widget.isTablet &&
        drive.isInspectorVisible &&
        drive.inspectorPath == entry.fullPath;
    final theme = Theme.of(context);

    return ListTile(
      selected: selected || isInspected,
      leading: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          FilePreviewTile(
            entry: entry,
            identityKey: identityKey,
            size: 44,
            enableTextSnippet: false,
            borderRadius: 8,
            refreshEpoch: drive.refreshEpoch,
          ),
          if (selected)
            Positioned(
              right: -2,
              bottom: -2,
              child: CircleAvatar(
                radius: 8,
                backgroundColor: theme.colorScheme.primary,
                child: const Icon(Icons.check, size: 11, color: Colors.white),
              ),
            ),
        ],
      ),
      title: Text(
        entry.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      subtitle: Text(
        '${entry.formattedSize} · ${formatDateTime(entry.modifiedAt)}',
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: theme.textTheme.bodySmall?.copyWith(
          color: ApplePalette.secondaryText(context),
        ),
      ),
      trailing: drive.isSelectionMode
          ? null
          : _buildEntryActionMenu(entry, visibleEntries, settings, identityKey),
      onTap: () {
        if (drive.isSelectionMode) {
          ref
              .read(driveControllerProvider.notifier)
              .toggleSelection(entry.fullPath);
          return;
        }
        // Keep inspector in sync when open, and always open preview directly.
        if (widget.isTablet && drive.isInspectorVisible && !entry.isDirectory) {
          ref.read(driveControllerProvider.notifier).selectInspector(entry);
        }
        unawaited(_openEntry(entry, visibleEntries, settings));
      },
      onLongPress: () =>
          ref.read(driveControllerProvider.notifier).toggleSelection(entry.fullPath),
    );
  }

  Widget _buildGridCard(
    RemoteFileEntry entry,
    DriveState drive,
    List<RemoteFileEntry> visibleEntries,
    SftpSettings settings,
    String identityKey,
  ) {
    final selected = drive.selectedPaths.contains(entry.fullPath);
    final isInspected = widget.isTablet &&
        drive.isInspectorVisible &&
        drive.inspectorPath == entry.fullPath;
    final theme = Theme.of(context);

    final isDark = ApplePalette.isDark(context);
    final hairline = ApplePalette.hairline(context);
    final cardBg = (selected || isInspected)
        ? theme.colorScheme.primary.withValues(alpha: isDark ? 0.20 : 0.10)
        : ApplePalette.cardBg(context);

    return DecoratedBox(
      decoration: BoxDecoration(
        color: cardBg,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: (selected || isInspected)
              ? theme.colorScheme.primary.withValues(alpha: 0.45)
              : hairline,
          width: (selected || isInspected) ? 1.0 : 0.6,
        ),
        boxShadow: isDark
            ? null
            : const <BoxShadow>[
                BoxShadow(
                  color: Color(0x09000000),
                  blurRadius: 14,
                  offset: Offset(0, 4),
                ),
              ],
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(16),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
        onTap: () {
          if (drive.isSelectionMode) {
            ref
                .read(driveControllerProvider.notifier)
                .toggleSelection(entry.fullPath);
            return;
          }
          if (widget.isTablet && drive.isInspectorVisible && !entry.isDirectory) {
            ref.read(driveControllerProvider.notifier).selectInspector(entry);
          }
          unawaited(_openEntry(entry, visibleEntries, settings));
        },
        onLongPress: () =>
            ref.read(driveControllerProvider.notifier).toggleSelection(entry.fullPath),
        child: Stack(
          children: <Widget>[
            Positioned.fill(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Expanded(
                    key: Key('grid_preview_viewport_${entry.fullPath}'),
                    flex: 80,
                    child: FilePreviewTile(
                      entry: entry,
                      identityKey: identityKey,
                      enableTextSnippet: true,
                      fillContainer: true,
                      borderRadius: 0,
                      refreshEpoch: drive.refreshEpoch,
                    ),
                  ),
                  const Divider(height: 0.5, thickness: 0.5),
                  Expanded(
                    flex: 20,
                    child: Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                      child: Center(
                        child: FittedBox(
                          fit: BoxFit.scaleDown,
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.center,
                            children: <Widget>[
                              SizedBox(
                                width: 150,
                                child: Text(
                                  entry.name,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  textAlign: TextAlign.center,
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    fontWeight: FontWeight.w500,
                                    fontSize: 11.5,
                                    height: 1.15,
                                  ),
                                ),
                              ),
                              const SizedBox(height: 1),
                              Text(
                                entry.formattedSize,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: theme.textTheme.labelSmall?.copyWith(
                                  fontSize: 10,
                                  color: ApplePalette.secondaryText(context),
                                  height: 1.1,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
            if (selected)
              Positioned(
                top: 6,
                left: 6,
                child: CircleAvatar(
                  radius: 10,
                  backgroundColor: theme.colorScheme.primary,
                  child: const Icon(Icons.check, size: 13, color: Colors.white),
                ),
              ),
            if (!drive.isSelectionMode)
              Positioned(
                top: 4,
                right: 4,
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    color: (isDark ? Colors.black : Colors.white)
                        .withValues(alpha: 0.65),
                    shape: BoxShape.circle,
                  ),
                  child: _buildEntryActionMenu(
                    entry,
                    visibleEntries,
                    settings,
                    identityKey,
                  ),
                ),
              ),
          ],
        ),
      ),
    ),
    );
  }
}
