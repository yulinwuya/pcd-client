import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';

/// Resolved local destination selected by the user before queuing a download.
@immutable
final class DownloadDestination {
  const DownloadDestination({
    required this.uriOrPath,
    required this.displayName,
    this.isSafTree = false,
  });

  /// Android SAF `content://...` tree URI when [isSafTree] is true;
  /// otherwise an exact local filesystem directory path.
  final String uriOrPath;
  final String displayName;
  final bool isSafTree;
}

/// Platform facade for picking a writable download directory, streaming
/// verified private staging files into an Android SAF document tree,
/// cancelling active exports, and releasing obsolete SAF grants.
abstract interface class DownloadDirectoryBridge {
  Future<DownloadDestination?> pickDirectory({String? initialTreeUri});

  Future<({String exportedUri, String fileName, String displayName})>
      exportFileToTree({
    required String exportId,
    required String sourcePath,
    required String treeUri,
    required String fileName,
    String? mimeType,
  });

  Future<void> cancelExport(String exportId);

  Future<void> releaseTreeUri(String treeUri);
}

final class MethodChannelDownloadDirectoryBridge
    implements DownloadDirectoryBridge {
  MethodChannelDownloadDirectoryBridge({MethodChannel? channel})
      : _channel = channel ??
            const MethodChannel(AppDefaults.downloadStorageChannelName);

  final MethodChannel _channel;

  @override
  Future<DownloadDestination?> pickDirectory({String? initialTreeUri}) async {
    if (!kIsWeb && Platform.isAndroid) {
      try {
        final res = await _channel.invokeMapMethod<String, dynamic>(
          'pickDownloadDirectory',
          <String, String?>{'initialTreeUri': initialTreeUri},
        );
        if (res == null) return null;
        final treeUri = (res['treeUri'] as String?) ?? '';
        if (treeUri.isEmpty) return null;
        final display = (res['displayName'] as String?)?.trim() ?? '';
        return DownloadDestination(
          uriOrPath: treeUri,
          displayName: display.isEmpty ? '已选目录' : display,
          isSafTree: true,
        );
      } on MissingPluginException {
        // Fall through to FilePicker when channel is unavailable (e.g. host tests).
      }
    }

    final pickedUri = await FilePicker.pickDirectory(
      dialogTitle: '选择下载保存目录',
    );
    if (pickedUri == null) return null;
    if (pickedUri.scheme == 'content') {
      final raw = pickedUri.toString();
      final label = pickedUri.pathSegments.isNotEmpty
          ? pickedUri.pathSegments.last
          : '已选目录';
      return DownloadDestination(
        uriOrPath: raw,
        displayName: label.isEmpty ? '已选目录' : label,
        isSafTree: true,
      );
    }
    final dirPath = pickedUri.isScheme('file')
        ? pickedUri.toFilePath()
        : pickedUri.toString();
    if (dirPath.isEmpty) return null;
    final label = p.basename(dirPath);
    return DownloadDestination(
      uriOrPath: dirPath,
      displayName: label.isEmpty ? dirPath : label,
      isSafTree: false,
    );
  }

  @override
  Future<({String exportedUri, String fileName, String displayName})>
      exportFileToTree({
    required String exportId,
    required String sourcePath,
    required String treeUri,
    required String fileName,
    String? mimeType,
  }) async {
    final res = await _channel.invokeMapMethod<String, dynamic>(
      'exportFileToTree',
      <String, String?>{
        'exportId': exportId,
        'sourcePath': sourcePath,
        'treeUri': treeUri,
        'fileName': fileName,
        'mimeType': mimeType,
      },
    );
    final exportedUri = (res?['exportedUri'] as String?) ?? '';
    final finalName = (res?['fileName'] as String?) ?? fileName;
    final displayName = (res?['displayName'] as String?) ?? finalName;
    if (exportedUri.isEmpty) {
      throw const FileSystemException('无法导出文件到所选目录');
    }
    return (
      exportedUri: exportedUri,
      fileName: finalName,
      displayName: displayName,
    );
  }

  @override
  Future<void> cancelExport(String exportId) async {
    if (kIsWeb || !Platform.isAndroid || exportId.isEmpty) return;
    try {
      await _channel.invokeMethod<void>('cancelExport', exportId);
    } on MissingPluginException {
      // No native export running in host tests.
    } on PlatformException {
      // Best-effort cancellation.
    }
  }

  @override
  Future<void> releaseTreeUri(String treeUri) async {
    if (kIsWeb || !Platform.isAndroid || treeUri.isEmpty) return;
    try {
      await _channel.invokeMethod<void>('releaseTreeUri', treeUri);
    } on MissingPluginException {
      // Host tests do not hold Android persistable URI grants.
    } on PlatformException {
      // Best-effort cleanup.
    }
  }
}

final Provider<DownloadDirectoryBridge> downloadDirectoryBridgeProvider =
    Provider<DownloadDirectoryBridge>(
  (ref) => MethodChannelDownloadDirectoryBridge(),
);
