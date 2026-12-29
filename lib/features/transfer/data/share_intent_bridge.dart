import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';

/// Represents a verified file staged from Android `ACTION_SEND` /
/// `ACTION_SEND_MULTIPLE`. Never fabricates missing names or byte sizes.
@immutable
final class SharedLocalFile {
  const SharedLocalFile({
    required this.localPath,
    required this.displayName,
    required this.sizeBytes,
    this.mimeType,
  });

  final String localPath;
  final String displayName;
  final int sizeBytes;
  final String? mimeType;

  static SharedLocalFile? fromMap(Object? raw) {
    if (raw is! Map<Object?, Object?>) return null;
    final path = raw['path'];
    final name = raw['name'];
    final size = raw['size'];
    final mime = raw['mimeType'];
    if (path is! String || path.isEmpty) return null;
    if (name is! String || name.trim().isEmpty) return null;
    if (size is! int || size < 0) return null;
    return SharedLocalFile(
      localPath: path,
      displayName: name,
      sizeBytes: size,
      mimeType: mime is String ? mime : null,
    );
  }
}

/// Bridges Android `MainActivity` `MethodChannel` events to Flutter with an
/// explicit ready-handshake and batch acknowledgment so cold-start shares never
/// drop while large files are copying on the native worker thread.
final class ShareIntentBridge {
  ShareIntentBridge({MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(AppDefaults.shareChannelName);

  final MethodChannel _channel;
  final Set<String> _seenBatchIds = <String>{};

  Future<List<SharedLocalFile>> markReadyAndConsumeInitial() async {
    try {
      final raw = await _channel.invokeMethod<List<Object?>>(
        'consumeInitialSharedFiles',
      );
      return _decodeBatchesOrItems(raw);
    } on MissingPluginException {
      return const <SharedLocalFile>[];
    } on PlatformException {
      return const <SharedLocalFile>[];
    }
  }

  void listenForSharedFiles(void Function(List<SharedLocalFile> files) onFiles) {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onSharedFiles') {
        final args = call.arguments;
        final parsed = _decodeBatchPayload(args);
        if (parsed.isNotEmpty) {
          onFiles(parsed);
        }
      }
      return null;
    });
  }

  Future<void> releaseStagedFiles(List<String> paths) async {
    if (paths.isEmpty) return;
    try {
      await _channel.invokeMethod<void>('releaseStagedFiles', paths);
    } on MissingPluginException {
      // Ignore outside Android.
    } on PlatformException {
      // Best-effort cleanup.
    }
  }

  void dispose() {
    _channel.setMethodCallHandler(null);
  }

  List<SharedLocalFile> _decodeBatchPayload(Object? args) {
    if (args is Map<Object?, Object?>) {
      final batchId = args['batchId'];
      if (batchId is String && !_seenBatchIds.add(batchId)) {
        return const <SharedLocalFile>[];
      }
      final items = args['files'];
      if (items is List<Object?>) {
        final decoded = _decodeItems(items);
        if (batchId is String) {
          _channel.invokeMethod<void>('ackBatch', batchId).ignore();
        }
        return decoded;
      }
      return const <SharedLocalFile>[];
    }
    if (args is List<Object?>) {
      return _decodeItems(args);
    }
    return const <SharedLocalFile>[];
  }

  List<SharedLocalFile> _decodeBatchesOrItems(List<Object?>? raw) {
    if (raw == null || raw.isEmpty) return const <SharedLocalFile>[];
    final result = <SharedLocalFile>[];
    for (final entry in raw) {
      if (entry is Map<Object?, Object?> && entry.containsKey('files')) {
        result.addAll(_decodeBatchPayload(entry));
      } else {
        final parsed = SharedLocalFile.fromMap(entry);
        if (parsed != null) result.add(parsed);
      }
    }
    return result;
  }

  List<SharedLocalFile> _decodeItems(List<Object?> items) {
    final result = <SharedLocalFile>[];
    for (final item in items) {
      final parsed = SharedLocalFile.fromMap(item);
      if (parsed != null) {
        result.add(parsed);
      }
    }
    return result;
  }
}
