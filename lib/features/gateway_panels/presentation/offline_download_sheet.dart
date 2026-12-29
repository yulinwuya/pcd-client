import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/directory_picker_dialog.dart';

typedef TorrentFilePickerFn = Future<({String name, Uint8List bytes})?> Function();

/// Opens the multi-protocol server offline download submission dialog.
/// Supports HTTP/HTTPS direct URLs, BitTorrent `magnet:` links, and `.torrent` files.
Future<ServerTaskRecord?> showOfflineDownloadDialog(
  BuildContext context, {
  String initialTargetDir = '/',
  TorrentFilePickerFn? torrentPicker,
}) {
  return showDialog<ServerTaskRecord>(
    context: context,
    builder: (_) => OfflineDownloadDialog(
      initialTargetDir: initialTargetDir,
      torrentPicker: torrentPicker,
    ),
  );
}

class OfflineDownloadDialog extends ConsumerStatefulWidget {
  const OfflineDownloadDialog({
    this.initialTargetDir = '/',
    this.torrentPicker,
    super.key,
  });

  final String initialTargetDir;
  final TorrentFilePickerFn? torrentPicker;

  static const int maxTorrentBytes = 4 * 1024 * 1024;

  @override
  ConsumerState<OfflineDownloadDialog> createState() =>
      _OfflineDownloadDialogState();
}

class _OfflineDownloadDialogState extends ConsumerState<OfflineDownloadDialog> {
  final TextEditingController _uriCtrl = TextEditingController();
  final TextEditingController _filenameCtrl = TextEditingController();
  late String _targetDir;
  OfflineDownloadSourceKind _sourceKind = OfflineDownloadSourceKind.uri;
  String? _torrentName;
  Uint8List? _torrentBytes;
  bool _submitting = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _targetDir = normalizeRemotePath(widget.initialTargetDir);
  }

  @override
  void dispose() {
    _uriCtrl.dispose();
    _filenameCtrl.dispose();
    super.dispose();
  }

  Future<void> _pickTorrent() async {
    try {
      final picker = widget.torrentPicker;
      if (picker != null) {
        final picked = await picker();
        if (picked == null || !mounted) return;
        if (picked.bytes.isEmpty ||
            picked.bytes.length > OfflineDownloadDialog.maxTorrentBytes) {
          setState(() => _error = '种子文件为空或超过 4 MB 上限');
          return;
        }
        setState(() {
          _torrentName = picked.name;
          _torrentBytes = picked.bytes;
          _error = null;
        });
        return;
      }

      final files = await FilePicker.pickFiles(
        type: FileType.custom,
        allowedExtensions: const <String>['torrent'],
      );
      if (files.isEmpty || !mounted) return;
      final file = files.first;
      final builder = BytesBuilder(copy: false);
      await for (final chunk in file.readAsByteStream()) {
        if (!mounted) return;
        if (builder.length + chunk.length >
            OfflineDownloadDialog.maxTorrentBytes) {
          setState(() => _error = '种子文件超过 4 MB 上限');
          return;
        }
        builder.add(chunk);
      }
      if (!mounted) return;
      final bytes = builder.takeBytes();
      if (bytes.isEmpty) {
        setState(() => _error = '所选种子文件为空');
        return;
      }
      setState(() {
        _torrentName = file.name;
        _torrentBytes = bytes;
        _error = null;
      });
    } on Object catch (err) {
      if (!mounted) return;
      setState(() => _error = '读取种子文件失败：$err');
    }
  }

  Future<void> _pickTargetDirectory() async {
    final driveCtrl = ref.read(driveControllerProvider.notifier);
    final showHidden =
        ref.read(settingsControllerProvider).value?.showHiddenFiles ?? false;
    final picked = await showDialog<String>(
      context: context,
      builder: (_) => DirectoryPickerDialog(
        title: '选择离线下载保存目录',
        initialPath: _targetDir,
        loadDirectory: driveCtrl.listDirectorySilently,
        showHiddenFiles: showHidden,
        confirmLabel: '保存到此处',
      ),
    );
    if (picked != null && mounted) {
      setState(() => _targetDir = picked);
    }
  }

  static final RegExp _kBtihPattern =
      RegExp(r'^(?:[0-9a-fA-F]{40}|[A-Za-z2-7]{32})$');

  String? _validateUri(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return '请输入 HTTP、HTTPS 或 magnet: 下载链接';
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme) {
      return '下载链接格式非法，仅支持 http://、https:// 或 magnet:';
    }
    final scheme = uri.scheme.toLowerCase();
    if (scheme == 'magnet') {
      final xts = uri.queryParametersAll['xt'] ?? const <String>[];
      final hasValidBtih = xts.any((xt) {
        const prefix = 'urn:btih:';
        if (!xt.toLowerCase().startsWith(prefix)) return false;
        final hash = xt.substring(prefix.length).trim();
        return _kBtihPattern.hasMatch(hash);
      });
      if (!hasValidBtih) {
        return '磁力链接缺少合法的 xt=urn:btih: 哈希（需为 40 位十六进制或 32 位 Base32）';
      }
      return null;
    }
    if (scheme != 'http' && scheme != 'https') {
      return '不支持的协议：$scheme（仅支持 http、https 或 magnet）';
    }
    if (uri.host.isEmpty) {
      return '下载链接缺少主机地址';
    }
    return null;
  }

  Future<void> _submit() async {
    OfflineDownloadRequest request;
    if (_sourceKind == OfflineDownloadSourceKind.uri) {
      final rawUri = _uriCtrl.text.trim();
      final validationErr = _validateUri(rawUri);
      if (validationErr != null) {
        setState(() => _error = validationErr);
        return;
      }
      final optName = _filenameCtrl.text.trim();
      request = OfflineDownloadRequest(
        sourceKind: OfflineDownloadSourceKind.uri,
        uri: rawUri,
        targetDir: _targetDir,
        optionalFilename: optName.isEmpty ? null : optName,
      );
    } else {
      final bytes = _torrentBytes;
      if (bytes == null || bytes.isEmpty) {
        setState(() => _error = '请先选择一个 .torrent 种子文件');
        return;
      }
      request = OfflineDownloadRequest(
        sourceKind: OfflineDownloadSourceKind.torrent,
        torrentBase64: base64Encode(bytes),
        targetDir: _targetDir,
      );
    }

    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      final gateway = ref.read(driveGatewayAdapterProvider);
      final created = await gateway.submitOfflineDownload(request);
      if (!mounted) return;
      Navigator.of(context).pop(created);
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = '提交离线下载失败：$err';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return AlertDialog(
      title: const Text('新建服务端离线下载'),
      content: SizedBox(
        width: 460,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              SegmentedButton<OfflineDownloadSourceKind>(
                key: const Key('offline_source_kind_segmented'),
                segments: const <ButtonSegment<OfflineDownloadSourceKind>>[
                  ButtonSegment<OfflineDownloadSourceKind>(
                    value: OfflineDownloadSourceKind.uri,
                    icon: Icon(Icons.link_rounded, size: 18),
                    label: Text('直链 / 磁力'),
                  ),
                  ButtonSegment<OfflineDownloadSourceKind>(
                    value: OfflineDownloadSourceKind.torrent,
                    icon: Icon(Icons.upload_file_rounded, size: 18),
                    label: Text('.torrent 种子'),
                  ),
                ],
                selected: <OfflineDownloadSourceKind>{_sourceKind},
                onSelectionChanged: (sel) => setState(() {
                  _sourceKind = sel.first;
                  _error = null;
                }),
              ),
              const SizedBox(height: 14),
              if (_sourceKind == OfflineDownloadSourceKind.uri) ...<Widget>[
                TextField(
                  key: const Key('offline_download_uri_field'),
                  controller: _uriCtrl,
                  maxLines: 3,
                  decoration: const InputDecoration(
                    labelText: 'HTTP/HTTPS 直链或 magnet: 磁力链接',
                    hintText: 'https://example.com/file.iso 或 magnet:?xt=urn:btih:...',
                    border: OutlineInputBorder(),
                    alignLabelWithHint: true,
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  key: const Key('offline_download_filename_field'),
                  controller: _filenameCtrl,
                  decoration: const InputDecoration(
                    labelText: '保存文件名（选填，留空则自动识别）',
                    border: OutlineInputBorder(),
                  ),
                ),
              ] else ...<Widget>[
                OutlinedButton.icon(
                  key: const Key('pick_torrent_file_button'),
                  onPressed: _submitting ? null : _pickTorrent,
                  icon: const Icon(Icons.folder_open_rounded),
                  label: Text(
                    _torrentName == null
                        ? '选择本地 .torrent 种子文件'
                        : '已选：$_torrentName（${formatBytes(_torrentBytes!.length)}）',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              OutlinedButton.icon(
                key: const Key('offline_pick_target_dir_button'),
                onPressed: _submitting ? null : _pickTargetDirectory,
                icon: const Icon(Icons.folder_outlined),
                label: Text(
                  '保存到云盘目录：$_targetDir',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              if (_error != null) ...<Widget>[
                const SizedBox(height: 10),
                Text(
                  _error!,
                  key: const Key('offline_download_error_text'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.error,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _submitting ? null : () => Navigator.of(context).pop(),
          child: const Text('取消'),
        ),
        FilledButton.icon(
          key: const Key('submit_offline_download_button'),
          onPressed: _submitting ? null : _submit,
          icon: _submitting
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.download_for_offline_rounded),
          label: const Text('提交后台下载'),
        ),
      ],
    );
  }
}
