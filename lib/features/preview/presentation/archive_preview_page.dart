import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:flutter_markdown_plus/flutter_markdown_plus.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/data/preview_stream_fetcher.dart';
import 'package:sftp_cloud_drive/features/preview/domain/office_and_archive_parser.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/widgets/desktop_file_type_icon.dart';

/// Online `.zip` archive inspector parsing entries in a background isolate and
/// extracting individual previewed items on demand from the cached file (never
/// pinning the whole 32 MB ZIP buffer in widget state).
class ArchivePreviewPage extends StatefulWidget {
  const ArchivePreviewPage({
    required this.entry,
    required this.gateway,
    required this.cache,
    this.identityKey = '',
    super.key,
  });

  final RemoteFileEntry entry;
  final DriveGatewayAdapter gateway;
  final DiskLruPreviewCache cache;
  final String identityKey;

  static const int maxPreviewBytes = 32 * 1024 * 1024;

  @override
  State<ArchivePreviewPage> createState() => _ArchivePreviewPageState();
}

class _ArchivePreviewPageState extends State<ArchivePreviewPage> {
  bool _loading = true;
  bool _extracting = false;
  bool _disposed = false;
  int _received = 0;
  int _total = 0;
  String? _error;
  String? _cachedFilePath;
  ZipArchiveListing? _listing;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  Future<void> _load() async {
    try {
      final File cachedFile = await fetchGatewayFileToPreviewCache(
        entry: widget.entry,
        cache: widget.cache,
        gateway: widget.gateway,
        identityKey: widget.identityKey,
        maxBytes: ArchivePreviewPage.maxPreviewBytes,
        isCancelled: () => _disposed,
        onProgress: (received, total) {
          if (_disposed || !mounted) return;
          setState(() {
            _received = received;
            _total = total;
          });
        },
      );
      if (_disposed || !mounted) return;
      final filePath = cachedFile.path;
      final listing = await Isolate.run(() async {
        final bytes = await File(filePath).readAsBytes();
        return OfficeAndArchiveParser.listZipArchive(bytes);
      });
      if (_disposed || !mounted) return;
      setState(() {
        _cachedFilePath = filePath;
        _listing = listing;
        _loading = false;
      });
    } on Object catch (err) {
      if (_disposed || !mounted) return;
      setState(() {
        _loading = false;
        _error = '压缩包在线预览失败：$err';
      });
    }
  }

  Future<void> _openInnerEntry(ZipArchiveEntryInfo info) async {
    final filePath = _cachedFilePath;
    if (filePath == null || info.isDirectory || _extracting) return;

    if (info.previewKind != PreviewKind.text &&
        info.previewKind != PreviewKind.markdown &&
        info.previewKind != PreviewKind.image &&
        info.previewKind != PreviewKind.csv) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('包内文件「${info.name}」暂不支持在线预览')),
      );
      return;
    }

    setState(() => _extracting = true);
    Uint8List data;
    try {
      final entryPath = info.path;
      data = await Isolate.run(() async {
        final bytes = await File(filePath).readAsBytes();
        return OfficeAndArchiveParser.extractSingleZipEntry(bytes, entryPath);
      });
    } on Object catch (err) {
      if (!mounted) return;
      setState(() => _extracting = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('解压预览失败：$err')),
      );
      return;
    }
    if (!mounted) return;
    setState(() => _extracting = false);

    unawaited(
      Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (ctx) => Scaffold(
            appBar: AppBar(title: Text(info.name)),
            body: info.previewKind == PreviewKind.image
                ? InteractiveViewer(
                    child: Center(
                      child: Image(
                        image: ResizeImage(
                          MemoryImage(data),
                          width: 1440,
                          height: 1440,
                          policy: ResizeImagePolicy.fit,
                        ),
                        fit: BoxFit.contain,
                      ),
                    ),
                  )
                : info.previewKind == PreviewKind.markdown
                    ? Markdown(
                        data: utf8.decode(data, allowMalformed: true),
                        selectable: true,
                      )
                    : SingleChildScrollView(
                        padding: const EdgeInsets.all(16),
                        child: SelectableText(
                          utf8.decode(data, allowMalformed: true),
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 13,
                            height: 1.45,
                          ),
                        ),
                      ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final progress = _total > 0 ? (_received / _total).clamp(0.0, 1.0) : null;
    final listing = _listing;

    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.entry.name,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
      ),
      body: _loading
          ? Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 280),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    LinearProgressIndicator(value: progress),
                    const SizedBox(height: 12),
                    Text(
                      _total > 0
                          ? '正在读取压缩包目录（${((progress ?? 0) * 100).toStringAsFixed(0)}%）…'
                          : '正在读取压缩包…',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: ApplePalette.secondaryText(context),
                      ),
                    ),
                  ],
                ),
              ),
            )
          : _error != null || listing == null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(_error ?? '无法读取压缩包内容', textAlign: TextAlign.center),
                  ),
                )
              : Column(
                  children: <Widget>[
                    FrostedGlassBar(
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 16,
                          vertical: 10,
                        ),
                        child: Row(
                          children: <Widget>[
                            Expanded(
                              child: Text(
                                '共 ${listing.entries.length} 项 · 原始 ${formatBytes(listing.totalUncompressedBytes)}',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                            Text(
                              _extracting ? '正在打开…' : '点击文本或图片直览',
                              style: theme.textTheme.labelSmall?.copyWith(
                                color: ApplePalette.secondaryText(context),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    Expanded(
                      child: ListView.separated(
                        padding: const EdgeInsets.all(12),
                        itemCount: listing.entries.length,
                        separatorBuilder: (_, _) => const SizedBox(height: 6),
                        itemBuilder: (context, idx) {
                          final info = listing.entries[idx];
                          final synthetic = RemoteFileEntry(
                            name: info.name,
                            fullPath: '/${info.path}',
                            isDirectory: info.isDirectory,
                            sizeBytes: info.isDirectory ? null : info.uncompressedBytes,
                          );
                          final ratio = info.savedRatioPercent;
                          final subtitleText = info.isDirectory
                              ? '目录'
                              : (ratio == null
                                  ? formatBytes(info.uncompressedBytes)
                                  : '${formatBytes(info.uncompressedBytes)} · 压缩率 ${ratio.toStringAsFixed(0)}%');
                          final canOpen = !info.isDirectory &&
                              (info.previewKind == PreviewKind.text ||
                                  info.previewKind == PreviewKind.markdown ||
                                  info.previewKind == PreviewKind.image ||
                                  info.previewKind == PreviewKind.csv);
                          return Card(
                            child: ListTile(
                              leading: DesktopFileTypeIcon(
                                entry: synthetic,
                                size: 38,
                              ),
                              title: Text(
                                info.path,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                              ),
                              subtitle: Text(
                                subtitleText,
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: ApplePalette.secondaryText(context),
                                ),
                              ),
                              trailing: canOpen
                                  ? const Icon(Icons.chevron_right_rounded)
                                  : null,
                              onTap: info.isDirectory
                                  ? null
                                  : () => unawaited(_openInnerEntry(info)),
                            ),
                          );
                        },
                      ),
                    ),
                  ],
                ),
    );
  }
}
