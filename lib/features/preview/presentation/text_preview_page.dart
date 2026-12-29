import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_markdown_plus/flutter_markdown_plus.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';

/// Read-only previewer for text, code, and Markdown files backed strictly by
/// [DriveGatewayAdapter] with a byte cap and fail-closed missing-size checks.
class TextPreviewPage extends StatefulWidget {
  const TextPreviewPage({
    required this.entry,
    required this.isMarkdown,
    required this.gateway,
    this.maxBytes = AppDefaults.maxTextPreviewBytes,
    super.key,
  });

  final RemoteFileEntry entry;
  final bool isMarkdown;
  final DriveGatewayAdapter gateway;
  final int maxBytes;

  @override
  State<TextPreviewPage> createState() => _TextPreviewPageState();
}

class _TextPreviewPageState extends State<TextPreviewPage> {
  String? _content;
  bool _truncated = false;
  int _loadedBytes = 0;
  bool _loading = true;
  String? _error;
  bool _renderMarkdown = true;

  @override
  void initState() {
    super.initState();
    _renderMarkdown = widget.isMarkdown;
    _loadContent();
  }

  static final RegExp _kSha256Hex = RegExp(r'^[0-9a-f]{64}$');

  Future<void> _loadContent() async {
    try {
      final meta = await widget.gateway.stat(widget.entry.fullPath);
      final totalSize = meta.sizeBytes;
      if (totalSize == null || totalSize < 0) {
        throw const SftpMetadataException('服务端未返回文件大小，无法启动文本预览');
      }
      final snapshotReliable = meta.snapshotReliable;
      final trackedEtag = snapshotReliable ? meta.strongEtag : null;
      final entrySha = widget.entry.contentSha256?.toLowerCase();
      final metaSha = meta.contentSha256?.toLowerCase();
      if (entrySha != null && metaSha != null && entrySha != metaSha) {
        throw const SftpMetadataException('远端文件摘要与目录记录不一致，已拒绝文本预览');
      }
      var trackedSha256 = metaSha ?? entrySha;
      if (snapshotReliable && (trackedEtag == null || trackedEtag.isEmpty)) {
        throw const SftpMetadataException('强快照文件缺失有效 ETag，已拒绝文本预览防撕裂');
      }
      if (!snapshotReliable &&
          (trackedSha256 == null || !_kSha256Hex.hasMatch(trackedSha256))) {
        throw const SftpMetadataException('弱快照文件缺失有效 SHA-256，已拒绝文本预览防撕裂');
      }

      final readCap = totalSize > widget.maxBytes ? widget.maxBytes : totalSize;
      final builder = BytesBuilder(copy: false);
      var offset = 0;
      const chunkLen = 128 * 1024;
      while (offset < readCap) {
        final remaining = readCap - offset;
        final res = await widget.gateway.readRange(
          path: widget.entry.fullPath,
          offset: offset,
          length: remaining < chunkLen ? remaining : chunkLen,
          ifRange: trackedEtag,
        );
        if (res.bodySkippedOversized ||
            (res.statusCode == HttpStatus.ok && offset > 0)) {
          throw const ConnectionFailedException('远端文件在预览期间发生变更，请重试');
        }
        if (res.snapshotReliable != snapshotReliable) {
          throw const ConnectionFailedException('远端文件快照模式在预览期间发生变更，请重试');
        }
        if (snapshotReliable && res.strongEtag != trackedEtag) {
          throw const ConnectionFailedException('远端文件版本在预览期间发生变更，请重试');
        }
        if (res.contentSha256 != null) {
          final resSha = res.contentSha256!.toLowerCase();
          if (trackedSha256 != null && resSha != trackedSha256) {
            throw const ConnectionFailedException('远端文件摘要在预览期间发生变更，请重试');
          }
          if (trackedSha256 == null && _kSha256Hex.hasMatch(resSha)) {
            trackedSha256 = resSha;
          }
        }
        if (!snapshotReliable && res.contentSha256?.toLowerCase() != trackedSha256) {
          throw const ConnectionFailedException('远端文件摘要在预览期间发生变更，请重试');
        }
        if (res.totalSizeBytes != null && res.totalSizeBytes != totalSize) {
          throw const ConnectionFailedException('远端文件大小在预览期间发生变更，请重试');
        }
        final chunk = res.requireBytes();
        if (chunk.isEmpty) {
          throw const ConnectionFailedException('远端提前返回 EOF，文本预览已中止');
        }
        if (offset + chunk.length > readCap && totalSize <= widget.maxBytes) {
          throw const ConnectionFailedException('远端返回超出声明长度的数据，文本预览已中止');
        }
        builder.add(chunk);
        offset += chunk.length;
      }
      final rawAll = builder.takeBytes();
      final wasTruncated = totalSize > widget.maxBytes;
      final hasFullBody = rawAll.length == totalSize;
      // Validate full raw response bytes BEFORE truncating for display.
      if (hasFullBody &&
          trackedSha256 != null &&
          RegExp(r'^[0-9a-f]{64}$').hasMatch(trackedSha256.toLowerCase())) {
        final actualSha = sha256.convert(rawAll).toString();
        if (actualSha != trackedSha256.toLowerCase()) {
          throw const SftpMetadataException('文本预览 SHA-256 校验失败，请重试');
        }
      }
      final raw = rawAll.length > widget.maxBytes
          ? Uint8List.sublistView(rawAll, 0, widget.maxBytes)
          : rawAll;
      final decoded = utf8.decode(raw, allowMalformed: true);
      if (!mounted) return;
      setState(() {
        _content = decoded;
        _loadedBytes = raw.length;
        _truncated = wasTruncated;
        _loading = false;
      });
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _error = '读取失败：$err';
        _loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.entry.name,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        actions: <Widget>[
          if (widget.isMarkdown)
            IconButton(
              tooltip: _renderMarkdown ? '查看源码' : '渲染 Markdown',
              onPressed: () {
                setState(() {
                  _renderMarkdown = !_renderMarkdown;
                });
              },
              icon: Icon(
                _renderMarkdown ? Icons.code_rounded : Icons.article_rounded,
              ),
            ),
        ],
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(
                      _error!,
                      style: TextStyle(color: theme.colorScheme.error),
                    ),
                  ),
                )
              : Column(
                  children: <Widget>[
                    if (_truncated)
                      MaterialBanner(
                        content: Text(
                          '文件体积超过预览上限，仅展示前 ${formatBytes(_loadedBytes)} 内容。如需完整查看请下载到本地。',
                        ),
                        leading: const Icon(Icons.info_outline_rounded),
                        actions: const <Widget>[SizedBox.shrink()],
                      ),
                    Expanded(
                      child: _renderMarkdown
                          ? Markdown(
                              data: _content ?? '',
                              selectable: true,
                              padding: const EdgeInsets.all(16),
                            )
                          : _LineNumberedCodeView(content: _content ?? ''),
                    ),
                  ],
                ),
    );
  }
}

class _LineNumberedCodeView extends StatelessWidget {
  const _LineNumberedCodeView({required this.content});

  final String content;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final lines = const LineSplitter().convert(content);
    final gutterWidth =
        (lines.length.toString().length * 9.0 + 16).clamp(40.0, 76.0);

    return SelectionArea(
      child: ListView.builder(
        padding: const EdgeInsets.symmetric(vertical: 8),
        itemCount: lines.length,
        itemBuilder: (context, index) {
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              SizedBox(
                width: gutterWidth,
                child: Padding(
                  padding: const EdgeInsets.only(right: 10),
                  child: Text(
                    '${index + 1}',
                    textAlign: TextAlign.right,
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ),
              ),
              Expanded(
                child: Text(
                  lines[index],
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                    height: 1.4,
                  ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}
