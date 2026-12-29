import 'dart:async';
import 'dart:collection';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/data/preview_stream_fetcher.dart';

/// Native Android `PdfRenderer` online PDF viewer backed by private
/// [DiskLruPreviewCache] (never enters the user's download queue).
class PdfPreviewPage extends StatefulWidget {
  const PdfPreviewPage({
    required this.entry,
    required this.gateway,
    required this.cache,
    this.identityKey = '',
    this.onDownloadFallback,
    super.key,
  });

  final RemoteFileEntry entry;
  final DriveGatewayAdapter gateway;
  final DiskLruPreviewCache cache;
  final String identityKey;
  final VoidCallback? onDownloadFallback;

  static const MethodChannel channel =
      MethodChannel('com.junlin.sftp_cloud_drive/pdf_renderer');
  static const int maxPreviewBytes = 64 * 1024 * 1024;

  @override
  State<PdfPreviewPage> createState() => _PdfPreviewPageState();
}

class _PdfPreviewPageState extends State<PdfPreviewPage> {
  final PageController _pageController = PageController();
  final LinkedHashMap<int, Uint8List> _pageCache =
      LinkedHashMap<int, Uint8List>();
  final Map<int, Future<Uint8List>> _pageFutures =
      <int, Future<Uint8List>>{};
  static const int _maxCachedPages = 8;

  bool _loading = true;
  bool _disposed = false;
  int _received = 0;
  int _total = 0;
  String? _error;
  String? _docId;
  int _pageCount = 0;
  int _currentPage = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_loadAndOpen());
  }

  @override
  void dispose() {
    _disposed = true;
    _pageController.dispose();
    final id = _docId;
    _docId = null;
    if (id != null) {
      unawaited(
        PdfPreviewPage.channel.invokeMethod<void>('closePdf', id).catchError((_) {}),
      );
    }
    _pageCache.clear();
    _pageFutures.clear();
    super.dispose();
  }

  Future<void> _loadAndOpen() async {
    try {
      final File cachedFile = await fetchGatewayFileToPreviewCache(
        entry: widget.entry,
        cache: widget.cache,
        gateway: widget.gateway,
        identityKey: widget.identityKey,
        maxBytes: PdfPreviewPage.maxPreviewBytes,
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

      final res = await PdfPreviewPage.channel.invokeMapMethod<String, dynamic>(
        'openPdf',
        <String, Object>{'path': cachedFile.path},
      );
      if (_disposed || !mounted) {
        final tempId = res?['docId'] as String?;
        if (tempId != null) {
          unawaited(
            PdfPreviewPage.channel
                .invokeMethod<void>('closePdf', tempId)
                .catchError((_) {}),
          );
        }
        return;
      }

      final docId = res?['docId'] as String?;
      final count = (res?['pageCount'] as int?) ?? 0;
      if (docId == null || count <= 0) {
        if (docId != null) {
          unawaited(
            PdfPreviewPage.channel
                .invokeMethod<void>('closePdf', docId)
                .catchError((_) {}),
          );
        }
        throw const FormatException('PDF 文档为空或无法读取页数');
      }

      setState(() {
        _docId = docId;
        _pageCount = count;
        _loading = false;
      });
    } on MissingPluginException {
      if (_disposed || !mounted) return;
      setState(() {
        _loading = false;
        _error = '当前平台不支持 Android 原生 PDF 渲染器，请在 Android 设备上打开预览';
      });
    } on Object catch (err) {
      if (_disposed || !mounted) return;
      setState(() {
        _loading = false;
        _error = 'PDF 在线预览失败：$err';
      });
    }
  }

  Future<Uint8List> _renderPage(int index) {
    final existing = _pageFutures[index];
    if (existing != null) {
      final cached = _pageCache.remove(index);
      if (cached != null) {
        _pageCache[index] = cached;
      }
      return existing;
    }
    return _pageFutures.putIfAbsent(index, () async {
      final docId = _docId;
      if (docId == null) {
        throw StateError('PDF 文档尚未就绪');
      }
      final bytes = await PdfPreviewPage.channel.invokeMethod<Uint8List>(
        'renderPage',
        <String, Object>{
          'docId': docId,
          'pageIndex': index,
          'targetWidthPx': 1440,
        },
      );
      if (bytes == null || bytes.isEmpty) {
        throw StateError('渲染第 ${index + 1} 页失败');
      }
      if (_pageCache.length >= _maxCachedPages) {
        final evicted = _pageCache.keys.first;
        _pageCache.remove(evicted);
        _pageFutures.remove(evicted)?.ignore();
      }
      _pageCache[index] = bytes;
      return bytes;
    }).catchError((Object err, StackTrace st) {
      _pageFutures.remove(index)?.ignore();
      Error.throwWithStackTrace(err, st);
    });
  }

  Future<void> _showJumpDialog() async {
    final ctrl = TextEditingController(text: '${_currentPage + 1}');
    final target = await showDialog<int>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('跳转到指定页（1 - $_pageCount）'),
        content: TextField(
          controller: ctrl,
          keyboardType: TextInputType.number,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: '页码',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () {
              final v = int.tryParse(ctrl.text.trim());
              if (v == null || v < 1 || v > _pageCount) {
                Navigator.of(ctx).pop();
                return;
              }
              Navigator.of(ctx).pop(v - 1);
            },
            child: const Text('跳转'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (target != null && mounted) {
      await _pageController.animateToPage(
        target,
        duration: const Duration(milliseconds: 220),
        curve: Curves.easeOutCubic,
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final progress = _total > 0 ? (_received / _total).clamp(0.0, 1.0) : null;

    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.entry.name,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        actions: <Widget>[
          if (!_loading && _error == null && _pageCount > 0)
            Padding(
              padding: const EdgeInsets.only(right: 12),
              child: Center(
                child: ActionChip(
                  label: Text('${_currentPage + 1} / $_pageCount'),
                  onPressed: _showJumpDialog,
                ),
              ),
            ),
        ],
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
                          ? '正在缓存 PDF 预览（${((progress ?? 0) * 100).toStringAsFixed(0)}%）…'
                          : '正在读取 PDF…',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: ApplePalette.secondaryText(context),
                      ),
                    ),
                  ],
                ),
              ),
            )
          : _error != null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        const Icon(
                          Icons.picture_as_pdf_rounded,
                          size: 48,
                          color: ApplePalette.red,
                        ),
                        const SizedBox(height: 12),
                        Text(
                          _error!,
                          textAlign: TextAlign.center,
                        ),
                        if (widget.onDownloadFallback != null) ...<Widget>[
                          const SizedBox(height: 16),
                          FilledButton.tonalIcon(
                            onPressed: widget.onDownloadFallback,
                            icon: const Icon(Icons.download_rounded),
                            label: const Text('改为下载到本地'),
                          ),
                        ],
                      ],
                    ),
                  ),
                )
              : PageView.builder(
                  controller: _pageController,
                  scrollDirection: Axis.vertical,
                  itemCount: _pageCount,
                  onPageChanged: (idx) => setState(() => _currentPage = idx),
                  itemBuilder: (context, index) {
                    return FutureBuilder<Uint8List>(
                      future: _renderPage(index),
                      builder: (context, snapshot) {
                        if (snapshot.connectionState != ConnectionState.done) {
                          return const Center(
                            child: CircularProgressIndicator(),
                          );
                        }
                        if (snapshot.hasError) {
                          return Center(
                            child: Text('第 ${index + 1} 页渲染失败：${snapshot.error}'),
                          );
                        }
                        return InteractiveViewer(
                          minScale: 0.9,
                          maxScale: 4.5,
                          child: Center(
                            child: Padding(
                              padding: const EdgeInsets.all(10),
                              child: DecoratedBox(
                                decoration: BoxDecoration(
                                  color: Colors.white,
                                  borderRadius: BorderRadius.circular(8),
                                  boxShadow: const <BoxShadow>[
                                    BoxShadow(
                                      color: Color(0x18000000),
                                      blurRadius: 16,
                                      offset: Offset(0, 6),
                                    ),
                                  ],
                                ),
                                child: ClipRRect(
                                  borderRadius: BorderRadius.circular(8),
                                  child: Image(
                                    image: ResizeImage(
                                      MemoryImage(snapshot.requireData),
                                      width: 1600,
                                      height: 4096,
                                      policy: ResizeImagePolicy.fit,
                                    ),
                                    fit: BoxFit.contain,
                                    gaplessPlayback: true,
                                  ),
                                ),
                              ),
                            ),
                          ),
                        );
                      },
                    );
                  },
                ),
    );
  }
}
