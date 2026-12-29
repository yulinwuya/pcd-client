import 'dart:io';

import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/data/preview_stream_fetcher.dart';

/// Full-screen image gallery reusing [fetchGatewayFileToPreviewCache] with
/// `PageView` swipe, `InteractiveViewer` zoom, and bounded image decode size.
class ImageGalleryPage extends StatefulWidget {
  const ImageGalleryPage({
    required this.images,
    required this.initialIndex,
    required this.gateway,
    required this.cache,
    this.identityKey = '',
    super.key,
  });

  final List<RemoteFileEntry> images;
  final int initialIndex;
  final DriveGatewayAdapter gateway;
  final DiskLruPreviewCache cache;
  final String identityKey;

  @override
  State<ImageGalleryPage> createState() => _ImageGalleryPageState();
}

class _ImageGalleryPageState extends State<ImageGalleryPage> {
  static const int _maxPreviewBytes = 32 * 1024 * 1024;

  late final PageController _pageController;
  late int _currentIndex;
  bool _disposed = false;
  final Map<String, Future<File>> _loaders = <String, Future<File>>{};

  @override
  void initState() {
    super.initState();
    _currentIndex = widget.initialIndex.clamp(0, widget.images.length - 1);
    _pageController = PageController(initialPage: _currentIndex);
  }

  @override
  void dispose() {
    _disposed = true;
    _pageController.dispose();
    super.dispose();
  }

  Future<File> _loadImageFile(RemoteFileEntry entry) {
    return _loaders.putIfAbsent(
      entry.fullPath,
      () => fetchGatewayFileToPreviewCache(
        entry: entry,
        cache: widget.cache,
        gateway: widget.gateway,
        identityKey: widget.identityKey,
        maxBytes: _maxPreviewBytes,
        isCancelled: () => _disposed,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final current = widget.images[_currentIndex];
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black87,
        foregroundColor: Colors.white,
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              current.name,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
            Text(
              '${_currentIndex + 1} / ${widget.images.length} · ${current.formattedSize}',
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: Colors.white70,
                  ),
            ),
          ],
        ),
      ),
      body: PageView.builder(
        controller: _pageController,
        itemCount: widget.images.length,
        onPageChanged: (index) {
          setState(() {
            _currentIndex = index;
          });
        },
        itemBuilder: (context, index) {
          final entry = widget.images[index];
          return FutureBuilder<File>(
            future: _loadImageFile(entry),
            builder: (context, snapshot) {
              if (snapshot.connectionState != ConnectionState.done) {
                return const Center(
                  child: CircularProgressIndicator(color: Colors.white),
                );
              }
              if (snapshot.hasError) {
                return Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(
                      '图片加载失败：${snapshot.error}',
                      textAlign: TextAlign.center,
                      style: const TextStyle(color: Colors.white70),
                    ),
                  ),
                );
              }
              final file = snapshot.requireData;
              return InteractiveViewer(
                minScale: 0.7,
                maxScale: 5.0,
                child: Center(
                  child: Image(
                    image: ResizeImage(
                      FileImage(file),
                      width: 2048,
                      height: 2048,
                      policy: ResizeImagePolicy.fit,
                    ),
                    fit: BoxFit.contain,
                    errorBuilder: (_, err, _) => Text(
                      '无法解码图片：$err',
                      style: const TextStyle(color: Colors.white70),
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
