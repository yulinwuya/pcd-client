import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';

export 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart'
    show loopbackRangeProxyProvider;

final FutureProvider<DiskLruPreviewCache> imagePreviewCacheProvider =
    FutureProvider<DiskLruPreviewCache>((ref) async {
  Directory baseDir;
  try {
    baseDir = await getTemporaryDirectory();
  } on Object {
    baseDir = Directory.systemTemp;
  }
  final cache = DiskLruPreviewCache(
    cacheDirectory: Directory(p.join(baseDir.path, 'image_preview_cache')),
  );
  await cache.init();
  return cache;
});
