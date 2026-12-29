import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';

enum DesktopFileCategory {
  folder,
  image,
  text,
  markdown,
  word,
  pdf,
  excel,
  ppt,
  code,
  video,
  audio,
  archive,
  androidPackage,
  executableOrImage,
  generic,
}

@immutable
final class DesktopFileTypeSpec {
  const DesktopFileTypeSpec({
    required this.category,
    required this.badgeLabel,
    required this.primaryColor,
    required this.accentColor,
    required this.surfaceColor,
    required this.displayTypeName,
    this.isTextSnippetEligible = false,
  });

  final DesktopFileCategory category;
  final String badgeLabel;
  final Color primaryColor;
  final Color accentColor;
  final Color surfaceColor;
  final String displayTypeName;
  final bool isTextSnippetEligible;
}

String _shortBadge(String ext, String fallback) {
  if (ext.isEmpty) return fallback;
  final upper = ext.toUpperCase();
  return upper.length > 5 ? fallback : upper;
}

/// Maps a remote file or directory to a desktop Explorer/Finder style icon
/// specification reusing the canonical extension tables from
/// `preview_file_classifier.dart`.
DesktopFileTypeSpec classifyDesktopFileType(RemoteFileEntry entry) {
  if (entry.isDirectory) {
    return const DesktopFileTypeSpec(
      category: DesktopFileCategory.folder,
      badgeLabel: 'DIR',
      primaryColor: Color(0xFF007AFF),
      accentColor: Color(0xFF5AC8FA),
      surfaceColor: Color(0xFFE5F2FF),
      displayTypeName: '文件夹',
    );
  }

  final ext = entry.extension;
  final sizeBytes = entry.sizeBytes;
  final canSnippet = snippetEligibleExtensions.contains(ext) &&
      sizeBytes != null &&
      sizeBytes > 0 &&
      sizeBytes <= AppDefaults.maxTextSnippetBytes;

  if (imageFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.image,
      badgeLabel: _shortBadge(ext, 'IMG'),
      primaryColor: const Color(0xFF0284C7),
      accentColor: const Color(0xFF38BDF8),
      surfaceColor: const Color(0xFFE0F2FE),
      displayTypeName: '${ext.toUpperCase()} 图片',
    );
  }

  if (markdownFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.markdown,
      badgeLabel: 'MD',
      primaryColor: const Color(0xFF5856D6),
      accentColor: const Color(0xFF7D7AFF),
      surfaceColor: const Color(0xFFEEEEFC),
      displayTypeName: 'Markdown 文档',
      isTextSnippetEligible: canSnippet,
    );
  }

  if (plainTextFileExtensions.contains(ext)) {
    final label = ext == 'txt' ? 'TXT' : _shortBadge(ext, 'TXT');
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.text,
      badgeLabel: label,
      primaryColor: const Color(0xFF007AFF),
      accentColor: const Color(0xFF64B5F6),
      surfaceColor: const Color(0xFFECF5FF),
      displayTypeName: '纯文本 ($label)',
      isTextSnippetEligible: canSnippet,
    );
  }

  if (wordFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.word,
      badgeLabel: ext == 'doc' || ext == 'docx' ? 'DOC' : _shortBadge(ext, 'DOC'),
      primaryColor: const Color(0xFF007AFF),
      accentColor: const Color(0xFF5AC8FA),
      surfaceColor: const Color(0xFFE6F2FF),
      displayTypeName: 'Word 文档',
    );
  }

  if (ext == 'pdf') {
    return const DesktopFileTypeSpec(
      category: DesktopFileCategory.pdf,
      badgeLabel: 'PDF',
      primaryColor: Color(0xFFFF3B30),
      accentColor: Color(0xFFFF6961),
      surfaceColor: Color(0xFFFFECEA),
      displayTypeName: 'PDF 文档',
    );
  }

  if (excelFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.excel,
      badgeLabel: ext == 'csv' ? 'CSV' : _shortBadge(ext, 'XLS'),
      primaryColor: const Color(0xFF34C759),
      accentColor: const Color(0xFF66D984),
      surfaceColor: const Color(0xFFEAFAEE),
      displayTypeName: ext == 'csv' ? 'CSV 表格' : '电子表格',
    );
  }

  if (pptFileExtensions.contains(ext)) {
    return const DesktopFileTypeSpec(
      category: DesktopFileCategory.ppt,
      badgeLabel: 'PPT',
      primaryColor: Color(0xFFFF9500),
      accentColor: Color(0xFFFFB340),
      surfaceColor: Color(0xFFFFF4E5),
      displayTypeName: '演示文稿',
    );
  }

  if (codeFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.code,
      badgeLabel: _shortBadge(ext, 'CODE'),
      primaryColor: const Color(0xFF5856D6),
      accentColor: const Color(0xFFAF52DE),
      surfaceColor: const Color(0xFFF0EFFD),
      displayTypeName: '${ext.toUpperCase()} 源代码',
    );
  }

  if (videoFileExtensions.contains(ext)) {
    return const DesktopFileTypeSpec(
      category: DesktopFileCategory.video,
      badgeLabel: 'VIDEO',
      primaryColor: Color(0xFF1E293B),
      accentColor: Color(0xFF38BDF8),
      surfaceColor: Color(0xFFE2E8F0),
      displayTypeName: '视频文件',
    );
  }

  if (audioFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.audio,
      badgeLabel: _shortBadge(ext, 'AUDIO'),
      primaryColor: const Color(0xFF7E22CE),
      accentColor: const Color(0xFF06B6D4),
      surfaceColor: const Color(0xFFF3E8FF),
      displayTypeName: '音频文件',
    );
  }

  if (archiveFileExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.archive,
      badgeLabel: _shortBadge(ext, 'ZIP'),
      primaryColor: const Color(0xFF92400E),
      accentColor: const Color(0xFFD97706),
      surfaceColor: const Color(0xFFFEF3C7),
      displayTypeName: '压缩归档',
    );
  }

  if (androidPackageExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.androidPackage,
      badgeLabel: _shortBadge(ext, 'APK'),
      primaryColor: const Color(0xFF16A34A),
      accentColor: const Color(0xFF4ADE80),
      surfaceColor: const Color(0xFFDCFCE7),
      displayTypeName: 'Android 安装包',
    );
  }

  if (executableOrImageExtensions.contains(ext)) {
    return DesktopFileTypeSpec(
      category: DesktopFileCategory.executableOrImage,
      badgeLabel: _shortBadge(ext, 'BIN'),
      primaryColor: const Color(0xFF475569),
      accentColor: const Color(0xFF94A3B8),
      surfaceColor: const Color(0xFFF1F5F9),
      displayTypeName: '可执行 / 磁盘镜像',
    );
  }

  return DesktopFileTypeSpec(
    category: DesktopFileCategory.generic,
    badgeLabel: _shortBadge(ext, 'FILE'),
    primaryColor: const Color(0xFF64748B),
    accentColor: const Color(0xFF94A3B8),
    surfaceColor: const Color(0xFFF1F5F9),
    displayTypeName: ext.isEmpty ? '文件' : '${ext.toUpperCase()} 文件',
  );
}
