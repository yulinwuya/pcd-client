import 'package:mime/mime.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';

enum PreviewKind {
  image,
  video,
  audio,
  pdf,
  docx,
  xlsx,
  csv,
  pptx,
  legacyOffice,
  archive,
  markdown,
  text,
  unsupported,
}

/// Single shared extension classification tables consumed by both
/// [classifyPreviewKind] and desktop icon rendering to prevent drift.
const Set<String> imageFileExtensions = <String>{
  'jpg',
  'jpeg',
  'png',
  'gif',
  'webp',
  'bmp',
  'wbmp',
  'heic',
  'heif',
};

const Set<String> videoFileExtensions = <String>{
  'mp4',
  'm4v',
  'mov',
  'mkv',
  'webm',
  'avi',
  '3gp',
};

const Set<String> audioFileExtensions = <String>{
  'mp3',
  'm4a',
  'aac',
  'flac',
  'wav',
  'ogg',
  'opus',
};

const Set<String> markdownFileExtensions = <String>{'md', 'markdown', 'mdx'};

const Set<String> plainTextFileExtensions = <String>{
  'txt',
  'log',
  'ini',
  'conf',
  'cfg',
  'env',
  'properties',
  'toml',
};

const Set<String> snippetEligibleExtensions = <String>{
  'txt',
  'md',
  'markdown',
  'mdx',
  'log',
  'ini',
  'conf',
};

const Set<String> wordFileExtensions = <String>{
  'doc',
  'docx',
  'odt',
  'rtf',
};

const Set<String> excelFileExtensions = <String>{
  'xls',
  'xlsx',
  'csv',
  'tsv',
  'ods',
};

const Set<String> pptFileExtensions = <String>{
  'ppt',
  'pptx',
  'odp',
};

const Set<String> legacyOfficeFileExtensions = <String>{
  'doc',
  'xls',
  'ppt',
  'odt',
  'ods',
  'odp',
  'rtf',
};

const Set<String> codeFileExtensions = <String>{
  'dart',
  'py',
  'js',
  'mjs',
  'cjs',
  'ts',
  'tsx',
  'jsx',
  'json',
  'yaml',
  'yml',
  'xml',
  'html',
  'htm',
  'css',
  'scss',
  'svg',
  'c',
  'cpp',
  'h',
  'hpp',
  'rs',
  'go',
  'java',
  'kt',
  'sh',
  'bash',
  'zsh',
  'ps1',
  'sql',
  'gradle',
  'gitignore',
};

const Set<String> archiveFileExtensions = <String>{
  'zip',
  'rar',
  '7z',
  'tar',
  'gz',
  'tgz',
  'bz2',
  'xz',
};

const Set<String> androidPackageExtensions = <String>{
  'apk',
  'aab',
};

const Set<String> executableOrImageExtensions = <String>{
  'exe',
  'msi',
  'dmg',
  'iso',
  'img',
};

PreviewKind classifyPreviewKind(RemoteFileEntry entry) {
  if (entry.isDirectory) return PreviewKind.unsupported;
  final ext = entry.extension;
  if (imageFileExtensions.contains(ext)) return PreviewKind.image;
  if (videoFileExtensions.contains(ext)) return PreviewKind.video;
  if (audioFileExtensions.contains(ext)) return PreviewKind.audio;
  if (ext == 'pdf') return PreviewKind.pdf;
  if (ext == 'docx') return PreviewKind.docx;
  if (ext == 'xlsx') return PreviewKind.xlsx;
  if (ext == 'csv' || ext == 'tsv') return PreviewKind.csv;
  if (ext == 'pptx') return PreviewKind.pptx;
  if (legacyOfficeFileExtensions.contains(ext)) return PreviewKind.legacyOffice;
  if (ext == 'zip') return PreviewKind.archive;
  if (markdownFileExtensions.contains(ext)) return PreviewKind.markdown;
  if (plainTextFileExtensions.contains(ext) ||
      codeFileExtensions.contains(ext)) {
    return PreviewKind.text;
  }

  final lower = entry.name.toLowerCase();
  if (lower == 'readme' ||
      lower == 'license' ||
      lower == 'makefile' ||
      lower == 'dockerfile' ||
      lower == 'changelog') {
    return PreviewKind.text;
  }

  final mime = lookupMimeType(entry.name);
  if (mime != null) {
    if (mime.startsWith('image/')) return PreviewKind.image;
    if (mime.startsWith('video/')) return PreviewKind.video;
    if (mime.startsWith('audio/')) return PreviewKind.audio;
    if (mime == 'application/pdf') return PreviewKind.pdf;
    if (mime.startsWith('text/')) return PreviewKind.text;
  }
  return PreviewKind.unsupported;
}

String guessMimeType(String filename) {
  return lookupMimeType(filename) ?? 'application/octet-stream';
}
