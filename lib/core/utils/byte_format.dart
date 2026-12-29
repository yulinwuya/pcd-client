import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';

String formatBytes(int bytes) {
  if (bytes < 0) return '未知大小';
  if (bytes < 1024) return '$bytes B';
  const units = <String>['KB', 'MB', 'GB', 'TB'];
  double value = bytes / 1024.0;
  var unitIndex = 0;
  while (value >= 1024.0 && unitIndex < units.length - 1) {
    value /= 1024.0;
    unitIndex++;
  }
  final formatted = value >= 100
      ? value.toStringAsFixed(0)
      : value >= 10
          ? value.toStringAsFixed(1)
          : value.toStringAsFixed(2);
  return '$formatted ${units[unitIndex]}';
}

String formatSpeed(double bytesPerSecond) {
  if (!bytesPerSecond.isFinite || bytesPerSecond <= 0) return '0 B/s';
  return '${formatBytes(bytesPerSecond.round())}/s';
}

String formatDateTime(DateTime? dt) {
  if (dt == null) return '--';
  final local = dt.toLocal();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${local.year}-${two(local.month)}-${two(local.day)} '
      '${two(local.hour)}:${two(local.minute)}';
}

/// Normalizes a POSIX remote path inside SFTPGo's virtual root `/`.
///
/// Preserves exact whitespace in path segments (e.g. `/report.txt `) so server
/// entries map 1:1 to their real POSIX path. Rejects NUL bytes and collapses
/// duplicate slashes as well as `.` and `..` segments.
String normalizeRemotePath(String rawPath) {
  if (rawPath.contains('\u0000')) {
    throw const InvalidRemotePathException('远端路径不能包含空字节');
  }
  final unified = rawPath.replaceAll('\\', '/');
  if (unified.isEmpty || unified == '/') {
    return '/';
  }
  final stack = <String>[];
  for (final segment in unified.split('/')) {
    if (segment.isEmpty || segment == '.') {
      continue;
    }
    if (segment == '..') {
      if (stack.isNotEmpty) {
        stack.removeLast();
      }
      continue;
    }
    stack.add(segment);
  }
  return stack.isEmpty ? '/' : '/${stack.join('/')}';
}

/// Joins a raw filename returned by SFTP `listdir` WITHOUT trimming whitespace.
String joinRemoteRawChild(String parent, String rawChildName) {
  if (rawChildName.isEmpty ||
      rawChildName == '.' ||
      rawChildName == '..' ||
      rawChildName.contains('/') ||
      rawChildName.contains('\\') ||
      rawChildName.contains('\u0000')) {
    throw InvalidRemotePathException('非法远端文件或目录名称：$rawChildName');
  }
  final normParent = normalizeRemotePath(parent);
  return normParent == '/' ? '/$rawChildName' : '$normParent/$rawChildName';
}

String remoteParentPath(String path) {
  final norm = normalizeRemotePath(path);
  if (norm == '/') return '/';
  final idx = norm.lastIndexOf('/');
  if (idx <= 0) return '/';
  return norm.substring(0, idx);
}

String remoteBaseName(String path) {
  final norm = normalizeRemotePath(path);
  if (norm == '/') return '/';
  final idx = norm.lastIndexOf('/');
  return idx < 0 ? norm : norm.substring(idx + 1);
}

/// Builds breadcrumb `(label, fullPath)` entries starting from root `/`.
List<({String label, String path})> buildBreadcrumbs(String path) {
  final norm = normalizeRemotePath(path);
  final crumbs = <({String label, String path})>[(label: '/', path: '/')];
  if (norm == '/') return crumbs;

  var acc = '';
  for (final part in norm.split('/')) {
    if (part.isEmpty) continue;
    acc = '$acc/$part';
    crumbs.add((label: part, path: acc));
  }
  return crumbs;
}

/// Safely validates and single-quote escapes a remote path for SFTPGo's
/// allowlisted virtual checksum commands (`sha256sum`, `md5sum`).
String buildSafeRemoteHashCommand({
  required String command,
  required String remotePath,
}) {
  if (!AppDefaults.allowedRemoteHashCommands.contains(command)) {
    throw RemoteHashCommandException('拒绝执行非白名单远端命令：$command');
  }
  for (var i = 0; i < remotePath.length; i++) {
    final code = remotePath.codeUnitAt(i);
    if (code < 0x20 || code == 0x7f) {
      throw const RemoteHashCommandException('远端路径包含非法控制字符，已拒绝执行哈希校验');
    }
  }
  final normPath = normalizeRemotePath(remotePath);
  final escaped = "'${normPath.replaceAll("'", "'\\''")}'";
  return '$command $escaped';
}

/// Strictly parses and validates output from SFTPGo virtual `sha256sum` or
/// `md5sum` commands, rejecting malformed digests or mismatched file paths.
String parseAndValidateRemoteHashOutput({
  required String stdoutText,
  required String command,
  required String expectedRemotePath,
}) {
  final expectedHexLen = switch (command) {
    'sha256sum' => 64,
    'md5sum' => 32,
    _ => throw RemoteHashCommandException('未知哈希命令：$command'),
  };

  final lines = stdoutText
      .split(RegExp(r'\r?\n'))
      .where((line) => line.isNotEmpty)
      .toList(growable: false);
  if (lines.length != 1) {
    throw RemoteHashCommandException('远端哈希输出行数异常（${lines.length}）');
  }

  final line = lines.single;
  final match = RegExp(r'^([0-9a-fA-F]+)(?:[ \t]+[* ]?(.*))?$').firstMatch(line);
  if (match == null) {
    throw const RemoteHashCommandException('远端哈希输出格式非法');
  }

  final digest = match.group(1)!.toLowerCase();
  if (digest.length != expectedHexLen) {
    throw RemoteHashCommandException(
      '远端哈希长度不匹配：期望 $expectedHexLen 位十六进制，实际 ${digest.length} 位',
    );
  }

  final echoedPath = match.group(2);
  if (echoedPath != null && echoedPath.isNotEmpty) {
    final normExpected = normalizeRemotePath(expectedRemotePath);
    final echoedNormalized = echoedPath.startsWith('/')
        ? normalizeRemotePath(echoedPath)
        : echoedPath;
    if (echoedNormalized != normExpected &&
        echoedPath != remoteBaseName(normExpected)) {
      throw RemoteHashCommandException(
        '远端哈希返回的文件标识与请求不匹配：$echoedPath',
      );
    }
  }

  return digest;
}

/// Sanitizes device model string for use in OpenSSH public key comments.
/// Returns empty string when no usable characters remain (never fabricates a placeholder).
String sanitizeDeviceLabel(String rawLabel) {
  final cleaned = rawLabel
      .trim()
      .replaceAll(RegExp(r'[^A-Za-z0-9._-]+'), '-')
      .replaceAll(RegExp(r'-{2,}'), '-')
      .replaceAll(RegExp(r'^-+|-+$'), '');
  if (cleaned.isEmpty) return '';
  return cleaned.length > 48 ? cleaned.substring(0, 48) : cleaned;
}

/// Deduplicates a local filename inside a batch (`photo.jpg` -> `photo (1).jpg`).
String deduplicateFileName(String rawName, Set<String> usedLowerNames) {
  if (usedLowerNames.add(rawName.toLowerCase())) {
    return rawName;
  }
  final dot = rawName.lastIndexOf('.');
  final stem = (dot > 0 && dot < rawName.length - 1)
      ? rawName.substring(0, dot)
      : rawName;
  final ext = (dot > 0 && dot < rawName.length - 1)
      ? rawName.substring(dot)
      : '';
  var counter = 1;
  while (true) {
    final candidate = '$stem ($counter)$ext';
    if (usedLowerNames.add(candidate.toLowerCase())) {
      return candidate;
    }
    counter++;
  }
}
