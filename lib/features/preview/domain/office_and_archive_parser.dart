import 'dart:convert';
import 'dart:math' as math;

import 'package:archive/archive.dart';
import 'package:flutter/foundation.dart';
import 'package:xml/xml.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';

const int _maxEntriesLimit = 5000;
const int _maxSingleEntryBytes = 16 * 1024 * 1024;
const int _maxTotalExtractedBytes = 64 * 1024 * 1024;

/// Tracks cumulative ACTUAL decompressed bytes across an archive to defeat
/// Zip Bomb (`CWE-409`) attacks regardless of forged header sizes.
final class _ZipExtractionBudget {
  int totalExtractedBytes = 0;

  int remainingForEntry(int maxEntryBytes) {
    final totalRemaining = _maxTotalExtractedBytes - totalExtractedBytes;
    if (totalRemaining <= 0) {
      throw const FormatException('压缩包累计解压体积超过 64 MB 安全上限');
    }
    return math.min(maxEntryBytes, totalRemaining);
  }

  void record(int entryBytes) {
    totalExtractedBytes += entryBytes;
    if (totalExtractedBytes > _maxTotalExtractedBytes) {
      throw const FormatException('压缩包累计解压体积超过 64 MB 安全上限');
    }
  }
}

/// Streaming [OutputStream] enforcing a hard ceiling on ACTUAL decompressed
/// bytes written by `ArchiveFile.writeContent`.
final class _BoundedOutputStream extends OutputStream {
  _BoundedOutputStream({required this.limitBytes})
      : super(byteOrder: ByteOrder.littleEndian);

  final int limitBytes;
  Uint8List _buffer = Uint8List(4096);
  int _length = 0;
  bool overflowed = false;

  @override
  int get length => _length;

  @override
  void clear() {
    _length = 0;
  }

  @override
  void flush() {}

  @override
  void reserve(int total) {
    // Never preallocate beyond the safety cap even if a header lies larger.
    final capped = total > limitBytes ? limitBytes : total;
    if (capped > _buffer.length) {
      final next = Uint8List(capped);
      next.setRange(0, _length, _buffer);
      _buffer = next;
    }
  }

  void _ensureAdditional(int count) {
    if (count < 0 || count > limitBytes - _length) {
      overflowed = true;
      throw const FormatException('压缩包解压体积超过安全上限（单文件 16 MB / 整包 64 MB）');
    }
    final needed = _length + count;
    if (needed <= _buffer.length) return;
    var nextCap = _buffer.length * 2;
    while (nextCap < needed) {
      nextCap *= 2;
    }
    if (nextCap > limitBytes) {
      nextCap = limitBytes;
    }
    final next = Uint8List(nextCap);
    next.setRange(0, _length, _buffer);
    _buffer = next;
  }

  @override
  void writeByte(int value) {
    _ensureAdditional(1);
    _buffer[_length++] = value;
  }

  @override
  void writeBytes(List<int> bytes, {int? length}) {
    final count = length ?? bytes.length;
    if (count <= 0) return;
    _ensureAdditional(count);
    _buffer.setRange(_length, _length + count, bytes);
    _length += count;
  }

  @override
  void writeRange(Uint8List bytes, int start, int end) {
    final count = end - start;
    if (count <= 0) return;
    _ensureAdditional(count);
    _buffer.setRange(_length, _length + count, bytes, start);
    _length += count;
  }

  @override
  void writeStream(InputStream stream) {
    while (!stream.isEOS) {
      final remaining = limitBytes - _length;
      if (remaining <= 0) {
        final probe = stream.readBytes(1);
        if (probe.length == 0) return;
        overflowed = true;
        throw const FormatException('压缩包解压体积超过安全上限（单文件 16 MB / 整包 64 MB）');
      }
      final chunkLen = remaining < 32768 ? remaining : 32768;
      final chunk = stream.readBytes(chunkLen);
      if (chunk.length == 0) return;
      writeBytes(chunk.toUint8List());
    }
  }

  @override
  void writeBackReference(int distance, int count) {
    if (count <= 0) return;
    if (distance <= 0 || distance > _length) {
      throw const FormatException('压缩包解压流引用偏移非法');
    }
    _ensureAdditional(count);
    final src = _length - distance;
    if (distance >= count) {
      _buffer.setRange(_length, _length + count, _buffer, src);
    } else {
      for (var i = 0; i < count; i++) {
        _buffer[_length + i] = _buffer[src + i];
      }
    }
    _length += count;
  }

  @override
  Uint8List subset(int start, [int? end]) {
    var s = start < 0 ? _length + start : start;
    var e = end == null ? _length : (end < 0 ? _length + end : end);
    if (s < 0) s = 0;
    if (e > _length) e = _length;
    if (e <= s) return Uint8List(0);
    return Uint8List.sublistView(_buffer, s, e);
  }

  @override
  Uint8List getBytes() => Uint8List.fromList(Uint8List.sublistView(_buffer, 0, _length));
}

/// Detects OOXML ZIP container magic (`PK\x03\x04` or empty `PK\x05\x06`).
bool isZipMagic(List<int> bytes) {
  if (bytes.length < 4) return false;
  return bytes[0] == 0x50 &&
      bytes[1] == 0x4B &&
      ((bytes[2] == 0x03 && bytes[3] == 0x04) ||
          (bytes[2] == 0x05 && bytes[3] == 0x06));
}

/// Detects legacy OLE2 Compound File magic (`.doc`/`.xls`/`.ppt` 97-2003).
bool isOle2Magic(List<int> bytes) {
  if (bytes.length < 8) return false;
  const sig = <int>[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
  for (var i = 0; i < 8; i++) {
    if (bytes[i] != sig[i]) return false;
  }
  return true;
}

final class LegacyOfficeFormatException implements Exception {
  const LegacyOfficeFormatException(this.message);
  final String message;

  @override
  String toString() => message;
}

// ---------------------------------------------------------------------------
// Word (.docx)
// ---------------------------------------------------------------------------

sealed class DocxBlock {
  const DocxBlock();
}

@immutable
final class DocxTextRun {
  const DocxTextRun({
    required this.text,
    this.bold = false,
    this.italic = false,
  });

  final String text;
  final bool bold;
  final bool italic;
}

@immutable
final class DocxParagraphBlock extends DocxBlock {
  const DocxParagraphBlock({
    required this.runs,
    this.headingLevel = 0,
  });

  final List<DocxTextRun> runs;
  final int headingLevel;

  String get plainText => runs.map((r) => r.text).join();
}

@immutable
final class DocxTableBlock extends DocxBlock {
  const DocxTableBlock({required this.rows});

  final List<List<String>> rows;
}

@immutable
final class DocxImageBlock extends DocxBlock {
  const DocxImageBlock({required this.bytes, required this.label});

  final Uint8List bytes;
  final String label;
}

@immutable
final class DocxDocument {
  const DocxDocument({required this.blocks});

  final List<DocxBlock> blocks;
}

// ---------------------------------------------------------------------------
// Excel (.xlsx) & CSV / TSV
// ---------------------------------------------------------------------------

@immutable
final class SpreadsheetSheetData {
  const SpreadsheetSheetData({
    required this.name,
    required this.rows,
    this.truncated = false,
  });

  final String name;
  final List<List<String>> rows;
  final bool truncated;

  int get columnCount {
    var maxCols = 0;
    for (final r in rows) {
      if (r.length > maxCols) maxCols = r.length;
    }
    return maxCols;
  }
}

@immutable
final class SpreadsheetWorkbook {
  const SpreadsheetWorkbook({required this.sheets});

  final List<SpreadsheetSheetData> sheets;
}

// ---------------------------------------------------------------------------
// PowerPoint (.pptx)
// ---------------------------------------------------------------------------

@immutable
final class PptxSlideData {
  const PptxSlideData({
    required this.slideNumber,
    required this.paragraphs,
    required this.images,
  });

  final int slideNumber;
  final List<String> paragraphs;
  final List<Uint8List> images;
}

@immutable
final class PptxPresentation {
  const PptxPresentation({required this.slides});

  final List<PptxSlideData> slides;
}

// ---------------------------------------------------------------------------
// ZIP Archive
// ---------------------------------------------------------------------------

@immutable
final class ZipArchiveEntryInfo {
  const ZipArchiveEntryInfo({
    required this.path,
    required this.name,
    required this.isDirectory,
    required this.uncompressedBytes,
    required this.compressedBytes,
    required this.previewKind,
  });

  final String path;
  final String name;
  final bool isDirectory;
  final int uncompressedBytes;

  /// Real compressed stream length from the archive, or `null` when unavailable.
  final int? compressedBytes;
  final PreviewKind previewKind;

  /// Returns `null` when real compressed size is unavailable rather than
  /// fabricating a fake `0%` compression ratio.
  double? get savedRatioPercent {
    final comp = compressedBytes;
    if (isDirectory || uncompressedBytes <= 0 || comp == null) return null;
    final ratio = (1.0 - (comp / uncompressedBytes)) * 100.0;
    return ratio.clamp(-999.0, 100.0);
  }
}

@immutable
final class ZipArchiveListing {
  const ZipArchiveListing({
    required this.entries,
    required this.totalUncompressedBytes,
    required this.totalCompressedBytes,
  });

  final List<ZipArchiveEntryInfo> entries;
  final int totalUncompressedBytes;
  final int? totalCompressedBytes;
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

final class OfficeAndArchiveParser {
  const OfficeAndArchiveParser._();

  static Archive _decodeZipChecked(Uint8List bytes) {
    if (isOle2Magic(bytes)) {
      throw const LegacyOfficeFormatException(
        '检测到早期 97-2003 二进制 Office 格式（OLE2），暂不支持原生富文本排版预览',
      );
    }
    if (!isZipMagic(bytes)) {
      throw const FormatException('文件头不是有效的 ZIP / OOXML 容器');
    }
    final archive = ZipDecoder().decodeBytes(bytes, throwOnError: true);
    if (archive.files.length > _maxEntriesLimit) {
      throw const FormatException('压缩包条目过多，超出在线安全预览上限');
    }
    return archive;
  }

  static Map<String, ArchiveFile> _indexArchiveFiles(Archive archive) {
    final map = <String, ArchiveFile>{};
    for (final file in archive.files) {
      if (!file.isFile) continue;
      final norm = _normalizeZipPath(file.name);
      map[norm] = file;
    }
    return map;
  }

  static String _normalizeZipPath(String raw) {
    var path = raw.replaceAll('\\', '/');
    while (path.startsWith('/')) {
      path = path.substring(1);
    }
    final parts = <String>[];
    for (final seg in path.split('/')) {
      if (seg.isEmpty || seg == '.') continue;
      if (seg == '..') {
        if (parts.isNotEmpty) parts.removeLast();
        continue;
      }
      parts.add(seg);
    }
    return parts.join('/');
  }

  static String _resolveRelTarget(String baseDir, String target) {
    if (target.startsWith('/')) return _normalizeZipPath(target);
    return _normalizeZipPath('$baseDir/$target');
  }

  /// Streams entry decompression through [_BoundedOutputStream], enforcing
  /// BOTH per-entry (16 MB) and cumulative archive (64 MB) actual byte caps.
  static Uint8List _readEntryBytes(
    ArchiveFile file,
    _ZipExtractionBudget budget, {
    int maxBytes = _maxSingleEntryBytes,
  }) {
    final limit = budget.remainingForEntry(maxBytes);
    final out = _BoundedOutputStream(limitBytes: limit);
    file.writeContent(out, freeMemory: true);
    if (out.overflowed) {
      throw const FormatException('压缩包解压体积超过安全上限（单文件 16 MB / 整包 64 MB）');
    }
    final bytes = out.getBytes();
    budget.record(bytes.length);
    return bytes;
  }

  static Map<String, String> _parseRelationships(
    Map<String, ArchiveFile> files,
    String relsPath,
    _ZipExtractionBudget budget, {
    bool required = false,
  }) {
    final relFile = files[_normalizeZipPath(relsPath)];
    if (relFile == null) {
      if (required) {
        throw FormatException('OOXML 缺少关系清单：$relsPath');
      }
      return const <String, String>{};
    }
    final xmlText =
        utf8.decode(_readEntryBytes(relFile, budget), allowMalformed: true);
    final doc = XmlDocument.parse(xmlText);
    final map = <String, String>{};
    for (final el in doc.descendants.whereType<XmlElement>()) {
      if (el.name.local != 'Relationship') continue;
      final id = el.getAttribute('Id');
      final target = el.getAttribute('Target');
      if (id != null && target != null && target.isNotEmpty) {
        map[id] = target;
      }
    }
    return map;
  }

  /// Parses an OOXML Word (`.docx`) archive into paragraphs, headings, tables,
  /// and embedded images preserving document order.
  static DocxDocument parseDocx(Uint8List bytes) {
    final archive = _decodeZipChecked(bytes);
    final files = _indexArchiveFiles(archive);
    final budget = _ZipExtractionBudget();
    final docEntry = files['word/document.xml'];
    if (docEntry == null) {
      throw const FormatException('DOCX 缺少 word/document.xml');
    }
    final rels = _parseRelationships(
      files,
      'word/_rels/document.xml.rels',
      budget,
    );
    final xmlText =
        utf8.decode(_readEntryBytes(docEntry, budget), allowMalformed: true);
    final xmlDoc = XmlDocument.parse(xmlText);

    final body = xmlDoc.descendants
        .whereType<XmlElement>()
        .where((e) => e.name.local == 'body')
        .firstOrNull;
    if (body == null) {
      return const DocxDocument(blocks: <DocxBlock>[]);
    }

    final blocks = <DocxBlock>[];
    for (final child in body.childElements) {
      final local = child.name.local;
      if (local == 'p') {
        final headingLevel = _extractDocxHeadingLevel(child);
        final runs = <DocxTextRun>[];
        for (final node in child.descendants.whereType<XmlElement>()) {
          if (node.name.local == 'r') {
            final rPr = node.childElements
                .where((c) => c.name.local == 'rPr')
                .firstOrNull;
            final isBold = rPr != null &&
                rPr.childElements.any(
                  (c) =>
                      c.name.local == 'b' &&
                      c.getAttribute('val', namespaceUri: '*') != '0' &&
                      c.getAttribute('val', namespaceUri: '*') != 'false',
                );
            final isItalic = rPr != null &&
                rPr.childElements.any(
                  (c) =>
                      c.name.local == 'i' &&
                      c.getAttribute('val', namespaceUri: '*') != '0' &&
                      c.getAttribute('val', namespaceUri: '*') != 'false',
                );
            final buf = StringBuffer();
            for (final rc in node.childElements) {
              switch (rc.name.local) {
                case 't':
                  buf.write(rc.innerText);
                case 'tab':
                  buf.write('\t');
                case 'br':
                  buf.write('\n');
              }
            }
            if (buf.isNotEmpty) {
              runs.add(
                DocxTextRun(
                  text: buf.toString(),
                  bold: isBold,
                  italic: isItalic,
                ),
              );
            }
          } else if (node.name.local == 'blip' || node.name.local == 'imagedata') {
            final rid = _findRelationshipIdAttribute(node);
            if (rid != null) {
              final target = rels[rid];
              if (target != null && !target.startsWith('http')) {
                final resolved = _resolveRelTarget('word', target);
                final mediaFile = files[resolved];
                if (mediaFile != null) {
                  try {
                    final imgBytes = _readEntryBytes(mediaFile, budget);
                    if (runs.isNotEmpty) {
                      blocks.add(
                        DocxParagraphBlock(
                          runs: List<DocxTextRun>.from(runs),
                          headingLevel: headingLevel,
                        ),
                      );
                      runs.clear();
                    }
                    blocks.add(
                      DocxImageBlock(bytes: imgBytes, label: mediaFile.name),
                    );
                  } on FormatException {
                    rethrow;
                  } on Object {
                    // Skip unreadable non-critical embedded image.
                  }
                }
              }
            }
          }
        }
        if (runs.isNotEmpty) {
          blocks.add(
            DocxParagraphBlock(
              runs: runs,
              headingLevel: headingLevel,
            ),
          );
        }
      } else if (local == 'tbl') {
        final tableRows = <List<String>>[];
        for (final tr in child.childElements.where((c) => c.name.local == 'tr')) {
          final cells = <String>[];
          for (final tc in tr.childElements.where((c) => c.name.local == 'tc')) {
            final cellParas = <String>[];
            for (final cp in tc.childElements.where((c) => c.name.local == 'p')) {
              final txt = cp.descendants
                  .whereType<XmlElement>()
                  .where((e) => e.name.local == 't')
                  .map((e) => e.innerText)
                  .join();
              cellParas.add(txt);
            }
            cells.add(cellParas.join('\n').trim());
          }
          if (cells.isNotEmpty) {
            tableRows.add(cells);
          }
        }
        if (tableRows.isNotEmpty) {
          blocks.add(DocxTableBlock(rows: tableRows));
        }
      }
    }

    return DocxDocument(blocks: blocks);
  }

  static int _extractDocxHeadingLevel(XmlElement paragraph) {
    final pPr =
        paragraph.childElements.where((c) => c.name.local == 'pPr').firstOrNull;
    if (pPr == null) return 0;
    final pStyle =
        pPr.childElements.where((c) => c.name.local == 'pStyle').firstOrNull;
    if (pStyle == null) return 0;
    final val = (pStyle.getAttribute('val', namespaceUri: '*') ??
            pStyle.getAttribute('w:val') ??
            pStyle.getAttribute('val') ??
            '')
        .toLowerCase();
    if (val == 'title') return 1;
    final match = RegExp(r'heading\s*([1-6])').firstMatch(val);
    if (match != null) return int.tryParse(match.group(1)!) ?? 1;
    if (val.contains('标题')) return 1;
    return 0;
  }

  static String? _findRelationshipIdAttribute(XmlElement el) {
    for (final attr in el.attributes) {
      final isRelNs = attr.name.prefix == 'r' ||
          (attr.name.namespaceUri?.contains('relationships') ?? false);
      if (isRelNs && (attr.name.local == 'id' || attr.name.local == 'embed')) {
        if (attr.value.isNotEmpty) return attr.value;
      }
    }
    for (final attr in el.attributes) {
      if (attr.name.local == 'embed' && attr.value.isNotEmpty) {
        return attr.value;
      }
    }
    return null;
  }

  /// Parses an OOXML Excel (`.xlsx`) workbook strictly via `xl/workbook.xml`
  /// and `xl/_rels/workbook.xml.rels`. Throws [FormatException] when required
  /// structure, sheet `name`, or target relationships are missing.
  static SpreadsheetWorkbook parseXlsx(
    Uint8List bytes, {
    int maxRows = 2000,
    int maxCols = 64,
  }) {
    final archive = _decodeZipChecked(bytes);
    final files = _indexArchiveFiles(archive);
    final budget = _ZipExtractionBudget();

    final wbEntry = files['xl/workbook.xml'];
    if (wbEntry == null) {
      throw const FormatException('Excel 工作簿结构损坏：缺少 xl/workbook.xml');
    }
    final rels = _parseRelationships(
      files,
      'xl/_rels/workbook.xml.rels',
      budget,
      required: true,
    );

    final sharedStrings = <String>[];
    final ssEntry = files['xl/sharedStrings.xml'];
    if (ssEntry != null) {
      final ssDoc = XmlDocument.parse(
        utf8.decode(_readEntryBytes(ssEntry, budget), allowMalformed: true),
      );
      for (final si in ssDoc.descendants
          .whereType<XmlElement>()
          .where((e) => e.name.local == 'si')) {
        final text = si.descendants
            .whereType<XmlElement>()
            .where((e) => e.name.local == 't')
            .map((e) => e.innerText)
            .join();
        sharedStrings.add(text);
      }
    }

    final sheetSpecs = <({String name, String xmlPath})>[];
    final wbDoc = XmlDocument.parse(
      utf8.decode(_readEntryBytes(wbEntry, budget), allowMalformed: true),
    );
    for (final sheetEl in wbDoc.descendants
        .whereType<XmlElement>()
        .where((e) => e.name.local == 'sheet')) {
      final name = sheetEl.getAttribute('name');
      final rid = _findRelationshipIdAttribute(sheetEl);
      final target = rid != null ? rels[rid] : null;
      if (name == null || name.trim().isEmpty || target == null) {
        throw const FormatException('Excel 工作簿结构损坏');
      }
      final xmlPath = _resolveRelTarget('xl', target);
      if (!files.containsKey(xmlPath)) {
        throw FormatException('Excel 工作簿结构损坏：缺少工作表 $xmlPath');
      }
      sheetSpecs.add((name: name, xmlPath: xmlPath));
    }

    if (sheetSpecs.isEmpty) {
      throw const FormatException('Excel 工作簿结构损坏：不包含有效工作表');
    }

    final sheets = <SpreadsheetSheetData>[];
    for (final spec in sheetSpecs) {
      final entry = files[spec.xmlPath]!;
      final doc = XmlDocument.parse(
        utf8.decode(_readEntryBytes(entry, budget), allowMalformed: true),
      );
      final rowMap = <int, Map<int, String>>{};
      var maxRowIdx = -1;
      var maxColIdx = -1;
      var truncated = false;

      for (final rowEl in doc.descendants
          .whereType<XmlElement>()
          .where((e) => e.name.local == 'row')) {
        final rAttr = int.tryParse(rowEl.getAttribute('r') ?? '');
        final rowIndex = rAttr != null ? rAttr - 1 : (maxRowIdx + 1);
        if (rowIndex < 0) continue;
        if (rowIndex >= maxRows) {
          truncated = true;
          continue;
        }
        var fallbackCol = 0;
        final cells = rowMap.putIfAbsent(rowIndex, () => <int, String>{});
        for (final cEl in rowEl.childElements.where((e) => e.name.local == 'c')) {
          final ref = cEl.getAttribute('r');
          final colIndex = ref != null ? _columnIndexFromRef(ref) : fallbackCol;
          fallbackCol = colIndex + 1;
          if (colIndex < 0) continue;
          if (colIndex >= maxCols) {
            truncated = true;
            continue;
          }
          final type = cEl.getAttribute('t') ?? '';
          final val = _extractCellValue(cEl, type, sharedStrings);
          cells[colIndex] = val;
          if (rowIndex > maxRowIdx) maxRowIdx = rowIndex;
          if (colIndex > maxColIdx) maxColIdx = colIndex;
        }
      }

      if (maxRowIdx < 0 || maxColIdx < 0) {
        sheets.add(SpreadsheetSheetData(name: spec.name, rows: const <List<String>>[]));
        continue;
      }

      final colCount = (maxColIdx + 1).clamp(1, maxCols);
      final grid = <List<String>>[];
      for (var r = 0; r <= maxRowIdx; r++) {
        final cells = rowMap[r];
        if (cells == null) {
          grid.add(List<String>.filled(colCount, ''));
        } else {
          grid.add(List<String>.generate(colCount, (c) => cells[c] ?? ''));
        }
      }
      sheets.add(
        SpreadsheetSheetData(name: spec.name, rows: grid, truncated: truncated),
      );
    }

    return SpreadsheetWorkbook(sheets: sheets);
  }

  static String _extractCellValue(
    XmlElement cellEl,
    String type,
    List<String> sharedStrings,
  ) {
    if (type == 'inlineStr') {
      return cellEl.descendants
          .whereType<XmlElement>()
          .where((e) => e.name.local == 't')
          .map((e) => e.innerText)
          .join();
    }
    final vEl = cellEl.childElements.where((e) => e.name.local == 'v').firstOrNull;
    if (vEl == null) return '';
    final raw = vEl.innerText;
    if (type == 's') {
      final idx = int.tryParse(raw);
      if (idx != null && idx >= 0 && idx < sharedStrings.length) {
        return sharedStrings[idx];
      }
      return raw;
    }
    if (type == 'b') {
      return raw == '1' ? 'TRUE' : 'FALSE';
    }
    return raw;
  }

  static int _columnIndexFromRef(String cellRef) {
    var col = 0;
    var foundLetter = false;
    for (var i = 0; i < cellRef.length; i++) {
      final code = cellRef.codeUnitAt(i);
      if (code >= 0x41 && code <= 0x5A) {
        col = col * 26 + (code - 0x40);
        foundLetter = true;
      } else if (code >= 0x61 && code <= 0x7A) {
        col = col * 26 + (code - 0x60);
        foundLetter = true;
      } else {
        break;
      }
    }
    return foundLetter ? col - 1 : 0;
  }

  /// Parses RFC 4180 CSV or TSV text handling quoted fields and escaped quotes,
  /// capping rows and columns to prevent pathological widget trees.
  static SpreadsheetWorkbook parseDelimitedText(
    String rawText, {
    required String delimiter,
    String sheetName = '数据表',
    int maxRows = 5000,
    int maxCols = 64,
  }) {
    final text = rawText.startsWith('\uFEFF') ? rawText.substring(1) : rawText;
    final delimUnit = delimiter.codeUnitAt(0);
    final rows = <List<String>>[];
    var row = <String>[];
    final field = StringBuffer();
    var inQuotes = false;
    var truncated = false;

    void pushField() {
      if (row.length < maxCols) {
        row.add(field.toString());
      } else {
        truncated = true;
      }
      field.clear();
    }

    void finishRow() {
      pushField();
      if (rows.length < maxRows) {
        rows.add(row);
      } else {
        truncated = true;
      }
      row = <String>[];
    }

    for (var i = 0; i < text.length; i++) {
      final ch = text.codeUnitAt(i);
      if (inQuotes) {
        if (ch == 0x22) {
          if (i + 1 < text.length && text.codeUnitAt(i + 1) == 0x22) {
            field.write('"');
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field.writeCharCode(ch);
        }
      } else {
        if (ch == 0x22 && field.isEmpty) {
          inQuotes = true;
        } else if (ch == delimUnit) {
          pushField();
        } else if (ch == 0x0D) {
          if (i + 1 < text.length && text.codeUnitAt(i + 1) == 0x0A) {
            i++;
          }
          finishRow();
        } else if (ch == 0x0A) {
          finishRow();
        } else {
          field.writeCharCode(ch);
        }
      }
    }
    if (field.isNotEmpty || row.isNotEmpty) {
      finishRow();
    }

    return SpreadsheetWorkbook(
      sheets: <SpreadsheetSheetData>[
        SpreadsheetSheetData(
          name: sheetName,
          rows: rows,
          truncated: truncated,
        ),
      ],
    );
  }

  /// Parses an OOXML PowerPoint (`.pptx`) presentation strictly following
  /// `ppt/presentation.xml` (`p:sldIdLst`) and `ppt/_rels/presentation.xml.rels`.
  static PptxPresentation parsePptx(Uint8List bytes) {
    final archive = _decodeZipChecked(bytes);
    final files = _indexArchiveFiles(archive);
    final budget = _ZipExtractionBudget();

    final presEntry = files['ppt/presentation.xml'];
    if (presEntry == null) {
      throw const FormatException('PPTX 演示文稿结构损坏：缺少 ppt/presentation.xml');
    }
    final presRels = _parseRelationships(
      files,
      'ppt/_rels/presentation.xml.rels',
      budget,
      required: true,
    );
    final presDoc = XmlDocument.parse(
      utf8.decode(_readEntryBytes(presEntry, budget), allowMalformed: true),
    );
    final slideList = presDoc.descendants
        .whereType<XmlElement>()
        .where((e) => e.name.local == 'sldIdLst')
        .firstOrNull;
    if (slideList == null) {
      throw const FormatException('PPTX 演示文稿结构损坏：缺少幻灯片列表');
    }

    final slidePaths = <String>[];
    for (final sldId in slideList.childElements.where((e) => e.name.local == 'sldId')) {
      final rid = _findRelationshipIdAttribute(sldId);
      final target = rid != null ? presRels[rid] : null;
      if (target == null) {
        throw const FormatException('PPTX 演示文稿结构损坏：幻灯片关系缺失');
      }
      final resolved = _resolveRelTarget('ppt', target);
      if (!files.containsKey(resolved)) {
        throw FormatException('PPTX 演示文稿结构损坏：缺少幻灯片 $resolved');
      }
      slidePaths.add(resolved);
    }

    final slides = <PptxSlideData>[];
    for (var i = 0; i < slidePaths.length; i++) {
      final slidePath = slidePaths[i];
      final fileName = slidePath.split('/').last;
      final relsPath = 'ppt/slides/_rels/$fileName.rels';
      final rels = _parseRelationships(files, relsPath, budget);

      final xmlDoc = XmlDocument.parse(
        utf8.decode(_readEntryBytes(files[slidePath]!, budget), allowMalformed: true),
      );
      final paragraphs = <String>[];
      for (final pEl in xmlDoc.descendants
          .whereType<XmlElement>()
          .where((e) => e.name.local == 'p')) {
        final text = pEl.descendants
            .whereType<XmlElement>()
            .where((e) => e.name.local == 't')
            .map((e) => e.innerText)
            .join()
            .trim();
        if (text.isNotEmpty) {
          paragraphs.add(text);
        }
      }

      final images = <Uint8List>[];
      for (final blip in xmlDoc.descendants
          .whereType<XmlElement>()
          .where((e) => e.name.local == 'blip')) {
        final rid = _findRelationshipIdAttribute(blip);
        if (rid == null) continue;
        final target = rels[rid];
        if (target == null || target.startsWith('http')) continue;
        final mediaPath = _resolveRelTarget('ppt/slides', target);
        final mediaFile = files[mediaPath];
        if (mediaFile != null) {
          try {
            images.add(_readEntryBytes(mediaFile, budget));
          } on FormatException {
            rethrow;
          } on Object {
            // Skip unreadable non-critical image safely.
          }
        }
      }

      slides.add(
        PptxSlideData(
          slideNumber: i + 1,
          paragraphs: paragraphs,
          images: images,
        ),
      );
    }

    return PptxPresentation(slides: slides);
  }

  /// Lists entries inside a `.zip` archive without extracting all payloads.
  static ZipArchiveListing listZipArchive(Uint8List bytes) {
    final archive = _decodeZipChecked(bytes);
    final entries = <ZipArchiveEntryInfo>[];
    var totalUncompressed = 0;
    var totalCompressed = 0;
    var allCompressedKnown = true;

    for (final file in archive.files) {
      final normPath = _normalizeZipPath(file.name);
      if (normPath.isEmpty) continue;
      final isDir = !file.isFile;
      final baseName = normPath.contains('/')
          ? normPath.substring(normPath.lastIndexOf('/') + 1)
          : normPath;
      final uncompressed = file.size;
      final int? compressed = isDir ? null : file.rawContent?.length;
      if (!isDir) {
        totalUncompressed += uncompressed;
        if (compressed != null) {
          totalCompressed += compressed;
        } else {
          allCompressedKnown = false;
        }
      }
      final kind = classifyPreviewKind(
        RemoteFileEntry(
          name: baseName,
          fullPath: '/$normPath',
          isDirectory: isDir,
          sizeBytes: isDir ? null : uncompressed,
        ),
      );
      entries.add(
        ZipArchiveEntryInfo(
          path: normPath,
          name: baseName,
          isDirectory: isDir,
          uncompressedBytes: uncompressed,
          compressedBytes: compressed,
          previewKind: kind,
        ),
      );
    }

    entries.sort((a, b) {
      if (a.isDirectory != b.isDirectory) return a.isDirectory ? -1 : 1;
      return a.path.toLowerCase().compareTo(b.path.toLowerCase());
    });

    return ZipArchiveListing(
      entries: entries,
      totalUncompressedBytes: totalUncompressed,
      totalCompressedBytes: allCompressedKnown ? totalCompressed : null,
    );
  }

  /// Extracts a single entry from a `.zip` archive using streaming actual-byte
  /// limits (16 MB per entry / 64 MB cumulative).
  static Uint8List extractSingleZipEntry(
    Uint8List zipBytes,
    String entryPath, {
    int maxBytes = _maxSingleEntryBytes,
  }) {
    final archive = _decodeZipChecked(zipBytes);
    final budget = _ZipExtractionBudget();
    final target = _normalizeZipPath(entryPath);
    for (final file in archive.files) {
      if (!file.isFile) continue;
      if (_normalizeZipPath(file.name) == target) {
        return _readEntryBytes(file, budget, maxBytes: maxBytes);
      }
    }
    throw FormatException('压缩包内未找到条目：$entryPath');
  }
}
