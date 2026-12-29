import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/preview/data/disk_lru_preview_cache.dart';
import 'package:sftp_cloud_drive/features/preview/data/preview_stream_fetcher.dart';
import 'package:sftp_cloud_drive/features/preview/domain/office_and_archive_parser.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';

/// Pure Dart in-app online viewer for Word (`.docx`), Excel (`.xlsx`),
/// CSV/TSV, and PowerPoint (`.pptx`), running parsing inside a background
/// isolate with virtualized spreadsheet row rendering.
class OfficePreviewPage extends StatefulWidget {
  const OfficePreviewPage({
    required this.entry,
    required this.previewKind,
    required this.gateway,
    required this.cache,
    this.identityKey = '',
    this.onDownloadFallback,
    super.key,
  });

  final RemoteFileEntry entry;
  final PreviewKind previewKind;
  final DriveGatewayAdapter gateway;
  final DiskLruPreviewCache cache;
  final String identityKey;
  final VoidCallback? onDownloadFallback;

  static const int maxPreviewBytes = 32 * 1024 * 1024;
  static const int _maxPreviewCols = 64;
  static const double _cellWidth = 132.0;

  @override
  State<OfficePreviewPage> createState() => _OfficePreviewPageState();
}

class _OfficePreviewPageState extends State<OfficePreviewPage> {
  bool _loading = true;
  bool _disposed = false;
  int _received = 0;
  int _total = 0;
  String? _error;
  bool _isLegacyOle2 = false;

  DocxDocument? _docx;
  SpreadsheetWorkbook? _workbook;
  int _activeSheetIdx = 0;
  PptxPresentation? _pptx;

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
    if (widget.previewKind == PreviewKind.legacyOffice) {
      setState(() {
        _loading = false;
        _isLegacyOle2 = true;
      });
      return;
    }

    try {
      final File cachedFile = await fetchGatewayFileToPreviewCache(
        entry: widget.entry,
        cache: widget.cache,
        gateway: widget.gateway,
        identityKey: widget.identityKey,
        maxBytes: OfficePreviewPage.maxPreviewBytes,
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
      final ext = widget.entry.extension;
      final name = widget.entry.name;

      switch (widget.previewKind) {
        case PreviewKind.docx:
          final doc = await Isolate.run(() async {
            final bytes = await File(filePath).readAsBytes();
            return OfficeAndArchiveParser.parseDocx(bytes);
          });
          if (_disposed || !mounted) return;
          setState(() {
            _docx = doc;
            _loading = false;
          });
        case PreviewKind.xlsx:
          final wb = await Isolate.run(() async {
            final bytes = await File(filePath).readAsBytes();
            return OfficeAndArchiveParser.parseXlsx(
              bytes,
              maxCols: OfficePreviewPage._maxPreviewCols,
            );
          });
          if (_disposed || !mounted) return;
          setState(() {
            _workbook = wb;
            _activeSheetIdx = 0;
            _loading = false;
          });
        case PreviewKind.csv:
          final wb = await Isolate.run(() async {
            final bytes = await File(filePath).readAsBytes();
            final text = utf8.decode(bytes, allowMalformed: true);
            final delimiter = ext == 'tsv' ? '\t' : ',';
            return OfficeAndArchiveParser.parseDelimitedText(
              text,
              delimiter: delimiter,
              sheetName: name,
              maxCols: OfficePreviewPage._maxPreviewCols,
            );
          });
          if (_disposed || !mounted) return;
          setState(() {
            _workbook = wb;
            _activeSheetIdx = 0;
            _loading = false;
          });
        case PreviewKind.pptx:
          final pptx = await Isolate.run(() async {
            final bytes = await File(filePath).readAsBytes();
            return OfficeAndArchiveParser.parsePptx(bytes);
          });
          if (_disposed || !mounted) return;
          setState(() {
            _pptx = pptx;
            _loading = false;
          });
        default:
          setState(() {
            _loading = false;
            _isLegacyOle2 = true;
          });
      }
    } on LegacyOfficeFormatException {
      if (_disposed || !mounted) return;
      setState(() {
        _loading = false;
        _isLegacyOle2 = true;
      });
    } on Object catch (err) {
      if (_disposed || !mounted) return;
      setState(() {
        _loading = false;
        _error = '文档在线解析失败：$err';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final progress = _total > 0 ? (_received / _total).clamp(0.0, 1.0) : null;
    final theme = Theme.of(context);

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
                          ? '正在准备在线预览（${((progress ?? 0) * 100).toStringAsFixed(0)}%）…'
                          : '正在读取文档…',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: ApplePalette.secondaryText(context),
                      ),
                    ),
                  ],
                ),
              ),
            )
          : _isLegacyOle2
              ? _buildLegacyNotice(theme)
              : _error != null
                  ? _buildError(theme)
                  : switch (widget.previewKind) {
                      PreviewKind.docx => _buildDocxBody(theme),
                      PreviewKind.xlsx || PreviewKind.csv =>
                        _buildSpreadsheetBody(theme),
                      PreviewKind.pptx => _buildPptxBody(theme),
                      _ => _buildLegacyNotice(theme),
                    },
    );
  }

  Widget _buildLegacyNotice(ThemeData theme) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 400),
          child: AppleInsetGroup(
            children: <Widget>[
              const Icon(
                Icons.description_outlined,
                size: 48,
                color: ApplePalette.orange,
              ),
              const SizedBox(height: 12),
              Text(
                '早期文档格式（.${widget.entry.extension}）',
                textAlign: TextAlign.center,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                '新版 .docx、.xlsx、.pptx 与 .csv、.pdf 支持免下载直接预览。旧版文档建议下载后使用 Office 或 WPS 打开。',
                textAlign: TextAlign.center,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: ApplePalette.secondaryText(context),
                  height: 1.4,
                ),
              ),
              if (widget.onDownloadFallback != null) ...<Widget>[
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: widget.onDownloadFallback,
                  icon: const Icon(Icons.download_rounded),
                  label: const Text('下载到本地查看'),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildError(ThemeData theme) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            const Icon(Icons.error_outline_rounded, size: 46, color: ApplePalette.red),
            const SizedBox(height: 12),
            Text(_error!, textAlign: TextAlign.center),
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
    );
  }

  Widget _buildDocxBody(ThemeData theme) {
    final doc = _docx!;
    if (doc.blocks.isEmpty) {
      return const Center(child: Text('文档内容为空'));
    }
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 760),
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: <Widget>[
            AppleInsetGroup(
              padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 24),
              children: doc.blocks.map((block) => _buildDocxBlock(block, theme)).toList(),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDocxBlock(DocxBlock block, ThemeData theme) {
    switch (block) {
      case DocxParagraphBlock():
        final baseStyle = switch (block.headingLevel) {
          1 => theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700),
          2 => theme.textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700),
          3 => theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w600),
          >= 4 => theme.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w600),
          _ => theme.textTheme.bodyMedium?.copyWith(height: 1.55),
        };
        return Padding(
          padding: EdgeInsets.only(
            top: block.headingLevel > 0 ? 12 : 4,
            bottom: block.headingLevel > 0 ? 6 : 6,
          ),
          child: SelectableText.rich(
            TextSpan(
              style: baseStyle,
              children: block.runs
                  .map(
                    (run) => TextSpan(
                      text: run.text,
                      style: TextStyle(
                        fontWeight: run.bold ? FontWeight.w700 : null,
                        fontStyle: run.italic ? FontStyle.italic : null,
                      ),
                    ),
                  )
                  .toList(),
            ),
          ),
        );
      case DocxTableBlock():
        final hairline = ApplePalette.hairline(context);
        // Align ragged/merged rows to the widest row so Flutter Table never asserts.
        var maxCols = 0;
        for (final r in block.rows) {
          if (r.length > maxCols) maxCols = r.length;
        }
        if (maxCols == 0) return const SizedBox.shrink();
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Table(
              defaultColumnWidth: const IntrinsicColumnWidth(),
              border: TableBorder.all(color: hairline, width: 0.8),
              children: List<TableRow>.generate(block.rows.length, (rIdx) {
                final row = block.rows[rIdx];
                final isHeader = rIdx == 0;
                return TableRow(
                  decoration: isHeader
                      ? BoxDecoration(
                          color: theme.colorScheme.primary.withValues(alpha: 0.08),
                        )
                      : null,
                  children: List<Widget>.generate(maxCols, (cIdx) {
                    final cell = cIdx < row.length ? row[cIdx] : '';
                    return Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 8,
                      ),
                      child: Text(
                        cell,
                        style: theme.textTheme.bodySmall?.copyWith(
                          fontWeight:
                              isHeader ? FontWeight.w600 : FontWeight.w400,
                        ),
                      ),
                    );
                  }),
                );
              }),
            ),
          ),
        );
      case DocxImageBlock():
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(12),
            child: Image(
              image: ResizeImage(
                MemoryImage(block.bytes),
                width: 1280,
                height: 1280,
                policy: ResizeImagePolicy.fit,
              ),
              fit: BoxFit.contain,
              errorBuilder: (_, _, _) => Text('无法解码内嵌图片：${block.label}'),
            ),
          ),
        );
    }
  }

  Widget _buildSpreadsheetBody(ThemeData theme) {
    final wb = _workbook!;
    if (wb.sheets.isEmpty) {
      return const Center(child: Text('工作簿为空'));
    }
    final safeIdx = _activeSheetIdx.clamp(0, wb.sheets.length - 1);
    final sheet = wb.sheets[safeIdx];
    final hairline = ApplePalette.hairline(context);
    final colCount = sheet.columnCount.clamp(0, OfficePreviewPage._maxPreviewCols);
    final totalTableWidth = (colCount * OfficePreviewPage._cellWidth).toDouble();
    final isDark = ApplePalette.isDark(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (wb.sheets.length > 1)
          FrostedGlassBar(
            child: SizedBox(
              height: 48,
              child: ListView.separated(
                scrollDirection: Axis.horizontal,
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                itemCount: wb.sheets.length,
                separatorBuilder: (_, _) => const SizedBox(width: 8),
                itemBuilder: (context, idx) {
                  final selected = idx == safeIdx;
                  return ChoiceChip(
                    selected: selected,
                    label: Text(wb.sheets[idx].name),
                    onSelected: (_) => setState(() => _activeSheetIdx = idx),
                  );
                },
              ),
            ),
          ),
        if (sheet.truncated)
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            color: ApplePalette.orange.withValues(alpha: 0.14),
            child: const Text(
              '表格数据较大，在线预览已截断至前 2000 行、64 列，完整数据请下载查看',
              style: TextStyle(fontSize: 12),
            ),
          ),
        Expanded(
          child: sheet.rows.isEmpty || colCount == 0
              ? const Center(child: Text('当前工作表为空'))
              : Padding(
                  padding: const EdgeInsets.all(12),
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(14),
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        color: ApplePalette.cardBg(context),
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: hairline, width: 0.6),
                      ),
                      child: SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: SizedBox(
                          width: totalTableWidth,
                          child: ListView.builder(
                            itemCount: sheet.rows.length,
                            itemBuilder: (context, rIdx) {
                              final row = sheet.rows[rIdx];
                              final isHeader = rIdx == 0;
                              final bg = isHeader
                                  ? theme.colorScheme.primary.withValues(alpha: 0.09)
                                  : (rIdx.isOdd
                                      ? (isDark
                                          ? const Color(0x0DFFFFFF)
                                          : const Color(0x06000000))
                                      : null);
                              return Container(
                                decoration: BoxDecoration(
                                  color: bg,
                                  border: Border(
                                    bottom: BorderSide(color: hairline, width: 0.6),
                                  ),
                                ),
                                child: Row(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: List<Widget>.generate(colCount, (cIdx) {
                                    final val = cIdx < row.length ? row[cIdx] : '';
                                    return Container(
                                      width: OfficePreviewPage._cellWidth,
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 10,
                                        vertical: 8,
                                      ),
                                      decoration: cIdx == colCount - 1
                                          ? null
                                          : BoxDecoration(
                                              border: Border(
                                                right: BorderSide(
                                                  color: hairline,
                                                  width: 0.5,
                                                ),
                                              ),
                                            ),
                                      child: Text(
                                        val,
                                        maxLines: 3,
                                        overflow: TextOverflow.ellipsis,
                                        style: theme.textTheme.bodySmall?.copyWith(
                                          fontWeight: isHeader
                                              ? FontWeight.w600
                                              : FontWeight.w400,
                                        ),
                                      ),
                                    );
                                  }),
                                ),
                              );
                            },
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
        ),
      ],
    );
  }

  Widget _buildPptxBody(ThemeData theme) {
    final pptx = _pptx!;
    if (pptx.slides.isEmpty) {
      return const Center(child: Text('演示文稿不包含幻灯片'));
    }
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 820),
        child: ListView.separated(
          padding: const EdgeInsets.all(16),
          itemCount: pptx.slides.length,
          separatorBuilder: (_, _) => const SizedBox(height: 16),
          itemBuilder: (context, idx) {
            final slide = pptx.slides[idx];
            return AppleInsetGroup(
              header: '幻灯片 ${slide.slideNumber} / ${pptx.slides.length}',
              padding: const EdgeInsets.all(18),
              children: <Widget>[
                if (slide.paragraphs.isEmpty && slide.images.isEmpty)
                  Text(
                    '（此页无提取文本）',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: ApplePalette.secondaryText(context),
                    ),
                  ),
                ...slide.paragraphs.map(
                  (p) => Padding(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: SelectableText(
                      p,
                      style: theme.textTheme.bodyMedium?.copyWith(height: 1.45),
                    ),
                  ),
                ),
                ...slide.images.map(
                  (img) => Padding(
                    padding: const EdgeInsets.only(top: 10),
                    child: ClipRRect(
                      borderRadius: BorderRadius.circular(10),
                      child: Image(
                        image: ResizeImage(
                          MemoryImage(img),
                          width: 1280,
                          height: 1280,
                          policy: ResizeImagePolicy.fit,
                        ),
                        fit: BoxFit.contain,
                        errorBuilder: (_, _, _) => const SizedBox.shrink(),
                      ),
                    ),
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}
