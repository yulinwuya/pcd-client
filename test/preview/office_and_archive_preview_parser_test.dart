import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/domain/office_and_archive_parser.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';

Uint8List _buildZip(Map<String, List<int>> files) {
  final archive = Archive();
  files.forEach((name, data) {
    archive.addFile(ArchiveFile(name, data.length, data));
  });
  return Uint8List.fromList(ZipEncoder().encode(archive));
}

void main() {
  group('Preview classification for zero-download online previews', () {
    test('routes PDF, Office, CSV, ZIP, video, and audio to dedicated preview kinds while preserving .ts as text', () {
      RemoteFileEntry f(String name) => RemoteFileEntry(
            name: name,
            fullPath: '/$name',
            isDirectory: false,
            sizeBytes: 1024,
          );

      expect(classifyPreviewKind(f('spec.pdf')), PreviewKind.pdf);
      expect(classifyPreviewKind(f('report.docx')), PreviewKind.docx);
      expect(classifyPreviewKind(f('budget.xlsx')), PreviewKind.xlsx);
      expect(classifyPreviewKind(f('rows.csv')), PreviewKind.csv);
      expect(classifyPreviewKind(f('rows.tsv')), PreviewKind.csv);
      expect(classifyPreviewKind(f('deck.pptx')), PreviewKind.pptx);
      expect(classifyPreviewKind(f('old.doc')), PreviewKind.legacyOffice);
      expect(classifyPreviewKind(f('old.xls')), PreviewKind.legacyOffice);
      expect(classifyPreviewKind(f('old.ppt')), PreviewKind.legacyOffice);
      expect(classifyPreviewKind(f('bundle.zip')), PreviewKind.archive);
      expect(classifyPreviewKind(f('movie.3gp')), PreviewKind.video);
      expect(classifyPreviewKind(f('clip.mp4')), PreviewKind.video);
      expect(classifyPreviewKind(f('track.flac')), PreviewKind.audio);
      expect(classifyPreviewKind(f('index.ts')), PreviewKind.text);
    });
  });

  group('OfficeAndArchiveParser', () {
    test('parses valid minimal DOCX with heading, styled paragraph, and table', () {
      const documentXml = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
      <w:r><w:t>架构评审纪要</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>普通正文 </w:t></w:r>
      <w:r><w:rPr><w:b/></w:rPr><w:t>重点加粗</w:t></w:r>
      <w:r><w:rPr><w:i/></w:rPr><w:t>斜体说明</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>模块</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>状态</w:t></w:r></w:p></w:tc>
      </w:tr>
      <w:tr>
        <w:tc><w:p><w:r><w:t>PDF预览</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>已完成</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>''';

      final bytes = _buildZip(<String, List<int>>{
        'word/document.xml': utf8.encode(documentXml),
      });
      final doc = OfficeAndArchiveParser.parseDocx(bytes);
      expect(doc.blocks.length, 3);

      final heading = doc.blocks[0] as DocxParagraphBlock;
      expect(heading.headingLevel, 1);
      expect(heading.plainText, '架构评审纪要');

      final para = doc.blocks[1] as DocxParagraphBlock;
      expect(para.runs.length, 3);
      expect(para.runs[1].bold, isTrue);
      expect(para.runs[1].text, '重点加粗');
      expect(para.runs[2].italic, isTrue);
      expect(para.runs[2].text, '斜体说明');

      final table = doc.blocks[2] as DocxTableBlock;
      expect(table.rows, <List<String>>[
        <String>['模块', '状态'],
        <String>['PDF预览', '已完成'],
      ]);
    });

    test('parses valid multi-sheet XLSX and rejects corrupt XLSX missing sheet name without fabricating Sheet1', () {
      const workbookXml = '''<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="总览" sheetId="1" r:id="rId1"/>
    <sheet name="明细" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>''';

      const wbRelsXml = '''<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Target="worksheets/sheet2.xml"/>
</Relationships>''';

      const sharedStringsXml = '''<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>项目</t></si>
  <si><t>数量</t></si>
  <si><t>旅行清单</t></si>
</sst>''';

      const sheet1Xml = '''<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="C1" t="s"><v>1</v></c>
    </row>
    <row r="2">
      <c r="A2" t="s"><v>2</v></c>
      <c r="B2" t="inlineStr"><is><t>内联备注</t></is></c>
      <c r="C2"><v>42</v></c>
    </row>
  </sheetData>
</worksheet>''';

      const sheet2Xml = '''<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="b"><v>1</v></c>
      <c r="B1"><v>3.14</v></c>
    </row>
  </sheetData>
</worksheet>''';

      final bytes = _buildZip(<String, List<int>>{
        'xl/workbook.xml': utf8.encode(workbookXml),
        'xl/_rels/workbook.xml.rels': utf8.encode(wbRelsXml),
        'xl/sharedStrings.xml': utf8.encode(sharedStringsXml),
        'xl/worksheets/sheet1.xml': utf8.encode(sheet1Xml),
        'xl/worksheets/sheet2.xml': utf8.encode(sheet2Xml),
      });

      final wb = OfficeAndArchiveParser.parseXlsx(bytes);
      expect(wb.sheets.length, 2);
      expect(wb.sheets[0].name, '总览');
      expect(wb.sheets[0].rows, <List<String>>[
        <String>['项目', '', '数量'],
        <String>['旅行清单', '内联备注', '42'],
      ]);
      expect(wb.sheets[1].name, '明细');
      expect(wb.sheets[1].rows, <List<String>>[
        <String>['TRUE', '3.14'],
      ]);

      // Anti-Dummy: missing `name` attribute MUST throw FormatException (never invent Sheet1).
      const corruptWorkbookXml = '''<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>''';
      final corruptXlsx = _buildZip(<String, List<int>>{
        'xl/workbook.xml': utf8.encode(corruptWorkbookXml),
        'xl/_rels/workbook.xml.rels': utf8.encode(wbRelsXml),
        'xl/worksheets/sheet1.xml': utf8.encode(sheet1Xml),
      });
      expect(
        () => OfficeAndArchiveParser.parseXlsx(corruptXlsx),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('Excel 工作簿结构损坏'),
          ),
        ),
      );
    });

    test('parses multi-slide PPTX strictly following presentation.xml sldIdLst order', () {
      const presXml = '''<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId2"/>
    <p:sldId id="258" r:id="rId3"/>
  </p:sldIdLst>
</p:presentation>''';

      const presRelsXml = '''<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="slides/slide10.xml"/>
  <Relationship Id="rId2" Target="slides/slide1.xml"/>
  <Relationship Id="rId3" Target="slides/slide2.xml"/>
</Relationships>''';

      String slideXml(String text) => '''<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody>
    <a:p><a:r><a:t>$text</a:t></a:r></a:p>
  </p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>''';

      final bytes = _buildZip(<String, List<int>>{
        'ppt/presentation.xml': utf8.encode(presXml),
        'ppt/_rels/presentation.xml.rels': utf8.encode(presRelsXml),
        'ppt/slides/slide10.xml': utf8.encode(slideXml('真正的封面')),
        'ppt/slides/slide1.xml': utf8.encode(slideXml('真正的第二页')),
        'ppt/slides/slide2.xml': utf8.encode(slideXml('真正的第三页')),
      });

      final pptx = OfficeAndArchiveParser.parsePptx(bytes);
      expect(pptx.slides.map((s) => s.slideNumber).toList(), <int>[1, 2, 3]);
      expect(pptx.slides[0].paragraphs, <String>['真正的封面']);
      expect(pptx.slides[1].paragraphs, <String>['真正的第二页']);
      expect(pptx.slides[2].paragraphs, <String>['真正的第三页']);
    });

    test('parses RFC 4180 CSV with BOM, quotes, commas, escaped quotes, and maxCols cap', () {
      const csv = '\uFEFF名称,备注,数值\r\n"A,B","含""引号""内容",12\r\nC,普通,34\r\n';
      final wb = OfficeAndArchiveParser.parseDelimitedText(
        csv,
        delimiter: ',',
        maxCols: 2,
      );
      expect(wb.sheets.single.truncated, isTrue);
      expect(wb.sheets.single.rows, <List<String>>[
        <String>['名称', '备注'],
        <String>['A,B', '含"引号"内容'],
        <String>['C', '普通'],
      ]);
    });

    test('blocks Zip Bomb expanding past 16 MB actual bytes and validates ZIP compression info', () {
      // 17 MB of zeros compresses to ~17 KB (< 1% ratio) -> real Zip Bomb payload.
      final bombData = Uint8List(17 * 1024 * 1024);
      final bombZip = _buildZip(<String, List<int>>{
        'bomb.txt': bombData,
      });
      expect(bombZip.length, lessThan(200 * 1024));

      expect(
        () => OfficeAndArchiveParser.extractSingleZipEntry(bombZip, 'bomb.txt'),
        throwsA(isA<FormatException>()),
      );

      // Regular ZIP listing returns real compressedBytes.
      final zipBytes = _buildZip(<String, List<int>>{
        'docs/readme.md': utf8.encode('# Nested Guide ' * 20),
        'src/main.dart': utf8.encode('void main() {}'),
      });
      final listing = OfficeAndArchiveParser.listZipArchive(zipBytes);
      expect(listing.entries.length, 2);
      expect(listing.entries.first.compressedBytes, isNotNull);

      final extracted = OfficeAndArchiveParser.extractSingleZipEntry(zipBytes, 'docs/readme.md');
      expect(utf8.decode(extracted), startsWith('# Nested Guide'));

      // Nullable compressedBytes reports null savedRatioPercent (never fake 0%).
      const noCompInfo = ZipArchiveEntryInfo(
        path: 'a.bin',
        name: 'a.bin',
        isDirectory: false,
        uncompressedBytes: 1000,
        compressedBytes: null,
        previewKind: PreviewKind.unsupported,
      );
      expect(noCompInfo.savedRatioPercent, isNull);

      final ole2Bytes = Uint8List.fromList(<int>[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0]);
      expect(
        () => OfficeAndArchiveParser.parseDocx(ole2Bytes),
        throwsA(isA<LegacyOfficeFormatException>()),
      );

      final garbage = Uint8List.fromList(<int>[1, 2, 3, 4, 5, 6, 7, 8]);
      expect(
        () => OfficeAndArchiveParser.listZipArchive(garbage),
        throwsA(isA<FormatException>()),
      );
    });
  });
}
