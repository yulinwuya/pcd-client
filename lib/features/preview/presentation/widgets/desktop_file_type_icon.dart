import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/domain/desktop_file_type.dart';

/// Explorer / Finder inspired vector file type icon with distinct silhouettes,
/// palettes, inner motifs, and crisp uppercase type badge chips.
///
/// When [textSnippet] is supplied for eligible `.txt`/`.md` cards in grid view,
/// renders a miniature folded paper sheet displaying real leading lines of text.
class DesktopFileTypeIcon extends StatelessWidget {
  const DesktopFileTypeIcon({
    required this.entry,
    this.size = 56,
    this.textSnippet,
    this.isOversizedImage = false,
    super.key,
  });

  final RemoteFileEntry entry;
  final double size;
  final String? textSnippet;
  final bool isOversizedImage;

  @override
  Widget build(BuildContext context) {
    final spec = classifyDesktopFileType(entry);
    final compact = size <= 44;

    return Semantics(
      label: '${spec.displayTypeName} ${spec.badgeLabel}',
      child: SizedBox(
        width: size,
        height: size,
        child: switch (spec.category) {
          DesktopFileCategory.folder => _FolderIcon(size: size, spec: spec),
          DesktopFileCategory.video =>
            _VideoClapperIcon(size: size, spec: spec, compact: compact),
          DesktopFileCategory.audio =>
            _AudioDiscIcon(size: size, spec: spec, compact: compact),
          DesktopFileCategory.archive =>
            _ArchiveZipIcon(size: size, spec: spec, compact: compact),
          DesktopFileCategory.androidPackage =>
            _AndroidApkIcon(size: size, spec: spec, compact: compact),
          DesktopFileCategory.executableOrImage => _ExecOrIsoIcon(
              size: size,
              spec: spec,
              ext: entry.extension,
              compact: compact,
            ),
          DesktopFileCategory.image => _ImageFallbackIcon(
              size: size,
              spec: spec,
              compact: compact,
              isOversized: isOversizedImage,
            ),
          DesktopFileCategory.text ||
          DesktopFileCategory.markdown ||
          DesktopFileCategory.word ||
          DesktopFileCategory.pdf ||
          DesktopFileCategory.excel ||
          DesktopFileCategory.ppt ||
          DesktopFileCategory.code ||
          DesktopFileCategory.generic =>
            _DocumentSheetIcon(
              size: size,
              spec: spec,
              compact: compact,
              textSnippet: textSnippet,
            ),
        },
      ),
    );
  }
}

class _TypeBadge extends StatelessWidget {
  const _TypeBadge({
    required this.label,
    required this.color,
    required this.fontSize,
    this.horizontalPadding = 5,
  });

  final String label;
  final Color color;
  final double fontSize;
  final double horizontalPadding;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: EdgeInsets.symmetric(
        horizontal: horizontalPadding,
        vertical: 1.5,
      ),
      decoration: BoxDecoration(
        color: color,
        borderRadius: BorderRadius.circular(4),
      ),
      child: Text(
        label,
        maxLines: 1,
        overflow: TextOverflow.clip,
        style: TextStyle(
          color: Colors.white,
          fontSize: fontSize,
          fontWeight: FontWeight.w800,
          letterSpacing: 0.3,
          height: 1.05,
        ),
      ),
    );
  }
}

class _FolderIcon extends StatelessWidget {
  const _FolderIcon({required this.size, required this.spec});

  final double size;
  final DesktopFileTypeSpec spec;

  @override
  Widget build(BuildContext context) {
    return Stack(
      alignment: Alignment.center,
      children: <Widget>[
        Positioned(
          left: size * 0.08,
          top: size * 0.16,
          width: size * 0.38,
          height: size * 0.24,
          child: Container(
            decoration: BoxDecoration(
              color: spec.primaryColor,
              borderRadius: BorderRadius.only(
                topLeft: Radius.circular(size * 0.08),
                topRight: Radius.circular(size * 0.09),
              ),
            ),
          ),
        ),
        Positioned(
          left: size * 0.08,
          right: size * 0.08,
          top: size * 0.24,
          bottom: size * 0.14,
          child: Container(
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topCenter,
                end: Alignment.bottomCenter,
                colors: <Color>[
                  spec.accentColor,
                  spec.primaryColor,
                ],
              ),
              borderRadius: BorderRadius.circular(size * 0.11),
              boxShadow: <BoxShadow>[
                BoxShadow(
                  color: spec.primaryColor.withValues(alpha: 0.28),
                  blurRadius: size * 0.08,
                  offset: Offset(0, size * 0.04),
                ),
              ],
            ),
            child: Align(
              alignment: Alignment.topCenter,
              child: Container(
                margin: EdgeInsets.only(top: size * 0.06),
                width: size * 0.68,
                height: size * 0.06,
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: 0.28),
                  borderRadius: BorderRadius.circular(size * 0.04),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }
}

class _DocumentSheetIcon extends StatelessWidget {
  const _DocumentSheetIcon({
    required this.size,
    required this.spec,
    required this.compact,
    this.textSnippet,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final bool compact;
  final String? textSnippet;

  @override
  Widget build(BuildContext context) {
    final sheetWidth = size * 0.78;
    final sheetHeight = size * 0.90;
    final foldSize = size * 0.20;
    final badgeFont = compact ? 7.5 : (size * 0.135).clamp(8.5, 11.5);
    final hasSnippet =
        !compact && textSnippet != null && textSnippet!.trim().isNotEmpty;

    return Center(
      child: SizedBox(
        width: sheetWidth,
        height: sheetHeight,
        child: Stack(
          clipBehavior: Clip.none,
          children: <Widget>[
            Positioned.fill(
              child: ClipPath(
                clipper: _DogEarClipper(foldSize),
                child: Container(
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(size * 0.08),
                    border: Border.all(
                      color: spec.primaryColor.withValues(alpha: 0.32),
                      width: compact ? 1.0 : 1.3,
                    ),
                    boxShadow: <BoxShadow>[
                      BoxShadow(
                        color: Colors.black.withValues(alpha: 0.08),
                        blurRadius: size * 0.07,
                        offset: Offset(0, size * 0.03),
                      ),
                    ],
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      Container(
                        height: size * 0.12,
                        color: spec.surfaceColor,
                      ),
                      Expanded(
                        child: Padding(
                          padding: EdgeInsets.fromLTRB(
                            size * 0.08,
                            size * 0.04,
                            size * 0.08,
                            compact ? size * 0.22 : size * 0.26,
                          ),
                          child: hasSnippet
                              ? Text(
                                  textSnippet!,
                                  maxLines: 4,
                                  overflow: TextOverflow.fade,
                                  style: TextStyle(
                                    fontSize: (size * 0.085).clamp(5.5, 7.5),
                                    height: 1.25,
                                    color: const Color(0xFF334155),
                                    fontFamily: spec.category ==
                                            DesktopFileCategory.code
                                        ? 'monospace'
                                        : null,
                                  ),
                                )
                              : _buildCategoryMotif(spec, size),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
            // Folded corner triangle
            Positioned(
              top: 0,
              right: 0,
              child: CustomPaint(
                size: Size(foldSize, foldSize),
                painter: _DogEarFoldPainter(
                  color: spec.primaryColor.withValues(alpha: 0.24),
                ),
              ),
            ),
            // Bottom extension badge
            Positioned(
              left: compact ? -2 : 4,
              right: compact ? null : 4,
              bottom: compact ? 2 : size * 0.07,
              child: Align(
                alignment: compact ? Alignment.centerLeft : Alignment.center,
                child: _TypeBadge(
                  label: spec.badgeLabel,
                  color: spec.primaryColor,
                  fontSize: badgeFont,
                  horizontalPadding: compact ? 3.5 : 5.5,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildCategoryMotif(DesktopFileTypeSpec spec, double size) {
    final lineColor = spec.primaryColor.withValues(alpha: 0.35);
    switch (spec.category) {
      case DesktopFileCategory.word:
        return Center(
          child: Text(
            'W',
            style: TextStyle(
              color: spec.primaryColor,
              fontSize: size * 0.28,
              fontWeight: FontWeight.w900,
              height: 1,
            ),
          ),
        );
      case DesktopFileCategory.pdf:
        return Center(
          child: Icon(
            Icons.picture_as_pdf_rounded,
            color: spec.primaryColor,
            size: size * 0.28,
          ),
        );
      case DesktopFileCategory.excel:
        return Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: List<Widget>.generate(
            3,
            (_) => Padding(
              padding: const EdgeInsets.symmetric(vertical: 1.5),
              child: Row(
                children: List<Widget>.generate(
                  3,
                  (_) => Expanded(
                    child: Container(
                      height: size * 0.065,
                      margin: const EdgeInsets.symmetric(horizontal: 1),
                      decoration: BoxDecoration(
                        color: spec.accentColor.withValues(alpha: 0.45),
                        borderRadius: BorderRadius.circular(1.5),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        );
      case DesktopFileCategory.ppt:
        return Center(
          child: Container(
            width: size * 0.42,
            height: size * 0.26,
            decoration: BoxDecoration(
              color: spec.surfaceColor,
              borderRadius: BorderRadius.circular(3),
              border: Border.all(
                color: spec.primaryColor.withValues(alpha: 0.55),
                width: 1,
              ),
            ),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceEvenly,
              crossAxisAlignment: CrossAxisAlignment.end,
              children: <Widget>[
                Container(
                  width: size * 0.06,
                  height: size * 0.08,
                  color: spec.accentColor,
                ),
                Container(
                  width: size * 0.06,
                  height: size * 0.16,
                  color: spec.primaryColor,
                ),
                Container(
                  width: size * 0.06,
                  height: size * 0.12,
                  color: spec.accentColor,
                ),
              ],
            ),
          ),
        );
      case DesktopFileCategory.code:
        return Center(
          child: Text(
            '</>',
            style: TextStyle(
              color: spec.accentColor,
              fontSize: size * 0.20,
              fontWeight: FontWeight.w800,
              fontFamily: 'monospace',
              height: 1,
            ),
          ),
        );
      case DesktopFileCategory.markdown:
        return Column(
          mainAxisAlignment: MainAxisAlignment.center,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              '#',
              style: TextStyle(
                color: spec.primaryColor,
                fontSize: size * 0.20,
                fontWeight: FontWeight.w900,
                height: 0.9,
              ),
            ),
            SizedBox(height: size * 0.03),
            _line(lineColor, size * 0.48),
            SizedBox(height: size * 0.035),
            _line(lineColor, size * 0.34),
          ],
        );
      case DesktopFileCategory.text:
      case DesktopFileCategory.generic:
      default:
        return Column(
          mainAxisAlignment: MainAxisAlignment.center,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            _line(lineColor, size * 0.48),
            SizedBox(height: size * 0.05),
            _line(lineColor, size * 0.42),
            SizedBox(height: size * 0.05),
            _line(lineColor, size * 0.30),
          ],
        );
    }
  }

  Widget _line(Color color, double width) {
    return Container(
      width: width,
      height: (size * 0.045).clamp(2.0, 4.0),
      decoration: BoxDecoration(
        color: color,
        borderRadius: BorderRadius.circular(2),
      ),
    );
  }
}

class _VideoClapperIcon extends StatelessWidget {
  const _VideoClapperIcon({
    required this.size,
    required this.spec,
    required this.compact,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final badgeFont = compact ? 7.0 : (size * 0.125).clamp(8.0, 10.5);
    return Container(
      margin: EdgeInsets.symmetric(vertical: size * 0.08, horizontal: size * 0.04),
      decoration: BoxDecoration(
        color: spec.primaryColor,
        borderRadius: BorderRadius.circular(size * 0.12),
        boxShadow: <BoxShadow>[
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.18),
            blurRadius: size * 0.08,
            offset: Offset(0, size * 0.04),
          ),
        ],
      ),
      clipBehavior: Clip.antiAlias,
      child: Stack(
        children: <Widget>[
          // Clapperboard top stripe bar
          Positioned(
            top: 0,
            left: 0,
            right: 0,
            height: size * 0.20,
            child: CustomPaint(
              painter: _ClapperStripePainter(),
            ),
          ),
          // Centered play button circle
          Center(
            child: Padding(
              padding: EdgeInsets.only(top: size * 0.10),
              child: Container(
                width: size * 0.36,
                height: size * 0.36,
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: 0.90),
                  shape: BoxShape.circle,
                ),
                child: Icon(
                  Icons.play_arrow_rounded,
                  color: spec.primaryColor,
                  size: size * 0.24,
                ),
              ),
            ),
          ),
          if (!compact)
            Positioned(
              right: size * 0.07,
              bottom: size * 0.06,
              child: _TypeBadge(
                label: spec.badgeLabel,
                color: const Color(0xFF0284C7),
                fontSize: badgeFont,
              ),
            ),
        ],
      ),
    );
  }
}

class _AudioDiscIcon extends StatelessWidget {
  const _AudioDiscIcon({
    required this.size,
    required this.spec,
    required this.compact,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final badgeFont = compact ? 7.0 : (size * 0.12).clamp(8.0, 10.0);
    return Container(
      margin: EdgeInsets.all(size * 0.06),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: <Color>[spec.primaryColor, spec.accentColor],
        ),
        borderRadius: BorderRadius.circular(size * 0.18),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          Icon(
            Icons.album_rounded,
            size: size * 0.62,
            color: Colors.white.withValues(alpha: 0.22),
          ),
          Icon(
            Icons.music_note_rounded,
            size: size * 0.42,
            color: Colors.white,
          ),
          if (!compact)
            Positioned(
              bottom: size * 0.06,
              child: _TypeBadge(
                label: spec.badgeLabel,
                color: Colors.black.withValues(alpha: 0.48),
                fontSize: badgeFont,
              ),
            ),
        ],
      ),
    );
  }
}

class _ArchiveZipIcon extends StatelessWidget {
  const _ArchiveZipIcon({
    required this.size,
    required this.spec,
    required this.compact,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final badgeFont = compact ? 7.5 : (size * 0.13).clamp(8.5, 11.0);
    return Container(
      margin: EdgeInsets.symmetric(horizontal: size * 0.10, vertical: size * 0.06),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[spec.accentColor, spec.primaryColor],
        ),
        borderRadius: BorderRadius.circular(size * 0.12),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          // Zipper teeth strip down the center
          Positioned(
            top: 0,
            bottom: size * 0.24,
            child: Column(
              mainAxisAlignment: MainAxisAlignment.spaceEvenly,
              children: List<Widget>.generate(
                compact ? 4 : 5,
                (i) => Container(
                  width: size * 0.10,
                  height: size * 0.045,
                  margin: EdgeInsets.only(
                    left: i.isEven ? 0 : size * 0.05,
                    right: i.isEven ? size * 0.05 : 0,
                  ),
                  decoration: BoxDecoration(
                    color: Colors.white.withValues(alpha: 0.85),
                    borderRadius: BorderRadius.circular(1),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            bottom: size * 0.08,
            child: _TypeBadge(
              label: spec.badgeLabel,
              color: const Color(0xFF451A03),
              fontSize: badgeFont,
              horizontalPadding: compact ? 3.5 : 5,
            ),
          ),
        ],
      ),
    );
  }
}

class _AndroidApkIcon extends StatelessWidget {
  const _AndroidApkIcon({
    required this.size,
    required this.spec,
    required this.compact,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final badgeFont = compact ? 7.5 : (size * 0.13).clamp(8.5, 11.0);
    return Container(
      margin: EdgeInsets.all(size * 0.07),
      decoration: BoxDecoration(
        color: spec.surfaceColor,
        borderRadius: BorderRadius.circular(size * 0.16),
        border: Border.all(
          color: spec.primaryColor.withValues(alpha: 0.40),
          width: compact ? 1.0 : 1.3,
        ),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          Padding(
            padding: EdgeInsets.only(bottom: compact ? 4 : size * 0.14),
            child: Icon(
              Icons.android_rounded,
              size: size * 0.48,
              color: spec.primaryColor,
            ),
          ),
          Positioned(
            bottom: size * 0.06,
            child: _TypeBadge(
              label: spec.badgeLabel,
              color: spec.primaryColor,
              fontSize: badgeFont,
              horizontalPadding: compact ? 3.5 : 5,
            ),
          ),
        ],
      ),
    );
  }
}

class _ExecOrIsoIcon extends StatelessWidget {
  const _ExecOrIsoIcon({
    required this.size,
    required this.spec,
    required this.ext,
    required this.compact,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final String ext;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final isDisc = ext == 'iso' || ext == 'dmg' || ext == 'img';
    final badgeFont = compact ? 7.5 : (size * 0.13).clamp(8.5, 11.0);
    return Container(
      margin: EdgeInsets.all(size * 0.07),
      decoration: BoxDecoration(
        color: spec.surfaceColor,
        borderRadius: BorderRadius.circular(size * 0.15),
        border: Border.all(
          color: spec.primaryColor.withValues(alpha: 0.35),
          width: compact ? 1.0 : 1.3,
        ),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          Padding(
            padding: EdgeInsets.only(bottom: compact ? 4 : size * 0.14),
            child: Icon(
              isDisc ? Icons.album_rounded : Icons.terminal_rounded,
              size: size * 0.44,
              color: spec.primaryColor,
            ),
          ),
          Positioned(
            bottom: size * 0.06,
            child: _TypeBadge(
              label: spec.badgeLabel,
              color: spec.primaryColor,
              fontSize: badgeFont,
              horizontalPadding: compact ? 3.5 : 5,
            ),
          ),
        ],
      ),
    );
  }
}

class _ImageFallbackIcon extends StatelessWidget {
  const _ImageFallbackIcon({
    required this.size,
    required this.spec,
    required this.compact,
    required this.isOversized,
  });

  final double size;
  final DesktopFileTypeSpec spec;
  final bool compact;
  final bool isOversized;

  @override
  Widget build(BuildContext context) {
    final badgeFont = compact ? 7.0 : (size * 0.125).clamp(8.0, 10.5);
    return Container(
      margin: EdgeInsets.all(size * 0.06),
      decoration: BoxDecoration(
        color: spec.surfaceColor,
        borderRadius: BorderRadius.circular(size * 0.14),
        border: Border.all(
          color: spec.primaryColor.withValues(alpha: 0.35),
          width: compact ? 1.0 : 1.2,
        ),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: <Widget>[
          Padding(
            padding: EdgeInsets.only(bottom: compact ? 2 : size * 0.12),
            child: Icon(
              isOversized ? Icons.hd_rounded : Icons.image_rounded,
              size: size * 0.44,
              color: spec.primaryColor,
            ),
          ),
          if (isOversized && !compact)
            Positioned(
              top: size * 0.06,
              right: size * 0.06,
              child: const _TypeBadge(
                label: 'HD原图',
                color: Color(0xFF0369A1),
                fontSize: 7.5,
                horizontalPadding: 3.5,
              ),
            ),
          Positioned(
            bottom: size * 0.06,
            child: _TypeBadge(
              label: isOversized ? 'HD' : spec.badgeLabel,
              color: spec.primaryColor,
              fontSize: badgeFont,
              horizontalPadding: compact ? 3 : 5,
            ),
          ),
        ],
      ),
    );
  }
}

class _DogEarClipper extends CustomClipper<Path> {
  const _DogEarClipper(this.fold);
  final double fold;

  @override
  Path getClip(Size size) {
    return Path()
      ..moveTo(0, 0)
      ..lineTo(size.width - fold, 0)
      ..lineTo(size.width, fold)
      ..lineTo(size.width, size.height)
      ..lineTo(0, size.height)
      ..close();
  }

  @override
  bool shouldReclip(covariant _DogEarClipper oldClipper) => oldClipper.fold != fold;
}

class _DogEarFoldPainter extends CustomPainter {
  const _DogEarFoldPainter({required this.color});
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final path = Path()
      ..moveTo(0, 0)
      ..lineTo(size.width, size.height)
      ..lineTo(0, size.height)
      ..close();
    canvas.drawPath(path, Paint()..color = color);
  }

  @override
  bool shouldRepaint(covariant _DogEarFoldPainter oldDelegate) =>
      oldDelegate.color != color;
}

class _ClapperStripePainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final bg = Paint()..color = const Color(0xFF0F172A);
    canvas.drawRect(Offset.zero & size, bg);
    final stripe = Paint()..color = Colors.white.withValues(alpha: 0.85);
    const step = 10.0;
    for (var x = -size.height; x < size.width + size.height; x += step) {
      final path = Path()
        ..moveTo(x, size.height)
        ..lineTo(x + step * 0.45, size.height)
        ..lineTo(x + step * 0.45 + size.height * 0.65, 0)
        ..lineTo(x + size.height * 0.65, 0)
        ..close();
      canvas.drawPath(path, stripe);
    }
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}
