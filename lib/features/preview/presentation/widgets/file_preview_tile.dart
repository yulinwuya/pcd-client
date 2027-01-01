import 'dart:async';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/preview/domain/desktop_file_type.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/widgets/desktop_file_type_icon.dart';

/// Displays a live SFTP image thumbnail (decoded via `ResizeImage` capped at
/// 480 px width with subtle hairline border and smooth fade-in), miniature
/// leading text preview for small `.txt`/`.md` files in grid mode, or the
/// macOS Finder inspired [DesktopFileTypeIcon].
class FilePreviewTile extends ConsumerStatefulWidget {
  const FilePreviewTile({
    required this.entry,
    required this.identityKey,
    this.size = 64,
    this.enableTextSnippet = false,
    this.fillContainer = false,
    this.borderRadius = 12,
    this.refreshEpoch = 0,
    super.key,
  });

  final RemoteFileEntry entry;
  final String identityKey;
  final double size;
  final bool enableTextSnippet;
  final bool fillContainer;
  final double borderRadius;
  final int refreshEpoch;

  @override
  ConsumerState<FilePreviewTile> createState() => _FilePreviewTileState();
}

class _FilePreviewTileState extends ConsumerState<FilePreviewTile> {
  ThumbnailResult? _thumbResult;
  String? _snippetText;
  String _loadedKey = '';
  bool _fadeVisible = false;
  ThumbnailCancelToken? _activeCancelToken;

  bool get _hasValidator {
    if (widget.entry.snapshotReliable) {
      return widget.entry.strongEtag != null &&
          widget.entry.strongEtag!.isNotEmpty;
    }
    return widget.entry.contentSha256 != null &&
        RegExp(r'^[0-9a-f]{64}$').hasMatch(widget.entry.contentSha256!);
  }

  String get _currentKey =>
      '${widget.identityKey}|${widget.entry.fullPath}|${widget.entry.sizeBytes}|'
      '${widget.entry.modifiedAt?.millisecondsSinceEpoch}|'
      '${widget.entry.snapshotReliable ? (widget.entry.strongEtag ?? '') : ''}|'
      '${widget.entry.contentSha256 ?? ''}|'
      '${_hasValidator ? '' : widget.refreshEpoch}|${widget.enableTextSnippet}';

  @override
  void initState() {
    super.initState();
    _scheduleLoadIfNeeded();
  }

  @override
  void didUpdateWidget(covariant FilePreviewTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_loadedKey != _currentKey) {
      _activeCancelToken?.cancel();
      _activeCancelToken = null;
      _thumbResult = null;
      _snippetText = null;
      _fadeVisible = false;
      _scheduleLoadIfNeeded();
    }
  }

  @override
  void dispose() {
    _activeCancelToken?.cancel();
    _activeCancelToken = null;
    super.dispose();
  }

  void _scheduleLoadIfNeeded() {
    _activeCancelToken?.cancel();
    _activeCancelToken = null;
    final spec = classifyDesktopFileType(widget.entry);
    final reqKey = _currentKey;
    _loadedKey = reqKey;

    if (spec.category == DesktopFileCategory.image) {
      final token = ThumbnailCancelToken();
      _activeCancelToken = token;
      final loader = ref.read(thumbnailLoaderProvider);
      unawaited(
        loader
            .loadImageThumbnail(
              widget.entry,
              identityKey: widget.identityKey,
              refreshEpoch: widget.refreshEpoch,
              cancelToken: token,
            )
            .then((result) {
          if (!mounted || token.isCancelled || _loadedKey != reqKey) return;
          setState(() {
            _thumbResult = result;
            _fadeVisible = result.status == ThumbnailStatus.loaded;
          });
        }),
      );
      return;
    }

    if (widget.enableTextSnippet && spec.isTextSnippetEligible) {
      final token = ThumbnailCancelToken();
      _activeCancelToken = token;
      final loader = ref.read(thumbnailLoaderProvider);
      unawaited(
        loader
            .loadTextSnippet(
              widget.entry,
              identityKey: widget.identityKey,
              refreshEpoch: widget.refreshEpoch,
              cancelToken: token,
            )
            .then((snippet) {
          if (!mounted ||
              token.isCancelled ||
              _loadedKey != reqKey ||
              snippet == null) {
            return;
          }
          setState(() => _snippetText = snippet);
        }),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final spec = classifyDesktopFileType(widget.entry);
    final result = _thumbResult;
    final hairline = ApplePalette.hairline(context);

    if (spec.category == DesktopFileCategory.image &&
        result?.status == ThumbnailStatus.loaded &&
        result?.file != null) {
      final File file = result!.file!;
      final imgWidget = AnimatedOpacity(
        opacity: _fadeVisible ? 1.0 : 0.0,
        duration: const Duration(milliseconds: 220),
        child: Image(
          image: ResizeImage(
            FileImage(file),
            width: AppDefaults.thumbnailDecodeWidth,
            height: AppDefaults.thumbnailDecodeWidth,
            policy: ResizeImagePolicy.fit,
            allowUpscaling: false,
          ),
          fit: BoxFit.cover,
          gaplessPlayback: true,
          filterQuality: FilterQuality.low,
          errorBuilder: (_, _, _) => Center(
            child: DesktopFileTypeIcon(
              entry: widget.entry,
              size: widget.size,
            ),
          ),
        ),
      );
      if (widget.fillContainer) {
        return ColoredBox(
          color: spec.surfaceColor.withValues(
            alpha: ApplePalette.isDark(context) ? 0.14 : 0.6,
          ),
          child: SizedBox.expand(child: imgWidget),
        );
      }
      return Container(
        width: widget.size,
        height: widget.size,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(widget.borderRadius),
          border: Border.all(color: hairline, width: 0.5),
          color: spec.surfaceColor.withValues(
            alpha: ApplePalette.isDark(context) ? 0.14 : 1.0,
          ),
        ),
        clipBehavior: Clip.antiAlias,
        child: imgWidget,
      );
    }

    if (widget.fillContainer) {
      return ColoredBox(
        color: spec.surfaceColor.withValues(
          alpha: ApplePalette.isDark(context) ? 0.12 : 0.45,
        ),
        child: LayoutBuilder(
          builder: (_, constraints) {
            final shortest = constraints.maxWidth < constraints.maxHeight
                ? constraints.maxWidth
                : constraints.maxHeight;
            final expandedIconSize =
                (shortest * 0.72).clamp(42.0, 128.0);
            return Center(
              child: DesktopFileTypeIcon(
                entry: widget.entry,
                size: expandedIconSize,
                textSnippet: widget.enableTextSnippet ? _snippetText : null,
                isOversizedImage: result?.status == ThumbnailStatus.oversized,
              ),
            );
          },
        ),
      );
    }

    return DesktopFileTypeIcon(
      entry: widget.entry,
      size: widget.size,
      textSnippet: widget.enableTextSnippet ? _snippetText : null,
      isOversizedImage: result?.status == ThumbnailStatus.oversized,
    );
  }
}
