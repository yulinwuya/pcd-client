import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:video_player/video_player.dart';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';

/// Streaming audio/video player backed by [DriveGatewayAdapter]'s safe loopback
/// HTTP Range capability stream.
///
/// Plays directly over byte-range requests without downloading the whole media
/// file to local storage first. Safeguards early page exits so tokens and
/// player controllers never leak.
class MediaPreviewPage extends StatefulWidget {
  const MediaPreviewPage({
    required this.entry,
    required this.isAudioOnly,
    required this.gateway,
    super.key,
  });

  final RemoteFileEntry entry;
  final bool isAudioOnly;
  final DriveGatewayAdapter gateway;

  @override
  State<MediaPreviewPage> createState() => _MediaPreviewPageState();
}

class _MediaPreviewPageState extends State<MediaPreviewPage> {
  GatewayPreviewStreamHandle? _registration;
  VideoPlayerController? _controller;
  bool _loading = true;
  bool _disposed = false;
  String? _error;
  double _playbackSpeed = 1.0;

  static const List<double> _speedOptions = <double>[0.5, 0.75, 1.0, 1.25, 1.5, 2.0];

  @override
  void initState() {
    super.initState();
    unawaited(_initStream());
  }

  Future<({int sizeBytes, String? strongEtag, String? contentSha256})>
      _resolveMediaMeta() async {
    final known = widget.entry.sizeBytes;
    if (known != null && known >= 0) {
      return (
        sizeBytes: known,
        strongEtag: widget.entry.strongEtag,
        contentSha256: widget.entry.contentSha256,
      );
    }
    final stat = await widget.gateway.stat(widget.entry.fullPath);
    final size = stat.sizeBytes;
    if (size == null || size < 0) {
      throw const SftpMetadataException('服务端未返回媒体文件大小，无法启动流式播放');
    }
    if (widget.entry.snapshotReliable && !stat.snapshotReliable) {
      throw const SftpMetadataException('媒体文件快照模式已降级，已拒绝播放');
    }
    final entrySha = widget.entry.contentSha256?.toLowerCase();
    final statSha = stat.contentSha256?.toLowerCase();
    if (entrySha != null && statSha != null && entrySha != statSha) {
      throw const SftpMetadataException('媒体文件摘要与目录记录不一致，已拒绝播放');
    }
    final strongEtag = stat.snapshotReliable
        ? (stat.strongEtag ??
            (widget.entry.snapshotReliable ? widget.entry.strongEtag : null))
        : null;
    return (
      sizeBytes: size,
      strongEtag: strongEtag,
      contentSha256: statSha ?? entrySha,
    );
  }

  Future<void> _initStream() async {
    GatewayPreviewStreamHandle? localReg;
    VideoPlayerController? localCtrl;
    try {
      final mediaMeta = await _resolveMediaMeta();
      if (_disposed || !mounted) return;

      localReg = await widget.gateway.registerPreviewStream(
        remotePath: widget.entry.fullPath,
        filename: widget.entry.name,
        sizeBytes: mediaMeta.sizeBytes,
        expectedStrongEtag: mediaMeta.strongEtag,
        expectedContentSha256: mediaMeta.contentSha256,
      );
      if (_disposed || !mounted) {
        widget.gateway.revokePreviewStream(localReg.token);
        return;
      }
      _registration = localReg;

      localCtrl = VideoPlayerController.networkUrl(localReg.url);
      await localCtrl.initialize();
      if (_disposed || !mounted) {
        await localCtrl.dispose();
        widget.gateway.revokePreviewStream(localReg.token);
        _registration = null;
        return;
      }

      _controller = localCtrl;
      await localCtrl.setPlaybackSpeed(_playbackSpeed);
      if (_disposed || !mounted) return;

      localCtrl.addListener(_onPlayerUpdate);
      setState(() {
        _loading = false;
      });
      await localCtrl.play();
    } on Object catch (err) {
      if (localCtrl != null && !identical(localCtrl, _controller)) {
        await localCtrl.dispose();
      }
      if (localReg != null && !identical(localReg, _registration)) {
        widget.gateway.revokePreviewStream(localReg.token);
      } else if (_registration != null) {
        widget.gateway.revokePreviewStream(_registration!.token);
        _registration = null;
      }
      if (_disposed || !mounted) return;
      final sanitized = err
          .toString()
          .replaceAll(RegExp(r'http://127\.0\.0\.1:\d+/stream/[^\s]+'), '[local-stream]');
      setState(() {
        _loading = false;
        _error = '流式播放初始化失败：$sanitized';
      });
    }
  }

  void _onPlayerUpdate() {
    if (!_disposed && mounted) {
      setState(() {});
    }
  }

  @override
  void dispose() {
    _disposed = true;
    final controller = _controller;
    _controller = null;
    if (controller != null) {
      controller.removeListener(_onPlayerUpdate);
      unawaited(controller.dispose());
    }
    final reg = _registration;
    _registration = null;
    if (reg != null) {
      widget.gateway.revokePreviewStream(reg.token);
    }
    super.dispose();
  }

  String _formatDuration(Duration d) {
    final hours = d.inHours;
    final minutes = d.inMinutes.remainder(60).toString().padLeft(2, '0');
    final seconds = d.inSeconds.remainder(60).toString().padLeft(2, '0');
    return hours > 0 ? '$hours:$minutes:$seconds' : '$minutes:$seconds';
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final controller = _controller;

    return Scaffold(
      backgroundColor: widget.isAudioOnly ? null : Colors.black,
      appBar: AppBar(
        backgroundColor: widget.isAudioOnly ? null : Colors.black87,
        foregroundColor: widget.isAudioOnly ? null : Colors.white,
        title: Text(
          widget.entry.name,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        actions: <Widget>[
          PopupMenuButton<double>(
            tooltip: '播放倍速',
            initialValue: _playbackSpeed,
            onSelected: (speed) async {
              setState(() => _playbackSpeed = speed);
              await _controller?.setPlaybackSpeed(speed);
            },
            itemBuilder: (_) => _speedOptions
                .map(
                  (s) => PopupMenuItem<double>(
                    value: s,
                    child: Text('${s}x'),
                  ),
                )
                .toList(),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14),
              child: Center(
                child: Text(
                  '${_playbackSpeed}x',
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
              ),
            ),
          ),
        ],
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null || controller == null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(
                      _error ?? '播放器未就绪',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: widget.isAudioOnly
                            ? theme.colorScheme.error
                            : Colors.white70,
                      ),
                    ),
                  ),
                )
              : Column(
                  children: <Widget>[
                    Expanded(
                      child: Center(
                        child: widget.isAudioOnly
                            ? Column(
                                mainAxisSize: MainAxisSize.min,
                                children: <Widget>[
                                  Container(
                                    width: 176,
                                    height: 176,
                                    decoration: BoxDecoration(
                                      gradient: LinearGradient(
                                        begin: Alignment.topLeft,
                                        end: Alignment.bottomRight,
                                        colors: <Color>[
                                          theme.colorScheme.primary,
                                          const Color(0xFF5856D6),
                                        ],
                                      ),
                                      borderRadius: BorderRadius.circular(32),
                                      boxShadow: <BoxShadow>[
                                        BoxShadow(
                                          color: theme.colorScheme.primary
                                              .withValues(alpha: 0.30),
                                          blurRadius: 32,
                                          offset: const Offset(0, 14),
                                        ),
                                      ],
                                    ),
                                    child: const Icon(
                                      Icons.music_note_rounded,
                                      size: 84,
                                      color: Colors.white,
                                    ),
                                  ),
                                  const SizedBox(height: 24),
                                  Padding(
                                    padding: const EdgeInsets.symmetric(horizontal: 24),
                                    child: Text(
                                      widget.entry.name,
                                      textAlign: TextAlign.center,
                                      style: theme.textTheme.titleLarge?.copyWith(
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(height: 6),
                                  Text(
                                    '免下载在线播放',
                                    style: theme.textTheme.bodySmall?.copyWith(
                                      color: theme.colorScheme.onSurfaceVariant,
                                    ),
                                  ),
                                ],
                              )
                            : AspectRatio(
                                aspectRatio: controller.value.aspectRatio > 0
                                    ? controller.value.aspectRatio
                                    : 16 / 9,
                                child: VideoPlayer(controller),
                              ),
                      ),
                    ),
                    _buildControls(controller, theme),
                  ],
                ),
    );
  }

  Widget _buildControls(VideoPlayerController controller, ThemeData theme) {
    final value = controller.value;
    final fg = widget.isAudioOnly ? theme.colorScheme.onSurface : Colors.white;
    final durationMs = value.duration.inMilliseconds;
    final positionMs = value.position.inMilliseconds.clamp(
      0,
      durationMs > 0 ? durationMs : 1,
    );

    return SafeArea(
      top: false,
      child: Container(
        color: widget.isAudioOnly
            ? theme.colorScheme.surfaceContainerHighest
            : Colors.black87,
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 12),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Slider(
              value: positionMs.toDouble(),
              max: (durationMs > 0 ? durationMs : 1).toDouble(),
              onChanged: durationMs > 0
                  ? (ms) {
                      unawaited(
                        controller.seekTo(Duration(milliseconds: ms.round())),
                      );
                    }
                  : null,
            ),
            Row(
              children: <Widget>[
                Text(
                  _formatDuration(value.position),
                  style: TextStyle(color: fg, fontSize: 12),
                ),
                const Spacer(),
                IconButton(
                  color: fg,
                  onPressed: () {
                    final target = value.position - const Duration(seconds: 10);
                    unawaited(
                      controller.seekTo(
                        target < Duration.zero ? Duration.zero : target,
                      ),
                    );
                  },
                  icon: const Icon(Icons.replay_10_rounded),
                ),
                IconButton.filled(
                  onPressed: () {
                    if (value.isPlaying) {
                      unawaited(controller.pause());
                    } else {
                      unawaited(controller.play());
                    }
                  },
                  icon: Icon(
                    value.isPlaying
                        ? Icons.pause_rounded
                        : Icons.play_arrow_rounded,
                  ),
                ),
                IconButton(
                  color: fg,
                  onPressed: () {
                    final target = value.position + const Duration(seconds: 10);
                    unawaited(
                      controller.seekTo(
                        target > value.duration ? value.duration : target,
                      ),
                    );
                  },
                  icon: const Icon(Icons.forward_10_rounded),
                ),
                const Spacer(),
                Text(
                  _formatDuration(value.duration),
                  style: TextStyle(color: fg, fontSize: 12),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
