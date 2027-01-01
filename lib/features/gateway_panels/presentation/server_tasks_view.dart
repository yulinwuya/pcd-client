import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';

/// Cross-device server incomplete task view.
///
/// Displays both `client_upload` and `offline_download` tasks across all
/// `key_id` owners, surfaces honest `未知` values when total/transferred byte
/// counts are absent (never fabricating `0` or `0%`), and supports pause,
/// resume, and cleanup across devices.
class ServerTasksView extends ConsumerStatefulWidget {
  const ServerTasksView({
    this.refreshSignal = 0,
    super.key,
  });

  final int refreshSignal;

  @override
  ConsumerState<ServerTasksView> createState() => _ServerTasksViewState();
}

class _ServerTasksViewState extends ConsumerState<ServerTasksView> {
  List<ServerTaskRecord> _tasks = const <ServerTaskRecord>[];
  bool _loading = false;
  bool _mutating = false;
  String? _error;
  int _reqSeq = 0;
  String _lastIdentityKey = '';
  bool _lastConnected = false;

  @override
  void initState() {
    super.initState();
    final route = ref.read(driveGatewayAdapterProvider).routeSnapshot;
    _lastIdentityKey = route.identityKey;
    _lastConnected = route.isConnected;
    if (route.isConnected) {
      unawaited(_refresh());
    }
  }

  @override
  void didUpdateWidget(covariant ServerTasksView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.refreshSignal != widget.refreshSignal) {
      final route = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      if (route.isConnected) {
        unawaited(_refresh());
      } else {
        setState(() {
          _tasks = const <ServerTaskRecord>[];
          _loading = false;
          _error = null;
        });
      }
    }
  }

  void _syncRouteSnapshot(GatewayRouteSnapshot next) {
    final identityChanged = next.identityKey != _lastIdentityKey;
    final justConnected = !_lastConnected && next.isConnected;
    final justDisconnected = _lastConnected && !next.isConnected;
    _lastIdentityKey = next.identityKey;
    _lastConnected = next.isConnected;

    if (justDisconnected || identityChanged) {
      _reqSeq++;
      setState(() {
        _tasks = const <ServerTaskRecord>[];
        _error = null;
        _loading = false;
      });
    }
    if (next.isConnected && (justConnected || identityChanged)) {
      unawaited(_refresh());
    }
  }

  Future<void> _refresh() async {
    final gateway = ref.read(driveGatewayAdapterProvider);
    final route = gateway.routeSnapshot;
    if (!route.isConnected) {
      setState(() {
        _tasks = const <ServerTaskRecord>[];
        _loading = false;
        _error = null;
      });
      return;
    }
    final reqId = ++_reqSeq;
    final startIdentity = route.identityKey;
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final list = await gateway.listTasks();
      if (!mounted) return;
      final now = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      if (reqId != _reqSeq ||
          !now.isConnected ||
          now.identityKey != startIdentity) {
        return;
      }
      setState(() {
        _tasks = list;
        _loading = false;
      });
    } on Object catch (err) {
      if (!mounted) return;
      final now = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      if (reqId != _reqSeq ||
          !now.isConnected ||
          now.identityKey != startIdentity) {
        return;
      }
      setState(() {
        _error = '读取服务端任务失败：$err';
        _loading = false;
      });
    }
  }

  Future<void> _runTaskAction(
    String actionLabel,
    Future<void> Function() action, {
    bool isDelete = false,
  }) async {
    setState(() => _mutating = true);
    try {
      await action();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('已$actionLabel')),
      );
      await _refresh();
    } on PqcCoreException catch (err) {
      if (!mounted) return;
      final message = (isDelete && err.httpStatus == 409)
          ? '任务正在提交合并，请稍后重试'
          : '$actionLabel失败：$err';
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(message),
          backgroundColor: Theme.of(context).colorScheme.error,
        ),
      );
    } on Object catch (err) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('$actionLabel失败：$err'),
          backgroundColor: Theme.of(context).colorScheme.error,
        ),
      );
    } finally {
      if (mounted) {
        setState(() => _mutating = false);
      }
    }
  }

  Future<void> _confirmDelete(ServerTaskRecord task) async {
    final originGateway = ref.read(driveGatewayAdapterProvider);
    final originIdentity = originGateway.routeSnapshot.identityKey;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('清理任务残留？'),
        content: Text(
          '将取消并永久清理「${task.targetPath}」（归属：${task.keyLabel}）的服务端未完成缓存文件。',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            key: const Key('confirm_delete_server_task_button'),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('确认清理'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    final currentGateway = ref.read(driveGatewayAdapterProvider);
    if (!identical(currentGateway, originGateway) ||
        !currentGateway.routeSnapshot.isConnected ||
        currentGateway.routeSnapshot.identityKey != originIdentity) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('连接身份已变更，已取消清理操作')),
      );
      return;
    }
    await _runTaskAction(
      '清理任务残留',
      () => originGateway.deleteTask(task.taskId),
      isDelete: true,
    );
  }

  String _formatTaskProgressText(ServerTaskRecord task) {
    final transferred = task.transferredBytes;
    final total = task.totalBytes;
    if (transferred == null && total == null) {
      return '进度未知';
    }
    if (total == null) {
      return transferred == null
          ? '已传未知 / 总大小未知'
          : '已传 ${formatBytes(transferred)} / 未知大小';
    }
    if (transferred == null) {
      return '已传未知 / ${formatBytes(total)}';
    }
    return '${formatBytes(transferred)} / ${formatBytes(total)}';
  }

  double? _taskProgressFraction(ServerTaskRecord task) {
    final transferred = task.transferredBytes;
    final total = task.totalBytes;
    if (transferred == null || total == null || total <= 0) {
      return null;
    }
    return (transferred / total).clamp(0.0, 1.0);
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<AsyncValue<GatewayRouteSnapshot>>(gatewayRouteSnapshotProvider,
        (_, next) {
      final snap = next.value;
      if (snap != null) {
        _syncRouteSnapshot(snap);
      }
    });
    final theme = Theme.of(context);
    final gateway = ref.watch(driveGatewayAdapterProvider);
    final currentKeyId = gateway.currentPrincipal?.keyId;
    final isConnected = ref.watch(
          gatewayRouteSnapshotProvider.select((a) => a.value?.isConnected),
        ) ??
        gateway.routeSnapshot.isConnected;

    if (!isConnected) {
      return const Center(
        child: Text('未连接服务端，连接后自动同步跨设备任务'),
      );
    }
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(Icons.cloud_off_rounded, size: 44, color: theme.colorScheme.error),
              const SizedBox(height: 12),
              Text(_error!, textAlign: TextAlign.center),
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: _refresh,
                icon: const Icon(Icons.refresh_rounded),
                label: const Text('重试'),
              ),
            ],
          ),
        ),
      );
    }

    return RefreshIndicator(
      onRefresh: _refresh,
      child: _tasks.isEmpty
          ? ListView(
              children: const <Widget>[
                SizedBox(height: 120),
                Center(child: Text('服务端当前没有未完成上传或离线下载任务')),
              ],
            )
          : ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: _tasks.length,
              separatorBuilder: (_, _) => const SizedBox(height: 10),
              itemBuilder: (context, index) {
                final task = _tasks[index];
                final isUpload = task.taskKind == ServerTaskKind.clientUpload;
                final isSelf =
                    currentKeyId != null && currentKeyId == task.keyId;
                final frac = _taskProgressFraction(task);
                final shortKeyId = task.keyId.length > 8
                    ? task.keyId.substring(0, 8)
                    : task.keyId;
                final statusLabel = switch (task.status) {
                  ServerTaskStatus.active => '进行中',
                  ServerTaskStatus.paused => '已暂停',
                  ServerTaskStatus.failed => '失败',
                };
                final statusColor = switch (task.status) {
                  ServerTaskStatus.active => ApplePalette.accent(context),
                  ServerTaskStatus.paused => ApplePalette.orange,
                  ServerTaskStatus.failed => ApplePalette.red,
                };
                final percentLabel = frac != null
                    ? '${(frac * 100).toStringAsFixed(0)}%'
                    : '未知';

                return AppleInsetGroup(
                  padding: const EdgeInsets.all(14),
                  children: <Widget>[
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Icon(
                          isUpload
                              ? Icons.cloud_upload_outlined
                              : Icons.download_for_offline_outlined,
                          color: statusColor,
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                task.targetPath,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: theme.textTheme.titleSmall?.copyWith(
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Wrap(
                                spacing: 6,
                                runSpacing: 4,
                                children: <Widget>[
                                  _MiniChip(
                                    label: isUpload ? '分块上传' : '离线下载',
                                    color: theme.colorScheme.primary,
                                  ),
                                  _MiniChip(
                                    label: statusLabel,
                                    color: statusColor,
                                  ),
                                  _MiniChip(
                                    label: isSelf
                                        ? '归属：${task.keyLabel}（本机 · $shortKeyId）'
                                        : '归属：${task.keyLabel}（$shortKeyId）',
                                    color: ApplePalette.gray,
                                  ),
                                ],
                              ),
                              if (isUpload)
                                Padding(
                                  padding: const EdgeInsets.only(top: 6),
                                  child: Text(
                                    '分片上传未完成（需在原发起设备继续，或点击下方清理残留）',
                                    style: theme.textTheme.bodySmall?.copyWith(
                                      color: ApplePalette.secondaryText(context),
                                    ),
                                  ),
                                ),
                              if (task.errorMessage != null &&
                                  task.errorMessage!.isNotEmpty)
                                Padding(
                                  padding: const EdgeInsets.only(top: 6),
                                  child: Text(
                                    task.errorMessage!,
                                    style: theme.textTheme.bodySmall?.copyWith(
                                      color: theme.colorScheme.error,
                                    ),
                                  ),
                                ),
                            ],
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    if (frac != null)
                      LinearProgressIndicator(value: frac)
                    else if (task.totalBytes == 0)
                      Text(
                        '空文件（0 B · $statusLabel）',
                        key: Key('unknown_progress_label_${task.taskId}'),
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: ApplePalette.secondaryText(context),
                        ),
                      )
                    else if (task.status == ServerTaskStatus.active)
                      const LinearProgressIndicator()
                    else
                      Text(
                        task.totalBytes == null
                            ? '总字节数未知（$statusLabel）'
                            : '已传字节数未知（$statusLabel）',
                        key: Key('unknown_progress_label_${task.taskId}'),
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: ApplePalette.secondaryText(context),
                        ),
                      ),
                    const SizedBox(height: 6),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: <Widget>[
                        Flexible(
                          child: Text(
                            _formatTaskProgressText(task),
                            style: theme.textTheme.labelSmall,
                          ),
                        ),
                        Text(
                          percentLabel,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: ApplePalette.secondaryText(context),
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      children: <Widget>[
                        if (task.taskKind == ServerTaskKind.offlineDownload &&
                            task.status == ServerTaskStatus.active)
                          OutlinedButton.icon(
                            key: Key('pause_server_task_${task.taskId}'),
                            onPressed: _mutating
                                ? null
                                : () => unawaited(
                                      _runTaskAction(
                                        '暂停任务',
                                        () => ref
                                            .read(driveGatewayAdapterProvider)
                                            .pauseTask(task.taskId),
                                      ),
                                    ),
                            icon: const Icon(Icons.pause_rounded, size: 16),
                            label: const Text('暂停'),
                          ),
                        if (task.taskKind == ServerTaskKind.offlineDownload &&
                            task.status == ServerTaskStatus.paused)
                          OutlinedButton.icon(
                            key: Key('resume_server_task_${task.taskId}'),
                            onPressed: _mutating
                                ? null
                                : () => unawaited(
                                      _runTaskAction(
                                        '恢复任务',
                                        () => ref
                                            .read(driveGatewayAdapterProvider)
                                            .resumeTask(task.taskId),
                                      ),
                                    ),
                            icon: const Icon(Icons.play_arrow_rounded, size: 16),
                            label: const Text('恢复'),
                          ),
                        TextButton.icon(
                          key: Key('delete_server_task_${task.taskId}'),
                          onPressed: _mutating
                              ? null
                              : () => unawaited(_confirmDelete(task)),
                          icon: Icon(
                            Icons.delete_outline_rounded,
                            size: 16,
                            color: theme.colorScheme.error,
                          ),
                          label: Text(
                            '清理残留',
                            style: TextStyle(color: theme.colorScheme.error),
                          ),
                        ),
                      ],
                    ),
                  ],
                );
              },
            ),
    );
  }
}

class _MiniChip extends StatelessWidget {
  const _MiniChip({
    required this.label,
    required this.color,
  });

  final String label;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        label,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: color,
              fontWeight: FontWeight.w600,
              fontSize: 10.5,
            ),
      ),
    );
  }
}
