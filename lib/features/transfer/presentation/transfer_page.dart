import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/offline_download_sheet.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/server_tasks_view.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_task.dart';

/// Displays local streaming transfer tasks, cross-device server incomplete
/// tasks (`client_upload` & `offline_download`), and finished local records,
/// plus the multi-protocol offline download submission button.
class TransferPage extends ConsumerStatefulWidget {
  const TransferPage({
    this.onToggleSidebar,
    this.isSidebarExpanded = false,
    super.key,
  });

  final VoidCallback? onToggleSidebar;
  final bool isSidebarExpanded;

  @override
  ConsumerState<TransferPage> createState() => _TransferPageState();
}

class _TransferPageState extends ConsumerState<TransferPage> {
  int _serverRefreshSignal = 0;

  Future<void> _openOfflineDownload() async {
    final created = await showOfflineDownloadDialog(context);
    if (created != null && mounted) {
      setState(() => _serverRefreshSignal++);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            '已提交离线下载：${created.targetPath}（归属：${created.keyLabel}）',
          ),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final tasks = ref.watch(transferControllerProvider);
    final active =
        tasks.where((t) => t.isActionableLocal).toList(growable: false);
    final finished =
        tasks.where((t) => t.isHistoryRecord).toList(growable: false);
    final hasHistory = tasks.any((t) => t.isHistoryRecord);

    return DefaultTabController(
      length: 3,
      child: Scaffold(
        appBar: AppBar(
          leading: widget.onToggleSidebar == null
              ? null
              : IconButton(
                  tooltip: widget.isSidebarExpanded ? '收起侧边栏' : '展开侧边栏',
                  onPressed: widget.onToggleSidebar,
                  icon: Icon(
                    widget.isSidebarExpanded
                        ? Icons.menu_open_rounded
                        : Icons.menu_rounded,
                  ),
                ),
          title: const Text('传输队列'),
          actions: <Widget>[
            IconButton(
              key: const Key('open_offline_download_button'),
              tooltip: '新建离线下载',
              onPressed: _openOfflineDownload,
              icon: const Icon(Icons.download_for_offline_outlined),
            ),
            IconButton(
              key: const Key('refresh_server_tasks_button'),
              tooltip: '刷新服务端任务',
              onPressed: () => setState(() => _serverRefreshSignal++),
              icon: const Icon(Icons.refresh_rounded),
            ),
            if (hasHistory)
              TextButton(
                key: const Key('clear_history_tasks_button'),
                onPressed: () => ref
                    .read(transferControllerProvider.notifier)
                    .clearCompleted(),
                child: const Text('清理记录'),
              ),
          ],
          bottom: TabBar(
            tabs: <Widget>[
              Tab(text: '本机（${active.length}）'),
              const Tab(
                key: Key('server_tasks_tab'),
                text: '服务端任务',
              ),
              Tab(text: '已完成（${finished.length}）'),
            ],
          ),
        ),
        body: TabBarView(
          children: <Widget>[
            _TransferTaskList(
              tasks: active,
              emptyText: '当前没有进行中的本机传输任务',
            ),
            ServerTasksView(refreshSignal: _serverRefreshSignal),
            _TransferTaskList(
              tasks: finished,
              emptyText: '暂无已完成或已取消的传输记录',
            ),
          ],
        ),
      ),
    );
  }
}

class _TransferTaskList extends ConsumerWidget {
  const _TransferTaskList({
    required this.tasks,
    required this.emptyText,
  });

  final List<TransferTask> tasks;
  final String emptyText;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (tasks.isEmpty) {
      return Center(child: Text(emptyText));
    }

    final controller = ref.read(transferControllerProvider.notifier);
    final theme = Theme.of(context);

    return ListView.separated(
      padding: const EdgeInsets.all(12),
      itemCount: tasks.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (context, index) {
        final task = tasks[index];
        final isUpload = task.direction == TransferDirection.upload;
        final percentText = (task.totalBytes != null && task.totalBytes! > 0)
            ? '${(task.progress * 100).toStringAsFixed(0)}%'
            : '未知';
        final statusText = switch (task.status) {
          TransferStatus.queued => '等待中',
          TransferStatus.running =>
            '${formatSpeed(task.speedBytesPerSecond)} · $percentText',
          TransferStatus.paused => '已暂停 · $percentText',
          TransferStatus.completed => '已完成',
          TransferStatus.failed => '失败：${task.errorMessage ?? ''}',
          TransferStatus.cancelled => '已取消',
        };

        return Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Icon(
                      isUpload
                          ? Icons.cloud_upload_rounded
                          : Icons.cloud_download_rounded,
                      color: theme.colorScheme.primary,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            task.fileName,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.titleSmall?.copyWith(
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          Text(
                            task.remotePath,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: theme.colorScheme.onSurfaceVariant,
                            ),
                          ),
                          if (!isUpload &&
                              task.destinationDisplayName.isNotEmpty)
                            Text(
                              '保存至：${task.destinationDisplayName}',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: theme.textTheme.labelSmall?.copyWith(
                                color: theme.colorScheme.onSurfaceVariant,
                              ),
                            ),
                        ],
                      ),
                    ),
                    if (task.status == TransferStatus.running ||
                        task.status == TransferStatus.queued)
                      IconButton(
                        tooltip: '暂停',
                        onPressed: () => controller.pauseTask(task.id),
                        icon: const Icon(Icons.pause_rounded),
                      ),
                    if (task.status == TransferStatus.paused ||
                        task.status == TransferStatus.failed ||
                        task.status == TransferStatus.cancelled)
                      IconButton(
                        tooltip: '继续 / 重试',
                        onPressed: () => controller.retryOrResumeTask(task.id),
                        icon: const Icon(Icons.play_arrow_rounded),
                      ),
                    if (task.isActionableLocal)
                      IconButton(
                        tooltip: '取消',
                        onPressed: () => controller.cancelTask(task.id),
                        icon: const Icon(Icons.close_rounded),
                      ),
                    if (task.isHistoryRecord)
                      IconButton(
                        key: Key('remove_history_task_${task.id}'),
                        tooltip: '移除记录',
                        onPressed: () => controller.removeHistoryTask(task.id),
                        icon: const Icon(Icons.delete_outline_rounded),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                if (task.totalBytes != null && task.totalBytes! > 0)
                  LinearProgressIndicator(value: task.progress)
                else if (task.totalBytes == 0)
                  Text(
                    '空文件（0 B）',
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  )
                else if (task.status == TransferStatus.running)
                  const LinearProgressIndicator()
                else
                  Text(
                    '总字节数未知',
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                const SizedBox(height: 6),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: <Widget>[
                    Text(
                      '${formatBytes(task.transferredBytes)} / ${task.totalBytes != null ? formatBytes(task.totalBytes!) : '未知大小'}',
                      style: theme.textTheme.labelSmall,
                    ),
                    Flexible(
                      child: Text(
                        statusText,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: task.status == TransferStatus.failed
                              ? theme.colorScheme.error
                              : theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}
