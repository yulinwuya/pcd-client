import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/preview/domain/desktop_file_type.dart';
import 'package:sftp_cloud_drive/features/preview/domain/preview_file_classifier.dart';
import 'package:sftp_cloud_drive/features/preview/presentation/widgets/file_preview_tile.dart';

/// Collapsible right-hand property and quick preview inspector shown on demand
/// on wide layouts (`>= 600dp`) or inside a bottom sheet on phones.
class FileInspectorPanel extends StatelessWidget {
  const FileInspectorPanel({
    required this.entry,
    required this.onOpen,
    required this.onDownload,
    required this.onRename,
    required this.onMove,
    required this.onDelete,
    required this.refreshEpoch,
    this.onShare,
    this.identityKey = '',
    this.onClose,
    this.onComputeHash,
    this.remoteHashResult,
    super.key,
  });

  final RemoteFileEntry? entry;
  final String identityKey;
  final int refreshEpoch;
  final VoidCallback? onClose;
  final VoidCallback? onOpen;
  final VoidCallback? onDownload;
  final VoidCallback? onRename;
  final VoidCallback? onMove;
  final VoidCallback? onDelete;
  final VoidCallback? onShare;
  final VoidCallback? onComputeHash;
  final String? remoteHashResult;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final selected = entry;

    return Container(
      color: theme.colorScheme.surfaceContainerLow,
      child: Column(
        children: <Widget>[
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 8, 4),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Text(
                    '文件详情',
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                if (onClose != null)
                  IconButton(
                    key: const Key('inspector_close_button'),
                    tooltip: '收起详情面板',
                    onPressed: onClose,
                    icon: const Icon(Icons.close_rounded),
                  ),
              ],
            ),
          ),
          const Divider(height: 1),
          Expanded(
            child: selected == null
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          Icon(
                            Icons.info_outline_rounded,
                            size: 40,
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                          const SizedBox(height: 12),
                          Text(
                            '选择文件或文件夹以查看详情',
                            textAlign: TextAlign.center,
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: theme.colorScheme.onSurfaceVariant,
                            ),
                          ),
                        ],
                      ),
                    ),
                  )
                : ListView(
                    padding: const EdgeInsets.all(20),
                    children: <Widget>[
                      Center(
                        child: FilePreviewTile(
                          entry: selected,
                          identityKey: identityKey,
                          refreshEpoch: refreshEpoch,
                          size: 92,
                          enableTextSnippet: true,
                          borderRadius: 16,
                        ),
                      ),
                      const SizedBox(height: 16),
                      Text(
                        selected.name,
                        textAlign: TextAlign.center,
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 20),
                      _InfoRow(label: '路径', value: selected.fullPath),
                      _InfoRow(
                        label: '类型',
                        value: classifyDesktopFileType(selected).displayTypeName,
                      ),
                      _InfoRow(label: '大小', value: selected.formattedSize),
                      _InfoRow(
                        label: '修改时间',
                        value: formatDateTime(selected.modifiedAt),
                      ),
                      if (selected.permissionsOctal != null)
                        _InfoRow(label: '权限', value: selected.permissionsOctal!),
                      if (remoteHashResult != null) ...<Widget>[
                        const SizedBox(height: 8),
                        SelectableText(
                          'SHA-256：$remoteHashResult',
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                            color: theme.colorScheme.primary,
                          ),
                        ),
                      ],
                      const SizedBox(height: 20),
                      if (selected.isDirectory)
                        FilledButton.icon(
                          onPressed: onOpen,
                          icon: const Icon(Icons.folder_open_rounded),
                          label: const Text('进入目录'),
                        )
                      else if (classifyPreviewKind(selected) !=
                          PreviewKind.unsupported) ...<Widget>[
                        FilledButton.icon(
                          onPressed: onOpen,
                          icon: const Icon(Icons.visibility_rounded),
                          label: const Text('在线预览'),
                        ),
                        const SizedBox(height: 8),
                        FilledButton.tonalIcon(
                          onPressed: onDownload,
                          icon: const Icon(Icons.download_rounded),
                          label: const Text('下载到本地'),
                        ),
                      ] else ...<Widget>[
                        FilledButton.icon(
                          onPressed: onDownload,
                          icon: const Icon(Icons.download_rounded),
                          label: const Text('下载到本地'),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          '当前文件格式暂不支持在线预览',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                      ],
                      if (!selected.isDirectory) ...<Widget>[
                        if (onShare != null) ...<Widget>[
                          const SizedBox(height: 8),
                          OutlinedButton.icon(
                            onPressed: onShare,
                            icon: const Icon(Icons.link_rounded),
                            label: const Text('生成分享外链'),
                          ),
                        ],
                        if (onComputeHash != null) ...<Widget>[
                          const SizedBox(height: 8),
                          OutlinedButton.icon(
                            onPressed: onComputeHash,
                            icon: const Icon(Icons.verified_outlined),
                            label: const Text('远端 SHA-256 校验'),
                          ),
                        ],
                      ],
                      const SizedBox(height: 16),
                      const Divider(height: 1),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: <Widget>[
                          TextButton.icon(
                            onPressed: onRename,
                            icon: const Icon(
                              Icons.drive_file_rename_outline_rounded,
                            ),
                            label: const Text('重命名'),
                          ),
                          TextButton.icon(
                            onPressed: onMove,
                            icon: const Icon(Icons.drive_file_move_outlined),
                            label: const Text('移动'),
                          ),
                          TextButton.icon(
                            onPressed: onDelete,
                            icon: Icon(
                              Icons.delete_outline_rounded,
                              color: theme.colorScheme.error,
                            ),
                            label: Text(
                              '删除',
                              style: TextStyle(color: theme.colorScheme.error),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
          ),
        ],
      ),
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: 72,
            child: Text(
              label,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: theme.textTheme.bodySmall,
            ),
          ),
        ],
      ),
    );
  }
}
