import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/widgets/directory_picker_dialog.dart';
import 'package:sftp_cloud_drive/features/transfer/data/share_intent_bridge.dart';

/// Confirmation dialog opened when Android shares one or more files into the app.
class ShareUploadDialog extends StatefulWidget {
  const ShareUploadDialog({
    required this.files,
    required this.initialTargetDir,
    required this.loadDirectory,
    this.showHiddenFiles = false,
    super.key,
  });

  final List<SharedLocalFile> files;
  final String initialTargetDir;
  final Future<List<RemoteFileEntry>> Function(String path) loadDirectory;
  final bool showHiddenFiles;

  @override
  State<ShareUploadDialog> createState() => _ShareUploadDialogState();
}

class _ShareUploadDialogState extends State<ShareUploadDialog> {
  late String _targetDir;

  @override
  void initState() {
    super.initState();
    _targetDir = normalizeRemotePath(widget.initialTargetDir);
  }

  Future<void> _pickTargetDirectory() async {
    final picked = await showDialog<String>(
      context: context,
      builder: (_) => DirectoryPickerDialog(
        title: '选择上传目标目录',
        initialPath: _targetDir,
        loadDirectory: widget.loadDirectory,
        showHiddenFiles: widget.showHiddenFiles,
        confirmLabel: '上传到这里',
      ),
    );
    if (picked != null && mounted) {
      setState(() {
        _targetDir = picked;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final totalBytes =
        widget.files.fold<int>(0, (sum, file) => sum + file.sizeBytes);

    return AlertDialog(
      title: const Text('上传至云盘目标目录'),
      content: SizedBox(
        width: 400,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(
              '已接收 ${widget.files.length} 个文件（共 ${formatBytes(totalBytes)}）',
              style: Theme.of(context).textTheme.bodyMedium,
            ),
            const SizedBox(height: 12),
            ConstrainedBox(
              constraints: const BoxConstraints(maxHeight: 180),
              child: ListView.builder(
                shrinkWrap: true,
                itemCount: widget.files.length,
                itemBuilder: (context, index) {
                  final f = widget.files[index];
                  return ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.insert_drive_file_outlined),
                    title: Text(
                      f.displayName,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    subtitle: Text(formatBytes(f.sizeBytes)),
                  );
                },
              ),
            ),
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: _pickTargetDirectory,
              icon: const Icon(Icons.folder_outlined),
              label: Text(
                '目标目录：$_targetDir',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('取消'),
        ),
        FilledButton.icon(
          onPressed: () => Navigator.of(context).pop(_targetDir),
          icon: const Icon(Icons.cloud_upload_rounded),
          label: const Text('加入上传队列'),
        ),
      ],
    );
  }
}
