import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';

/// Modal dialog that browses the remote SFTP directory tree to pick a target
/// folder (used for Move operations and Android share-intent uploads).
class DirectoryPickerDialog extends StatefulWidget {
  const DirectoryPickerDialog({
    required this.title,
    required this.initialPath,
    required this.loadDirectory,
    this.showHiddenFiles = false,
    this.confirmLabel = '选择此目录',
    super.key,
  });

  final String title;
  final String initialPath;
  final Future<List<RemoteFileEntry>> Function(String path) loadDirectory;
  final bool showHiddenFiles;
  final String confirmLabel;

  @override
  State<DirectoryPickerDialog> createState() => _DirectoryPickerDialogState();
}

class _DirectoryPickerDialogState extends State<DirectoryPickerDialog> {
  late String _currentPath;
  List<RemoteFileEntry> _folders = const <RemoteFileEntry>[];
  bool _loading = true;
  String? _error;
  int _reqSeq = 0;

  @override
  void initState() {
    super.initState();
    _currentPath = normalizeRemotePath(widget.initialPath);
    _fetchFolders(_currentPath);
  }

  Future<void> _fetchFolders(String path) async {
    final norm = normalizeRemotePath(path);
    final seq = ++_reqSeq;
    setState(() {
      _loading = true;
      _error = null;
      _currentPath = norm;
      _folders = const <RemoteFileEntry>[];
    });
    try {
      final entries = await widget.loadDirectory(norm);
      if (!mounted || seq != _reqSeq) return;
      final dirs = entries
          .where((e) => e.isDirectory && (widget.showHiddenFiles || !e.isHidden))
          .toList()
        ..sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
      setState(() {
        _folders = dirs;
        _loading = false;
      });
    } on Object catch (err) {
      if (!mounted || seq != _reqSeq) return;
      setState(() {
        _error = err.toString();
        _loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final canGoUp = _currentPath != '/';
    return AlertDialog(
      title: Text(widget.title),
      content: SizedBox(
        width: 420,
        height: 360,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Row(
              children: <Widget>[
                IconButton(
                  tooltip: '上一级',
                  onPressed: canGoUp
                      ? () => _fetchFolders(remoteParentPath(_currentPath))
                      : null,
                  icon: const Icon(Icons.arrow_upward_rounded),
                ),
                Expanded(
                  child: Text(
                    _currentPath,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                ),
                IconButton(
                  tooltip: '刷新',
                  onPressed: () => _fetchFolders(_currentPath),
                  icon: const Icon(Icons.refresh_rounded),
                ),
              ],
            ),
            const Divider(height: 1),
            Expanded(
              child: _loading
                  ? const Center(child: CircularProgressIndicator())
                  : _error != null
                      ? Center(
                          child: Text(
                            _error!,
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              color: Theme.of(context).colorScheme.error,
                            ),
                          ),
                        )
                      : _folders.isEmpty
                          ? const Center(child: Text('当前目录下没有子文件夹'))
                          : ListView.builder(
                              itemCount: _folders.length,
                              itemBuilder: (context, index) {
                                final folder = _folders[index];
                                return ListTile(
                                  leading: const Icon(Icons.folder_rounded),
                                  title: Text(folder.name),
                                  onTap: () => _fetchFolders(folder.fullPath),
                                );
                              },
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
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_currentPath),
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}
