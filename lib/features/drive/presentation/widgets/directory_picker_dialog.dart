import 'package:flutter/foundation.dart';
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
    this.excludedDirectoryPaths = const <String>{},
    super.key,
  });

  final String title;
  final String initialPath;
  final Future<List<RemoteFileEntry>> Function(String path) loadDirectory;
  final bool showHiddenFiles;
  final String confirmLabel;
  final Set<String> excludedDirectoryPaths;

  @override
  State<DirectoryPickerDialog> createState() => _DirectoryPickerDialogState();
}

class _DirectoryPickerDialogState extends State<DirectoryPickerDialog> {
  late String _currentPath;
  late Set<String> _excludedPaths;
  List<RemoteFileEntry> _folders = const <RemoteFileEntry>[];
  bool _loading = true;
  String? _error;
  int _reqSeq = 0;

  @override
  void initState() {
    super.initState();
    _excludedPaths = widget.excludedDirectoryPaths
        .map(normalizeRemotePath)
        .toSet();
    _currentPath = normalizeRemotePath(widget.initialPath);
    _fetchFolders(_currentPath);
  }

  @override
  void didUpdateWidget(covariant DirectoryPickerDialog oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!setEquals(
      oldWidget.excludedDirectoryPaths,
      widget.excludedDirectoryPaths,
    )) {
      _excludedPaths = widget.excludedDirectoryPaths
          .map(normalizeRemotePath)
          .toSet();
    }
  }

  bool _isSameOrDescendant(String path, String excluded) {
    if (excluded == '/') return true;
    return path == excluded || path.startsWith('$excluded/');
  }

  bool _isExcluded(String path) {
    final norm = normalizeRemotePath(path);
    return _excludedPaths.any((excluded) => _isSameOrDescendant(norm, excluded));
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
    final isCurrentExcluded = _isExcluded(_currentPath);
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
            if (isCurrentExcluded)
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
                child: Text(
                  '不可移动到所选文件夹自身或其子目录',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: Theme.of(context).colorScheme.error,
                      ),
                ),
              ),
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
                                final disabled = _isExcluded(folder.fullPath);
                                return ListTile(
                                  enabled: !disabled,
                                  leading: Icon(
                                    Icons.folder_rounded,
                                    color: disabled
                                        ? Theme.of(context).disabledColor
                                        : null,
                                  ),
                                  title: Text(folder.name),
                                  subtitle: disabled
                                      ? const Text('不可移动到所选文件夹内部')
                                      : null,
                                  onTap: disabled
                                      ? null
                                      : () => _fetchFolders(folder.fullPath),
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
          onPressed: isCurrentExcluded
              ? null
              : () => Navigator.of(context).pop(_currentPath),
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}
