import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';

/// Filters hidden dotfiles, applies live search query, and sorts directories
/// ahead of files using the selected field and order.
List<RemoteFileEntry> filterAndSortEntries({
  required List<RemoteFileEntry> entries,
  required bool showHiddenFiles,
  required String searchQuery,
  required DriveSortField sortField,
  required bool sortAscending,
}) {
  final query = searchQuery.trim().toLowerCase();
  final filtered = entries.where((entry) {
    if (!showHiddenFiles && entry.isHidden) {
      return false;
    }
    if (query.isNotEmpty && !entry.name.toLowerCase().contains(query)) {
      return false;
    }
    return true;
  }).toList();

  int compareCore(RemoteFileEntry a, RemoteFileEntry b) {
    switch (sortField) {
      case DriveSortField.name:
        return a.name.toLowerCase().compareTo(b.name.toLowerCase());
      case DriveSortField.modifiedTime:
        final at = a.modifiedAt?.millisecondsSinceEpoch ?? 0;
        final bt = b.modifiedAt?.millisecondsSinceEpoch ?? 0;
        final cmp = at.compareTo(bt);
        return cmp != 0
            ? cmp
            : a.name.toLowerCase().compareTo(b.name.toLowerCase());
      case DriveSortField.size:
        final as = a.sizeBytes ?? -1;
        final bs = b.sizeBytes ?? -1;
        final cmp = as.compareTo(bs);
        return cmp != 0
            ? cmp
            : a.name.toLowerCase().compareTo(b.name.toLowerCase());
    }
  }

  filtered.sort((a, b) {
    if (a.isDirectory != b.isDirectory) {
      return a.isDirectory ? -1 : 1;
    }
    final cmp = compareCore(a, b);
    return sortAscending ? cmp : -cmp;
  });

  return filtered;
}
