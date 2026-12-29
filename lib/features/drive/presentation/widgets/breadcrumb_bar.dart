import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';

/// Translucent macOS Finder / iOS Files style breadcrumb pill bar rooted at `/`.
class BreadcrumbBar extends StatelessWidget {
  const BreadcrumbBar({
    required this.currentPath,
    required this.onNavigate,
    super.key,
  });

  final String currentPath;
  final ValueChanged<String> onNavigate;

  @override
  Widget build(BuildContext context) {
    final crumbs = buildBreadcrumbs(currentPath);
    final theme = Theme.of(context);
    final accent = ApplePalette.accent(context);
    final isDark = ApplePalette.isDark(context);

    return FrostedGlassBar(
      child: SizedBox(
        height: 44,
        child: ListView.separated(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.symmetric(horizontal: 14),
          itemCount: crumbs.length,
          separatorBuilder: (_, _) => const Padding(
            padding: EdgeInsets.symmetric(horizontal: 2),
            child: Icon(
              Icons.chevron_right_rounded,
              size: 16,
              color: ApplePalette.gray,
            ),
          ),
          itemBuilder: (context, index) {
            final crumb = crumbs[index];
            final isLast = index == crumbs.length - 1;
            return Center(
              child: Material(
                color: isLast
                    ? accent.withValues(alpha: isDark ? 0.18 : 0.10)
                    : Colors.transparent,
                borderRadius: BorderRadius.circular(999),
                child: InkWell(
                  onTap: isLast ? null : () => onNavigate(crumb.path),
                  borderRadius: BorderRadius.circular(999),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 5,
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        if (index == 0)
                          Icon(
                            Icons.cloud_outlined,
                            size: 15,
                            color: isLast ? accent : ApplePalette.gray,
                          ),
                        if (index == 0) const SizedBox(width: 4),
                        Text(
                          index == 0 ? '根目录' : crumb.label,
                          style: theme.textTheme.labelLarge?.copyWith(
                            fontSize: 13,
                            fontWeight:
                                isLast ? FontWeight.w600 : FontWeight.w500,
                            color: isLast
                                ? accent
                                : ApplePalette.secondaryText(context),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            );
          },
        ),
      ),
    );
  }
}
