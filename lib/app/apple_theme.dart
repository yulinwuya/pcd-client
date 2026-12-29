import 'dart:ui';

import 'package:material_ui/material_ui.dart';

/// Apple iOS/iPadOS Files & macOS Finder inspired design tokens and reusable
/// translucent/grouped surfaces shared across the app.
final class ApplePalette {
  const ApplePalette._();

  static const Color blueLight = Color(0xFF007AFF);
  static const Color blueDark = Color(0xFF0A84FF);
  static const Color green = Color(0xFF34C759);
  static const Color red = Color(0xFFFF3B30);
  static const Color orange = Color(0xFFFF9500);
  static const Color indigo = Color(0xFF5856D6);
  static const Color gray = Color(0xFF8E8E93);

  static const Color scaffoldLight = Color(0xFFF5F5F7);
  static const Color cardLight = Color(0xFFFFFFFF);
  static const Color inputFillLight = Color(0xFFEFEFF4);
  static const Color hairlineLight = Color(0x14000000);

  static const Color scaffoldDark = Color(0xFF000000);
  static const Color cardDark = Color(0xFF1C1C1E);
  static const Color inputFillDark = Color(0xFF2C2C2E);
  static const Color hairlineDark = Color(0x1FFFFFFF);

  static bool isDark(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark;

  static Color accent(BuildContext context) => isDark(context) ? blueDark : blueLight;
  static Color scaffoldBg(BuildContext context) =>
      isDark(context) ? scaffoldDark : scaffoldLight;
  static Color cardBg(BuildContext context) => isDark(context) ? cardDark : cardLight;
  static Color inputBg(BuildContext context) =>
      isDark(context) ? inputFillDark : inputFillLight;
  static Color hairline(BuildContext context) =>
      isDark(context) ? hairlineDark : hairlineLight;
  static Color secondaryText(BuildContext context) => gray;
}

ThemeData buildAppleLightTheme() {
  final scheme = ColorScheme.fromSeed(
    seedColor: ApplePalette.blueLight,
    brightness: Brightness.light,
  ).copyWith(
    primary: ApplePalette.blueLight,
    surface: ApplePalette.scaffoldLight,
    surfaceContainerLowest: ApplePalette.cardLight,
    surfaceContainerLow: const Color(0xFFFAFAFC),
    surfaceContainer: ApplePalette.cardLight,
    surfaceContainerHigh: const Color(0xFFF2F2F7),
    surfaceContainerHighest: ApplePalette.inputFillLight,
    outlineVariant: ApplePalette.hairlineLight,
    error: ApplePalette.red,
  );
  return _buildBaseTheme(scheme, isDark: false);
}

ThemeData buildAppleDarkTheme() {
  final scheme = ColorScheme.fromSeed(
    seedColor: ApplePalette.blueDark,
    brightness: Brightness.dark,
  ).copyWith(
    primary: ApplePalette.blueDark,
    surface: ApplePalette.scaffoldDark,
    surfaceContainerLowest: const Color(0xFF121214),
    surfaceContainerLow: const Color(0xFF141416),
    surfaceContainer: ApplePalette.cardDark,
    surfaceContainerHigh: ApplePalette.inputFillDark,
    surfaceContainerHighest: const Color(0xFF3A3A3C),
    outlineVariant: ApplePalette.hairlineDark,
    error: const Color(0xFFFF453A),
  );
  return _buildBaseTheme(scheme, isDark: true);
}

ThemeData _buildBaseTheme(ColorScheme scheme, {required bool isDark}) {
  final cardBg = isDark ? ApplePalette.cardDark : ApplePalette.cardLight;
  final hairline = isDark ? ApplePalette.hairlineDark : ApplePalette.hairlineLight;
  final inputBg = isDark ? ApplePalette.inputFillDark : ApplePalette.inputFillLight;

  return ThemeData(
    useMaterial3: true,
    brightness: scheme.brightness,
    colorScheme: scheme,
    scaffoldBackgroundColor: scheme.surface,
    dividerColor: hairline,
    appBarTheme: AppBarTheme(
      backgroundColor: isDark
          ? const Color(0xCC121214)
          : const Color(0xCCF5F5F7),
      surfaceTintColor: Colors.transparent,
      scrolledUnderElevation: 0,
      elevation: 0,
      centerTitle: false,
      titleTextStyle: TextStyle(
        color: scheme.onSurface,
        fontSize: 18,
        fontWeight: FontWeight.w600,
        letterSpacing: -0.3,
      ),
    ),
    cardTheme: CardThemeData(
      color: cardBg,
      elevation: 0,
      surfaceTintColor: Colors.transparent,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: hairline, width: 0.6),
      ),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: cardBg,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(color: hairline, width: 0.6),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: inputBg,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: hairline, width: 0.6),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: hairline, width: 0.6),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: scheme.primary, width: 1.4),
      ),
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
    ),
    dividerTheme: DividerThemeData(
      color: hairline,
      thickness: 0.5,
      space: 0.5,
    ),
    snackBarTheme: SnackBarThemeData(
      behavior: SnackBarBehavior.floating,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
    ),
    navigationRailTheme: NavigationRailThemeData(
      backgroundColor: isDark ? const Color(0xFF141416) : const Color(0xFFF2F2F7),
      indicatorColor: scheme.primary.withValues(alpha: 0.14),
    ),
    drawerTheme: DrawerThemeData(
      backgroundColor: cardBg,
      surfaceTintColor: Colors.transparent,
    ),
  );
}

/// Subtle frosted glass bar surface (`sigma=18`) with bottom hairline border.
class FrostedGlassBar extends StatelessWidget {
  const FrostedGlassBar({
    required this.child,
    this.showBottomBorder = true,
    super.key,
  });

  final Widget child;
  final bool showBottomBorder;

  @override
  Widget build(BuildContext context) {
    final isDark = ApplePalette.isDark(context);
    final bg = isDark
        ? const Color(0xB8141416)
        : const Color(0xCCF5F5F7);
    final hairline = ApplePalette.hairline(context);

    return ClipRect(
      child: BackdropFilter(
        filter: ImageFilter.blur(sigmaX: 18, sigmaY: 18),
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: bg,
            border: showBottomBorder
                ? Border(bottom: BorderSide(color: hairline, width: 0.5))
                : null,
          ),
          child: child,
        ),
      ),
    );
  }
}

/// iOS Inset Grouped rounded card section with hairline border and soft shadow.
class AppleInsetGroup extends StatelessWidget {
  const AppleInsetGroup({
    this.header,
    this.footer,
    required this.children,
    this.padding = const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
    super.key,
  });

  final String? header;
  final String? footer;
  final List<Widget> children;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isDark = ApplePalette.isDark(context);
    final cardBg = ApplePalette.cardBg(context);
    final hairline = ApplePalette.hairline(context);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (header != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(14, 0, 14, 8),
            child: Text(
              header!,
              style: theme.textTheme.labelMedium?.copyWith(
                color: ApplePalette.secondaryText(context),
                fontWeight: FontWeight.w600,
                letterSpacing: 0.2,
              ),
            ),
          ),
        Container(
          decoration: BoxDecoration(
            color: cardBg,
            borderRadius: BorderRadius.circular(16),
            border: Border.all(color: hairline, width: 0.6),
            boxShadow: isDark
                ? null
                : const <BoxShadow>[
                    BoxShadow(
                      color: Color(0x0A000000),
                      blurRadius: 18,
                      offset: Offset(0, 6),
                    ),
                  ],
          ),
          clipBehavior: Clip.antiAlias,
          child: Material(
            type: MaterialType.transparency,
            child: Padding(
              padding: padding,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            ),
          ),
        ),
        if (footer != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(14, 8, 14, 0),
            child: Text(
              footer!,
              style: theme.textTheme.bodySmall?.copyWith(
                color: ApplePalette.secondaryText(context),
                height: 1.35,
              ),
            ),
          ),
      ],
    );
  }
}
