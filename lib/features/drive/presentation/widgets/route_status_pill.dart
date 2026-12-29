import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';

/// Purely read-only Apple-style translucent status pill displaying the active
/// transport channel (`LAN` / `FRP` short label on narrow widths, full label on
/// wider widths). Never hides the route text behind a dot alone and never
/// exposes a manual route switcher.
class RouteStatusPill extends StatefulWidget {
  const RouteStatusPill({
    required this.snapshot,
    this.showEndpointHost = false,
    super.key,
  });

  final GatewayRouteSnapshot snapshot;
  final bool showEndpointHost;

  @override
  State<RouteStatusPill> createState() => _RouteStatusPillState();
}

class _RouteStatusPillState extends State<RouteStatusPill>
    with SingleTickerProviderStateMixin {
  late final AnimationController _pulseCtrl;

  @override
  void initState() {
    super.initState();
    _pulseCtrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1400),
      lowerBound: 0.45,
      upperBound: 1.0,
    );
    _syncPulse();
  }

  @override
  void didUpdateWidget(covariant RouteStatusPill oldWidget) {
    super.didUpdateWidget(oldWidget);
    _syncPulse();
  }

  void _syncPulse() {
    final shouldPulse = widget.snapshot.isProbingLan ||
        widget.snapshot.state == GatewayConnectionState.connecting;
    if (shouldPulse) {
      if (!_pulseCtrl.isAnimating) {
        _pulseCtrl.repeat(reverse: true);
      }
    } else {
      _pulseCtrl.stop();
      _pulseCtrl.value = 1.0;
    }
  }

  @override
  void dispose() {
    _pulseCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isDark = ApplePalette.isDark(context);
    final (wideLabel, compactLabel, wireLabel, color) =
        switch (widget.snapshot.state) {
      GatewayConnectionState.lanDirect => (
          '局域网直连',
          'LAN',
          PqRouteKind.lanDirect.wireValue,
          ApplePalette.green,
        ),
      GatewayConnectionState.wanFrp => (
          'FRP 连接',
          'FRP',
          PqRouteKind.wanFrp.wireValue,
          ApplePalette.accent(context),
        ),
      GatewayConnectionState.connecting => (
          '正在连接...',
          '连接中',
          'CONNECTING',
          ApplePalette.orange,
        ),
      GatewayConnectionState.disconnected => (
          '未连接',
          '离线',
          'OFFLINE',
          ApplePalette.gray,
        ),
    };

    final endpointText = widget.snapshot.activeEndpoint;
    final tooltipText = endpointText == null
        ? '$wideLabel ($wireLabel)'
        : '$wideLabel ($wireLabel) · $endpointText';
    final bgColor = color.withValues(alpha: isDark ? 0.20 : 0.12);
    final borderColor = color.withValues(alpha: isDark ? 0.36 : 0.26);

    return Tooltip(
      message: tooltipText,
      child: LayoutBuilder(
        builder: (context, constraints) {
          final isNarrow =
              constraints.maxWidth.isFinite && constraints.maxWidth < 120;
          final label = isNarrow ? compactLabel : wideLabel;
          return AnimatedContainer(
            duration: const Duration(milliseconds: 220),
            padding: EdgeInsets.symmetric(
              horizontal: isNarrow ? 5 : 9,
              vertical: isNarrow ? 3 : 4,
            ),
            decoration: BoxDecoration(
              color: bgColor,
              borderRadius: BorderRadius.circular(999),
              border: Border.all(color: borderColor, width: 0.6),
            ),
            child: isNarrow
                ? FittedBox(
                    fit: BoxFit.scaleDown,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        FadeTransition(
                          opacity: _pulseCtrl,
                          child: Container(
                            width: 6,
                            height: 6,
                            decoration: BoxDecoration(
                              color: color,
                              shape: BoxShape.circle,
                              boxShadow: widget.snapshot.isConnected
                                  ? <BoxShadow>[
                                      BoxShadow(
                                        color: color.withValues(alpha: 0.55),
                                        blurRadius: 4,
                                      ),
                                    ]
                                  : null,
                            ),
                          ),
                        ),
                        const SizedBox(width: 3),
                        Text(
                          label,
                          maxLines: 1,
                          softWrap: false,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: color,
                            fontWeight: FontWeight.w600,
                            letterSpacing: 0.1,
                          ),
                        ),
                      ],
                    ),
                  )
                : Row(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      FadeTransition(
                        opacity: _pulseCtrl,
                        child: Container(
                          width: 7,
                          height: 7,
                          decoration: BoxDecoration(
                            color: color,
                            shape: BoxShape.circle,
                            boxShadow: widget.snapshot.isConnected
                                ? <BoxShadow>[
                                    BoxShadow(
                                      color: color.withValues(alpha: 0.55),
                                      blurRadius: 5,
                                    ),
                                  ]
                                : null,
                          ),
                        ),
                      ),
                      const SizedBox(width: 5),
                      Flexible(
                        child: Text(
                          label,
                          maxLines: 1,
                          softWrap: false,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: color,
                            fontWeight: FontWeight.w600,
                            letterSpacing: 0.1,
                          ),
                        ),
                      ),
                      if (widget.showEndpointHost &&
                          endpointText != null &&
                          widget.snapshot.isConnected) ...<Widget>[
                        const SizedBox(width: 6),
                        Flexible(
                          child: Text(
                            endpointText,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.labelSmall?.copyWith(
                              color: color.withValues(alpha: 0.82),
                              fontWeight: FontWeight.w500,
                            ),
                          ),
                        ),
                      ],
                    ],
                  ),
          );
        },
      ),
    );
  }
}
