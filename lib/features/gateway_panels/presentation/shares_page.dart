import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';

/// Builds a safe browser-accessible HTTPS URL strictly via [EndpointAddress]
/// and [Uri] bound ONLY to an origin verified for the current connection
/// (`route.activeEndpoint`, or `settings.effectiveWanEndpoint` solely when the
/// active session is verified over that exact WAN endpoint). Never splices a
/// share token onto an unverified WAN host belonging to a different server.
String? buildShareFullUrl({
  required ShareLinkRecord record,
  required SftpSettings settings,
  required GatewayRouteSnapshot route,
}) {
  final path = record.shareUrlPath;
  if (path == null || path.isEmpty || !path.startsWith('/')) return null;
  final active = route.activeEndpoint?.trim() ?? '';
  final wan = settings.effectiveWanEndpoint.trim();
  final rawOrigin = (route.state == GatewayConnectionState.wanFrp &&
          wan.isNotEmpty &&
          active.toLowerCase() == wan.toLowerCase())
      ? wan
      : active;
  final parsed = EndpointAddress.tryParse(rawOrigin);
  if (parsed == null) return null;
  return Uri(
    scheme: 'https',
    host: parsed.host,
    port: parsed.port,
    path: path,
  ).toString();
}

/// True when the generated share URL uses a LAN-only verified endpoint.
bool isShareUrlLanOnly({
  required SftpSettings settings,
  required GatewayRouteSnapshot route,
}) {
  return route.state == GatewayConnectionState.lanDirect;
}

/// Notice text explaining why a generated share URL is LAN-only.
String shareUrlLanOnlyNotice({
  required SftpSettings settings,
  required GatewayRouteSnapshot route,
}) {
  if (settings.effectiveWanEndpoint.trim().isEmpty) {
    return '注意：当前未配置外网引导地址，该链接仅局域网内设备可达。';
  }
  return '注意：当前处于局域网直连，该链接按活跃连接地址生成，仅局域网内设备可达。';
}

/// Session-scoped cache of creation-time share URLs (the server only persists
/// token hashes and omits `share_url_path` from subsequent `GET` listings).
/// Keyed by `'$identityKey|$shareId'` so identity switches never leak URLs.
final NotifierProvider<CreatedShareUrlCache, Map<String, String>>
    createdShareUrlCacheProvider =
    NotifierProvider<CreatedShareUrlCache, Map<String, String>>(
  CreatedShareUrlCache.new,
);

final class CreatedShareUrlCache extends Notifier<Map<String, String>> {
  @override
  Map<String, String> build() => const <String, String>{};

  static String _key(String identityKey, String shareId) =>
      '$identityKey|$shareId';

  void remember(
    String shareId,
    String fullUrl, {
    String identityKey = '',
  }) {
    state = <String, String>{...state, _key(identityKey, shareId): fullUrl};
  }

  String? lookup(String shareId, {String identityKey = ''}) =>
      state[_key(identityKey, shareId)];

  void forget(String shareId, {String identityKey = ''}) {
    final k = _key(identityKey, shareId);
    if (!state.containsKey(k)) return;
    final next = Map<String, String>.from(state)..remove(k);
    state = next;
  }

  void clear() {
    state = const <String, String>{};
  }
}

/// Modal dialog to create a time-limited or single-download read-only share link
///. Displays the exact full URL returned by the server for copying.
Future<ShareLinkRecord?> showCreateShareDialog(
  BuildContext context,
  WidgetRef ref, {
  String initialTargetPath = '',
}) {
  return showDialog<ShareLinkRecord>(
    context: context,
    builder: (_) => _CreateShareDialog(initialTargetPath: initialTargetPath),
  );
}

class _CreateShareDialog extends ConsumerStatefulWidget {
  const _CreateShareDialog({required this.initialTargetPath});

  final String initialTargetPath;

  @override
  ConsumerState<_CreateShareDialog> createState() => _CreateShareDialogState();
}

class _CreateShareDialogState extends ConsumerState<_CreateShareDialog> {
  late final TextEditingController _pathCtrl;
  late final TextEditingController _maxDownloadsCtrl;
  bool _oneTimeOnly = false;
  int _ttlSeconds = 86400;
  bool _submitting = false;
  String? _error;
  ShareLinkRecord? _created;
  String? _createdFullUrl;
  bool? _submittedOneTimeOnly;
  String? _submittedTargetPath;

  @override
  void initState() {
    super.initState();
    _pathCtrl = TextEditingController(text: widget.initialTargetPath);
    _maxDownloadsCtrl = TextEditingController(text: '10');
  }

  @override
  void dispose() {
    _pathCtrl.dispose();
    _maxDownloadsCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    // Preserve exact POSIX filename whitespace; trim only for emptiness check.
    final targetPath = _pathCtrl.text;
    if (targetPath.trim().isEmpty || !targetPath.startsWith('/')) {
      setState(() => _error = '请输入以 / 开头的有效云盘文件路径');
      return;
    }
    final int maxDownloads;
    if (_oneTimeOnly) {
      maxDownloads = 1;
    } else {
      final parsed = int.tryParse(_maxDownloadsCtrl.text.trim());
      if (parsed == null || parsed <= 0) {
        setState(() => _error = '最大下载次数必须为正整数');
        return;
      }
      maxDownloads = parsed;
    }

    setState(() {
      _submitting = true;
      _error = null;
    });
    final submittedOneTime = _oneTimeOnly;
    final submittedTtl = _ttlSeconds;
    try {
      final gateway = ref.read(driveGatewayAdapterProvider);
      final startIdentity = gateway.routeSnapshot.identityKey;
      final record = await gateway.createShare(
        targetPath: targetPath,
        ttlSeconds: submittedTtl,
        maxDownloads: maxDownloads,
      );
      if (!mounted) return;
      final nowRoute = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      if (!nowRoute.isConnected || nowRoute.identityKey != startIdentity) {
        setState(() {
          _submitting = false;
          _error = '连接身份已变更或断开，请重新登录后再查看分享链接';
        });
        return;
      }
      final settings =
          ref.read(settingsControllerProvider).value ?? const SftpSettings();
      final fullUrl = buildShareFullUrl(
        record: record,
        settings: settings,
        route: nowRoute,
      );
      if (fullUrl != null) {
        ref.read(createdShareUrlCacheProvider.notifier).remember(
              record.shareId,
              fullUrl,
              identityKey: startIdentity,
            );
      }
      setState(() {
        _submitting = false;
        _created = record;
        _createdFullUrl = fullUrl;
        _submittedOneTimeOnly = submittedOneTime;
        _submittedTargetPath = targetPath;
      });
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = '创建分享外链失败：$err';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final created = _created;

    if (created != null) {
      final copyText = _createdFullUrl ?? '';
      final settings =
          ref.read(settingsControllerProvider).value ?? const SftpSettings();
      final route = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      final lanOnly = isShareUrlLanOnly(settings: settings, route: route);
      return AlertDialog(
        title: const Text('分享外链已创建'),
        content: SizedBox(
          width: 440,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                (_submittedOneTimeOnly ?? _oneTimeOnly)
                    ? '类型：仅限下载 1 次'
                    : '类型：限时只读外链',
                style: theme.textTheme.bodyMedium,
              ),
              if (_submittedTargetPath != null) ...<Widget>[
                const SizedBox(height: 4),
                Text(
                  '目标：$_submittedTargetPath',
                  style: theme.textTheme.bodySmall,
                ),
              ],
              const SizedBox(height: 4),
              Text(
                '有效期至：${formatDateTime(DateTime.fromMillisecondsSinceEpoch(created.expiresUnixMs))}',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: ApplePalette.secondaryText(context),
                ),
              ),
              const SizedBox(height: 12),
              if (copyText.isNotEmpty)
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: theme.colorScheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: SelectableText(
                    copyText,
                    key: const Key('created_share_url_text'),
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                    ),
                  ),
                )
              else
                Text(
                  '当前缺少有效的 HTTPS 访问地址，无法生成完整可复制外链。请在设置中配置外网引导地址或重新连接。',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.error,
                  ),
                ),
              if (copyText.isNotEmpty && lanOnly)
                Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: Text(
                    shareUrlLanOnlyNotice(settings: settings, route: route),
                    key: const Key('share_url_lan_only_notice'),
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: ApplePalette.orange,
                    ),
                  ),
                ),
              const SizedBox(height: 8),
              Text(
                '提示：服务端仅保存摘要，完整链接仅在创建时显示一次。',
                style: theme.textTheme.labelSmall?.copyWith(
                  color: ApplePalette.secondaryText(context),
                ),
              ),
            ],
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(context).pop(created),
            child: const Text('完成'),
          ),
          FilledButton.icon(
            key: const Key('copy_created_share_url_button'),
            onPressed: copyText.isEmpty
                ? null
                : () async {
                    await Clipboard.setData(ClipboardData(text: copyText));
                    if (!context.mounted) return;
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('已复制分享链接')),
                    );
                  },
            icon: const Icon(Icons.copy_rounded),
            label: const Text('复制链接'),
          ),
        ],
      );
    }

    return AlertDialog(
      title: const Text('创建只读分享外链'),
      content: SizedBox(
        width: 440,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              TextField(
                key: const Key('share_target_path_field'),
                controller: _pathCtrl,
                enabled: !_submitting,
                decoration: const InputDecoration(
                  labelText: '目标文件路径',
                  hintText: '/Documents/report.pdf',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 14),
              SegmentedButton<bool>(
                key: const Key('share_mode_segmented_button'),
                segments: const <ButtonSegment<bool>>[
                  ButtonSegment<bool>(
                    value: false,
                    icon: Icon(Icons.schedule_rounded, size: 18),
                    label: Text('限时外链'),
                  ),
                  ButtonSegment<bool>(
                    value: true,
                    icon: Icon(Icons.looks_one_outlined, size: 18),
                    label: Text('仅限下载 1 次'),
                  ),
                ],
                selected: <bool>{_oneTimeOnly},
                onSelectionChanged: _submitting
                    ? null
                    : (sel) => setState(() => _oneTimeOnly = sel.first),
              ),
              const SizedBox(height: 14),
              Text('有效期', style: theme.textTheme.labelLarge),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: <Widget>[
                  ChoiceChip(
                    label: const Text('1 小时'),
                    selected: _ttlSeconds == 3600,
                    onSelected: _submitting
                        ? null
                        : (_) => setState(() => _ttlSeconds = 3600),
                  ),
                  ChoiceChip(
                    label: const Text('24 小时'),
                    selected: _ttlSeconds == 86400,
                    onSelected: _submitting
                        ? null
                        : (_) => setState(() => _ttlSeconds = 86400),
                  ),
                  ChoiceChip(
                    label: const Text('7 天'),
                    selected: _ttlSeconds == 604800,
                    onSelected: _submitting
                        ? null
                        : (_) => setState(() => _ttlSeconds = 604800),
                  ),
                ],
              ),
              if (!_oneTimeOnly) ...<Widget>[
                const SizedBox(height: 12),
                TextField(
                  key: const Key('share_max_downloads_field'),
                  controller: _maxDownloadsCtrl,
                  enabled: !_submitting,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(
                    labelText: '最大下载次数',
                    border: OutlineInputBorder(),
                  ),
                ),
              ],
              if (_error != null) ...<Widget>[
                const SizedBox(height: 10),
                Text(
                  _error!,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.error,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _submitting ? null : () => Navigator.of(context).pop(),
          child: const Text('取消'),
        ),
        FilledButton(
          key: const Key('submit_create_share_button'),
          onPressed: _submitting ? null : _submit,
          child: _submitting
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('生成链接'),
        ),
      ],
    );
  }
}

/// Active read-only share links panel.
class SharesPage extends ConsumerStatefulWidget {
  const SharesPage({
    this.isSidebarExpanded = false,
    this.onToggleSidebar,
    super.key,
  });

  final bool isSidebarExpanded;
  final VoidCallback? onToggleSidebar;

  @override
  ConsumerState<SharesPage> createState() => _SharesPageState();
}

class _SharesPageState extends ConsumerState<SharesPage> {
  List<ShareLinkRecord> _shares = const <ShareLinkRecord>[];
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

  void _syncRouteSnapshot(GatewayRouteSnapshot next) {
    final identityChanged = next.identityKey != _lastIdentityKey;
    final justConnected = !_lastConnected && next.isConnected;
    final justDisconnected = _lastConnected && !next.isConnected;
    _lastIdentityKey = next.identityKey;
    _lastConnected = next.isConnected;

    if (justDisconnected || identityChanged) {
      _reqSeq++;
      setState(() {
        _shares = const <ShareLinkRecord>[];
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
        _shares = const <ShareLinkRecord>[];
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
      final list = await gateway.listShares();
      if (!mounted) return;
      final now = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      if (reqId != _reqSeq ||
          !now.isConnected ||
          now.identityKey != startIdentity) {
        return;
      }
      setState(() {
        _shares = list;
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
        _error = '读取分享外链失败：$err';
        _loading = false;
      });
    }
  }

  Future<void> _createShare() async {
    final created = await showCreateShareDialog(context, ref);
    if (created != null && mounted) {
      await _refresh();
    }
  }

  Future<void> _revokeShare(ShareLinkRecord record) async {
    final identityKey =
        ref.read(driveGatewayAdapterProvider).routeSnapshot.identityKey;
    setState(() => _mutating = true);
    try {
      await ref.read(driveGatewayAdapterProvider).revokeShare(record.shareId);
      if (!mounted) return;
      ref
          .read(createdShareUrlCacheProvider.notifier)
          .forget(record.shareId, identityKey: identityKey);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('已吊销分享外链')),
      );
      await _refresh();
    } on Object catch (err) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('吊销分享外链失败：$err'),
          backgroundColor: Theme.of(context).colorScheme.error,
        ),
      );
    } finally {
      if (mounted) {
        setState(() => _mutating = false);
      }
    }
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
    final urlCache = ref.watch(createdShareUrlCacheProvider);
    final settings =
        ref.watch(settingsControllerProvider).value ?? const SftpSettings();
    final gateway = ref.watch(driveGatewayAdapterProvider);
    final route = ref.watch(gatewayRouteSnapshotProvider).value ??
        gateway.routeSnapshot;
    final isConnected = route.isConnected;
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    return Scaffold(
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
        title: const Text('分享外链'),
        actions: <Widget>[
          IconButton(
            key: const Key('refresh_shares_button'),
            tooltip: '刷新外链列表',
            onPressed: (!isConnected || _loading || _mutating) ? null : _refresh,
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        key: const Key('create_share_fab'),
        heroTag: 'create_share_fab',
        onPressed: (!isConnected || _mutating) ? null : _createShare,
        icon: const Icon(Icons.link_rounded),
        label: const Text('新建外链'),
      ),
      body: !isConnected
          ? const Center(child: Text('未连接服务端，连接后自动读取分享外链'))
          : _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        Icon(
                          Icons.link_off_rounded,
                          size: 46,
                          color: theme.colorScheme.error,
                        ),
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
                )
              : RefreshIndicator(
                  onRefresh: _refresh,
                  child: _shares.isEmpty
                      ? ListView(
                          children: const <Widget>[
                            SizedBox(height: 120),
                            Center(child: Text('当前没有活跃的只读分享外链')),
                          ],
                        )
                      : Center(
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 720),
                            child: ListView.separated(
                              padding: const EdgeInsets.fromLTRB(16, 12, 16, 92),
                              itemCount: _shares.length,
                              separatorBuilder: (_, _) =>
                                  const SizedBox(height: 10),
                              itemBuilder: (context, index) {
                                final rec = _shares[index];
                                final expired = rec.expiresUnixMs <= nowMs;
                                final exhausted = rec.remainingDownloads <= 0;
                                final isOneTime = rec.maxDownloads == 1;
                                final statusLabel = expired
                                    ? '已过期'
                                    : exhausted
                                        ? '次数已用尽'
                                        : isOneTime
                                            ? '一次性有效'
                                            : '限时有效';
                                final statusColor = (expired || exhausted)
                                    ? ApplePalette.gray
                                    : isOneTime
                                        ? ApplePalette.orange
                                        : ApplePalette.green;
                                final fullUrl =
                                    urlCache['${route.identityKey}|${rec.shareId}'] ??
                                        buildShareFullUrl(
                                          record: rec,
                                          settings: settings,
                                          route: route,
                                        );
                                final countLabel = rec.maxDownloads != null
                                    ? '剩余 ${rec.remainingDownloads} / ${rec.maxDownloads} 次'
                                    : '剩余 ${rec.remainingDownloads} 次';
                                final displayTitle = rec.fileName ??
                                    rec.targetPath ??
                                    rec.shareId;

                                return AppleInsetGroup(
                                  padding: const EdgeInsets.all(16),
                                  children: <Widget>[
                                    Row(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: <Widget>[
                                        Icon(
                                          isOneTime
                                              ? Icons.looks_one_outlined
                                              : Icons.link_rounded,
                                          color: statusColor,
                                        ),
                                        const SizedBox(width: 12),
                                        Expanded(
                                          child: Column(
                                            crossAxisAlignment:
                                                CrossAxisAlignment.start,
                                            children: <Widget>[
                                              Wrap(
                                                spacing: 8,
                                                runSpacing: 4,
                                                crossAxisAlignment:
                                                    WrapCrossAlignment.center,
                                                children: <Widget>[
                                                  Text(
                                                    displayTitle,
                                                    style: theme
                                                        .textTheme.titleSmall
                                                        ?.copyWith(
                                                      fontWeight:
                                                          FontWeight.w600,
                                                    ),
                                                  ),
                                                  Container(
                                                    padding: const EdgeInsets
                                                        .symmetric(
                                                      horizontal: 6,
                                                      vertical: 2,
                                                    ),
                                                    decoration: BoxDecoration(
                                                      color: statusColor
                                                          .withValues(
                                                        alpha: 0.14,
                                                      ),
                                                      borderRadius:
                                                          BorderRadius.circular(
                                                        6,
                                                      ),
                                                    ),
                                                    child: Text(
                                                      statusLabel,
                                                      style: theme
                                                          .textTheme.labelSmall
                                                          ?.copyWith(
                                                        color: statusColor,
                                                        fontWeight:
                                                            FontWeight.w600,
                                                      ),
                                                    ),
                                                  ),
                                                ],
                                              ),
                                              if (rec.targetPath != null)
                                                Padding(
                                                  padding:
                                                      const EdgeInsets.only(
                                                    top: 4,
                                                  ),
                                                  child: Text(
                                                    rec.targetPath!,
                                                    style: theme
                                                        .textTheme.bodySmall
                                                        ?.copyWith(
                                                      color: ApplePalette
                                                          .secondaryText(
                                                        context,
                                                      ),
                                                    ),
                                                  ),
                                                ),
                                              const SizedBox(height: 4),
                                              Text(
                                                '$countLabel · 过期时间 ${formatDateTime(DateTime.fromMillisecondsSinceEpoch(rec.expiresUnixMs))}',
                                                style: theme
                                                    .textTheme.labelSmall
                                                    ?.copyWith(
                                                  color: ApplePalette
                                                      .secondaryText(context),
                                                ),
                                              ),
                                              const SizedBox(height: 10),
                                              Wrap(
                                                spacing: 8,
                                                runSpacing: 8,
                                                children: <Widget>[
                                                  if (fullUrl != null)
                                                    OutlinedButton.icon(
                                                      key: Key(
                                                        'copy_share_${rec.shareId}',
                                                      ),
                                                      onPressed: () async {
                                                        await Clipboard.setData(
                                                          ClipboardData(
                                                            text: fullUrl,
                                                          ),
                                                        );
                                                        if (!context.mounted) {
                                                          return;
                                                        }
                                                        ScaffoldMessenger.of(
                                                          context,
                                                        ).showSnackBar(
                                                          const SnackBar(
                                                            content: Text(
                                                              '已复制分享链接',
                                                            ),
                                                          ),
                                                        );
                                                      },
                                                      icon: const Icon(
                                                        Icons.copy_rounded,
                                                        size: 16,
                                                      ),
                                                      label:
                                                          const Text('复制链接'),
                                                    ),
                                                  TextButton.icon(
                                                    key: Key(
                                                      'revoke_share_${rec.shareId}',
                                                    ),
                                                    onPressed: _mutating
                                                        ? null
                                                        : () => unawaited(
                                                              _revokeShare(rec),
                                                            ),
                                                    icon: Icon(
                                                      Icons.delete_outline_rounded,
                                                      size: 18,
                                                      color: theme
                                                          .colorScheme.error,
                                                    ),
                                                    label: Text(
                                                      '吊销',
                                                      style: TextStyle(
                                                        color: theme
                                                            .colorScheme.error,
                                                      ),
                                                    ),
                                                  ),
                                                ],
                                              ),
                                            ],
                                          ),
                                        ),
                                      ],
                                    ),
                                  ],
                                );
                              },
                            ),
                          ),
                        ),
                ),
    );
  }
}
