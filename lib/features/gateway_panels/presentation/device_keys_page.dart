import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/pair_device_sheet.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/web_login_flow.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/rotate_own_key_dialog.dart';

/// Formats expiration and remaining time for a single-use web session key.
String formatWebKeyExpiryText(int expiresUnixMs, DateTime now) {
  if (!isValidPositiveUnixMs(expiresUnixMs)) {
    return '到期时间：异常（建议吊销）';
  }
  final expiresAt = DateTime.fromMillisecondsSinceEpoch(expiresUnixMs);
  final remaining = expiresAt.difference(now);
  if (remaining.isNegative || remaining == Duration.zero) {
    return '到期时间：${formatDateTime(expiresAt)}（已到期）';
  }
  final totalMinutes = remaining.inMinutes;
  final hours = totalMinutes ~/ 60;
  final minutes = totalMinutes % 60;
  final remainLabel = hours > 0
      ? (minutes > 0 ? '剩余 $hours 小时 $minutes 分钟' : '剩余 $hours 小时')
      : (minutes > 0 ? '剩余 $minutes 分钟' : '剩余不足 1 分钟');
  return '到期时间：${formatDateTime(expiresAt)}（$remainLabel）';
}

/// Peer device key management panel.
///
/// Strictly backed by [DriveGatewayAdapter] with zero hardcoded demo entries
/// and NO artificial "forbid deleting last key" blocker (owner has host SSH
/// access for recovery).
class DeviceKeysPage extends ConsumerStatefulWidget {
  const DeviceKeysPage({
    this.isSidebarExpanded = false,
    this.onToggleSidebar,
    this.onSelfKeyDeleted,
    super.key,
  });

  final bool isSidebarExpanded;
  final VoidCallback? onToggleSidebar;
  final VoidCallback? onSelfKeyDeleted;

  @override
  ConsumerState<DeviceKeysPage> createState() => _DeviceKeysPageState();
}

class _DeviceKeysPageState extends ConsumerState<DeviceKeysPage> {
  List<DeviceKeyRecord> _keys = const <DeviceKeyRecord>[];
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
      unawaited(_refreshKeys());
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
        _keys = const <DeviceKeyRecord>[];
        _error = null;
        _loading = false;
      });
    }
    if (next.isConnected && (justConnected || identityChanged)) {
      unawaited(_refreshKeys());
    }
  }

  Future<void> _refreshKeys() async {
    final gateway = ref.read(driveGatewayAdapterProvider);
    final route = gateway.routeSnapshot;
    if (!route.isConnected) {
      setState(() {
        _keys = const <DeviceKeyRecord>[];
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
      final list = await gateway.listDeviceKeys(includeWeb: true);
      if (!mounted) return;
      final now = ref.read(driveGatewayAdapterProvider).routeSnapshot;
      if (reqId != _reqSeq ||
          !now.isConnected ||
          now.identityKey != startIdentity) {
        return;
      }
      setState(() {
        _keys = list;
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
        _error = '读取授权设备密钥失败：$err';
        _loading = false;
      });
    }
  }

  Future<void> _showAddKeyDialog() async {
    final added = await showDialog<bool>(
      context: context,
      builder: (_) => _AddDeviceKeyDialog(
        onSubmit: ({
          required String keyLabel,
          required String ed25519PubB64,
          required String mldsa65PubB64,
        }) async {
          final gateway = ref.read(driveGatewayAdapterProvider);
          await gateway.addDeviceKey(
            keyLabel: keyLabel,
            ed25519PubB64: ed25519PubB64,
            mldsa65PubB64: mldsa65PubB64,
          );
        },
      ),
    );
    if (added == true && mounted) {
      _toast('已新增设备密钥，正在同步最新列表');
      await _refreshKeys();
    }
  }

  Future<void> _confirmAndDeleteKey(DeviceKeyRecord record, bool isSelf) async {
    final isWeb = record.isWebKey;
    final isLastAppKey =
        !isWeb && _keys.where((k) => !k.isWebKey).length == 1;
    final warnings = isWeb
        ? <String>[
            '吊销后网页端「${record.keyLabel}」（${record.keyId}）将立即失效并断开访问。',
          ]
        : <String>[
            '删除后「${record.keyLabel}」（${record.keyId}）将立即失去访问权限。',
            if (isSelf) '这是当前设备使用的密钥，删除后本机连接会立刻失效。',
            if (isLastAppKey) '这是服务端当前最后一把密钥，删除后需通过主机 SSH 重新登记新密钥。',
          ];
    final gatewaySnapshot = ref.read(driveGatewayAdapterProvider);
    final startIdentity = gatewaySnapshot.routeSnapshot.identityKey;
    final startSpki = gatewaySnapshot.activeChannel?.verifiedSpkiSha256;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(isWeb ? '确认吊销网页密钥？' : '确认删除设备密钥？'),
        content: Text(warnings.join('\n\n')),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            key: const Key('confirm_delete_device_key_button'),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(isWeb ? '确认吊销' : '确认删除'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;

    final liveGateway = ref.read(driveGatewayAdapterProvider);
    final liveRoute = liveGateway.routeSnapshot;
    if (!liveRoute.isConnected ||
        liveRoute.identityKey != startIdentity ||
        liveGateway.activeChannel?.verifiedSpkiSha256 != startSpki) {
      _toast('连接已变更，请刷新密钥列表后重试', isError: true);
      return;
    }

    final onSelfDeleted = widget.onSelfKeyDeleted;
    setState(() => _mutating = true);
    try {
      await liveGateway.deleteDeviceKey(record.keyId);
      if (isSelf && onSelfDeleted != null) {
        if (mounted) {
          setState(() {
            _keys = const <DeviceKeyRecord>[];
            _mutating = false;
          });
        }
        onSelfDeleted();
        return;
      }
      if (!mounted) return;
      _toast(isWeb ? '已吊销网页密钥：${record.keyLabel}' : '已删除设备密钥：${record.keyLabel}');
      await _refreshKeys();
    } on Object catch (err) {
      if (!mounted) return;
      _toast(isWeb ? '吊销网页密钥失败：$err' : '删除设备密钥失败：$err', isError: true);
    } finally {
      if (mounted) {
        setState(() => _mutating = false);
      }
    }
  }

  Future<void> _startWebLogin() async {
    final authorized = await startWebLoginFlow(context, ref);
    if (!mounted || authorized == null) return;
    _toast('已授权网页端「${authorized.keyLabel}」登录');
    await _refreshKeys();
  }

  Future<void> _openPairDeviceSheet() async {
    final completion = await showPairDeviceSheet(context);
    if (!mounted) return;
    if (completion != null) {
      _toast(completion.summaryText);
    }
    await _refreshKeys();
  }

  Future<void> _rotateOwnKey() async {
    final result = await showRotateOwnKeyDialog(context, ref);
    if (result == null || !mounted) return;
    final shortNew = result.newBundle.keyId.length >= 8
        ? result.newBundle.keyId.substring(0, 8)
        : result.newBundle.keyId;
    final shortOld = result.oldKeyId.length >= 8
        ? result.oldKeyId.substring(0, 8)
        : result.oldKeyId;
    _toast(
      result.oldKeyDeleted
          ? '已完成本机密钥更换，新密钥 ID：$shortNew…（旧密钥 $shortOld… 已自动废除）'
          : !result.routeSnapshot.isConnected
              ? '新密钥 $shortNew… 已保存生效，但连接已切换或断开，请重新连接并在下方确认旧密钥 $shortOld… 是否已删除'
              : result.oldKeyDeletionDeferred
                  ? '新密钥 $shortNew… 已生效，旧密钥 $shortOld… 将在当前传输完成后尝试自动废除（若失败请在下方手动删除）'
                  : '新密钥 $shortNew… 已生效，旧密钥 $shortOld… 暂未删净，请在下方手动删除',
    );
    await _refreshKeys();
  }

  void _toast(String msg, {bool isError = false}) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(msg),
        backgroundColor: isError ? Theme.of(context).colorScheme.error : null,
      ),
    );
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
    final gateway = ref.watch(driveGatewayAdapterProvider);
    final currentKeyId = gateway.currentPrincipal?.keyId;
    final isConnected = ref.watch(
          gatewayRouteSnapshotProvider.select((a) => a.value?.isConnected),
        ) ??
        gateway.routeSnapshot.isConnected;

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
        title: const Text('设备密钥'),
        actions: <Widget>[
          IconButton(
            key: const Key('pair_device_qr_button'),
            tooltip: '扫码添加设备',
            onPressed: (!isConnected || _mutating) ? null : _openPairDeviceSheet,
            icon: const Icon(Icons.qr_code_2_rounded),
          ),
          IconButton(
            key: const Key('device_keys_rotate_own_button'),
            tooltip: '主动更换本机密钥',
            onPressed: (!isConnected || _mutating) ? null : _rotateOwnKey,
            icon: const Icon(Icons.autorenew_rounded),
          ),
          IconButton(
            key: const Key('refresh_device_keys_button'),
            tooltip: '刷新列表',
            onPressed: (!isConnected || _loading || _mutating) ? null : _refreshKeys,
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      floatingActionButton: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.end,
        children: <Widget>[
          FloatingActionButton.small(
            key: const Key('add_device_key_button'),
            heroTag: 'manual_add_device_key_fab',
            tooltip: '手动登记公钥',
            onPressed: (!isConnected || _mutating) ? null : _showAddKeyDialog,
            child: const Icon(Icons.add_rounded),
          ),
          const SizedBox(height: 10),
          FloatingActionButton.extended(
            key: const Key('pair_device_qr_fab'),
            heroTag: 'pair_device_qr_fab',
            onPressed: (!isConnected || _mutating) ? null : _openPairDeviceSheet,
            icon: const Icon(Icons.qr_code_2_rounded),
            label: const Text('扫码添加设备'),
          ),
        ],
      ),
      body: !isConnected
          ? const Center(child: Text('未连接服务端，连接后自动读取授权设备密钥'))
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
                          Icons.key_off_rounded,
                          size: 46,
                          color: theme.colorScheme.error,
                        ),
                        const SizedBox(height: 12),
                        Text(_error!, textAlign: TextAlign.center),
                        const SizedBox(height: 16),
                        FilledButton.icon(
                          onPressed: _refreshKeys,
                          icon: const Icon(Icons.refresh_rounded),
                          label: const Text('重试'),
                        ),
                      ],
                    ),
                  ),
                )
              : RefreshIndicator(
                  onRefresh: _refreshKeys,
                  child: Center(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 720),
                      child: ListView(
                        padding: const EdgeInsets.fromLTRB(16, 12, 16, 108),
                        children: _buildKeySections(
                          context: context,
                          theme: theme,
                          currentKeyId: currentKeyId,
                          isConnected: isConnected,
                        ),
                      ),
                    ),
                  ),
                ),
    );
  }

  List<Widget> _buildKeySections({
    required BuildContext context,
    required ThemeData theme,
    required String? currentKeyId,
    required bool isConnected,
  }) {
    final appKeys =
        _keys.where((k) => !k.isWebKey).toList(growable: false);
    final webKeys =
        _keys.where((k) => k.isWebKey).toList(growable: false);
    final now = DateTime.now();

    return <Widget>[
      AppleInsetGroup(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 40,
                height: 40,
                decoration: BoxDecoration(
                  color: ApplePalette.accent(context).withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Icon(
                  Icons.qr_code_scanner_rounded,
                  color: ApplePalette.accent(context),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      '网页端扫码登录',
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '扫描电脑浏览器二维码，按需授予仅上传或读写权限',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: ApplePalette.secondaryText(context),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: FilledButton.icon(
              key: const Key('scan_web_login_button'),
              onPressed: (!isConnected || _mutating) ? null : _startWebLogin,
              icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
              label: const Text('扫码登录网页'),
            ),
          ),
        ],
      ),
      const SizedBox(height: 20),
      _buildSectionHeader(
        context,
        headerKey: const Key('app_keys_section_header'),
        title: '客户端设备密钥（完整权限）',
        count: appKeys.length,
      ),
      const SizedBox(height: 8),
      if (appKeys.isEmpty)
        AppleInsetGroup(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
          children: <Widget>[
            Center(
              child: Text(
                '服务端当前无客户端设备密钥',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: ApplePalette.secondaryText(context),
                ),
              ),
            ),
          ],
        )
      else
        for (var i = 0; i < appKeys.length; i++) ...<Widget>[
          if (i > 0) const SizedBox(height: 10),
          _buildKeyCard(
            context: context,
            theme: theme,
            rec: appKeys[i],
            isSelf: !appKeys[i].isWebKey &&
                currentKeyId != null &&
                currentKeyId == appKeys[i].keyId,
            now: now,
          ),
        ],
      const SizedBox(height: 24),
      _buildSectionHeader(
        context,
        headerKey: const Key('web_keys_section_header'),
        title: '已授权网页密钥',
        count: webKeys.length,
      ),
      const SizedBox(height: 8),
      if (webKeys.isEmpty)
        AppleInsetGroup(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
          children: <Widget>[
            Center(
              child: Text(
                '暂无已授权网页端，点击上方「扫码登录网页」即可在电脑浏览器访问',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: ApplePalette.secondaryText(context),
                ),
                textAlign: TextAlign.center,
              ),
            ),
          ],
        )
      else
        for (var i = 0; i < webKeys.length; i++) ...<Widget>[
          if (i > 0) const SizedBox(height: 10),
          _buildKeyCard(
            context: context,
            theme: theme,
            rec: webKeys[i],
            isSelf: false,
            now: now,
          ),
        ],
    ];
  }

  Widget _buildSectionHeader(
    BuildContext context, {
    required Key headerKey,
    required String title,
    required int count,
  }) {
    final theme = Theme.of(context);
    return Padding(
      key: headerKey,
      padding: const EdgeInsets.symmetric(horizontal: 4),
      child: Row(
        children: <Widget>[
          Text(
            title,
            style: theme.textTheme.labelLarge?.copyWith(
              color: ApplePalette.secondaryText(context),
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(width: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 1),
            decoration: BoxDecoration(
              color: theme.colorScheme.surfaceContainerHighest,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Text(
              '$count',
              style: theme.textTheme.labelSmall?.copyWith(
                color: ApplePalette.secondaryText(context),
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBadge(
    BuildContext context, {
    required String label,
    required Color color,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        label,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: color,
              fontWeight: FontWeight.w600,
            ),
      ),
    );
  }

  Widget _buildKeyCard({
    required BuildContext context,
    required ThemeData theme,
    required DeviceKeyRecord rec,
    required bool isSelf,
    required DateTime now,
  }) {
    final isWeb = rec.isWebKey;
    final createdText = isValidPositiveUnixMs(rec.createdUnixMs)
        ? formatDateTime(DateTime.fromMillisecondsSinceEpoch(rec.createdUnixMs))
        : '异常';
    final accent = ApplePalette.accent(context);
    final iconColor = isWeb
        ? ApplePalette.orange
        : (isSelf ? ApplePalette.green : accent);

    return AppleInsetGroup(
      padding: const EdgeInsets.fromLTRB(16, 14, 8, 14),
      children: <Widget>[
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Icon(
              isWeb
                  ? Icons.language_rounded
                  : (isSelf
                      ? Icons.verified_user_rounded
                      : Icons.devices_rounded),
              color: iconColor,
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Wrap(
                    spacing: 8,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: <Widget>[
                      Text(
                        rec.keyLabel,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      if (!isWeb && isSelf)
                        _buildBadge(
                          context,
                          label: '当前设备',
                          color: ApplePalette.green,
                        ),
                      if (isWeb) ...<Widget>[
                        _buildBadge(
                          context,
                          label: rec.isWebUploadOnly ? '仅上传 /Inbox' : '读写管理',
                          color: rec.isWebUploadOnly
                              ? accent
                              : ApplePalette.orange,
                        ),
                        _buildBadge(
                          context,
                          label: rec.isSingleTtl ? '单次有效' : '长期有效',
                          color: rec.isSingleTtl
                              ? ApplePalette.secondaryText(context)
                              : ApplePalette.green,
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: SelectableText(
                          'key_id: ${rec.keyId}',
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                            color: ApplePalette.secondaryText(context),
                          ),
                        ),
                      ),
                      IconButton(
                        tooltip: '复制 key_id',
                        visualDensity: VisualDensity.compact,
                        onPressed: () async {
                          await Clipboard.setData(
                            ClipboardData(text: rec.keyId),
                          );
                          if (!mounted) return;
                          _toast('已复制 key_id');
                        },
                        icon: const Icon(Icons.copy_rounded, size: 16),
                      ),
                    ],
                  ),
                  Text(
                    '登记时间：$createdText',
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: ApplePalette.secondaryText(context),
                    ),
                  ),
                  if (isWeb && rec.isSingleTtl) ...<Widget>[
                    const SizedBox(height: 2),
                    Text(
                      formatWebKeyExpiryText(rec.expiresUnixMs, now),
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: ApplePalette.secondaryText(context),
                      ),
                    ),
                  ],
                ],
              ),
            ),
            IconButton(
              key: Key('delete_device_key_${rec.keyId}'),
              tooltip: isWeb ? '吊销网页密钥' : '删除密钥',
              onPressed: _mutating
                  ? null
                  : () => unawaited(_confirmAndDeleteKey(rec, isSelf)),
              icon: Icon(
                isWeb ? Icons.link_off_rounded : Icons.delete_outline_rounded,
                color: theme.colorScheme.error,
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _AddDeviceKeyDialog extends StatefulWidget {
  const _AddDeviceKeyDialog({required this.onSubmit});

  final Future<void> Function({
    required String keyLabel,
    required String ed25519PubB64,
    required String mldsa65PubB64,
  }) onSubmit;

  @override
  State<_AddDeviceKeyDialog> createState() => _AddDeviceKeyDialogState();
}

class _AddDeviceKeyDialogState extends State<_AddDeviceKeyDialog> {
  final TextEditingController _labelCtrl = TextEditingController();
  final TextEditingController _edPubCtrl = TextEditingController();
  final TextEditingController _mlPubCtrl = TextEditingController();
  final TextEditingController _bundleJsonCtrl = TextEditingController();
  bool _submitting = false;
  String? _error;

  @override
  void dispose() {
    _labelCtrl.dispose();
    _edPubCtrl.dispose();
    _mlPubCtrl.dispose();
    _bundleJsonCtrl.dispose();
    super.dispose();
  }

  void _applyBundleJson() {
    final parsed = tryParseDevicePublicBundleJson(_bundleJsonCtrl.text);
    if (parsed == null) {
      setState(
        () => _error = '双公钥包 JSON 格式或公钥长度无效（需要 32 字节 Ed25519 与 1952 字节 ML-DSA-65 公钥）',
      );
      return;
    }
    setState(() {
      _error = null;
      if (parsed.keyLabel != null && parsed.keyLabel!.trim().isNotEmpty) {
        _labelCtrl.text = parsed.keyLabel!.trim();
      }
      _edPubCtrl.text = parsed.ed25519PubB64;
      _mlPubCtrl.text = parsed.mldsa65PubB64;
    });
  }

  Future<void> _submit() async {
    final label = _labelCtrl.text.trim();
    final edRaw = _edPubCtrl.text.trim();
    final mlRaw = _mlPubCtrl.text.trim();
    if (label.isEmpty) {
      setState(() => _error = '请填写设备备注名称');
      return;
    }
    if (decodeStrictBase64WithLength(edRaw, kEd25519PubKeyBytes) == null) {
      setState(() => _error = 'Ed25519 公钥格式无效（必须为标准 Base64 且解码后恰好 32 字节）');
      return;
    }
    if (decodeStrictBase64WithLength(mlRaw, kMldsa65PubKeyBytes) == null) {
      setState(() => _error = 'ML-DSA-65 公钥格式无效（必须为标准 Base64 且解码后恰好 1952 字节）');
      return;
    }
    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      await widget.onSubmit(
        keyLabel: label,
        ed25519PubB64: edRaw,
        mldsa65PubB64: mlRaw,
      );
      if (!mounted) return;
      Navigator.of(context).pop(true);
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = '新增失败：$err';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return AlertDialog(
      title: const Text('新增授权设备密钥'),
      content: SizedBox(
        width: 460,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              TextField(
                key: const Key('add_key_bundle_json_field'),
                controller: _bundleJsonCtrl,
                maxLines: 3,
                decoration: InputDecoration(
                  labelText: '快速导入双公钥包 JSON（选填）',
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    key: const Key('apply_key_bundle_json_button'),
                    tooltip: '解析填充',
                    onPressed: _applyBundleJson,
                    icon: const Icon(Icons.auto_fix_high_rounded),
                  ),
                ),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('add_key_label_field'),
                controller: _labelCtrl,
                decoration: const InputDecoration(
                  labelText: '设备备注（key_label）',
                  hintText: '例如：iPad Pro',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('add_key_ed25519_field'),
                controller: _edPubCtrl,
                maxLines: 2,
                decoration: const InputDecoration(
                  labelText: 'Ed25519 公钥（Base64，32 字节）',
                  border: OutlineInputBorder(),
                ),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('add_key_mldsa65_field'),
                controller: _mlPubCtrl,
                maxLines: 4,
                decoration: const InputDecoration(
                  labelText: 'ML-DSA-65 公钥（Base64，1952 字节）',
                  border: OutlineInputBorder(),
                ),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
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
          onPressed: _submitting ? null : () => Navigator.of(context).pop(false),
          child: const Text('取消'),
        ),
        FilledButton(
          key: const Key('submit_add_device_key_button'),
          onPressed: _submitting ? null : _submit,
          child: _submitting
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('登记公钥'),
        ),
      ],
    );
  }
}
