import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/device_keys_page.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/shares_page.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/scan_pairing_flow.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/rotate_own_key_dialog.dart';

/// Unified Apple-style settings page without username/password fields.
/// Configures LAN direct addresses, optional WAN bootstrap endpoint,
/// `SERVER_SPKI_SHA256`, optional `ML-DSA-65` pin, theme, opening passcode,
/// device dual-key bundle copy/rotation, and management panel shortcuts.
class SettingsPage extends ConsumerStatefulWidget {
  const SettingsPage({
    required this.onIdentityChangedReconnect,
    this.onEndpointOrProxyChangedReconnect,
    this.onSelfKeyDeleted,
    this.isSidebarExpanded = false,
    this.onToggleSidebar,
    super.key,
  });

  final VoidCallback onIdentityChangedReconnect;
  final VoidCallback? onEndpointOrProxyChangedReconnect;
  final VoidCallback? onSelfKeyDeleted;
  final bool isSidebarExpanded;
  final VoidCallback? onToggleSidebar;

  @override
  ConsumerState<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends ConsumerState<SettingsPage> {
  final TextEditingController _wanCtrl = TextEditingController();
  final TextEditingController _spkiCtrl = TextEditingController();
  final TextEditingController _mldsaPinCtrl = TextEditingController();
  final TextEditingController _addLanEndpointCtrl = TextEditingController();
  final TextEditingController _labelCtrl = TextEditingController();
  NetworkProxyMode _proxyMode = NetworkProxyMode.bypassVpnForLan;
  bool _hydrated = false;

  @override
  void initState() {
    super.initState();
    Future<void>.microtask(() async {
      final label = await ref.read(deviceLabelProvider).tryGetDeviceLabel();
      if (mounted && label != null && label.isNotEmpty && _labelCtrl.text.isEmpty) {
        setState(() => _labelCtrl.text = label);
      }
    });
  }

  @override
  void dispose() {
    _wanCtrl.dispose();
    _spkiCtrl.dispose();
    _mldsaPinCtrl.dispose();
    _addLanEndpointCtrl.dispose();
    _labelCtrl.dispose();
    super.dispose();
  }

  void _hydrate(SftpSettings settings) {
    if (_hydrated) return;
    _hydrated = true;
    _wanCtrl.text = settings.effectiveWanEndpoint;
    _spkiCtrl.text = settings.pqcServerSpkiSha256;
    _mldsaPinCtrl.text = settings.pqcServerMldsa65Sha256;
    _proxyMode = settings.networkProxyMode;
  }

  void _triggerNonDestructiveReconnect() {
    final nonDestructive = widget.onEndpointOrProxyChangedReconnect;
    if (nonDestructive != null) {
      nonDestructive();
    } else {
      widget.onIdentityChangedReconnect();
    }
  }

  Future<void> _saveConnectionSettings(SftpSettings current) async {
    final wanRaw = _wanCtrl.text.trim();
    final spkiRaw = _spkiCtrl.text.trim();
    final mldsaRaw = _mldsaPinCtrl.text.trim();

    var normalizedWan = '';
    if (wanRaw.isNotEmpty) {
      final parsedWan = EndpointAddress.tryParse(wanRaw);
      if (parsedWan == null) {
        _toast(
          '外网引导地址请填写 主机:端口（如 frp.example.com:8443）',
          isError: true,
        );
        return;
      }
      normalizedWan = parsedWan.toAddressString();
    }

    if (normalizedWan.isEmpty && current.cachedLanEndpoints.isEmpty) {
      _toast('局域网直连地址与外网引导地址至少填写一项', isError: true);
      return;
    }

    var normalizedSpki = '';
    if (spkiRaw.isNotEmpty) {
      final checked = normalizeHex64Fingerprint(spkiRaw);
      if (checked == null) {
        _toast('SERVER_SPKI_SHA256 必须为 64 位十六进制字符', isError: true);
        return;
      }
      normalizedSpki = checked;
    }

    var normalizedMldsa = '';
    if (mldsaRaw.isNotEmpty) {
      final checked = normalizeHex64Fingerprint(mldsaRaw);
      if (checked == null) {
        _toast('服务端 ML-DSA-65 指纹必须为 64 位十六进制字符', isError: true);
        return;
      }
      normalizedMldsa = checked;
    }

    final identityChanged = current.pqcServerSpkiSha256 != normalizedSpki ||
        current.pqcServerMldsa65Sha256 != normalizedMldsa;
    _wanCtrl.text = normalizedWan;
    _spkiCtrl.text = normalizedSpki;
    _mldsaPinCtrl.text = normalizedMldsa;

    await ref.read(settingsControllerProvider.notifier).updateConnectionConfig(
          username: current.username,
          frpEndpoint: null,
          pqcWanEndpoint: normalizedWan,
          expectedHostKeyFingerprint: current.expectedHostKeyFingerprint,
          pqcServerSpkiSha256: normalizedSpki,
          pqcServerMldsa65Sha256: normalizedMldsa,
          networkProxyMode: _proxyMode,
        );
    if (!mounted) return;
    if (normalizedSpki.isEmpty) {
      _toast('已保存地址，请继续填写 SERVER_SPKI_SHA256 以建立连接');
      return;
    }
    if (identityChanged) {
      _toast('服务端防伪指纹已变更，正在重新建立安全连接');
      widget.onIdentityChangedReconnect();
    } else {
      _toast(
        normalizedWan.isEmpty
            ? '已保存（仅局域网直连模式），正在自动连接'
            : '已保存连接设置，正在自动选择最优线路',
      );
      _triggerNonDestructiveReconnect();
    }
  }

  Future<void> _addLanEndpoint() async {
    final raw = _addLanEndpointCtrl.text.trim();
    final parsed = EndpointAddress.tryParse(raw);
    if (parsed == null) {
      _toast('请填写局域网 主机:端口（如 nas.local:8443）', isError: true);
      return;
    }
    if (!parsed.isValidUserLanEndpoint) {
      _toast('局域网地址不能使用 localhost、127.0.0.1 或 0.0.0.0', isError: true);
      return;
    }
    await ref
        .read(settingsControllerProvider.notifier)
        .addLanCacheEndpoint(parsed.toAddressString());
    if (!mounted) return;
    _addLanEndpointCtrl.clear();
    _toast('已添加局域网直连地址：${parsed.toAddressString()}');
    _triggerNonDestructiveReconnect();
  }

  Future<void> _removeLanEndpoint(SftpSettings current, String ep) async {
    final remaining = current.cachedLanEndpoints
        .where((item) => item.toLowerCase() != ep.toLowerCase())
        .toList(growable: false);
    if (remaining.isEmpty && current.effectiveWanEndpoint.isEmpty) {
      _toast('局域网直连地址与外网引导地址至少保留一项', isError: true);
      return;
    }
    await ref
        .read(settingsControllerProvider.notifier)
        .removeLanCacheEndpoint(ep);
    if (!mounted) return;
    _toast('已移除局域网直连地址：$ep');
    _triggerNonDestructiveReconnect();
  }

  Future<void> _confirmGeneratePqcBundle(bool isPasscodeProtected) async {
    final pwdCtrl = TextEditingController();
    String? dialogError;
    final ok = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('生成 / 更换抗量子双密钥？'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Text(
                isPasscodeProtected
                    ? '当前已开启打开密码。验证原打开密码后，将使用同一密码加密保存新抗量子双密钥，请再将新公钥登记至服务端。'
                    : '生成新抗量子双密钥后，请复制双公钥包并在服务端登记授权。',
              ),
              if (isPasscodeProtected) ...<Widget>[
                const SizedBox(height: 12),
                TextField(
                  key: const Key('rotate_pqc_passcode_field'),
                  controller: pwdCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: '原打开密码',
                    border: OutlineInputBorder(),
                  ),
                ),
                if (dialogError != null) ...<Widget>[
                  const SizedBox(height: 8),
                  Text(
                    dialogError!,
                    style: TextStyle(color: Theme.of(ctx).colorScheme.error),
                  ),
                ],
              ],
            ],
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('取消'),
            ),
            FilledButton(
              key: const Key('confirm_rotate_pqc_button'),
              onPressed: () {
                if (isPasscodeProtected && pwdCtrl.text.isEmpty) {
                  setDialogState(() => dialogError = '请输入原打开密码');
                  return;
                }
                Navigator.of(ctx).pop(true);
              },
              child: const Text('确认生成'),
            ),
          ],
        ),
      ),
    );
    final currentPasscode = isPasscodeProtected ? pwdCtrl.text : null;
    pwdCtrl.dispose();
    if (ok != true || !mounted) return;
    try {
      await ref
          .read(authKeyControllerProvider.notifier)
          .generateAndSavePqcBundle(currentPasscode: currentPasscode);
      if (!mounted) return;
      _toast('已生成新的抗量子双密钥，请登记至服务端');
      widget.onIdentityChangedReconnect();
    } on Object catch (err) {
      if (!mounted) return;
      _toast(err.toString(), isError: true);
    }
  }

  Future<void> _showSetPasscodeDialog() async {
    final newCtrl = TextEditingController();
    final confirmCtrl = TextEditingController();
    String? dialogError;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('设置打开密码'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              const Text(
                '开启后，每次打开应用需要输入密码解锁本机私钥。忘记密码时只能通过更换网盘密钥重置。',
              ),
              const SizedBox(height: 12),
              TextField(
                controller: newCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: '打开密码（至少 4 位）',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: confirmCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: '再次输入打开密码',
                  border: OutlineInputBorder(),
                ),
              ),
              if (dialogError != null) ...<Widget>[
                const SizedBox(height: 8),
                Text(
                  dialogError!,
                  style: TextStyle(color: Theme.of(ctx).colorScheme.error),
                ),
              ],
            ],
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () {
                if (newCtrl.text.length < AppDefaults.appLockMinLength) {
                  setDialogState(
                    () => dialogError =
                        '打开密码长度不能少于 ${AppDefaults.appLockMinLength} 位',
                  );
                  return;
                }
                if (newCtrl.text != confirmCtrl.text) {
                  setDialogState(() => dialogError = '两次输入的密码不一致');
                  return;
                }
                Navigator.of(ctx).pop(true);
              },
              child: const Text('启用'),
            ),
          ],
        ),
      ),
    );
    final chosen = newCtrl.text;
    newCtrl.dispose();
    confirmCtrl.dispose();
    if (confirmed != true || !mounted) return;
    try {
      final err = await ref
          .read(authKeyControllerProvider.notifier)
          .enablePasscodeLock(chosen);
      if (!mounted) return;
      if (err != null) {
        _toast(err, isError: true);
      } else {
        _toast('已开启打开密码保护');
      }
    } on Object catch (err) {
      if (!mounted) return;
      _toast('开启打开密码失败：$err', isError: true);
    }
  }

  Future<void> _showChangePasscodeDialog() async {
    final oldCtrl = TextEditingController();
    final newCtrl = TextEditingController();
    final confirmCtrl = TextEditingController();
    String? dialogError;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('更换打开密码'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              const Text('当前网盘密钥保持不变，只需使用新密码重新保护。'),
              const SizedBox(height: 10),
              TextField(
                controller: oldCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: '原打开密码',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: newCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: '新打开密码（至少 4 位）',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: confirmCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: '确认新打开密码',
                  border: OutlineInputBorder(),
                ),
              ),
              if (dialogError != null) ...<Widget>[
                const SizedBox(height: 8),
                Text(
                  dialogError!,
                  style: TextStyle(color: Theme.of(ctx).colorScheme.error),
                ),
              ],
            ],
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () {
                if (newCtrl.text.length < AppDefaults.appLockMinLength) {
                  setDialogState(
                    () => dialogError =
                        '新打开密码长度不能少于 ${AppDefaults.appLockMinLength} 位',
                  );
                  return;
                }
                if (newCtrl.text != confirmCtrl.text) {
                  setDialogState(() => dialogError = '两次输入的新密码不一致');
                  return;
                }
                Navigator.of(ctx).pop(true);
              },
              child: const Text('确认更换'),
            ),
          ],
        ),
      ),
    );
    final oldPwd = oldCtrl.text;
    final newPwd = newCtrl.text;
    oldCtrl.dispose();
    newCtrl.dispose();
    confirmCtrl.dispose();
    if (confirmed != true || !mounted) return;
    try {
      final err = await ref
          .read(authKeyControllerProvider.notifier)
          .changePasscodeLock(
            currentPasscode: oldPwd,
            newPasscode: newPwd,
          );
      if (!mounted) return;
      if (err != null) {
        _toast(err, isError: true);
      } else {
        _toast('已更换打开密码');
      }
    } on Object catch (err) {
      if (!mounted) return;
      _toast('更换打开密码失败：$err', isError: true);
    }
  }

  Future<void> _showDisablePasscodeDialog() async {
    final oldCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogCtx) => AlertDialog(
        title: const Text('删除打开密码'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            const Text('验证原打开密码后将移除密码保护，当前网盘密钥完整保留。'),
            const SizedBox(height: 12),
            TextField(
              controller: oldCtrl,
              obscureText: true,
              decoration: const InputDecoration(
                labelText: '原打开密码',
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogCtx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(dialogCtx).colorScheme.error,
              foregroundColor: Theme.of(dialogCtx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(dialogCtx).pop(true),
            child: const Text('确认删除密码'),
          ),
        ],
      ),
    );
    final oldPwd = oldCtrl.text;
    oldCtrl.dispose();
    if (confirmed != true || !mounted) return;
    try {
      final err = await ref
          .read(authKeyControllerProvider.notifier)
          .disablePasscodeLock(oldPwd);
      if (!mounted) return;
      if (err != null) {
        _toast(err, isError: true);
      } else {
        _toast('已删除打开密码，当前密钥仍有效');
      }
    } on Object catch (err) {
      if (!mounted) return;
      _toast('删除打开密码失败：$err', isError: true);
    }
  }

  Future<void> _rotateOwnKeyInline() async {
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
              ? '新密钥 $shortNew… 已保存生效，但连接已切换或断开，请重新连接并前往设备密钥页确认旧密钥 $shortOld… 是否已删除'
              : result.oldKeyDeletionDeferred
                  ? '新密钥 $shortNew… 已生效，旧密钥 $shortOld… 将在当前传输完成后尝试自动废除（若失败请前往设备密钥页手动删除）'
                  : '新密钥 $shortNew… 已生效，旧密钥 $shortOld… 暂未删净，请前往设备密钥页手动删除',
    );
  }

  Future<void> _scanPairIntoDrive({bool pasteOnly = false}) async {
    // Capture reconnect callback before async awaits so a disposed State
    // never accesses `widget`.
    final onReconnect = widget.onIdentityChangedReconnect;
    var handledCommit = false;
    final result = await startScanPairingFlow(
      context,
      ref,
      pasteOnly: pasteOnly,
      onCommitted: (res) {
        handledCommit = true;
        if (mounted) {
          final latest = ref.read(settingsControllerProvider).value;
          if (latest != null) {
            _hydrated = false;
            _hydrate(latest);
          }
          final shortNew = res.newBundle.keyId.length >= 8
              ? res.newBundle.keyId.substring(0, 8)
              : res.newBundle.keyId;
          _toast(
            res.oldKeyDeleted
                ? '已完成扫码接入并生成独立正式密钥：$shortNew…'
                : '新正式密钥 $shortNew… 已生效，但临时握手密钥尚未确认销毁，请在原设备或设备密钥页检查删除',
            isError: !res.oldKeyDeleted,
          );
        }
        onReconnect();
      },
    );
    if (result == null || handledCommit || !mounted) return;
    final latest = ref.read(settingsControllerProvider).value;
    if (latest != null) {
      _hydrated = false;
      _hydrate(latest);
    }
    final shortNew = result.newBundle.keyId.length >= 8
        ? result.newBundle.keyId.substring(0, 8)
        : result.newBundle.keyId;
    _toast(
      result.oldKeyDeleted
          ? '已完成扫码接入并生成独立正式密钥：$shortNew…'
          : '新正式密钥 $shortNew… 已生效，但临时握手密钥尚未确认销毁，请在原设备或设备密钥页检查删除',
      isError: !result.oldKeyDeleted,
    );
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
    final settingsAsync = ref.watch(settingsControllerProvider);
    final keyState = ref.watch(authKeyControllerProvider).value;
    final pqcBundle = keyState?.pqcBundle;
    final legacyIdentity = keyState?.identity;
    final isPasscodeProtected = keyState?.isPasscodeProtected ?? false;
    final theme = Theme.of(context);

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
        title: const Text('设置'),
      ),
      body: settingsAsync.when(
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (err, _) => Center(child: Text('加载设置失败：$err')),
        data: (settings) {
          _hydrate(settings);

          return Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 680),
              child: ListView(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
                children: <Widget>[
                  AppleInsetGroup(
                    header: '外观配色',
                    children: <Widget>[
                      SegmentedButton<AppThemeMode>(
                        key: const Key('theme_mode_segmented_button'),
                        segments: const <ButtonSegment<AppThemeMode>>[
                          ButtonSegment<AppThemeMode>(
                            value: AppThemeMode.system,
                            icon: Icon(Icons.brightness_auto_rounded, size: 18),
                            label: Text('跟随系统'),
                          ),
                          ButtonSegment<AppThemeMode>(
                            value: AppThemeMode.light,
                            icon: Icon(Icons.light_mode_rounded, size: 18),
                            label: Text('浅色模式'),
                          ),
                          ButtonSegment<AppThemeMode>(
                            value: AppThemeMode.dark,
                            icon: Icon(Icons.dark_mode_rounded, size: 18),
                            label: Text('深色模式'),
                          ),
                        ],
                        selected: <AppThemeMode>{settings.themeMode},
                        onSelectionChanged: (sel) => ref
                            .read(settingsControllerProvider.notifier)
                            .setThemeMode(sel.first),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  AppleInsetGroup(
                    header: '云盘管理',
                    children: <Widget>[
                      ListTile(
                        key: const Key('open_device_keys_panel_button'),
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.devices_rounded),
                        title: const Text('设备密钥'),
                        subtitle: const Text('查看、新增或删除授权设备公钥'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => unawaited(
                          Navigator.of(context).push(
                            MaterialPageRoute<void>(
                              builder: (_) => DeviceKeysPage(
                                onSelfKeyDeleted: widget.onSelfKeyDeleted,
                              ),
                            ),
                          ),
                        ),
                      ),
                      const Divider(height: 1),
                      ListTile(
                        key: const Key('open_shares_panel_button'),
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.link_rounded),
                        title: const Text('分享外链'),
                        subtitle: const Text('管理限时与一次性只读提取链接'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => unawaited(
                          Navigator.of(context).push(
                            MaterialPageRoute<void>(
                              builder: (_) => const SharesPage(),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  AppleInsetGroup(
                    header: '连接地址（自动选择最优线路）',
                    footer:
                        '连上服务端（包括外网 FRP）后会自动同步并保存局域网候选地址，无需手填。回到局域网时仍会完整执行防伪核验后再自动切流。',
                    children: <Widget>[
                      ListTile(
                        key: const Key('settings_scan_pair_button'),
                        contentPadding: EdgeInsets.zero,
                        leading: const Icon(Icons.qr_code_scanner_rounded),
                        title: const Text('扫码接入网盘'),
                        subtitle: const Text('扫描已授权设备二维码，自动同步地址并生成独立正式密钥'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => unawaited(_scanPairIntoDrive()),
                      ),
                      const Divider(height: 1),
                      const SizedBox(height: 10),
                      Text(
                        '局域网直连地址（已自动同步/手动添加）',
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Row(
                        children: <Widget>[
                          Expanded(
                            child: TextField(
                              key: const Key('lan_cache_add_field'),
                              controller: _addLanEndpointCtrl,
                              decoration: const InputDecoration(
                                isDense: true,
                                labelText: '添加地址（IP:端口 或 域名:端口）',
                                hintText: 'nas.local:8443',
                                border: OutlineInputBorder(),
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          FilledButton.tonal(
                            key: const Key('lan_cache_add_button'),
                            onPressed: _addLanEndpoint,
                            child: const Text('添加'),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      if (settings.cachedLanEndpoints.isEmpty)
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 6),
                          child: Text(
                            '暂未同步到局域网候选地址（连上外网地址后会自动保存）',
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: ApplePalette.secondaryText(context),
                            ),
                          ),
                        )
                      else
                        ...settings.cachedLanEndpoints.map(
                          (ep) => ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            leading: const Icon(Icons.lan_outlined),
                            title: Text(ep),
                            trailing: IconButton(
                              tooltip: '移除 $ep',
                              onPressed: () =>
                                  unawaited(_removeLanEndpoint(settings, ep)),
                              icon: const Icon(Icons.close_rounded, size: 18),
                            ),
                          ),
                        ),
                      const SizedBox(height: 12),
                      TextField(
                        key: const Key('wan_endpoint_field'),
                        controller: _wanCtrl,
                        decoration: const InputDecoration(
                          labelText: '外网引导地址（选填，IP或域名:端口）',
                          helperText: '如 frp.example.com:8443，留空则仅在局域网内连接',
                          border: OutlineInputBorder(),
                        ),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        key: const Key('server_spki_field'),
                        controller: _spkiCtrl,
                        decoration: const InputDecoration(
                          labelText: 'SERVER_SPKI_SHA256（服务端公钥指纹）',
                          helperText: '64 位小写十六进制字符，离线核验服务端真实身份',
                          border: OutlineInputBorder(),
                        ),
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12,
                        ),
                      ),
                      const SizedBox(height: 6),
                      ExpansionTile(
                        tilePadding: EdgeInsets.zero,
                        childrenPadding:
                            const EdgeInsets.only(top: 8, bottom: 8),
                        initiallyExpanded: false,
                        title: Text(
                          '高级网络与安全选项',
                          style: theme.textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        subtitle: Text(
                          'VPN 绕过策略与可选服务端签名指纹',
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: ApplePalette.secondaryText(context),
                          ),
                        ),
                        children: <Widget>[
                          TextField(
                            key: const Key('server_mldsa_pin_field'),
                            controller: _mldsaPinCtrl,
                            decoration: const InputDecoration(
                              labelText: '服务端 ML-DSA-65 指纹（选填，64 位 hex）',
                              helperText: '留空时首次可信连接自动记录钉扎',
                              border: OutlineInputBorder(),
                            ),
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12,
                            ),
                          ),
                          const SizedBox(height: 14),
                          Align(
                            alignment: Alignment.centerLeft,
                            child: Text(
                              'VPN 与代理策略',
                              style: theme.textTheme.labelLarge?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                          const SizedBox(height: 4),
                          _ProxyOptionTile(
                            selected:
                                _proxyMode == NetworkProxyMode.bypassVpnForLan,
                            title: '局域网直连自动绕过 VPN（推荐）',
                            subtitle: '开着手机 VPN 时也直接通过物理网卡连接局域网',
                            onTap: () => setState(
                              () =>
                                  _proxyMode = NetworkProxyMode.bypassVpnForLan,
                            ),
                          ),
                          _ProxyOptionTile(
                            selected:
                                _proxyMode == NetworkProxyMode.forceDirectAll,
                            title: '全部连接强制直连',
                            subtitle: '局域网与远程地址都不经过 VPN 或系统代理',
                            onTap: () => setState(
                              () =>
                                  _proxyMode = NetworkProxyMode.forceDirectAll,
                            ),
                          ),
                          _ProxyOptionTile(
                            selected: _proxyMode ==
                                NetworkProxyMode.followSystemOrProxy,
                            title: '跟随系统 VPN',
                            subtitle: '适用于异地组网场景（自定义 SOCKS5 / HTTP 代理暂未接入当前传输层）',
                            onTap: () => setState(
                              () => _proxyMode =
                                  NetworkProxyMode.followSystemOrProxy,
                            ),
                          ),
                          if (_proxyMode ==
                              NetworkProxyMode.followSystemOrProxy) ...<Widget>[
                            const SizedBox(height: 8),
                            Padding(
                              padding: const EdgeInsets.only(bottom: 4),
                              child: Text(
                                '说明：当前版本抗量子传输通道尚未接入显式 SOCKS5 / HTTP 自定义代理拨号，已禁用该输入框以避免误导。',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: ApplePalette.secondaryText(context),
                                ),
                              ),
                            ),
                          ],
                        ],
                      ),
                      const SizedBox(height: 10),
                      Align(
                        alignment: Alignment.centerRight,
                        child: FilledButton.icon(
                          key: const Key('save_connection_settings_button'),
                          onPressed: () => _saveConnectionSettings(settings),
                          icon: const Icon(Icons.save_rounded),
                          label: const Text('保存并重连'),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  AppleInsetGroup(
                    header: '应用打开密码',
                    footer:
                        '开启后需要输入密码才能解锁本机私钥。更换或删除密码不会影响服务端已绑定的公钥。',
                    children: <Widget>[
                      if (!isPasscodeProtected) ...<Widget>[
                        ListTile(
                          contentPadding: EdgeInsets.zero,
                          leading: const Icon(Icons.lock_open_rounded),
                          title: const Text('未开启'),
                          trailing: FilledButton.tonal(
                            onPressed: _showSetPasscodeDialog,
                            child: const Text('设置打开密码'),
                          ),
                        ),
                      ] else ...<Widget>[
                        const ListTile(
                          contentPadding: EdgeInsets.zero,
                          leading: Icon(
                            Icons.lock_rounded,
                            color: Color(0xFF16A34A),
                          ),
                          title: Text('已开启打开密码保护'),
                          subtitle: Text('删除密码不会作废当前网盘密钥'),
                        ),
                        const SizedBox(height: 6),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: <Widget>[
                            FilledButton.tonalIcon(
                              key: const Key('change_passcode_button'),
                              onPressed: _showChangePasscodeDialog,
                              icon: const Icon(Icons.edit_rounded),
                              label: const Text('更换打开密码'),
                            ),
                            OutlinedButton.icon(
                              key: const Key('delete_passcode_keep_key_button'),
                              onPressed: _showDisablePasscodeDialog,
                              icon: const Icon(Icons.lock_open_rounded),
                              label: const Text('删除打开密码'),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        Text(
                          '重锁时机',
                          style: theme.textTheme.labelLarge,
                        ),
                        const SizedBox(height: 6),
                        SegmentedButton<AppLockRelockPolicy>(
                          segments: const <ButtonSegment<AppLockRelockPolicy>>[
                            ButtonSegment<AppLockRelockPolicy>(
                              value: AppLockRelockPolicy.onAppLaunch,
                              label: Text('每次打开时锁定'),
                            ),
                            ButtonSegment<AppLockRelockPolicy>(
                              value: AppLockRelockPolicy
                                  .afterOneMinuteInBackground,
                              label: Text('后台超过 1 分钟锁定'),
                            ),
                          ],
                          selected: <AppLockRelockPolicy>{
                            settings.appLockRelockPolicy
                          },
                          onSelectionChanged: (sel) => ref
                              .read(settingsControllerProvider.notifier)
                              .setAppLockRelockPolicy(sel.first),
                        ),
                      ],
                    ],
                  ),
                  const SizedBox(height: 20),
                  AppleInsetGroup(
                    header: '文件浏览',
                    children: <Widget>[
                      SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('显示隐藏文件'),
                        subtitle: const Text('开启后显示以 . 开头的隐藏文件'),
                        value: settings.showHiddenFiles,
                        onChanged: (val) => ref
                            .read(settingsControllerProvider.notifier)
                            .setShowHiddenFiles(val),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  AppleInsetGroup(
                    header: '本机密钥',
                    children: <Widget>[
                      if (pqcBundle != null) ...<Widget>[
                        SelectableText(
                          'key_id：${pqcBundle.keyId}',
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                          ),
                        ),
                        const SizedBox(height: 6),
                        SelectableText(
                          'Ed25519 公钥：${pqcBundle.ed25519PubB64}',
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                          ),
                        ),
                        const SizedBox(height: 6),
                        SelectableText(
                          'ML-DSA-65 公钥：${pqcBundle.mldsa65PubB64.length > 48 ? '${pqcBundle.mldsa65PubB64.substring(0, 48)}…（共 $kMldsa65PubKeyBytes 字节）' : pqcBundle.mldsa65PubB64}',
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                          ),
                        ),
                        const SizedBox(height: 10),
                        TextField(
                          key: const Key('settings_device_label_field'),
                          controller: _labelCtrl,
                          onChanged: (_) => setState(() {}),
                          decoration: const InputDecoration(
                            isDense: true,
                            labelText: '设备备注（key_label，复制公钥包必填）',
                            hintText: '例如：My-Phone',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 10),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: <Widget>[
                            FilledButton.tonalIcon(
                              key: const Key('settings_copy_bundle_json_button'),
                              onPressed: _labelCtrl.text.trim().isEmpty
                                  ? null
                                  : () async {
                                      await Clipboard.setData(
                                        ClipboardData(
                                          text: formatDevicePublicBundleJson(
                                            pqcBundle,
                                            keyLabel: _labelCtrl.text.trim(),
                                          ),
                                        ),
                                      );
                                      if (!mounted) return;
                                      _toast('已复制双公钥包 JSON');
                                    },
                              icon: const Icon(Icons.copy_rounded),
                              label: const Text('复制双公钥 JSON'),
                            ),
                            OutlinedButton.icon(
                              key: const Key('settings_copy_cli_button'),
                              onPressed: _labelCtrl.text.trim().isEmpty
                                  ? null
                                  : () async {
                                      await Clipboard.setData(
                                        ClipboardData(
                                          text: formatPcdServerKeyAddCommand(
                                            pqcBundle,
                                            keyLabel: _labelCtrl.text.trim(),
                                          ),
                                        ),
                                      );
                                      if (!mounted) return;
                                      _toast('已复制 SSH 登记命令');
                                    },
                              icon: const Icon(Icons.terminal_rounded),
                              label: const Text('复制 SSH 登记命令'),
                            ),
                            FilledButton.tonalIcon(
                              key: const Key('settings_rotate_own_key_button'),
                              onPressed: () => unawaited(_rotateOwnKeyInline()),
                              icon: const Icon(Icons.autorenew_rounded),
                              label: const Text('主动更换本机密钥'),
                            ),
                            OutlinedButton.icon(
                              onPressed: () =>
                                  _confirmGeneratePqcBundle(isPasscodeProtected),
                              icon: const Icon(Icons.refresh_rounded),
                              label: const Text('离线重建密钥'),
                            ),
                          ],
                        ),
                      ] else ...<Widget>[
                        if (legacyIdentity != null)
                          Padding(
                            padding: const EdgeInsets.only(bottom: 10),
                            child: Text(
                              '已保留旧版密钥记录，请生成抗量子双密钥并填写 SERVER_SPKI_SHA256 以连接新版服务。',
                              style: theme.textTheme.bodySmall?.copyWith(
                                color: ApplePalette.secondaryText(context),
                              ),
                            ),
                          ),
                        FilledButton.tonalIcon(
                          key: const Key('settings_generate_pqc_button'),
                          onPressed: () =>
                              _confirmGeneratePqcBundle(isPasscodeProtected),
                          icon: const Icon(Icons.vpn_key_rounded),
                          label: const Text('生成抗量子双密钥'),
                        ),
                      ],
                    ],
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }
}

class _ProxyOptionTile extends StatelessWidget {
  const _ProxyOptionTile({
    required this.selected,
    required this.title,
    required this.subtitle,
    required this.onTap,
  });

  final bool selected;
  final String title;
  final String subtitle;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ListTile(
      dense: true,
      contentPadding: EdgeInsets.zero,
      leading: Icon(
        selected
            ? Icons.radio_button_checked_rounded
            : Icons.radio_button_unchecked_rounded,
        color: selected
            ? theme.colorScheme.primary
            : theme.colorScheme.onSurfaceVariant,
      ),
      title: Text(title, style: theme.textTheme.bodyMedium),
      subtitle: Text(subtitle, style: theme.textTheme.bodySmall),
      onTap: onTap,
    );
  }
}
