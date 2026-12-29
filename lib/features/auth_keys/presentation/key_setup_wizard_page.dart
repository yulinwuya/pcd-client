import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/pqc_key_export.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/scan_pairing_flow.dart';

/// Passwordless onboarding wizard for dual post-quantum device key generation,
/// LAN/WAN bootstrap endpoint configuration, and `SERVER_SPKI_SHA256` pinning.
///
/// Removes the legacy SSH username input (single-owner key-only system).
class KeySetupWizardPage extends ConsumerStatefulWidget {
  const KeySetupWizardPage({
    required this.initialSettings,
    required this.onCompleted,
    this.existingPqcBundle,
    super.key,
  });

  final SftpSettings initialSettings;
  final DevicePqcKeyBundle? existingPqcBundle;
  final VoidCallback onCompleted;

  @override
  ConsumerState<KeySetupWizardPage> createState() => _KeySetupWizardPageState();
}

class _KeySetupWizardPageState extends ConsumerState<KeySetupWizardPage> {
  late final TextEditingController _lanCtrl;
  late final TextEditingController _wanCtrl;
  late final TextEditingController _spkiCtrl;
  late final TextEditingController _mldsaPinCtrl;
  late final TextEditingController _labelCtrl;

  DevicePqcKeyBundle? _createdBundle;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    final initialLan = widget.initialSettings.cachedLanEndpoints.isNotEmpty
        ? widget.initialSettings.cachedLanEndpoints.first
        : '';
    _lanCtrl = TextEditingController(text: initialLan);
    _wanCtrl =
        TextEditingController(text: widget.initialSettings.effectiveWanEndpoint);
    _spkiCtrl =
        TextEditingController(text: widget.initialSettings.pqcServerSpkiSha256);
    _mldsaPinCtrl = TextEditingController(
      text: widget.initialSettings.pqcServerMldsa65Sha256,
    );
    _labelCtrl = TextEditingController();
    _createdBundle = widget.existingPqcBundle;
    Future<void>.microtask(() async {
      final label = await ref.read(deviceLabelProvider).tryGetDeviceLabel();
      if (mounted && label != null && label.isNotEmpty && _labelCtrl.text.isEmpty) {
        setState(() => _labelCtrl.text = label);
      }
    });
  }

  @override
  void didUpdateWidget(covariant KeySetupWizardPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_createdBundle == null && widget.existingPqcBundle != null) {
      _createdBundle = widget.existingPqcBundle;
    }
  }

  @override
  void dispose() {
    _lanCtrl.dispose();
    _wanCtrl.dispose();
    _spkiCtrl.dispose();
    _mldsaPinCtrl.dispose();
    _labelCtrl.dispose();
    super.dispose();
  }

  Future<void> _generatePqcBundle() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final bundle = await ref
          .read(authKeyControllerProvider.notifier)
          .generateAndSavePqcBundle();
      if (!mounted) return;
      setState(() {
        _createdBundle = bundle;
        _busy = false;
      });
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _error = err.toString();
        _busy = false;
      });
    }
  }

  Future<void> _saveSettingsAndEnter() async {
    final lanRaw = _lanCtrl.text.trim();
    final wanRaw = _wanCtrl.text.trim();
    final spkiRaw = _spkiCtrl.text.trim();
    final mldsaRaw = _mldsaPinCtrl.text.trim();

    final remainingExistingLan = widget.initialSettings.cachedLanEndpoints.length > 1
        ? widget.initialSettings.cachedLanEndpoints.sublist(1)
        : const <String>[];
    if (lanRaw.isEmpty && remainingExistingLan.isEmpty && wanRaw.isEmpty) {
      setState(() => _error = '局域网直连地址与外网引导地址至少填写一项');
      return;
    }

    String? normalizedLanHead;
    if (lanRaw.isNotEmpty) {
      final parsedLan = EndpointAddress.tryParse(lanRaw);
      if (parsedLan == null) {
        setState(() => _error = '局域网地址请填写 主机:端口（如 nas.local:8443）');
        return;
      }
      if (!parsedLan.isValidUserLanEndpoint) {
        setState(() => _error = '局域网地址不能使用 localhost、127.0.0.1 或 0.0.0.0');
        return;
      }
      normalizedLanHead = parsedLan.toAddressString();
    }

    final mergedLanEndpoints = EndpointAddress.mergeLanCacheEndpoints(
      existing: remainingExistingLan,
      extraEndpoint: normalizedLanHead,
    );

    var normalizedWan = '';
    if (wanRaw.isNotEmpty) {
      final parsedWan = EndpointAddress.tryParse(wanRaw);
      if (parsedWan == null) {
        setState(() => _error = '外网引导地址请填写 主机:端口（如 frp.example.com:8443）');
        return;
      }
      normalizedWan = parsedWan.toAddressString();
    }

    final normalizedSpki = normalizeHex64Fingerprint(spkiRaw);
    if (normalizedSpki == null) {
      setState(
        () => _error = 'SERVER_SPKI_SHA256 格式不正确（必须为 64 位十六进制字符）',
      );
      return;
    }

    var normalizedMldsa = '';
    if (mldsaRaw.isNotEmpty) {
      final parsedPin = normalizeHex64Fingerprint(mldsaRaw);
      if (parsedPin == null) {
        setState(
          () => _error = '服务端 ML-DSA-65 指纹必须为 64 位十六进制字符（留空可首次自动钉扎）',
        );
        return;
      }
      normalizedMldsa = parsedPin;
    }

    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await ref.read(settingsControllerProvider.notifier).updateConnectionConfig(
            username: widget.initialSettings.username,
            frpEndpoint: null,
            pqcWanEndpoint: normalizedWan,
            lanEndpoints: mergedLanEndpoints,
            expectedHostKeyFingerprint:
                widget.initialSettings.expectedHostKeyFingerprint,
            pqcServerSpkiSha256: normalizedSpki,
            pqcServerMldsa65Sha256: normalizedMldsa,
            onboardingCompleted: true,
            networkProxyMode: NetworkProxyMode.bypassVpnForLan,
          );
      if (!mounted) return;
      widget.onCompleted();
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _error = err.toString();
        _busy = false;
      });
    }
  }

  Future<void> _scanPairAndEnter({bool pasteOnly = false}) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final onCompleted = widget.onCompleted;
    var completed = false;
    void finish({bool warnCleanup = false}) {
      if (completed || !mounted) return;
      completed = true;
      if (warnCleanup) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('正式密钥已生效，但临时握手密钥尚未确认销毁，请在原设备检查删除')),
        );
      }
      onCompleted();
    }
    try {
      final result = await startScanPairingFlow(
        context,
        ref,
        pasteOnly: pasteOnly,
        onCommitted: (res) => finish(warnCleanup: !res.oldKeyDeleted),
      );
      if (!mounted) return;
      if (result == null && !completed) {
        setState(() => _busy = false);
      } else {
        finish(warnCleanup: result != null && !result.oldKeyDeleted);
      }
    } on Object catch (err) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = err.toString();
      });
    }
  }

  Future<void> _copyText(String text, String tip) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(tip)));
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final bundle = _createdBundle ?? widget.existingPqcBundle;

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 540),
            child: ListView(
              padding: const EdgeInsets.all(24),
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: theme.colorScheme.primaryContainer,
                        borderRadius: BorderRadius.circular(16),
                      ),
                      child: Icon(
                        Icons.verified_user_rounded,
                        size: 30,
                        color: theme.colorScheme.onPrimaryContainer,
                      ),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            '密钥与连接初始化',
                            style: theme.textTheme.headlineSmall?.copyWith(
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          Text(
                            '单人无账号密码，仅凭双抗量子密钥验明身份',
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: theme.colorScheme.onSurfaceVariant,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Card(
                  color: theme.colorScheme.primaryContainer.withValues(alpha: 0.45),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: <Widget>[
                        Row(
                          children: <Widget>[
                            Icon(
                              Icons.qr_code_scanner_rounded,
                              size: 20,
                              color: theme.colorScheme.primary,
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                '已有授权设备？扫码一键接入',
                                style: theme.textTheme.titleSmall?.copyWith(
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 6,
                          children: <Widget>[
                            FilledButton.icon(
                              key: const Key('wizard_scan_pair_button'),
                              onPressed: _busy ? null : () => unawaited(_scanPairAndEnter()),
                              icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                              label: const Text('扫码接入网盘'),
                            ),
                            OutlinedButton.icon(
                              key: const Key('wizard_paste_pair_button'),
                              onPressed: _busy
                                  ? null
                                  : () => unawaited(_scanPairAndEnter(pasteOnly: true)),
                              icon: const Icon(Icons.content_paste_rounded, size: 18),
                              label: const Text('粘贴配对链接'),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                Text(
                  '或手动初始化（首台主机建库 / 高级）',
                  style: theme.textTheme.labelMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  key: const Key('wizard_lan_field'),
                  controller: _lanCtrl,
                  decoration: const InputDecoration(
                    labelText: '局域网直连地址（选填，主机:端口）',
                    helperText: '如 nas.local:8443，局域网可用时自动优先直连',
                    helperMaxLines: 2,
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.lan_outlined),
                  ),
                ),
                const SizedBox(height: 14),
                TextField(
                  key: const Key('wizard_wan_field'),
                  controller: _wanCtrl,
                  decoration: const InputDecoration(
                    labelText: '外网引导地址（选填，IP或域名:端口）',
                    helperText: '如 frp.example.com:8443，留空则仅在局域网内使用',
                    helperMaxLines: 2,
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.router_outlined),
                  ),
                ),
                const SizedBox(height: 14),
                TextField(
                  key: const Key('wizard_spki_field'),
                  controller: _spkiCtrl,
                  decoration: const InputDecoration(
                    labelText: 'SERVER_SPKI_SHA256（服务端公钥指纹，64 位 hex）',
                    helperText: '由服务端 pcd-server init 输出，离线防伪校验必填',
                    helperMaxLines: 2,
                    border: OutlineInputBorder(),
                    prefixIcon: Icon(Icons.fingerprint_rounded),
                  ),
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
                const SizedBox(height: 8),
                ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  childrenPadding: const EdgeInsets.only(top: 8, bottom: 8),
                  initiallyExpanded: false,
                  title: Text(
                    '高级安全选项',
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  subtitle: Text(
                    '可选预置服务端 ML-DSA-65 指纹',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  children: <Widget>[
                    TextField(
                      key: const Key('wizard_mldsa_pin_field'),
                      controller: _mldsaPinCtrl,
                      decoration: const InputDecoration(
                        labelText: '服务端 ML-DSA-65 指纹（选填，64 位 hex）',
                        helperText: '留空时首次可信连接自动记录钉扎，后续变更必拒',
                        border: OutlineInputBorder(),
                        prefixIcon: Icon(Icons.shield_outlined),
                      ),
                      style:
                          const TextStyle(fontFamily: 'monospace', fontSize: 12),
                    ),
                  ],
                ),
                const SizedBox(height: 16),
                if (bundle == null)
                  FilledButton.icon(
                    key: const Key('wizard_generate_pqc_button'),
                    onPressed: _busy ? null : _generatePqcBundle,
                    icon: _busy
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.vpn_key_rounded),
                    label: const Text('离线生成抗量子双密钥'),
                  )
                else ...<Widget>[
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Row(
                            children: <Widget>[
                              const Icon(
                                Icons.verified_user_rounded,
                                color: Color(0xFF16A34A),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  '本机密钥已安全就绪',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: theme.textTheme.titleSmall?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          SelectableText(
                            'key_id：${bundle.keyId}',
                            style: theme.textTheme.bodySmall?.copyWith(
                              fontFamily: 'monospace',
                            ),
                          ),
                          const SizedBox(height: 6),
                          SelectableText(
                            'Ed25519 公钥：${bundle.ed25519PubB64}',
                            style: theme.textTheme.bodySmall?.copyWith(
                              fontFamily: 'monospace',
                            ),
                          ),
                          const SizedBox(height: 6),
                          SelectableText(
                            'ML-DSA-65 公钥：${bundle.mldsa65PubB64.length > 48 ? '${bundle.mldsa65PubB64.substring(0, 48)}…（共 $kMldsa65PubKeyBytes 字节）' : bundle.mldsa65PubB64}',
                            style: theme.textTheme.bodySmall?.copyWith(
                              fontFamily: 'monospace',
                            ),
                          ),
                          const SizedBox(height: 10),
                          TextField(
                            key: const Key('wizard_device_label_field'),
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
                              OutlinedButton.icon(
                                key: const Key('wizard_copy_bundle_json_button'),
                                onPressed: _labelCtrl.text.trim().isEmpty
                                    ? null
                                    : () => unawaited(
                                          _copyText(
                                            formatDevicePublicBundleJson(
                                              bundle,
                                              keyLabel: _labelCtrl.text.trim(),
                                            ),
                                            '已复制双公钥包 JSON',
                                          ),
                                        ),
                                icon: const Icon(Icons.copy_rounded, size: 16),
                                label: const Text('复制公钥 JSON'),
                              ),
                              OutlinedButton.icon(
                                key: const Key('wizard_copy_cli_button'),
                                onPressed: _labelCtrl.text.trim().isEmpty
                                    ? null
                                    : () => unawaited(
                                          _copyText(
                                            formatPcdServerKeyAddCommand(
                                              bundle,
                                              keyLabel: _labelCtrl.text.trim(),
                                            ),
                                            '已复制 pcd-server key add 命令',
                                          ),
                                        ),
                                icon: const Icon(Icons.terminal_rounded, size: 16),
                                label: const Text('复制 SSH 登记命令'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  FilledButton.icon(
                    key: const Key('wizard_complete_button'),
                    onPressed: _busy ? null : _saveSettingsAndEnter,
                    icon: const Icon(Icons.arrow_forward_rounded),
                    label: const Text('已完成公钥绑定，进入云盘'),
                  ),
                ],
                if (_error != null) ...<Widget>[
                  const SizedBox(height: 14),
                  Text(
                    _error!,
                    style: TextStyle(color: theme.colorScheme.error),
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
