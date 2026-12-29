import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/pairing/application/device_pairing_service.dart';
import 'package:sftp_cloud_drive/features/pairing/data/device_security_bridge.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/pairing_qr_view.dart';

/// Temporary single-QR pairing dialog on old device A (`FLAG_SECURE`, 120s, 1.5s poll).
Future<PairingCompletionInfo?> showPairDeviceSheet(BuildContext context) =>
    showDialog<PairingCompletionInfo?>(
      context: context,
      barrierDismissible: false,
      builder: (_) => const _PairDeviceDialog(),
    );

class _PairDeviceDialog extends ConsumerStatefulWidget {
  const _PairDeviceDialog();
  @override
  ConsumerState<_PairDeviceDialog> createState() => _PairDeviceDialogState();
}

class _PairDeviceDialogState extends ConsumerState<_PairDeviceDialog>
    with WidgetsBindingObserver {
  PairingTempKeyCoordinator? _coord;
  PreparedPairingSession? _session;
  PairingCompletionInfo? _completion;
  late final ScreenSecurityService _screenSecurity = ref.read(screenSecurityServiceProvider);
  Future<void>? _acquireFuture;
  Timer? _countdownTimer, _pollTimer;
  bool _loading = true, _polling = false, _acquired = false, _released = false;
  bool _hideQr = false, _expired = false, _disposed = false, _cleanupConfirmed = true;
  int _secondsLeft = 120;
  String? _error;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_start());
  }

  @override
  void dispose() {
    _disposed = true;
    WidgetsBinding.instance.removeObserver(this);
    _stopTimers();
    if (_coord != null && !_coord!.isDestroyed) unawaited(_coord!.destroyTempKeyIdempotent());
    if (_acquired && !_released) unawaited(_releaseSecure());
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (_completion == null && !_expired &&
        (state == AppLifecycleState.paused || state == AppLifecycleState.hidden)) {
      unawaited(_close(reason: '应用已切后台，已自动销毁临时配对码'));
    }
  }

  void _stopTimers() {
    _countdownTimer?.cancel();
    _pollTimer?.cancel();
    _countdownTimer = _pollTimer = null;
  }

  Future<void> _releaseSecure() async {
    if (!_acquired || _released) return;
    try {
      await _acquireFuture;
    } on Object {
      // Balance release even if acquire failed.
    }
    if (_released) return;
    _released = true;
    await _screenSecurity.release();
  }

  Future<void> _hideAndRelease(VoidCallback update) async {
    if (mounted) {
      setState(() {
        _hideQr = true;
        _session = null;
        update();
      });
      await WidgetsBinding.instance.endOfFrame;
    }
    await _releaseSecure();
  }

  Future<void> _start() async {
    _acquired = true;
    await (_acquireFuture = _screenSecurity.acquire());
    if (!mounted || _disposed || _hideQr) return _releaseSecure();
    final generator = ref.read(pqcKeyGeneratorProvider);
    if (generator == null) {
      return _hideAndRelease(() {
        _loading = false;
        _error = '当前环境未加载安全密钥引擎，无法生成配对二维码';
      });
    }
    final coord = PairingTempKeyCoordinator(
      gateway: ref.read(driveGatewayAdapterProvider),
      keyGenerator: generator,
    );
    _coord = coord;
    try {
      final settings = ref.read(settingsControllerProvider).value ?? const SftpSettings();
      final prepared = await coord.prepareSession(currentSettings: settings);
      if (!mounted || _disposed || _hideQr) {
        await coord.destroyTempKeyIdempotent();
        await _releaseSecure();
        return;
      }
      setState(() {
        _session = prepared;
        _loading = false;
      });
      _countdownTimer = Timer.periodic(const Duration(seconds: 1), (t) {
        if (!mounted) return t.cancel();
        if (_secondsLeft <= 1) {
          unawaited(_finish(() {
            _expired = true;
            _secondsLeft = 0;
          }));
        } else {
          setState(() => _secondsLeft--);
        }
      });
      _pollTimer = Timer.periodic(const Duration(milliseconds: 1500), (_) => unawaited(_pollOnce()));
    } on Object catch (err) {
      await coord.destroyTempKeyIdempotent();
      await _hideAndRelease(() {
        _loading = false;
        _error = '生成配对二维码失败：$err';
      });
    }
  }

  Future<void> _pollOnce() async {
    final coord = _coord;
    if (coord == null || _polling || _completion != null || _expired) return;
    _polling = true;
    try {
      final info = await coord.pollForCompletion();
      if (!mounted || info == null) return;
      _stopTimers();
      await _hideAndRelease(() => _completion = info);
    } on Object {
      // Transient polling errors retry on next tick.
    } finally {
      _polling = false;
    }
  }

  Future<bool> _finish(VoidCallback update) async {
    _stopTimers();
    final ok = await (_coord?.destroyTempKeyIdempotent() ?? Future<bool>.value(true));
    _cleanupConfirmed = ok;
    await _hideAndRelease(update);
    return ok;
  }

  Future<void> _close({String? reason}) async {
    final ok = await _finish(() {});
    if (!mounted) return;
    final msg = (!ok && _coord?.tempKeyId != null) ? '临时握手密钥清理未确认，请前往设备密钥页检查删除' : reason;
    if (msg != null) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
    Navigator.of(context).pop(_completion);
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final completion = _completion, session = _session;
    final done = completion != null || _expired || _error != null;
    final children = _loading
        ? const <Widget>[SizedBox(height: 24), CircularProgressIndicator(), SizedBox(height: 16), Text('正在同步局域网地址并生成临时配对码…')]
        : completion != null
            ? <Widget>[
                const Icon(Icons.check_circle_rounded, size: 56, color: ApplePalette.green),
                const SizedBox(height: 12),
                Text(completion.summaryText, key: const Key('pair_device_completion_text'), textAlign: TextAlign.center, style: theme.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w600)),
                const SizedBox(height: 8),
                Text(completion.cleanupConfirmed ? '临时握手密钥已自动销毁，本机已解除防截屏限制。' : '临时握手密钥清理暂未确认，请前往设备密钥页检查删除。', textAlign: TextAlign.center, style: theme.textTheme.bodySmall),
              ]
            : (_expired || _error != null)
                ? <Widget>[
                    Icon(_expired ? Icons.timer_off_rounded : Icons.error_outline_rounded, size: 48, color: theme.colorScheme.error),
                    const SizedBox(height: 12),
                    Text(
                      _expired
                          ? (_cleanupConfirmed ? '配对二维码已过期，临时握手密钥已自动销毁。' : '配对二维码已过期，但临时握手密钥清理暂未确认，请前往设备密钥页检查删除。')
                          : _error!,
                      textAlign: TextAlign.center,
                    ),
                  ]
                : (!_hideQr && session != null)
                    ? <Widget>[
                        PairingQrView(data: session.pairingUri, size: 236),
                        const SizedBox(height: 12),
                        Text('剩余有效时间：$_secondsLeft 秒', key: const Key('pair_device_countdown_text'), style: theme.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w600, color: _secondsLeft <= 20 ? theme.colorScheme.error : theme.colorScheme.primary)),
                        const SizedBox(height: 6),
                        Text('含 ${session.wanIncluded ? '1 个外网' : '无外网'}、${session.lanEndpointsIncluded.length} 个局域网地址与服务端指纹。已开启防截屏，切后台或关闭即作废。', textAlign: TextAlign.center, style: theme.textTheme.bodySmall?.copyWith(color: ApplePalette.secondaryText(context))),
                        const SizedBox(height: 12),
                        OutlinedButton.icon(
                          key: const Key('copy_pairing_link_button'),
                          onPressed: () async {
                            await ref.read(deviceSecurityBridgeProvider).copySensitiveText(session.pairingUri, label: 'pcd_pairing_link');
                            if (context.mounted) {
                              ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('已复制配对链接（含一次性凭证），请勿发送至群聊')));
                            }
                          },
                          icon: const Icon(Icons.copy_rounded, size: 16),
                          label: const Text('复制单行配对链接（注意防窥）'),
                        ),
                      ]
                    : const <Widget>[];
    return AlertDialog(
      key: const Key('pair_device_dialog'),
      title: Row(children: <Widget>[
        Icon(completion != null ? Icons.verified_user_rounded : Icons.qr_code_2_rounded, color: completion != null ? ApplePalette.green : theme.colorScheme.primary),
        const SizedBox(width: 10),
        Expanded(child: Text(completion != null ? '新设备已接入' : '扫码添加新设备')),
      ]),
      content: SizedBox(width: 340, child: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min, children: children))),
      actions: <Widget>[
        FilledButton(key: const Key('close_pair_device_dialog_button'), onPressed: () => unawaited(_close()), child: Text(done ? '完成' : '关闭并作废')),
      ],
    );
  }
}
