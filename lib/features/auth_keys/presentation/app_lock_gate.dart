import 'dart:async';
import 'dart:ui';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';

/// Outer gate mounted in `MaterialApp.builder` so it covers ALL routes,
/// secondary previews, and dialogs while the device private key is locked.
///
/// While locked, the underlying navigator child is kept offstage and a tiny
/// dedicated nested [Navigator] hosts [AppLockScreen] so confirmation dialogs
/// render cleanly above the lock screen.
class AppLockGate extends ConsumerStatefulWidget {
  const AppLockGate({
    required this.child,
    this.onLifecycleChanged,
    super.key,
  });

  final Widget child;
  final void Function(AppLifecycleState state)? onLifecycleChanged;

  @override
  ConsumerState<AppLockGate> createState() => _AppLockGateState();
}

class _AppLockGateState extends ConsumerState<AppLockGate>
    with WidgetsBindingObserver {
  final GlobalKey<NavigatorState> _lockNavKey = GlobalKey<NavigatorState>();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final ctrl = ref.read(authKeyControllerProvider.notifier);
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.inactive ||
        state == AppLifecycleState.hidden) {
      ctrl.onAppPaused();
    } else if (state == AppLifecycleState.resumed) {
      ctrl.onAppResumed();
    }
    widget.onLifecycleChanged?.call(state);
  }

  @override
  Widget build(BuildContext context) {
    final keyAsync = ref.watch(authKeyControllerProvider);

    if (keyAsync.isLoading) {
      return const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
    }

    if (keyAsync.hasError) {
      return widget.child;
    }

    final keyState = keyAsync.requireValue;
    final locked = keyState.isLocked;

    return Stack(
      children: <Widget>[
        Offstage(
          offstage: locked,
          child: TickerMode(
            enabled: !locked,
            child: widget.child,
          ),
        ),
        if (locked)
          Positioned.fill(
            child: HeroControllerScope.none(
              child: Navigator(
                key: _lockNavKey,
                onGenerateRoute: (_) => PageRouteBuilder<void>(
                  transitionDuration: Duration.zero,
                  reverseTransitionDuration: Duration.zero,
                  pageBuilder: (_, _, _) => const _LockScreenHost(),
                ),
              ),
            ),
          ),
      ],
    );
  }
}

class _LockScreenHost extends ConsumerWidget {
  const _LockScreenHost();

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final state = ref.watch(authKeyControllerProvider).value;
    if (state == null || !state.isLocked) {
      return const SizedBox.shrink();
    }
    return AppLockScreen(keyState: state);
  }
}

/// Full-screen unlock overlay displayed when the local opening passcode is set.
class AppLockScreen extends ConsumerStatefulWidget {
  const AppLockScreen({
    required this.keyState,
    super.key,
  });

  final AuthKeyState keyState;

  @override
  ConsumerState<AppLockScreen> createState() => _AppLockScreenState();
}

class _AppLockScreenState extends ConsumerState<AppLockScreen> {
  final TextEditingController _passwordCtrl = TextEditingController();
  bool _obscure = true;
  bool _busy = false;
  String? _error;
  Timer? _cooldownTimer;

  @override
  void initState() {
    super.initState();
    _ensureCooldownTimer();
  }

  @override
  void didUpdateWidget(covariant AppLockScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    _ensureCooldownTimer();
  }

  @override
  void dispose() {
    _cooldownTimer?.cancel();
    _passwordCtrl.dispose();
    super.dispose();
  }

  void _ensureCooldownTimer() {
    final now = ref.read(appLockClockProvider)();
    final remaining = widget.keyState.remainingCooldown(now);
    if (remaining > Duration.zero && _cooldownTimer == null) {
      _cooldownTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
        if (!mounted) {
          timer.cancel();
          return;
        }
        final left =
            widget.keyState.remainingCooldown(ref.read(appLockClockProvider)());
        if (left <= Duration.zero) {
          timer.cancel();
          _cooldownTimer = null;
        }
        setState(() {});
      });
    }
  }

  Future<void> _submit() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await ref
          .read(authKeyControllerProvider.notifier)
          .unlockWithPasscode(_passwordCtrl.text);
      if (!mounted) return;
      if (res.unlocked) {
        _passwordCtrl.clear();
        return;
      }
      setState(() => _error = res.error);
      _ensureCooldownTimer();
    } on Object {
      if (!mounted) return;
      setState(() => _error = '解锁时发生异常，请重试或更换网盘密钥');
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _confirmReplaceKey() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('更换网盘密钥？'),
        content: const Text(
          '更换网盘密钥将销毁当前受密码保护的旧密钥并移除打开密码，你需要将新公钥重新绑定至服务端，确认继续吗？',
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('取消'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('销毁旧密钥并更换'),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    await ref
        .read(authKeyControllerProvider.notifier)
        .replaceKeyAndClearPasscode();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final now = ref.read(appLockClockProvider)();
    final remaining = widget.keyState.remainingCooldown(now);
    final coolingDown = remaining > Duration.zero;
    final secsLeft = (remaining.inMilliseconds / 1000).ceil();

    final isDark = ApplePalette.isDark(context);
    final accent = ApplePalette.accent(context);

    return Scaffold(
      body: Container(
        decoration: BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: isDark
                ? const <Color>[Color(0xFF000000), Color(0xFF111827)]
                : const <Color>[Color(0xFFF5F5F7), Color(0xFFEAF1FB)],
          ),
        ),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 400),
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(24),
                  child: BackdropFilter(
                    filter: ImageFilter.blur(sigmaX: 20, sigmaY: 20),
                    child: Container(
                      padding: const EdgeInsets.all(26),
                      decoration: BoxDecoration(
                        color: isDark
                            ? const Color(0xCC1C1C1E)
                            : const Color(0xD9FFFFFF),
                        borderRadius: BorderRadius.circular(24),
                        border: Border.all(
                          color: ApplePalette.hairline(context),
                          width: 0.7,
                        ),
                        boxShadow: isDark
                            ? null
                            : const <BoxShadow>[
                                BoxShadow(
                                  color: Color(0x14000000),
                                  blurRadius: 32,
                                  offset: Offset(0, 12),
                                ),
                              ],
                      ),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Center(
                            child: Container(
                              width: 64,
                              height: 64,
                              decoration: BoxDecoration(
                                color: accent.withValues(alpha: 0.12),
                                shape: BoxShape.circle,
                              ),
                              child: Icon(
                                Icons.lock_rounded,
                                size: 30,
                                color: accent,
                              ),
                            ),
                          ),
                          const SizedBox(height: 16),
                          Text(
                            '应用已锁定',
                            textAlign: TextAlign.center,
                            style: theme.textTheme.headlineSmall?.copyWith(
                              fontWeight: FontWeight.w700,
                              letterSpacing: -0.4,
                            ),
                          ),
                          const SizedBox(height: 6),
                          Text(
                            '请输入打开密码以解锁并进入私有云盘。',
                            textAlign: TextAlign.center,
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: ApplePalette.secondaryText(context),
                              height: 1.4,
                            ),
                          ),
                          const SizedBox(height: 20),
                          TextField(
                            key: const Key('app_lock_password_field'),
                            controller: _passwordCtrl,
                            obscureText: _obscure,
                            autofocus: true,
                            enableSuggestions: false,
                            autocorrect: false,
                            onSubmitted: (_) => unawaited(_submit()),
                            decoration: InputDecoration(
                              labelText: '打开密码',
                              filled: true,
                              fillColor: ApplePalette.inputBg(context),
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(12),
                                borderSide: BorderSide.none,
                              ),
                              prefixIcon: const Icon(Icons.password_rounded),
                              suffixIcon: IconButton(
                                tooltip: _obscure ? '显示' : '隐藏',
                                onPressed: () =>
                                    setState(() => _obscure = !_obscure),
                                icon: Icon(
                                  _obscure
                                      ? Icons.visibility_outlined
                                      : Icons.visibility_off_outlined,
                                ),
                              ),
                            ),
                          ),
                          if (_error != null || coolingDown) ...<Widget>[
                            const SizedBox(height: 12),
                            Text(
                              coolingDown
                                  ? '已进入安全冷却，请等待 $secsLeft 秒后重试'
                                  : _error!,
                              textAlign: TextAlign.center,
                              style: theme.textTheme.bodySmall?.copyWith(
                                color: theme.colorScheme.error,
                              ),
                            ),
                          ],
                          const SizedBox(height: 18),
                          FilledButton.icon(
                            style: FilledButton.styleFrom(
                              padding: const EdgeInsets.symmetric(vertical: 14),
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(12),
                              ),
                            ),
                            onPressed: (_busy || coolingDown) ? null : _submit,
                            icon: _busy
                                ? const SizedBox(
                                    width: 16,
                                    height: 16,
                                    child: CircularProgressIndicator(
                                      strokeWidth: 2,
                                    ),
                                  )
                                : const Icon(Icons.lock_open_rounded),
                            label: Text(
                              coolingDown ? '冷却中（${secsLeft}s）' : '解锁并进入云盘',
                            ),
                          ),
                          const SizedBox(height: 10),
                          TextButton.icon(
                            key: const Key('replace_key_clear_passcode_button'),
                            onPressed: _busy ? null : _confirmReplaceKey,
                            icon: const Icon(Icons.key_off_rounded, size: 17),
                            label: const Text(
                              '忘记密码？更换网盘密钥',
                              textAlign: TextAlign.center,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
