import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/app/apple_theme.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/auth_keys/presentation/app_lock_gate.dart';
import 'package:sftp_cloud_drive/features/auth_keys/presentation/key_setup_wizard_page.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';
import 'package:sftp_cloud_drive/features/drive/presentation/drive_page.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/device_keys_page.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/shares_page.dart';
import 'package:sftp_cloud_drive/features/preview/application/thumbnail_loader.dart';
import 'package:sftp_cloud_drive/features/settings/presentation/settings_page.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/data/share_intent_bridge.dart';
import 'package:sftp_cloud_drive/features/transfer/presentation/transfer_page.dart';
import 'package:sftp_cloud_drive/features/transfer/presentation/widgets/share_upload_sheet.dart';

class CloudDriveApp extends ConsumerWidget {
  const CloudDriveApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final appThemeMode = ref.watch(
      settingsControllerProvider.select(
        (asyncVal) => asyncVal.value?.themeMode ?? AppThemeMode.system,
      ),
    );
    final materialThemeMode = switch (appThemeMode) {
      AppThemeMode.system => ThemeMode.system,
      AppThemeMode.light => ThemeMode.light,
      AppThemeMode.dark => ThemeMode.dark,
    };
    return MaterialApp(
      navigatorKey: ref.watch(rootNavigatorKeyProvider),
      title: AppDefaults.appName,
      debugShowCheckedModeBanner: false,
      theme: buildAppleLightTheme(),
      darkTheme: buildAppleDarkTheme(),
      themeMode: materialThemeMode,
      builder: (context, child) => AppLockGate(
        onLifecycleChanged: (lifecycleState) {
          final monitor = ref.read(connectivityMonitorProvider);
          if (lifecycleState == AppLifecycleState.paused) {
            monitor.pausePolling();
          } else if (lifecycleState == AppLifecycleState.resumed) {
            monitor.resumePolling();
          }
        },
        child: child ?? const SizedBox.shrink(),
      ),
      home: const CloudDriveRootShell(),
    );
  }
}

/// Top-level shell enforcing passcode-encrypted key lock, Keystore error
/// recovery, upgrade-safe onboarding bypass, identity-change isolation, and
/// default-collapsed sidebar navigation on both phone (`Drawer`) and tablet (`Rail`).
class CloudDriveRootShell extends ConsumerStatefulWidget {
  const CloudDriveRootShell({
    this.autoConnectOnReady = true,
    this.enableShareIntentListener = true,
    this.enableConnectivityMonitor = true,
    super.key,
  });

  final bool autoConnectOnReady;
  final bool enableShareIntentListener;
  final bool enableConnectivityMonitor;

  @override
  ConsumerState<CloudDriveRootShell> createState() =>
      _CloudDriveRootShellState();
}

class _CloudDriveRootShellState extends ConsumerState<CloudDriveRootShell> {
  final GlobalKey<ScaffoldState> _phoneScaffoldKey = GlobalKey<ScaffoldState>();
  final ShareIntentBridge _shareBridge = ShareIntentBridge();
  Timer? _networkDebounceTimer;
  int _tabIndex = 0;

  /// Sidebar starts collapsed on BOTH tablet and phone for full-screen preview.
  bool _isSidebarExpanded = false;
  bool _isPhoneDrawerOpen = false;

  bool _initialConnectTriggered = false;
  bool _rootLoadedOnce = false;
  bool _rootLoadedSucceeded = false;
  String _rootLoadedIdentityKey = '';
  bool _rootRefreshInFlight = false;
  String _rootRefreshInFlightIdentity = '';
  int _rootRefreshInFlightEpoch = -1;
  bool _shareInitialized = false;
  bool _connectivityInitialized = false;
  bool _enteredWizardWithoutKey = false;
  bool _autoCompletedOnboarding = false;
  final List<SharedLocalFile> _pendingShareFiles = <SharedLocalFile>[];
  int _sessionEpoch = 0;
  bool _connectInFlight = false;
  bool _reconnectPending = false;
  bool _identityReconnectQueued = false;

  @override
  void dispose() {
    _networkDebounceTimer?.cancel();
    if (_shareInitialized) {
      _shareBridge.dispose();
    }
    super.dispose();
  }

  void _initShareBridgeIfNeeded() {
    if (!widget.enableShareIntentListener || _shareInitialized) return;
    _shareInitialized = true;
    _shareBridge.listenForSharedFiles((files) {
      unawaited(_presentShareUploadDialog(files));
    });
    unawaited(
      _shareBridge.markReadyAndConsumeInitial().then((files) {
        if (files.isNotEmpty && mounted) {
          unawaited(_presentShareUploadDialog(files));
        }
      }),
    );
  }

  void _initConnectivityMonitorIfNeeded() {
    if (!widget.enableConnectivityMonitor || _connectivityInitialized) return;
    _connectivityInitialized = true;
    final monitor = ref.read(connectivityMonitorProvider);
    unawaited(
      monitor.start((_) {
        _scheduleReconnectOnNetworkChange();
      }),
    );
  }

  void _scheduleReconnectOnNetworkChange() {
    _networkDebounceTimer?.cancel();
    _networkDebounceTimer = Timer(AppDefaults.networkChangeDebounce, () {
      if (!mounted) return;
      final keyState = ref.read(authKeyControllerProvider).value;
      if (keyState == null || keyState.isLocked || keyState.pqcBundle == null) {
        return;
      }
      unawaited(
        ref
            .read(driveGatewayAdapterProvider)
            .handleNetworkOrIpChange()
            .catchError((_) => ref.read(driveGatewayAdapterProvider).routeSnapshot),
      );
    });
  }

  String _expectedGatewayIdentityKey() {
    final settings = ref.read(settingsControllerProvider).value;
    final keyState = ref.read(authKeyControllerProvider).value;
    if (settings == null || keyState == null || keyState.isLocked) return '';
    final spki = settings.pqcServerSpkiSha256.trim().toLowerCase();
    final keyId = keyState.pqcBundle?.keyId.trim().toLowerCase() ?? '';
    if (spki.isEmpty || keyId.isEmpty) return '';
    return '$spki|$keyId';
  }

  Future<void> _refreshRootForIdentity(String identityKey) async {
    final epochBefore = _sessionEpoch;
    if (_rootRefreshInFlight &&
        _rootRefreshInFlightIdentity == identityKey &&
        _rootRefreshInFlightEpoch == epochBefore) {
      return;
    }
    _rootRefreshInFlight = true;
    _rootRefreshInFlightIdentity = identityKey;
    _rootRefreshInFlightEpoch = epochBefore;
    _rootLoadedOnce = true;
    _rootLoadedIdentityKey = identityKey;
    _rootLoadedSucceeded = false;
    try {
      await ref.read(driveControllerProvider.notifier).refresh();
      if (!mounted || epochBefore != _sessionEpoch) return;
      final drive = ref.read(driveControllerProvider);
      if (drive.errorMessage == null && !drive.isLoading) {
        _rootLoadedSucceeded = true;
      }
    } finally {
      if (_rootRefreshInFlightIdentity == identityKey &&
          _rootRefreshInFlightEpoch == epochBefore) {
        _rootRefreshInFlight = false;
        _rootRefreshInFlightIdentity = '';
        _rootRefreshInFlightEpoch = -1;
      }
    }
  }

  Future<void> _connectAndLoadRoot() async {
    if (!mounted) return;
    if (_connectInFlight) {
      _reconnectPending = true;
      return;
    }
    _connectInFlight = true;
    try {
      do {
        _reconnectPending = false;
        final myEpoch = _sessionEpoch;
        try {
          final settings = await ref.read(settingsControllerProvider.future);
          if (!mounted) return;
          if (myEpoch != _sessionEpoch) {
            _reconnectPending = true;
            continue;
          }
          final keyState = ref.read(authKeyControllerProvider).value;
          if (keyState == null || keyState.isLocked) return;
          final effectiveSettings =
              ref.read(settingsControllerProvider).value ?? settings;
          if (keyState.pqcBundle == null ||
              effectiveSettings.pqcServerSpkiSha256.isEmpty) {
            // Upgraded v1.1.0 users may not yet have enrolled a PQC bundle or
            // SERVER_SPKI_SHA256; stay disconnected gracefully without crashing.
            return;
          }
          final wan = effectiveSettings.effectiveWanEndpoint;
          final mldsaPin = effectiveSettings.pqcServerMldsa65Sha256;
          final gateway = ref.read(driveGatewayAdapterProvider);
          final snap = await gateway.connect(
            wanEndpoint: wan.isEmpty ? null : wan,
            lanEndpoints: effectiveSettings.cachedLanEndpoints,
            serverSpkiSha256: effectiveSettings.pqcServerSpkiSha256,
            expectedServerMldsa65Sha256: mldsaPin.isEmpty ? null : mldsaPin,
            proxyMode: effectiveSettings.networkProxyMode,
          );
          if (!mounted) return;
          if (myEpoch != _sessionEpoch) {
            // A lock or newer identity switch occurred while connect() was in flight.
            final lockFuture = gateway.lockAndZeroize();
            final stopFuture = gateway.stopAllPreviewStreams();
            try {
              await stopFuture;
            } on Object {
              // Best-effort post-revocation teardown.
            }
            try {
              await lockFuture;
            } on Object {
              // Best-effort post-revocation teardown.
            }
            if (mounted) {
              ref.read(createdShareUrlCacheProvider.notifier).clear();
              ref.read(thumbnailLoaderProvider).invalidateForIdentityChange();
              ref
                  .read(transferControllerProvider.notifier)
                  .invalidateForIdentityChange();
              ref.read(driveControllerProvider.notifier).resetForIdentityChange();
            }
            _rootLoadedOnce = false;
            _rootLoadedSucceeded = false;
            _rootLoadedIdentityKey = '';
            continue;
          }
          final expectedId = _expectedGatewayIdentityKey();
          final drive = ref.read(driveControllerProvider);
          if (snap.isConnected &&
              expectedId.isNotEmpty &&
              snap.identityKey.trim().toLowerCase() == expectedId &&
              (!_rootLoadedSucceeded ||
                  _rootLoadedIdentityKey != snap.identityKey ||
                  drive.errorMessage != null)) {
            await _refreshRootForIdentity(snap.identityKey);
          }
        } on Object {
          // Connection failure is published via `gatewayRouteSnapshotProvider`.
        }
      } while (_reconnectPending && mounted);
    } finally {
      _connectInFlight = false;
    }
  }

  Future<void> _revokeSessionState() async {
    _sessionEpoch++;
    if (!mounted) return;
    final gateway = ref.read(driveGatewayAdapterProvider);
    // Invoke lockAndZeroize synchronously before awaiting so its internal
    // `_locked = true` / `_epoch++` / `_securityGeneration++` take effect immediately.
    final lockFuture = gateway.lockAndZeroize();
    final stopFuture = gateway.stopAllPreviewStreams();
    try {
      ref.read(rootNavigatorKeyProvider).currentState?.popUntil((r) => r.isFirst);
      ref.read(createdShareUrlCacheProvider.notifier).clear();
      try {
        await stopFuture;
      } on Object {
        // Isolate stream-stop failure so remaining revocation steps always run.
      }
      try {
        await lockFuture;
      } on Object {
        // Isolate zeroize failure so UI/controller caches are always cleared.
      }
    } finally {
      if (mounted) {
        ref.read(thumbnailLoaderProvider).invalidateForIdentityChange();
        ref
            .read(transferControllerProvider.notifier)
            .invalidateForIdentityChange();
        ref.read(driveControllerProvider.notifier).resetForIdentityChange();
      }
      _rootLoadedOnce = false;
      _rootLoadedSucceeded = false;
      _rootLoadedIdentityKey = '';
    }
  }

  Future<void> _handleIdentityChangedReconnect() async {
    // Always invalidate the active generation AND revoke the active gateway
    // synchronously so A->B->C can never publish B's connected snapshot.
    _sessionEpoch++;
    _reconnectPending = true;
    _rootLoadedOnce = false;
    _rootLoadedSucceeded = false;
    _rootLoadedIdentityKey = '';
    if (_identityReconnectQueued) {
      if (mounted) {
        final gateway = ref.read(driveGatewayAdapterProvider);
        unawaited(gateway.lockAndZeroize().catchError((_) {}));
        unawaited(gateway.stopAllPreviewStreams().catchError((_) {}));
        ref.read(createdShareUrlCacheProvider.notifier).clear();
        ref.read(thumbnailLoaderProvider).invalidateForIdentityChange();
        ref
            .read(transferControllerProvider.notifier)
            .invalidateForIdentityChange();
        ref.read(driveControllerProvider.notifier).resetForIdentityChange();
      }
      return;
    }
    _identityReconnectQueued = true;
    try {
      await _revokeSessionState();
      if (mounted) {
        await _connectAndLoadRoot();
      }
    } finally {
      _identityReconnectQueued = false;
      if (_reconnectPending && mounted && !_connectInFlight) {
        unawaited(_connectAndLoadRoot());
      }
    }
  }

  Future<void> _handleLockedRevocation() async {
    _initialConnectTriggered = false;
    _reconnectPending = false;
    await _revokeSessionState();
  }

  Future<void> _handleSelfKeyRevoked() async {
    // Keep `_initialConnectTriggered = true` so the revoked key does not
    // automatically reconnect in a tight loop on rebuild.
    _initialConnectTriggered = true;
    _reconnectPending = false;
    await _revokeSessionState();
  }

  void _flushPendingShareFilesIfReady() {
    if (_pendingShareFiles.isEmpty || !mounted) return;
    final keyState = ref.read(authKeyControllerProvider).value;
    if (keyState == null ||
        keyState.isLocked ||
        (keyState.pqcBundle == null && keyState.identity == null)) {
      return;
    }
    final batch = List<SharedLocalFile>.from(_pendingShareFiles);
    _pendingShareFiles.clear();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        unawaited(_presentShareUploadDialog(batch));
      }
    });
  }

  Future<void> _handleEndpointOrProxyReconnect() async {
    if (mounted) {
      await _connectAndLoadRoot();
    }
  }

  Future<void> _presentShareUploadDialog(List<SharedLocalFile> files) async {
    if (!mounted || files.isEmpty) return;
    final keyState = ref.read(authKeyControllerProvider).value;
    if (keyState == null ||
        keyState.isLocked ||
        (keyState.pqcBundle == null && keyState.identity == null)) {
      _pendingShareFiles.addAll(files);
      return;
    }
    final settings =
        ref.read(settingsControllerProvider).value ?? const SftpSettings();
    final activeGatewayId =
        ref.read(driveGatewayAdapterProvider).routeSnapshot.identityKey;
    final fallbackKeyId =
        keyState.pqcBundle?.keyId ?? keyState.identity?.fingerprintSha256;
    final expectedIdentityKey = activeGatewayId.isNotEmpty
        ? activeGatewayId
        : composeConnectionIdentityKey(settings, fallbackKeyId);
    final driveCtrl = ref.read(driveControllerProvider.notifier);
    final currentPath = ref.read(driveControllerProvider).currentPath;
    final targetDir = await showDialog<String>(
      context: context,
      builder: (_) => ShareUploadDialog(
        files: files,
        initialTargetDir: currentPath,
        loadDirectory: driveCtrl.listDirectorySilently,
        showHiddenFiles: settings.showHiddenFiles,
      ),
    );
    if (targetDir == null || !mounted) {
      unawaited(
        _shareBridge.releaseStagedFiles(files.map((f) => f.localPath).toList()),
      );
      return;
    }

    final transferCtrl = ref.read(transferControllerProvider.notifier);
    final usedNames = <String>{};
    final rejectedPaths = <String>[];
    for (final file in files) {
      final uniqueName = deduplicateFileName(file.displayName, usedNames);
      try {
        await transferCtrl.enqueueUpload(
          localPath: file.localPath,
          targetRemoteDir: targetDir,
          overrideFileName: uniqueName,
          deleteLocalSourceOnFinish: true,
          expectedIdentityKey: expectedIdentityKey,
        );
      } on Object catch (err) {
        rejectedPaths.add(file.localPath);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('加入上传队列失败（${file.displayName}）：$err')),
          );
        }
      }
    }
    if (rejectedPaths.isNotEmpty) {
      unawaited(_shareBridge.releaseStagedFiles(rejectedPaths));
    }
    if (!mounted) return;
    _selectTab(1);
  }

  void _selectTab(int idx) {
    if (idx != 0 && ref.read(driveControllerProvider).isInspectorVisible) {
      ref.read(driveControllerProvider.notifier).setInspectorVisible(false);
    }
    setState(() => _tabIndex = idx);
    if (idx == 0 && !_rootLoadedOnce && widget.autoConnectOnReady) {
      unawaited(_connectAndLoadRoot());
    }
  }

  void _toggleTabletSidebar() {
    setState(() => _isSidebarExpanded = !_isSidebarExpanded);
  }

  void _openPhoneDrawer() {
    _phoneScaffoldKey.currentState?.openDrawer();
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<AsyncValue<AuthKeyState>>(authKeyControllerProvider, (prev, next) {
      final prevLocked = prev?.value?.isLocked ?? false;
      final nextLocked = next.value?.isLocked ?? false;
      final prevHasUnlocked = (prev?.value?.pqcBundle != null) ||
          (prev?.value?.identity != null);
      final nextHasUnlocked = (next.value?.pqcBundle != null) ||
          (next.value?.identity != null);
      final prevKeyId =
          prev?.value?.pqcBundle?.keyId ?? prev?.value?.identity?.fingerprintSha256;
      final nextKeyId =
          next.value?.pqcBundle?.keyId ?? next.value?.identity?.fingerprintSha256;

      if (!prevLocked && nextLocked) {
        unawaited(_handleLockedRevocation());
      } else if (prevLocked && !nextLocked && nextHasUnlocked) {
        if (widget.autoConnectOnReady) {
          _initialConnectTriggered = true;
          unawaited(_connectAndLoadRoot());
        }
        _flushPendingShareFilesIfReady();
      } else if (prevHasUnlocked && !nextHasUnlocked && !nextLocked) {
        unawaited(_handleLockedRevocation());
      } else if (prevHasUnlocked &&
          nextHasUnlocked &&
          prevKeyId != null &&
          nextKeyId != null &&
          prevKeyId != nextKeyId) {
        final curSettings = ref.read(settingsControllerProvider).value;
        final spki = curSettings?.pqcServerSpkiSha256 ?? '';
        final mldsa = curSettings?.pqcServerMldsa65Sha256 ?? '';
        final isInPlaceRotation = ref
            .read(authKeyControllerProvider.notifier)
            .isInPlaceRotatedKey(nextKeyId);
        if (isInPlaceRotation) {
          ref
              .read(authKeyControllerProvider.notifier)
              .clearInPlaceRotatedKey(nextKeyId);
        }
        final isPendingPairing = ref
            .read(settingsControllerProvider.notifier)
            .isPairedTransitionMatching(
              spkiSha256: spki,
              mldsa65Sha256: mldsa,
              oldKeyId: prevKeyId,
              keyId: nextKeyId,
            );
        if (!isInPlaceRotation && !isPendingPairing) {
          unawaited(_handleIdentityChangedReconnect());
        }
      }
    });

    ref.listen<AsyncValue<SftpSettings>>(settingsControllerProvider, (prev, next) {
      final prevSpki = prev?.value?.pqcServerSpkiSha256;
      final nextSpki = next.value?.pqcServerSpkiSha256;
      final prevMldsa = prev?.value?.pqcServerMldsa65Sha256;
      final nextMldsa = next.value?.pqcServerMldsa65Sha256;
      if (prevSpki != null &&
          nextSpki != null &&
          (prevSpki != nextSpki || prevMldsa != nextMldsa)) {
        final settingsCtrl = ref.read(settingsControllerProvider.notifier);
        final isPairedTransition = settingsCtrl.isPairedTransitionMatching(
          spkiSha256: nextSpki,
          mldsa65Sha256: nextMldsa ?? '',
        );
        if (!isPairedTransition) {
          unawaited(_handleIdentityChangedReconnect());
        }
      }
    });

    return _buildUnlockedShell(context);
  }

  Widget _buildUnlockedShell(BuildContext context) {
    final keyAsync = ref.watch(authKeyControllerProvider);
    final settingsAsync = ref.watch(settingsControllerProvider);

    ref.listen<AsyncValue<GatewayRouteSnapshot>>(gatewayRouteSnapshotProvider,
        (previous, next) {
      final prevConnected = previous?.value?.isConnected ?? false;
      final nextSnap = next.value;
      final nextConnected = nextSnap?.isConnected ?? false;
      final nextId = nextSnap?.identityKey ?? '';
      final expectedId = _expectedGatewayIdentityKey();
      if (!nextConnected ||
          expectedId.isEmpty ||
          nextId.trim().toLowerCase() != expectedId) {
        return;
      }
      if (!prevConnected || nextId != _rootLoadedIdentityKey) {
        final drive = ref.read(driveControllerProvider);
        if (!_rootLoadedSucceeded ||
            _rootLoadedIdentityKey != nextId ||
            drive.errorMessage != null ||
            (drive.entries.isEmpty && !drive.isLoading)) {
          unawaited(_refreshRootForIdentity(nextId));
        }
      }
    });

    if (keyAsync.isLoading || settingsAsync.isLoading) {
      return const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
    }

    if (keyAsync.hasError) {
      return Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Icon(
                  Icons.gpp_bad_outlined,
                  size: 48,
                  color: Theme.of(context).colorScheme.error,
                ),
                const SizedBox(height: 12),
                Text(
                  keyAsync.error.toString(),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 16),
                Wrap(
                  spacing: 12,
                  children: <Widget>[
                    FilledButton(
                      onPressed: () => ref.invalidate(authKeyControllerProvider),
                      child: const Text('重试读取'),
                    ),
                    OutlinedButton(
                      onPressed: () async {
                        final confirm = await showDialog<bool>(
                          context: context,
                          builder: (ctx) => AlertDialog(
                            title: const Text('确认重置本机密钥？'),
                            content: const Text(
                              '重置将删除损坏的 Keystore 条目（含加密信封与打开密码）并重新进入初始化向导。',
                            ),
                            actions: <Widget>[
                              TextButton(
                                onPressed: () => Navigator.of(ctx).pop(false),
                                child: const Text('取消'),
                              ),
                              FilledButton(
                                onPressed: () => Navigator.of(ctx).pop(true),
                                child: const Text('重置'),
                              ),
                            ],
                          ),
                        );
                        if (confirm == true) {
                          await ref
                              .read(authKeyControllerProvider.notifier)
                              .replaceKeyAndClearPasscode();
                        }
                      },
                      child: const Text('重置密钥'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      );
    }

    final settings = settingsAsync.value ?? const SftpSettings();
    final keyState = keyAsync.requireValue;

    if (!keyState.hasAnyKey) {
      _enteredWizardWithoutKey = true;
    } else if (!settings.onboardingCompleted &&
        !_enteredWizardWithoutKey &&
        !_autoCompletedOnboarding) {
      _autoCompletedOnboarding = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          unawaited(
            ref
                .read(settingsControllerProvider.notifier)
                .markOnboardingCompleted(true),
          );
        }
      });
    }

    final shouldShowWizard = !keyState.hasAnyKey || _enteredWizardWithoutKey;
    if (shouldShowWizard) {
      return KeySetupWizardPage(
        initialSettings: settings,
        existingPqcBundle: keyState.pqcBundle,
        onCompleted: () {
          setState(() {
            _enteredWizardWithoutKey = false;
            _initialConnectTriggered = true;
            _rootLoadedOnce = false;
            _rootLoadedSucceeded = false;
            _rootLoadedIdentityKey = '';
            _tabIndex = 0;
          });
          if (widget.autoConnectOnReady && !_identityReconnectQueued) {
            final gateway = ref.read(driveGatewayAdapterProvider);
            final expectedId = _expectedGatewayIdentityKey();
            if (gateway.routeSnapshot.isConnected &&
                expectedId.isNotEmpty &&
                gateway.routeSnapshot.identityKey.trim().toLowerCase() ==
                    expectedId) {
              unawaited(_refreshRootForIdentity(gateway.routeSnapshot.identityKey));
            } else {
              unawaited(_connectAndLoadRoot());
            }
          }
          _flushPendingShareFilesIfReady();
        },
      );
    }

    if (keyState.pqcBundle == null && keyState.identity == null) {
      return const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
    }

    _initShareBridgeIfNeeded();
    _initConnectivityMonitorIfNeeded();

    if (widget.autoConnectOnReady && !_initialConnectTriggered) {
      _initialConnectTriggered = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          unawaited(_connectAndLoadRoot());
        }
      });
    }
    _flushPendingShareFilesIfReady();

    final width = MediaQuery.sizeOf(context).width;
    final isTablet = width >= AppDefaults.tabletBreakpointDp;
    final toggleHandler = isTablet ? _toggleTabletSidebar : _openPhoneDrawer;

    final pages = <Widget>[
      DrivePage(
        isTablet: isTablet,
        isSidebarExpanded: isTablet && _isSidebarExpanded,
        onToggleSidebar: toggleHandler,
        onOpenTransfers: isTablet ? null : () => _selectTab(1),
        onReconnect: () => unawaited(_connectAndLoadRoot()),
      ),
      TransferPage(
        isSidebarExpanded: isTablet && _isSidebarExpanded,
        onToggleSidebar: toggleHandler,
      ),
      SharesPage(
        isSidebarExpanded: isTablet && _isSidebarExpanded,
        onToggleSidebar: toggleHandler,
      ),
      DeviceKeysPage(
        isSidebarExpanded: isTablet && _isSidebarExpanded,
        onToggleSidebar: toggleHandler,
        onSelfKeyDeleted: () => unawaited(_handleSelfKeyRevoked()),
      ),
      SettingsPage(
        isSidebarExpanded: isTablet && _isSidebarExpanded,
        onToggleSidebar: toggleHandler,
        onIdentityChangedReconnect: () =>
            unawaited(_handleIdentityChangedReconnect()),
        onEndpointOrProxyChangedReconnect: () =>
            unawaited(_handleEndpointOrProxyReconnect()),
        onSelfKeyDeleted: () => unawaited(_handleSelfKeyRevoked()),
      ),
    ];

    final drivePath = ref.watch(
      driveControllerProvider.select((s) => s.currentPath),
    );
    final isInspectorOpen = ref.watch(
      driveControllerProvider.select((s) => s.isInspectorVisible),
    );
    final drawerOpen = !isTablet && _isPhoneDrawerOpen;
    final sidebarOpen = isTablet && _isSidebarExpanded;
    final inspectorOpen = isTablet && _tabIndex == 0 && isInspectorOpen;
    final canSystemPop = !drawerOpen &&
        !sidebarOpen &&
        !inspectorOpen &&
        _tabIndex == 0 &&
        drivePath == AppDefaults.remoteRootPath;

    void handleTieredBack() {
      if (!isTablet && (_phoneScaffoldKey.currentState?.isDrawerOpen ?? false)) {
        _phoneScaffoldKey.currentState?.closeDrawer();
        return;
      }
      if (isTablet &&
          _tabIndex == 0 &&
          ref.read(driveControllerProvider).isInspectorVisible) {
        ref.read(driveControllerProvider.notifier).setInspectorVisible(false);
        return;
      }
      if (_tabIndex != 0) {
        // Return to drive tab while strictly preserving last visited currentPath.
        setState(() => _tabIndex = 0);
        return;
      }
      if (isTablet && _isSidebarExpanded) {
        setState(() => _isSidebarExpanded = false);
        return;
      }
      final currentPath = ref.read(driveControllerProvider).currentPath;
      if (currentPath != AppDefaults.remoteRootPath) {
        unawaited(ref.read(driveControllerProvider.notifier).navigateUp());
      }
    }

    final Widget shellScaffold;
    if (isTablet) {
      shellScaffold = Scaffold(
        body: Row(
          children: <Widget>[
            if (_isSidebarExpanded) ...<Widget>[
              NavigationRail(
                selectedIndex: _tabIndex,
                onDestinationSelected: _selectTab,
                labelType: NavigationRailLabelType.all,
                leading: IconButton(
                  tooltip: '收起侧边栏',
                  onPressed: _toggleTabletSidebar,
                  icon: const Icon(Icons.menu_open_rounded),
                ),
                destinations: const <NavigationRailDestination>[
                  NavigationRailDestination(
                    icon: Icon(Icons.cloud_outlined),
                    selectedIcon: Icon(Icons.cloud_rounded),
                    label: Text('云盘'),
                  ),
                  NavigationRailDestination(
                    icon: Icon(Icons.swap_vert_outlined),
                    selectedIcon: Icon(Icons.swap_vert_rounded),
                    label: Text('传输'),
                  ),
                  NavigationRailDestination(
                    icon: Icon(Icons.link_outlined),
                    selectedIcon: Icon(Icons.link_rounded),
                    label: Text('分享'),
                  ),
                  NavigationRailDestination(
                    icon: Icon(Icons.devices_outlined),
                    selectedIcon: Icon(Icons.devices_rounded),
                    label: Text('密钥'),
                  ),
                  NavigationRailDestination(
                    icon: Icon(Icons.settings_outlined),
                    selectedIcon: Icon(Icons.settings_rounded),
                    label: Text('设置'),
                  ),
                ],
              ),
              const VerticalDivider(width: 1),
            ],
            Expanded(
              child: IndexedStack(
                index: _tabIndex,
                children: pages,
              ),
            ),
          ],
        ),
      );
    } else {
      shellScaffold = Scaffold(
      key: _phoneScaffoldKey,
      onDrawerChanged: (isOpened) {
        if (_isPhoneDrawerOpen != isOpened && mounted) {
          setState(() => _isPhoneDrawerOpen = isOpened);
        }
      },
      drawer: Drawer(
        child: SafeArea(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 16, 12, 12),
                child: Row(
                  children: <Widget>[
                    Icon(
                      Icons.cloud_sync_rounded,
                      color: Theme.of(context).colorScheme.primary,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        AppDefaults.appName,
                        style: Theme.of(context).textTheme.titleMedium?.copyWith(
                              fontWeight: FontWeight.w700,
                            ),
                      ),
                    ),
                    IconButton(
                      tooltip: '收起侧边栏',
                      onPressed: () => Navigator.of(context).pop(),
                      icon: const Icon(Icons.close_rounded),
                    ),
                  ],
                ),
              ),
              const Divider(height: 1),
              ListTile(
                selected: _tabIndex == 0,
                leading: const Icon(Icons.cloud_outlined),
                title: const Text('云盘'),
                onTap: () {
                  Navigator.of(context).pop();
                  _selectTab(0);
                },
              ),
              ListTile(
                selected: _tabIndex == 1,
                leading: const Icon(Icons.swap_vert_outlined),
                title: const Text('传输'),
                onTap: () {
                  Navigator.of(context).pop();
                  _selectTab(1);
                },
              ),
              ListTile(
                selected: _tabIndex == 2,
                leading: const Icon(Icons.link_outlined),
                title: const Text('分享'),
                onTap: () {
                  Navigator.of(context).pop();
                  _selectTab(2);
                },
              ),
              ListTile(
                selected: _tabIndex == 3,
                leading: const Icon(Icons.devices_outlined),
                title: const Text('密钥'),
                onTap: () {
                  Navigator.of(context).pop();
                  _selectTab(3);
                },
              ),
              ListTile(
                selected: _tabIndex == 4,
                leading: const Icon(Icons.settings_outlined),
                title: const Text('设置'),
                onTap: () {
                  Navigator.of(context).pop();
                  _selectTab(4);
                },
              ),
            ],
          ),
        ),
      ),
      body: IndexedStack(
        index: _tabIndex,
        children: pages,
      ),
    );
    }

    return PopScope<Object?>(
      key: const Key('root_shell_pop_scope'),
      canPop: canSystemPop,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) {
          handleTieredBack();
        }
      },
      child: shellScaffold,
    );
  }
}
