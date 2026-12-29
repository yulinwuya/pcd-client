import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/connectivity_monitor.dart';
import 'package:sftp_cloud_drive/features/connection/data/dartssh2_sftp_connector.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/connection/domain/adaptive_connection_manager.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/gateway/data/unavailable_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/pairing/data/device_security_bridge.dart';
import 'package:sftp_cloud_drive/features/pqc_core/data/pcd_pqc_ffi.dart';
import 'package:sftp_cloud_drive/features/preview/data/local_loopback_range_proxy.dart';

final Provider<GlobalKey<NavigatorState>> rootNavigatorKeyProvider =
    Provider<GlobalKey<NavigatorState>>((ref) => GlobalKey<NavigatorState>());

final Provider<SettingsRepository> settingsRepositoryProvider =
    Provider<SettingsRepository>((ref) => SettingsRepository());

final AsyncNotifierProvider<SettingsController, SftpSettings>
    settingsControllerProvider =
    AsyncNotifierProvider<SettingsController, SftpSettings>(
  SettingsController.new,
);

/// Manages persisted settings with field-level repository writes so background
/// LAN cache updates never overwrite concurrent user configuration edits.
final class SettingsController extends AsyncNotifier<SftpSettings> {
  Future<void> _serial = Future<void>.value();
  ({String spki, String mldsa, String oldKeyId, String newKeyId})?
      _pendingPairedTransition;
  bool _pairingTxActive = false;

  bool tryAcquirePairingTransaction() {
    if (_pairingTxActive) return false;
    _pairingTxActive = true;
    return true;
  }

  void releasePairingTransaction() {
    _pairingTxActive = false;
  }

  bool isPairedTransitionMatching({
    required String spkiSha256,
    required String mldsa65Sha256,
    String? oldKeyId,
    String? keyId,
  }) {
    final t = _pendingPairedTransition;
    if (t == null) return false;
    final spkiMatch = t.spki == spkiSha256.trim().toLowerCase();
    final mldsaMatch = t.mldsa == mldsa65Sha256.trim().toLowerCase();
    final oldMatch = oldKeyId == null ||
        oldKeyId.trim().isEmpty ||
        t.oldKeyId == oldKeyId.trim().toLowerCase();
    final keyMatch = keyId == null ||
        keyId.trim().isEmpty ||
        t.newKeyId == keyId.trim().toLowerCase();
    return spkiMatch && mldsaMatch && oldMatch && keyMatch;
  }

  void clearPairedTransition() {
    _pendingPairedTransition = null;
  }

  Future<T> _runSerialized<T>(Future<T> Function() action) {
    final prev = _serial;
    final completer = Completer<void>();
    _serial = completer.future;
    return prev.then((_) => action()).whenComplete(completer.complete);
  }

  @override
  Future<SftpSettings> build() async {
    return ref.watch(settingsRepositoryProvider).loadSettings();
  }

  Future<SftpSettings> _requireLoadedSettings() async {
    if (state.hasError) {
      throw StateError('设置加载失败，已拒绝覆盖现有配置：${state.error}');
    }
    return state.hasValue ? state.requireValue : await future;
  }

  Future<void> updateConnectionConfig({
    required String username,
    required String expectedHostKeyFingerprint,
    String? frpEndpoint,
    List<String>? lanEndpoints,
    bool? onboardingCompleted,
    NetworkProxyMode? networkProxyMode,
    String? customProxy,
    String? pqcServerSpkiSha256,
    String? pqcServerMldsa65Sha256,
    String? pqcWanEndpoint,
  }) =>
      _runSerialized(() async {
        final current = await _requireLoadedSettings();
        final repo = ref.read(settingsRepositoryProvider);
        final savedLanEndpoints = await repo.saveConnectionConfig(
          username: username,
          expectedHostKeyFingerprint: expectedHostKeyFingerprint,
          frpEndpoint: frpEndpoint,
          lanEndpoints: lanEndpoints,
          onboardingCompleted: onboardingCompleted,
          networkProxyMode: networkProxyMode,
          customProxy: customProxy,
          pqcServerSpkiSha256: pqcServerSpkiSha256,
          pqcServerMldsa65Sha256: pqcServerMldsa65Sha256,
          pqcWanEndpoint: pqcWanEndpoint,
        );
        state = AsyncData<SftpSettings>(
          current.copyWith(
            username: username.trim(),
            frpEndpoint: frpEndpoint?.trim() ?? current.frpEndpoint,
            expectedHostKeyFingerprint: expectedHostKeyFingerprint.trim(),
            onboardingCompleted:
                onboardingCompleted ?? current.onboardingCompleted,
            networkProxyMode: networkProxyMode ?? current.networkProxyMode,
            customProxy: customProxy?.trim() ?? current.customProxy,
            cachedLanEndpoints: savedLanEndpoints,
            pqcServerSpkiSha256:
                pqcServerSpkiSha256?.trim().toLowerCase() ??
                    current.pqcServerSpkiSha256,
            pqcServerMldsa65Sha256:
                pqcServerMldsa65Sha256?.trim().toLowerCase() ??
                    current.pqcServerMldsa65Sha256,
            pqcWanEndpoint: pqcWanEndpoint?.trim() ?? current.pqcWanEndpoint,
            hasExplicitPqcWan:
                pqcWanEndpoint != null ? true : current.hasExplicitPqcWan,
          ),
        );
      });

  /// Adds a user-entered LAN endpoint (supports both `IP:port` and `domain:port`).
  Future<bool> addLanCacheEndpoint(String rawEndpoint) => _runSerialized(() async {
        final parsed = EndpointAddress.tryParse(rawEndpoint);
        if (parsed == null || !parsed.isValidUserLanEndpoint) return false;
        final current = await _requireLoadedSettings();
        final merged = EndpointAddress.mergeLanCacheEndpoints(
          existing: <String>[...current.cachedLanEndpoints, parsed.toAddressString()],
        );
        await ref.read(settingsRepositoryProvider).saveCachedLanEndpoints(merged);
        state = AsyncData<SftpSettings>(
          current.copyWith(cachedLanEndpoints: List<String>.unmodifiable(merged)),
        );
        return true;
      });

  Future<void> removeLanCacheEndpoint(String endpoint) => _runSerialized(() async {
        final current = await _requireLoadedSettings();
        final next = current.cachedLanEndpoints
            .where((e) => e.toLowerCase() != endpoint.toLowerCase())
            .toList(growable: false);
        await ref.read(settingsRepositoryProvider).saveCachedLanEndpoints(next);
        state = AsyncData<SftpSettings>(
          current.copyWith(cachedLanEndpoints: List<String>.unmodifiable(next)),
        );
      });

  Future<SftpSettings> loadCurrentSettings() => _requireLoadedSettings();

  /// Merges QR LAN endpoints ahead of manual entries (keeping up to 16 total),
  /// saves synced provenance for actually retained QR entries, and suppresses
  /// destructive reconnect for this exact paired transition.
  Future<({SftpSettings prevSettings, List<String> prevSynced})>
      savePairingConfig({
    required String wanEndpoint,
    required List<String> qrLanEndpoints,
    required String serverSpkiSha256,
    required String serverMldsa65Sha256,
    String? expectedOldKeyId,
    required String expectedNewKeyId,
    required NetworkProxyMode proxyMode,
    bool allowLoopbackForTesting = false,
  }) =>
          _runSerialized(() async {
            final latest = await _requireLoadedSettings();
            final repo = ref.read(settingsRepositoryProvider);
            final prevSynced = await repo.loadSyncedLanEndpoints();
            final prevSyncedLower = prevSynced.map((e) => e.trim().toLowerCase()).toSet();
            final normSpki = serverSpkiSha256.trim().toLowerCase();
            final normMldsa = serverMldsa65Sha256.trim().toLowerCase();
            final manual = latest.cachedLanEndpoints
                .where((e) => !prevSyncedLower.contains(e.toLowerCase()))
                .toList(growable: false);
            final manualLower = manual.map((e) => e.toLowerCase()).toSet();
            final qrLan = allowLoopbackForTesting
                ? qrLanEndpoints.where((raw) {
                    final ep = EndpointAddress.tryParse(raw);
                    return ep != null && (ep.isRfc1918Ipv4 || ep.isLoopbackOrUnspecified);
                  }).toSet().toList(growable: false)
                : EndpointAddress.filterPrivateLanEndpoints(qrLanEndpoints);
            final nextCached = allowLoopbackForTesting
                ? <String>{...qrLan, ...manual}.take(16).toList(growable: false)
                : EndpointAddress.mergeLanCacheEndpoints(existing: <String>[...qrLan, ...manual]);
            final retainedLower = nextCached.map((e) => e.toLowerCase()).toSet();
            final nextSynced = qrLan
                .where((e) => retainedLower.contains(e.toLowerCase()) && !manualLower.contains(e.toLowerCase()))
                .toList(growable: false);
            _pendingPairedTransition = (
              spki: normSpki, mldsa: normMldsa,
              oldKeyId: (expectedOldKeyId ?? '').trim().toLowerCase(),
              newKeyId: expectedNewKeyId.trim().toLowerCase(),
            );
            try {
              final savedLan = await repo.saveConnectionConfig(
                username: latest.username,
                expectedHostKeyFingerprint: latest.expectedHostKeyFingerprint,
                frpEndpoint: null, pqcWanEndpoint: wanEndpoint, hasExplicitPqcWan: true,
                lanEndpoints: nextCached, pqcServerSpkiSha256: normSpki,
                pqcServerMldsa65Sha256: normMldsa, onboardingCompleted: true,
                networkProxyMode: proxyMode,
              );
              await repo.saveSyncedLanEndpoints(nextSynced);
              state = AsyncData<SftpSettings>(latest.copyWith(
                pqcWanEndpoint: wanEndpoint.trim(), hasExplicitPqcWan: true,
                cachedLanEndpoints: savedLan, pqcServerSpkiSha256: normSpki,
                pqcServerMldsa65Sha256: normMldsa, onboardingCompleted: true,
                networkProxyMode: proxyMode,
              ));
              return (prevSettings: latest, prevSynced: prevSynced);
            } on Object {
              _pendingPairedTransition = null;
              await _restorePairingConfigUnlocked(repo, latest, prevSynced);
              rethrow;
            }
          });

  Future<void> _restorePairingConfigUnlocked(
    SettingsRepository repo,
    SftpSettings prev,
    List<String> prevSynced,
  ) async {
    await repo.saveConnectionConfig(
      username: prev.username,
      expectedHostKeyFingerprint: prev.expectedHostKeyFingerprint,
      frpEndpoint: prev.frpEndpoint,
      pqcWanEndpoint: prev.pqcWanEndpoint,
      hasExplicitPqcWan: prev.hasExplicitPqcWan,
      lanEndpoints: prev.cachedLanEndpoints,
      pqcServerSpkiSha256: prev.pqcServerSpkiSha256,
      pqcServerMldsa65Sha256: prev.pqcServerMldsa65Sha256,
      onboardingCompleted: prev.onboardingCompleted,
      networkProxyMode: prev.networkProxyMode,
    );
    await repo.saveSyncedLanEndpoints(prevSynced);
    state = AsyncData<SftpSettings>(prev);
  }

  Future<void> restorePairingConfig(
    SftpSettings prev,
    List<String> prevSynced,
  ) =>
      _runSerialized(() async {
        _pendingPairedTransition = null;
        await _restorePairingConfigUnlocked(
          ref.read(settingsRepositoryProvider),
          prev,
          prevSynced,
        );
      });

  /// Merges discovered private LAN endpoints while retaining manual entries.
  Future<List<String>> mergeVerifiedLanEndpoints(List<String> discovered) =>
      _runSerialized(() async {
        final current = await _requireLoadedSettings();
        final repo = ref.read(settingsRepositoryProvider);
        final prevSynced = await repo.loadSyncedLanEndpoints();
        final prevLower = prevSynced.map((e) => e.toLowerCase()).toSet();
        final manual = current.cachedLanEndpoints
            .where((e) => !prevLower.contains(e.toLowerCase()))
            .toList(growable: false);
        final manualLower = manual.map((e) => e.toLowerCase()).toSet();
        final fresh = EndpointAddress.mergeLanCacheEndpoints(existing: discovered);
        final merged = EndpointAddress.mergeLanCacheEndpoints(existing: <String>[...manual, ...fresh]);
        final mergedLower = merged.map((e) => e.toLowerCase()).toSet();
        final nextSynced = fresh
            .where((e) => mergedLower.contains(e.toLowerCase()) && !manualLower.contains(e.toLowerCase()))
            .toList(growable: false);
        final cachedChanged = !listEquals(merged, current.cachedLanEndpoints);
        // Persist cached list first so synced markers never outrun saved entries.
        if (cachedChanged) await repo.saveCachedLanEndpoints(merged);
        if (!listEquals(nextSynced, prevSynced)) await repo.saveSyncedLanEndpoints(nextSynced);
        if (cachedChanged) {
          state = AsyncData<SftpSettings>(current.copyWith(cachedLanEndpoints: List<String>.unmodifiable(merged)));
        }
        return List<String>.unmodifiable(nextSynced);
      });

  Future<void> markOnboardingCompleted(bool completed) => _runSerialized(() async {
        final current = await _requireLoadedSettings();
        await ref
            .read(settingsRepositoryProvider)
            .saveOnboardingCompleted(completed);
        state = AsyncData<SftpSettings>(
          current.copyWith(onboardingCompleted: completed),
        );
      });

  Future<void> setAppLockRelockPolicy(AppLockRelockPolicy policy) =>
      _runSerialized(() async {
        final current = await _requireLoadedSettings();
        await ref.read(settingsRepositoryProvider).saveAppLockRelockPolicy(policy);
        state = AsyncData<SftpSettings>(
          current.copyWith(appLockRelockPolicy: policy),
        );
      });

  Future<void> setThemeMode(AppThemeMode mode) => _runSerialized(() async {
        final current = await _requireLoadedSettings();
        await ref.read(settingsRepositoryProvider).saveThemeMode(mode);
        state = AsyncData<SftpSettings>(current.copyWith(themeMode: mode));
      });

  Future<void> setShowHiddenFiles(bool show) => _runSerialized(() async {
        final current = await _requireLoadedSettings();
        await ref.read(settingsRepositoryProvider).saveShowHiddenFiles(show);
        state = AsyncData<SftpSettings>(current.copyWith(showHiddenFiles: show));
      });

  Future<void> setViewMode(DriveViewMode mode) => _runSerialized(() async {
        final current = await _requireLoadedSettings();
        await ref.read(settingsRepositoryProvider).saveViewMode(mode);
        state = AsyncData<SftpSettings>(current.copyWith(viewMode: mode));
      });

  Future<void> setSort(DriveSortField field, {bool? ascending}) =>
      _runSerialized(() async {
        final current = await _requireLoadedSettings();
        final nextAsc = ascending ??
            (current.sortField == field ? !current.sortAscending : true);
        await ref.read(settingsRepositoryProvider).saveSort(field, nextAsc);
        state = AsyncData<SftpSettings>(
          current.copyWith(sortField: field, sortAscending: nextAsc),
        );
      });

  Future<void> replaceCachedLanEndpoints(List<String> endpoints) =>
      _runSerialized(() async {
        final current = await _requireLoadedSettings();
        await ref
            .read(settingsRepositoryProvider)
            .saveCachedLanEndpoints(endpoints);
        state = AsyncData<SftpSettings>(
          current.copyWith(
            cachedLanEndpoints: List<String>.unmodifiable(endpoints),
          ),
        );
      });
}

final Provider<SftpTransportConnector> sftpConnectorProvider =
    Provider<SftpTransportConnector>((ref) {
  return Dartssh2SftpConnector(
    identityProvider: () {
      final keyState = ref.read(authKeyControllerProvider).value;
      if (keyState == null || keyState.isLocked) return null;
      return keyState.identity;
    },
  );
});

final Provider<AdaptiveConnectionManager> adaptiveConnectionManagerProvider =
    Provider<AdaptiveConnectionManager>((ref) {
  final connector = ref.watch(sftpConnectorProvider);
  final repo = ref.watch(settingsRepositoryProvider);
  final manager = AdaptiveConnectionManager(
    connector: connector,
    loadCachedLanEndpoints: repo.loadCachedLanEndpoints,
    saveCachedLanEndpoints: (endpoints) async {
      await ref
          .read(settingsControllerProvider.notifier)
          .replaceCachedLanEndpoints(endpoints);
    },
  );
  ref.onDispose(() {
    unawaited(manager.dispose());
  });
  return manager;
});

final StreamProvider<ConnectionSnapshot> connectionSnapshotProvider =
    StreamProvider<ConnectionSnapshot>((ref) async* {
  final manager = ref.watch(adaptiveConnectionManagerProvider);
  yield manager.state;
  yield* manager.states;
});

final Provider<ConnectivityMonitor> connectivityMonitorProvider =
    Provider<ConnectivityMonitor>((ref) {
  final monitor = ConnectivityMonitor();
  ref.onDispose(() {
    unawaited(monitor.dispose());
  });
  return monitor;
});

/// Canonical connection identity derived solely from `(username, hostKeyFingerprint,
/// clientKeyFingerprint)`. Changing endpoints keeps the exact same identity.
String composeConnectionIdentityKey(SftpSettings settings, String? keyFingerprint) {
  return '${settings.serverIdentityKey}|${keyFingerprint ?? ''}';
}

EndpointAddress? resolveOptionalFrpEndpoint(SftpSettings settings) {
  final raw = settings.frpEndpoint.trim();
  if (raw.isEmpty) return null;
  return EndpointAddress.tryParse(raw);
}

final Provider<LocalLoopbackRangeProxy> loopbackRangeProxyProvider =
    Provider<LocalLoopbackRangeProxy>((ref) {
  final proxy = LocalLoopbackRangeProxy(
    activeIdentityKeyProvider: () =>
        ref.read(adaptiveConnectionManagerProvider).activeIdentityKey,
  );
  ref.onDispose(() {
    unawaited(proxy.stop());
  });
  return proxy;
});

/// Optional production PQC gateway adapter wired for UI migration.
/// Returns `null` when native `libpcd_pqc_core.so` is not available in the test host.
final Provider<DriveGatewayAdapter?> pqcDriveGatewayAdapterProvider =
    Provider<DriveGatewayAdapter?>((ref) {
  final PcdPqcFfi ffi;
  try {
    ffi = PcdPqcFfi();
  } on Object {
    return null;
  }
  final keyStore = ref.watch(secureKeyStoreProvider);
  final loopbackProxy = ref.watch(loopbackRangeProxyProvider);
  final adapter = PqcDriveGatewayAdapter(
    ffi: ffi,
    loopbackProxy: loopbackProxy,
    keyBundleProvider: () async {
      // Read strictly from unlocked in-memory AuthKeyState so locked passcode
      // envelopes can never be bypassed or silently miss unlocked seeds.
      final keyState = ref.read(authKeyControllerProvider).value;
      if (keyState == null || keyState.isLocked) return null;
      return keyState.pqcBundle;
    },
    onServerMldsaPinTofu: (spkiHex, mldsaHex) async {
      await keyStore.writeServerPqcMldsa65Pin(
        mldsaHex,
        serverSpkiSha256: spkiHex,
      );
    },
    loadPersistedServerMldsaPin: (spkiHex) async {
      final normSpki = spkiHex.trim().toLowerCase();
      return keyStore.readServerPqcMldsa65Pin(serverSpkiSha256: normSpki);
    },
    loadLegacyGlobalMldsaPin: () => keyStore.readServerPqcMldsa65Pin(),
    onVerifiedLanEndpointsChanged: (eps) {
      return ref
          .read(settingsControllerProvider.notifier)
          .mergeVerifiedLanEndpoints(eps);
    },
    loadSyncedLanEndpoints: () =>
        ref.read(settingsRepositoryProvider).loadSyncedLanEndpoints(),
  );
  ref.onDispose(() {
    unawaited(adapter.dispose());
  });
  return adapter;
});

/// Isolated temporary gateway factory used strictly by QR pairing
/// so a failed temporary handshake never disturbs the active production session.
final Provider<DriveGatewayAdapter Function()?> pqcTempGatewayFactoryProvider =
    Provider<DriveGatewayAdapter Function()?>((ref) {
  final PcdPqcFfi ffi;
  try {
    ffi = PcdPqcFfi();
  } on Object {
    return null;
  }
  final keyStore = ref.watch(secureKeyStoreProvider);
  return () => PqcDriveGatewayAdapter(
        ffi: ffi,
        isTemporaryGateway: true,
        keyBundleProvider: () async => null,
        onServerMldsaPinTofu: (spkiHex, mldsaHex) async {
          await keyStore.writeServerPqcMldsa65Pin(
            mldsaHex,
            serverSpkiSha256: spkiHex,
          );
        },
        loadPersistedServerMldsaPin: (spkiHex) async {
          return keyStore.readServerPqcMldsa65Pin(
            serverSpkiSha256: spkiHex.trim().toLowerCase(),
          );
        },
        loadLegacyGlobalMldsaPin: () => keyStore.readServerPqcMldsa65Pin(),
      );
});

/// Single authoritative protocol-agnostic facade for presentation widgets and
/// upper-layer controllers.
/// Falls back strictly fail-closed to [UnavailableDriveGatewayAdapter] when
/// `libpcd_pqc_core.so` is absent on non-Android test hosts.
final Provider<DriveGatewayAdapter> driveGatewayAdapterProvider =
    Provider<DriveGatewayAdapter>((ref) {
  return ref.watch(pqcDriveGatewayAdapterProvider) ??
      const UnavailableDriveGatewayAdapter();
});

final StreamProvider<GatewayRouteSnapshot> gatewayRouteSnapshotProvider =
    StreamProvider<GatewayRouteSnapshot>((ref) async* {
  final gateway = ref.watch(driveGatewayAdapterProvider);
  yield gateway.routeSnapshot;
  yield* gateway.routeSnapshots;
});

final Provider<DeviceSecurityBridge> deviceSecurityBridgeProvider =
    Provider<DeviceSecurityBridge>(
  (ref) => MethodChannelDeviceSecurityBridge(),
);

final Provider<ScreenSecurityService> screenSecurityServiceProvider =
    Provider<ScreenSecurityService>(
  (ref) => ScreenSecurityService(ref.watch(deviceSecurityBridgeProvider)),
);
