import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_endpoints_manifest.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';

/// Immutable snapshot of the adaptive connection state exposed to the UI.
@immutable
final class ConnectionSnapshot {
  const ConnectionSnapshot({
    required this.routeKind,
    required this.epoch,
    this.activeEndpoint,
    this.identityKey = '',
    this.isProbingLan = false,
    this.lastError,
    this.rejectedLanEndpoints = const <String>[],
    this.discoveredHostname,
    this.lastSwitchedAt,
  });

  static const ConnectionSnapshot initial = ConnectionSnapshot(
    routeKind: ActiveRouteKind.disconnected,
    epoch: 0,
  );

  final ActiveRouteKind routeKind;
  final int epoch;
  final EndpointAddress? activeEndpoint;
  final String identityKey;
  final bool isProbingLan;
  final String? lastError;
  final List<String> rejectedLanEndpoints;
  final String? discoveredHostname;
  final DateTime? lastSwitchedAt;

  bool get isConnected =>
      routeKind == ActiveRouteKind.lanDirect ||
      routeKind == ActiveRouteKind.frpRelay;

  ConnectionSnapshot copyWith({
    ActiveRouteKind? routeKind,
    int? epoch,
    EndpointAddress? activeEndpoint,
    bool clearActiveEndpoint = false,
    String? identityKey,
    bool? isProbingLan,
    String? lastError,
    bool clearError = false,
    List<String>? rejectedLanEndpoints,
    String? discoveredHostname,
    DateTime? lastSwitchedAt,
  }) {
    return ConnectionSnapshot(
      routeKind: routeKind ?? this.routeKind,
      epoch: epoch ?? this.epoch,
      activeEndpoint:
          clearActiveEndpoint ? null : (activeEndpoint ?? this.activeEndpoint),
      identityKey: identityKey ?? this.identityKey,
      isProbingLan: isProbingLan ?? this.isProbingLan,
      lastError: clearError ? null : (lastError ?? this.lastError),
      rejectedLanEndpoints: rejectedLanEndpoints ?? this.rejectedLanEndpoints,
      discoveredHostname: discoveredHostname ?? this.discoveredHostname,
      lastSwitchedAt: lastSwitchedAt ?? this.lastSwitchedAt,
    );
  }
}

final class _ConnectRequest {
  const _ConnectRequest({
    required this.bootstrapEndpoint,
    required this.username,
    required this.expectedHostKeyFingerprint,
    required this.identityKey,
    required this.proxyMode,
    required this.customProxy,
  });

  final EndpointAddress? bootstrapEndpoint;
  final String username;
  final String expectedHostKeyFingerprint;
  final String identityKey;
  final NetworkProxyMode proxyMode;
  final String customProxy;
}

typedef CachedLanLoader = Future<List<String>> Function();
typedef CachedLanSaver = Future<void> Function(List<String> endpoints);

/// Fully automatic bidirectional LAN/FRP connection manager supporting:
/// - Unified LAN endpoints (both `IP:port` and `domain:port`);
/// - Optional FRP remote endpoint (`null` = LAN-only mode, stays cleanly
///   disconnected when LAN is unreachable);
/// - Automatic upgrade to LAN when network/local IP changes (without dropping
///   active FRP if LAN is unreachable);
/// - Automatic failover to FRP when LAN drops (or clean disconnect if no FRP);
/// - Strict Ed25519 host-key verification and zero-interruption lease hot-swap.
final class AdaptiveConnectionManager {
  AdaptiveConnectionManager({
    required this._connector,
    required this._loadCachedLanEndpoints,
    required this._saveCachedLanEndpoints,
    this.cachedLanTimeout = AppDefaults.cachedLanProbeTimeout,
    this.discoveredLanTimeout = AppDefaults.discoveredLanProbeTimeout,
    this.frpConnectTimeout = AppDefaults.frpConnectTimeout,
    this.metadataReadTimeout = AppDefaults.metadataReadTimeout,
    this.networkDebounce = AppDefaults.networkChangeDebounce,
    this.maxConcurrentLanProbes = 4,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  final SftpTransportConnector _connector;
  final CachedLanLoader _loadCachedLanEndpoints;
  final CachedLanSaver _saveCachedLanEndpoints;
  final Duration cachedLanTimeout;
  final Duration discoveredLanTimeout;
  final Duration frpConnectTimeout;
  final Duration metadataReadTimeout;
  final Duration networkDebounce;
  final int maxConcurrentLanProbes;
  final DateTime Function() _clock;

  final StreamController<ConnectionSnapshot> _stateController =
      StreamController<ConnectionSnapshot>.broadcast();

  ConnectionSnapshot _state = ConnectionSnapshot.initial;
  SftpSessionHandle? _activeHandle;
  final Set<SftpSessionHandle> _retiringHandles = <SftpSessionHandle>{};
  String _activeIdentityKey = '';
  _ConnectRequest? _lastRequest;
  int _epoch = 0;
  bool _disposed = false;
  Timer? _networkDebounceTimer;
  Future<void>? _activeBackgroundUpgrade;
  Future<SftpSessionHandle?>? _inFlightFailover;

  ConnectionSnapshot get state => _state;
  Stream<ConnectionSnapshot> get states => _stateController.stream;
  SftpSessionHandle? get activeHandle => _activeHandle;
  String get activeIdentityKey => _activeIdentityKey;

  /// Exposes pending silent discovery/hot-swap task for deterministic testing.
  Future<void>? get activeBackgroundUpgrade => _activeBackgroundUpgrade;

  /// Acquires a lease on the currently active verified SFTP session.
  /// Throws [ConnectionFailedException] if disconnected or retired.
  SftpSessionLease acquireActiveLease() {
    final handle = _activeHandle;
    if (handle == null || handle.isRetired || handle.isClosed) {
      throw const ConnectionFailedException('尚未建立有效的 SFTP 连接');
    }
    return handle.acquireLease();
  }

  /// Runs an operation against the active session using a reference-counted
  /// lease so an ongoing same-identity LAN hot-swap cannot tear down mid-I/O.
  Future<T> withSession<T>(Future<T> Function(SftpSession session) action) async {
    final lease = acquireActiveLease();
    try {
      return await action(lease.session);
    } finally {
      lease.release();
    }
  }

  /// Immediately revokes and force-closes the active session AND all retiring
  /// sessions regardless of in-flight leases (used on app lock or identity
  /// changes to sever active transfers and media previews immediately).
  Future<void> forceInvalidateAndCloseImmediately() async {
    _networkDebounceTimer?.cancel();
    final myEpoch = ++_epoch;
    _activeIdentityKey = '';
    _lastRequest = null;

    final toClose = <SftpSessionHandle>[];
    final current = _activeHandle;
    _activeHandle = null;
    if (current != null) {
      toClose.add(current);
    }
    if (_retiringHandles.isNotEmpty) {
      toClose.addAll(_retiringHandles);
      _retiringHandles.clear();
    }
    await Future.wait(toClose.map((h) => h.forceCloseImmediately()));
    _emit(
      ConnectionSnapshot(
        routeKind: ActiveRouteKind.disconnected,
        epoch: myEpoch,
      ),
    );
  }

  /// Backward-compatible alias delegating to [forceInvalidateAndCloseImmediately].
  Future<void> invalidateForIdentityChange() =>
      forceInvalidateAndCloseImmediately();

  /// Executes the automatic LAN/FRP connection state machine.
  ///
  /// [bootstrapEndpoint] is optional (pass `null` for LAN-only mode without FRP).
  Future<ConnectionSnapshot> connect({
    EndpointAddress? bootstrapEndpoint,
    required String username,
    required String expectedHostKeyFingerprint,
    String? identityKey,
    NetworkProxyMode proxyMode = NetworkProxyMode.bypassVpnForLan,
    String customProxy = '',
    bool awaitBackgroundUpgrade = false,
  }) async {
    if (_disposed) {
      return _state;
    }
    final resolvedIdentityKey =
        identityKey ?? '$username|$expectedHostKeyFingerprint';
    final isIdentitySwitch = _activeIdentityKey.isNotEmpty &&
        _activeIdentityKey != resolvedIdentityKey;
    final myEpoch = ++_epoch;

    if (isIdentitySwitch) {
      await _retireCurrentHandle();
    }
    _activeIdentityKey = resolvedIdentityKey;
    _lastRequest = _ConnectRequest(
      bootstrapEndpoint: bootstrapEndpoint,
      username: username,
      expectedHostKeyFingerprint: expectedHostKeyFingerprint,
      identityKey: resolvedIdentityKey,
      proxyMode: proxyMode,
      customProxy: customProxy,
    );

    _emit(
      _state.copyWith(
        routeKind: ActiveRouteKind.connecting,
        epoch: myEpoch,
        identityKey: resolvedIdentityKey,
        clearError: true,
        isProbingLan: true,
        rejectedLanEndpoints: const <String>[],
      ),
    );

    // Step A: Probe unified LAN endpoint cache (IP:port & domain:port, 350ms).
    final cachedRaw = await _loadCachedLanEndpoints();
    final cachedCandidates = _parseValidLanCandidates(cachedRaw);
    if (_isStale(myEpoch)) return _state;

    if (cachedCandidates.isNotEmpty) {
      final lanRace = await _probeEndpointsBounded(
        candidates: cachedCandidates,
        username: username,
        expectedHostKeyFingerprint: expectedHostKeyFingerprint,
        identityKey: resolvedIdentityKey,
        proxyMode: proxyMode,
        customProxy: customProxy,
        timeout: cachedLanTimeout,
        epoch: myEpoch,
        isLanRoute: true,
      );
      if (_isStale(myEpoch)) {
        await lanRace.winner?.close();
        return _state;
      }
      if (lanRace.winner != null) {
        final winner = lanRace.winner!;
        await _swapActiveSession(
          newSession: winner,
          routeKind: ActiveRouteKind.lanDirect,
          epoch: myEpoch,
          identityKey: resolvedIdentityKey,
          rejectedEndpoints: lanRace.rejected,
        );
        final refreshFuture = _refreshManifestSilently(
          session: winner,
          epoch: myEpoch,
          username: username,
          expectedHostKeyFingerprint: expectedHostKeyFingerprint,
          identityKey: resolvedIdentityKey,
          proxyMode: proxyMode,
          customProxy: customProxy,
          allowUpgrade: false,
          persistCurrentEndpointOnDirectLan: true,
        );
        _activeBackgroundUpgrade = refreshFuture;
        if (awaitBackgroundUpgrade) {
          await refreshFuture;
        } else {
          unawaited(refreshFuture);
        }
        return _state;
      }
    }

    // Step B: If FRP remote endpoint is NOT configured, stay cleanly disconnected.
    if (bootstrapEndpoint == null) {
      await _retireCurrentHandle();
      _emit(
        ConnectionSnapshot(
          routeKind: ActiveRouteKind.disconnected,
          epoch: myEpoch,
          identityKey: resolvedIdentityKey,
          isProbingLan: false,
          lastError: '局域网暂不可达，未配置 FRP 远程地址',
        ),
      );
      return _state;
    }

    final bootstrapIsLan = bootstrapEndpoint.isPrivateLanIp;
    final SftpSession bootstrapSession;
    try {
      bootstrapSession = await _connectWithLateClose(
        SftpConnectParams(
          endpoint: bootstrapEndpoint,
          username: username,
          expectedHostKeyFingerprint: expectedHostKeyFingerprint,
          identityKey: resolvedIdentityKey,
          proxyMode: proxyMode,
          customProxy: customProxy,
          isLanRoute: bootstrapIsLan,
          timeout: frpConnectTimeout,
        ),
        frpConnectTimeout,
      );
    } on HostKeyVerificationException catch (err) {
      if (_isStale(myEpoch)) return _state;
      await _retireCurrentHandle();
      _emit(
        ConnectionSnapshot(
          routeKind: ActiveRouteKind.disconnected,
          epoch: myEpoch,
          identityKey: resolvedIdentityKey,
          lastError: err.message,
        ),
      );
      return _state;
    } on Object catch (err) {
      if (_isStale(myEpoch)) return _state;
      await _retireCurrentHandle();
      _emit(
        ConnectionSnapshot(
          routeKind: ActiveRouteKind.disconnected,
          epoch: myEpoch,
          identityKey: resolvedIdentityKey,
          lastError: '连接失败（${bootstrapEndpoint.toAddressString()}）：$err',
        ),
      );
      return _state;
    }

    if (_isStale(myEpoch)) {
      await bootstrapSession.close();
      return _state;
    }

    final initialRoute =
        bootstrapIsLan ? ActiveRouteKind.lanDirect : ActiveRouteKind.frpRelay;
    await _swapActiveSession(
      newSession: bootstrapSession,
      routeKind: initialRoute,
      epoch: myEpoch,
      identityKey: resolvedIdentityKey,
      isProbingLan: true,
    );

    final upgradeFuture = _refreshManifestSilently(
      session: bootstrapSession,
      epoch: myEpoch,
      username: username,
      expectedHostKeyFingerprint: expectedHostKeyFingerprint,
      identityKey: resolvedIdentityKey,
      proxyMode: proxyMode,
      customProxy: customProxy,
      allowUpgrade: !bootstrapIsLan,
      persistCurrentEndpointOnDirectLan: bootstrapIsLan,
    );
    _activeBackgroundUpgrade = upgradeFuture;
    if (awaitBackgroundUpgrade) {
      await upgradeFuture;
    } else {
      unawaited(upgradeFuture);
    }
    return _state;
  }

  /// Automatic handler called when OS connectivity or local interface IP changes.
  ///
  /// - When currently on `frpRelay`: silently probes LAN (400ms); upgrades to
  ///   `lanDirect` if reachable, otherwise KEEPS `frpRelay` without dropping!
  /// - When currently on `lanDirect`: re-probes LAN (350ms); stays on LAN if
  ///   reachable, falls back to FRP if configured, or disconnects cleanly if no FRP.
  /// - When `disconnected`: probes LAN first, then falls back to FRP if configured.
  Future<ConnectionSnapshot> handleNetworkOrIpChange({
    EndpointAddress? bootstrapEndpoint,
    required String username,
    required String expectedHostKeyFingerprint,
    String? identityKey,
    NetworkProxyMode proxyMode = NetworkProxyMode.bypassVpnForLan,
    String customProxy = '',
  }) async {
    if (_disposed) return _state;
    final resolvedIdentityKey =
        identityKey ?? '$username|$expectedHostKeyFingerprint';
    _lastRequest = _ConnectRequest(
      bootstrapEndpoint: bootstrapEndpoint,
      username: username,
      expectedHostKeyFingerprint: expectedHostKeyFingerprint,
      identityKey: resolvedIdentityKey,
      proxyMode: proxyMode,
      customProxy: customProxy,
    );

    if (_state.routeKind == ActiveRouteKind.frpRelay &&
        _activeHandle != null &&
        !_activeHandle!.isRetired &&
        !_activeHandle!.isClosed) {
      // Non-disruptive LAN probe while staying alive on FRP.
      final myEpoch = _epoch;
      final cachedRaw = await _loadCachedLanEndpoints();
      final cachedCandidates = _parseValidLanCandidates(cachedRaw);
      if (_isStale(myEpoch)) return _state;

      _emit(_state.copyWith(isProbingLan: true));
      var rejected = const <String>[];
      SftpSession? lanWinner;

      if (cachedCandidates.isNotEmpty) {
        final lanRace = await _probeEndpointsBounded(
          candidates: cachedCandidates,
          username: username,
          expectedHostKeyFingerprint: expectedHostKeyFingerprint,
          identityKey: resolvedIdentityKey,
          proxyMode: proxyMode,
          customProxy: customProxy,
          timeout: discoveredLanTimeout,
          epoch: myEpoch,
          isLanRoute: true,
        );
        lanWinner = lanRace.winner;
        rejected = lanRace.rejected;
      }

      if (_isStale(myEpoch)) {
        await lanWinner?.close();
        return _state;
      }

      // If cache was empty or fast probe missed, silently read manifest via
      // the live FRP session once and try probing newly discovered LAN IPs.
      if (lanWinner == null) {
        final activeHandle = _activeHandle;
        if (activeHandle != null &&
            !activeHandle.isRetired &&
            !activeHandle.isClosed) {
          SftpSessionLease? lease;
          SftpEndpointsManifest? manifest;
          try {
            lease = activeHandle.acquireLease();
            manifest = await _readEndpointsManifest(lease.session)
                .timeout(metadataReadTimeout);
          } on Object {
            manifest = null;
          } finally {
            lease?.release();
          }
          if (!_isStale(myEpoch) &&
              manifest != null &&
              manifest.lanEndpoints.isNotEmpty) {
            final alreadyTried = cachedCandidates
                .map((e) => e.toAddressString().toLowerCase())
                .toSet();
            final freshCandidates = manifest.lanEndpoints
                .where(
                  (ep) => !alreadyTried.contains(
                    ep.toAddressString().toLowerCase(),
                  ),
                )
                .toList(growable: false);
            if (freshCandidates.isNotEmpty) {
              final freshRace = await _probeEndpointsBounded(
                candidates: freshCandidates,
                username: username,
                expectedHostKeyFingerprint: expectedHostKeyFingerprint,
                identityKey: resolvedIdentityKey,
                proxyMode: proxyMode,
                customProxy: customProxy,
                timeout: discoveredLanTimeout,
                epoch: myEpoch,
                isLanRoute: true,
              );
              lanWinner = freshRace.winner;
              if (freshRace.rejected.isNotEmpty) {
                rejected = <String>[...rejected, ...freshRace.rejected];
              }
              if (lanWinner != null && !_isStale(myEpoch)) {
                await _persistVerifiedCacheSafely(
                  EndpointAddress.mergeLanCacheEndpoints(
                    existing: <String>[
                      lanWinner.endpoint.toAddressString(),
                      ...cachedRaw,
                    ],
                  ),
                );
              }
            }
          }
        }
      }

      if (_isStale(myEpoch)) {
        await lanWinner?.close();
        return _state;
      }

      if (lanWinner != null) {
        final nextEpoch = ++_epoch;
        await _swapActiveSession(
          newSession: lanWinner,
          routeKind: ActiveRouteKind.lanDirect,
          epoch: nextEpoch,
          identityKey: resolvedIdentityKey,
          rejectedEndpoints: rejected,
        );
      } else {
        _emit(
          _state.copyWith(
            isProbingLan: false,
            rejectedLanEndpoints: rejected,
          ),
        );
      }
      return _state;
    }

    // Keep an already-healthy LAN session alive on transient IP churn.
    if (_state.routeKind == ActiveRouteKind.lanDirect &&
        _activeHandle != null &&
        !_activeHandle!.isRetired &&
        !_activeHandle!.isClosed) {
      final lanHandle = _activeHandle!;
      SftpSessionLease? lease;
      try {
        lease = lanHandle.acquireLease();
        await lease.session
            .stat(AppDefaults.remoteRootPath)
            .timeout(const Duration(milliseconds: 1500));
        return _state;
      } on Object {
        // Active LAN session failed health check; proceed with full reconnect.
      } finally {
        lease?.release();
      }
    }

    return connect(
      bootstrapEndpoint: bootstrapEndpoint,
      username: username,
      expectedHostKeyFingerprint: expectedHostKeyFingerprint,
      identityKey: resolvedIdentityKey,
      proxyMode: proxyMode,
      customProxy: customProxy,
    );
  }

  /// Debounced trigger called when `connectivity_plus` or local IP changes.
  void scheduleReconnectOnNetworkChange({
    EndpointAddress? bootstrapEndpoint,
    required String username,
    required String expectedHostKeyFingerprint,
    String? identityKey,
    NetworkProxyMode proxyMode = NetworkProxyMode.bypassVpnForLan,
    String customProxy = '',
  }) {
    if (_disposed) return;
    _networkDebounceTimer?.cancel();
    _networkDebounceTimer = Timer(networkDebounce, () {
      if (_disposed) return;
      unawaited(
        handleNetworkOrIpChange(
          bootstrapEndpoint: bootstrapEndpoint,
          username: username,
          expectedHostKeyFingerprint: expectedHostKeyFingerprint,
          identityKey: identityKey,
          proxyMode: proxyMode,
          customProxy: customProxy,
        ),
      );
    });
  }

  /// Used by streaming transfers when an active socket drops mid-transfer.
  ///
  /// Serializes concurrent failovers across parallel tasks and returns a fresh
  /// verified [SftpSessionHandle], or `null` if neither LAN nor FRP is reachable.
  Future<SftpSessionHandle?> failoverAndReconnect({
    SftpSessionHandle? failedHandle,
  }) async {
    if (_disposed) return null;

    final current = _activeHandle;
    if (current != null &&
        !identical(current, failedHandle) &&
        !current.isRetired &&
        !current.isClosed) {
      return current;
    }

    final existing = _inFlightFailover;
    if (existing != null) {
      return existing;
    }

    final req = _lastRequest;
    if (req == null) return null;

    final future = () async {
      try {
        final snap = await connect(
          bootstrapEndpoint: req.bootstrapEndpoint,
          username: req.username,
          expectedHostKeyFingerprint: req.expectedHostKeyFingerprint,
          identityKey: req.identityKey,
          proxyMode: req.proxyMode,
          customProxy: req.customProxy,
        );
        final next = _activeHandle;
        if (snap.isConnected && next != null && !next.isRetired && !next.isClosed) {
          return next;
        }
        return null;
      } finally {
        _inFlightFailover = null;
      }
    }();
    _inFlightFailover = future;
    return future;
  }

  Future<void> disconnect() async {
    _networkDebounceTimer?.cancel();
    final myEpoch = ++_epoch;
    await _retireCurrentHandle();
    _emit(
      ConnectionSnapshot(
        routeKind: ActiveRouteKind.disconnected,
        epoch: myEpoch,
      ),
    );
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _networkDebounceTimer?.cancel();
    _epoch++;
    await _retireCurrentHandle();
    await _stateController.close();
  }

  Future<SftpSession> _connectWithLateClose(
    SftpConnectParams params,
    Duration timeout,
  ) {
    final completer = Completer<SftpSession>();
    final timer = Timer(timeout, () {
      if (!completer.isCompleted) {
        completer.completeError(
          TimeoutException('连接超时（${params.endpoint.toAddressString()}）', timeout),
        );
      }
    });
    _connector.connect(params).then(
      (session) {
        timer.cancel();
        if (completer.isCompleted) {
          unawaited(session.close());
        } else {
          completer.complete(session);
        }
      },
      onError: (Object error, StackTrace stackTrace) {
        timer.cancel();
        if (!completer.isCompleted) {
          completer.completeError(error, stackTrace);
        }
      },
    );
    return completer.future;
  }

  Future<void> _refreshManifestSilently({
    required SftpSession session,
    required int epoch,
    required String username,
    required String expectedHostKeyFingerprint,
    required String identityKey,
    required NetworkProxyMode proxyMode,
    required String customProxy,
    required bool allowUpgrade,
    required bool persistCurrentEndpointOnDirectLan,
  }) async {
    final currentAddr = session.endpoint.toAddressString();
    SftpEndpointsManifest? manifest;
    try {
      manifest = await _readEndpointsManifest(session).timeout(metadataReadTimeout);
    } on Object {
      if (persistCurrentEndpointOnDirectLan && !_isStale(epoch)) {
        final existingCached = await _loadCachedLanEndpoints();
        await _persistVerifiedCacheSafely(
          EndpointAddress.mergeLanCacheEndpoints(
            existing: <String>[currentAddr, ...existingCached],
          ),
        );
      }
      if (!_isStale(epoch)) {
        _emit(_state.copyWith(isProbingLan: false));
      }
      return;
    }

    if (_isStale(epoch)) return;
    if (manifest == null) {
      if (persistCurrentEndpointOnDirectLan) {
        final existingCached = await _loadCachedLanEndpoints();
        await _persistVerifiedCacheSafely(
          EndpointAddress.mergeLanCacheEndpoints(
            existing: <String>[currentAddr, ...existingCached],
          ),
        );
      }
      if (!_isStale(epoch)) {
        _emit(_state.copyWith(isProbingLan: false));
      }
      return;
    }

    final discovered = manifest.lanEndpoints;
    final matchesCurrentEndpoint = discovered.any(
      (ep) => ep.toAddressString().toLowerCase() == currentAddr.toLowerCase(),
    );

    if (!allowUpgrade || matchesCurrentEndpoint) {
      final extras = discovered
          .where(
            (ep) => ep.toAddressString().toLowerCase() != currentAddr.toLowerCase(),
          )
          .toList(growable: false);
      final verifiedExtraAddrs = <String>[];
      final rejected = <String>[];
      if (extras.isNotEmpty) {
        final probe = await _probeEndpointsBounded(
          candidates: extras,
          username: username,
          expectedHostKeyFingerprint: expectedHostKeyFingerprint,
          identityKey: identityKey,
          proxyMode: proxyMode,
          customProxy: customProxy,
          timeout: discoveredLanTimeout,
          epoch: epoch,
          isLanRoute: true,
        );
        if (probe.winner != null) {
          verifiedExtraAddrs.add(probe.winner!.endpoint.toAddressString());
          await probe.winner!.close();
        }
        rejected.addAll(probe.rejected);
      }
      if (_isStale(epoch)) return;
      // Additive-only merge: keep the newly verified endpoint at head while
      // preserving ALL valid existing user endpoints (including other subnets
      // and LAN domains).
      final existingCached = await _loadCachedLanEndpoints();
      await _persistVerifiedCacheSafely(
        EndpointAddress.mergeLanCacheEndpoints(
          existing: <String>[
            currentAddr,
            ...verifiedExtraAddrs,
            ...existingCached,
          ],
        ),
      );
      if (!_isStale(epoch)) {
        _emit(
          _state.copyWith(
            routeKind: ActiveRouteKind.lanDirect,
            isProbingLan: false,
            rejectedLanEndpoints: rejected,
            discoveredHostname: manifest.hostname,
          ),
        );
      }
      return;
    }

    if (discovered.isEmpty) {
      _emit(
        _state.copyWith(
          isProbingLan: false,
          discoveredHostname: manifest.hostname,
        ),
      );
      return;
    }

    final lanRace = await _probeEndpointsBounded(
      candidates: discovered,
      username: username,
      expectedHostKeyFingerprint: expectedHostKeyFingerprint,
      identityKey: identityKey,
      proxyMode: proxyMode,
      customProxy: customProxy,
      timeout: discoveredLanTimeout,
      epoch: epoch,
      isLanRoute: true,
    );

    if (_isStale(epoch)) {
      await lanRace.winner?.close();
      return;
    }

    final winner = lanRace.winner;
    if (winner == null) {
      _emit(
        _state.copyWith(
          isProbingLan: false,
          rejectedLanEndpoints: lanRace.rejected,
          discoveredHostname: manifest.hostname,
        ),
      );
      return;
    }

    final existingCachedBeforeUpgrade = await _loadCachedLanEndpoints();
    await _persistVerifiedCacheSafely(
      EndpointAddress.mergeLanCacheEndpoints(
        existing: <String>[
          winner.endpoint.toAddressString(),
          ...existingCachedBeforeUpgrade,
        ],
      ),
    );

    if (_isStale(epoch)) {
      await winner.close();
      return;
    }

    await _swapActiveSession(
      newSession: winner,
      routeKind: ActiveRouteKind.lanDirect,
      epoch: epoch,
      identityKey: identityKey,
      rejectedEndpoints: lanRace.rejected,
      discoveredHostname: manifest.hostname,
    );
  }

  Future<void> _persistVerifiedCacheSafely(List<String> verifiedEndpoints) async {
    try {
      await _saveCachedLanEndpoints(verifiedEndpoints);
    } on Object {
      // Cache persistence failure must never leak or block a verified session.
    }
  }

  Future<SftpEndpointsManifest?> _readEndpointsManifest(SftpSession session) async {
    final handle = await session.openFile(
      AppDefaults.endpointsManifestPath,
      SftpOpenMode.read,
    );
    try {
      final size = await handle.getSize();
      if (size == null || size <= 0 || size > 64 * 1024) {
        return null;
      }
      final builder = BytesBuilder(copy: false);
      var offset = 0;
      while (offset < size) {
        final chunk = await handle.read(
          length: size - offset,
          offset: offset,
        );
        if (chunk.isEmpty) break;
        builder.add(chunk);
        offset += chunk.length;
      }
      final text = utf8.decode(builder.takeBytes(), allowMalformed: false);
      return SftpEndpointsManifest.tryParseJson(text);
    } on FormatException {
      return null;
    } finally {
      await handle.close();
    }
  }

  Future<({SftpSession? winner, List<String> rejected})> _probeEndpointsBounded({
    required List<EndpointAddress> candidates,
    required String username,
    required String expectedHostKeyFingerprint,
    required String identityKey,
    required NetworkProxyMode proxyMode,
    required String customProxy,
    required Duration timeout,
    required int epoch,
    required bool isLanRoute,
  }) async {
    final allRejected = <String>[];
    final capped = candidates
        .take(SftpEndpointsManifest.maxLanCandidates)
        .toList(growable: false);

    for (var start = 0; start < capped.length; start += maxConcurrentLanProbes) {
      if (_isStale(epoch)) {
        return (winner: null, rejected: List<String>.unmodifiable(allRejected));
      }
      final end = (start + maxConcurrentLanProbes) < capped.length
          ? start + maxConcurrentLanProbes
          : capped.length;
      final wave = capped.sublist(start, end);
      final waveResult = await _raceLanWave(
        candidates: wave,
        username: username,
        expectedHostKeyFingerprint: expectedHostKeyFingerprint,
        identityKey: identityKey,
        proxyMode: proxyMode,
        customProxy: customProxy,
        timeout: timeout,
        epoch: epoch,
        isLanRoute: isLanRoute,
      );
      allRejected.addAll(waveResult.rejected);
      if (waveResult.winner != null) {
        return (
          winner: waveResult.winner,
          rejected: List<String>.unmodifiable(allRejected),
        );
      }
    }

    return (winner: null, rejected: List<String>.unmodifiable(allRejected));
  }

  Future<({SftpSession? winner, List<String> rejected})> _raceLanWave({
    required List<EndpointAddress> candidates,
    required String username,
    required String expectedHostKeyFingerprint,
    required String identityKey,
    required NetworkProxyMode proxyMode,
    required String customProxy,
    required Duration timeout,
    required int epoch,
    required bool isLanRoute,
  }) async {
    if (candidates.isEmpty) {
      return (winner: null, rejected: const <String>[]);
    }

    final completer = Completer<SftpSession?>();
    final rejected = <String>[];
    var remaining = candidates.length;
    var winnerChosen = false;

    void markOneDone() {
      remaining--;
      if (!winnerChosen && remaining <= 0 && !completer.isCompleted) {
        completer.complete(null);
      }
    }

    for (final ep in candidates) {
      unawaited(
        _connectWithLateClose(
          SftpConnectParams(
            endpoint: ep,
            username: username,
            expectedHostKeyFingerprint: expectedHostKeyFingerprint,
            identityKey: identityKey,
            proxyMode: proxyMode,
            customProxy: customProxy,
            isLanRoute: isLanRoute,
            timeout: timeout,
          ),
          timeout,
        ).then(
          (session) async {
            if (winnerChosen || _isStale(epoch)) {
              await session.close();
              if (_isStale(epoch) && !completer.isCompleted) {
                completer.complete(null);
              }
              return;
            }
            winnerChosen = true;
            if (!completer.isCompleted) {
              completer.complete(session);
            }
          },
          onError: (Object error) {
            if (error is HostKeyVerificationException ||
                error is PqcCoreException) {
              rejected.add(ep.toAddressString());
            }
          },
        ).whenComplete(markOneDone),
      );
    }

    final winner = await completer.future;
    return (winner: winner, rejected: List<String>.unmodifiable(rejected));
  }

  Future<void> _swapActiveSession({
    required SftpSession newSession,
    required ActiveRouteKind routeKind,
    required int epoch,
    required String identityKey,
    bool isProbingLan = false,
    List<String> rejectedEndpoints = const <String>[],
    String? discoveredHostname,
  }) async {
    final oldHandle = _activeHandle;
    _activeHandle = SftpSessionHandle(
      session: newSession,
      routeKind: routeKind,
      epoch: epoch,
      identityKey: identityKey,
    );
    _emit(
      _state.copyWith(
        routeKind: routeKind,
        epoch: epoch,
        identityKey: identityKey,
        activeEndpoint: newSession.endpoint,
        isProbingLan: isProbingLan,
        clearError: true,
        rejectedLanEndpoints: rejectedEndpoints,
        discoveredHostname: discoveredHostname,
        lastSwitchedAt: _clock(),
      ),
    );
    if (oldHandle != null) {
      _retiringHandles.add(oldHandle);
      unawaited(
        oldHandle
            .retireAndCloseWhenIdle()
            .whenComplete(() => _retiringHandles.remove(oldHandle)),
      );
    }
  }

  Future<void> _retireCurrentHandle() async {
    final oldHandle = _activeHandle;
    _activeHandle = null;
    if (oldHandle != null) {
      _retiringHandles.add(oldHandle);
      unawaited(
        oldHandle
            .retireAndCloseWhenIdle()
            .whenComplete(() => _retiringHandles.remove(oldHandle)),
      );
    }
  }

  bool _isStale(int myEpoch) => _disposed || myEpoch != _epoch;

  void _emit(ConnectionSnapshot next) {
    _state = next;
    if (!_stateController.isClosed) {
      _stateController.add(next);
    }
  }

  List<EndpointAddress> _parseValidLanCandidates(List<String> rawList) {
    final seen = <String>{};
    final result = <EndpointAddress>[];
    for (final raw in rawList) {
      final parsed = EndpointAddress.tryParse(raw);
      if (parsed == null || !parsed.isValidUserLanEndpoint) continue;
      final key = parsed.toAddressString().toLowerCase();
      if (seen.add(key)) {
        result.add(parsed);
        if (result.length >= SftpEndpointsManifest.maxLanCandidates) break;
      }
    }
    return result;
  }
}
