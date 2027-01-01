import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/connection/data/proxy_socket_dialer.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/pairing_payload.dart';
import 'package:sftp_cloud_drive/features/pqc_core/data/pcd_pqc_ffi.dart';
import 'package:sftp_cloud_drive/features/preview/data/local_loopback_range_proxy.dart';

typedef PqcKeyBundleProvider = Future<DevicePqcKeyBundle?> Function();
typedef ServerMldsaPinSaver = Future<void> Function(
  String serverSpkiSha256,
  String mldsa65Sha256,
);
typedef ServerMldsaPinLoader = Future<String?> Function(String serverSpkiSha256);
typedef LanEndpointsSaver = Future<List<String>> Function(List<String> endpoints);
typedef SyncedLanEndpointsLoader = Future<List<String>> Function();

final RegExp _hex32Pattern = RegExp(r'^[0-9a-f]{32}$');
final RegExp _hex64Pattern = RegExp(r'^[0-9a-f]{64}$');
final RegExp _strongEtagPattern = RegExp(r'^"[^"\r\n]+"$');

String? _parseStrongEtag(String? raw) {
  if (raw == null) return null;
  final trimmed = raw.trim();
  if (trimmed.isEmpty ||
      trimmed.startsWith('W/') ||
      !_strongEtagPattern.hasMatch(trimmed)) {
    return null;
  }
  return trimmed;
}

/// Concrete `DriveGatewayAdapter` backed by:
/// - `libpcd_pqc_core.so` (Rust `rustls 0.23.49` TLS 1.3 `X25519MLKEM768`,
///   `Resumption::disabled()`, constant-time `SERVER_SPKI_SHA256` pinning,
///   server `ML-DSA-65` challenge verification, client `Ed25519 + ML-DSA-65` dual-sign),
/// - Worker-isolate async FFI execution so UI isolate never blocks,
/// - Android `DirectTunnelBridge` (`NET_CAPABILITY_NOT_VPN` + mandatory 16-byte token),
/// - `LocalLoopbackRangeProxy` with 3-layer defense-in-depth (`Host`, capability TTL, `stop()`).
enum _ChannelLane { control, bulkTransfer, thumbnail }

enum _RefreshOutcome { refreshed, superseded, authFailed, transientFailed }

final class _AuxWaiter {
  _AuxWaiter({
    required this.lane,
    required this.completer,
    required this.generation,
    required this.globalLockGeneration,
    required this.identityKey,
    this.isCancelled,
    this.isPaused,
  });

  final _ChannelLane lane;
  final Completer<_ManagedChannel> completer;
  final int generation;
  final int globalLockGeneration;
  String identityKey;
  final bool Function()? isCancelled;
  final bool Function()? isPaused;
}

final class _AuxDialTicket {
  _AuxDialTicket({
    required this.generation,
    required this.identityKey,
    required this.epoch,
  });

  final int generation;
  final String identityKey;
  final int epoch;
}

final class _InflightRefresh {
  _InflightRefresh({
    required this.generation,
    required this.identityKey,
    required this.failedToken,
    required this.refreshEpoch,
    required this.sessionSeq,
    required this.future,
  });

  final int generation;
  final String identityKey;
  final String? failedToken;
  final int refreshEpoch;
  final int sessionSeq;
  final Future<_RefreshOutcome> future;
}

final class _ManagedChannel {
  _ManagedChannel({
    required this.channel,
    required this.identityKey,
    required this.bridgeCloser,
    this.isPrimary = false,
    this.sessionSeq = 0,
  });

  final PinnedPqChannel channel;
  final String identityKey;
  final Future<void> Function()? bridgeCloser;
  final bool isPrimary;
  final int sessionSeq;
  Future<void> Function()? onDrained;
  int leases = 0;
  bool retired = false;
  bool closed = false;
  int authRefreshingCount = 0;
  bool get authRefreshing => authRefreshingCount > 0;
  DateTime? lastReleasedAt;
}

final class PqcDriveGatewayAdapter implements DriveGatewayAdapter {
  PqcDriveGatewayAdapter({
    required this._ffi,
    required this._keyBundleProvider,
    DirectTunnelBridge? directTunnelBridge,
    LocalLoopbackRangeProxy? loopbackProxy,
    this._onServerMldsaPinTofu,
    this._loadPersistedServerMldsaPin,
    this._loadLegacyGlobalMldsaPin,
    this._onVerifiedLanEndpointsChanged,
    this._loadSyncedLanEndpoints,
    this.isTemporaryGateway = false,
    this.lanProbeTimeout = const Duration(milliseconds: 800),
    this.wanConnectTimeout = const Duration(seconds: 8),
    this.ioTimeout = const Duration(seconds: 15),
    this.reconnectBackoff = const Duration(milliseconds: 250),
    this.maxReconnectAttempts = 5,
    this.useAsyncIsolates = true,
    @visibleForTesting this.allowLoopbackLanForTesting = false,
    @visibleForTesting this.auxIdleTtl = const Duration(seconds: 120),
  })  : _directTunnelBridge =
            directTunnelBridge ?? MethodChannelDirectTunnelBridge(),
        _loopbackProxy = loopbackProxy ?? LocalLoopbackRangeProxy() {
    _loopbackProxy.setActiveIdentityKeyProvider(
      () => _activeIdentityKey,
      overwrite: false,
    );
  }

  static const int _maxAuxChannels = 7;
  static const int _maxBulkLeases = 2;
  static const int _maxThumbLeases = 6;
  static const int _maxConcurrentAuxDials = 3;

  final PcdPqcFfi _ffi;
  final PqcKeyBundleProvider _keyBundleProvider;
  final DirectTunnelBridge _directTunnelBridge;
  final LocalLoopbackRangeProxy _loopbackProxy;
  final ServerMldsaPinSaver? _onServerMldsaPinTofu;
  final ServerMldsaPinLoader? _loadPersistedServerMldsaPin;
  final Future<String?> Function()? _loadLegacyGlobalMldsaPin;
  final LanEndpointsSaver? _onVerifiedLanEndpointsChanged;
  final SyncedLanEndpointsLoader? _loadSyncedLanEndpoints;
  final bool isTemporaryGateway;
  final Duration lanProbeTimeout;
  final Duration wanConnectTimeout;
  final Duration ioTimeout;
  final Duration reconnectBackoff;
  final int maxReconnectAttempts;
  final bool useAsyncIsolates;
  final bool allowLoopbackLanForTesting;
  final Duration auxIdleTtl;

  final StreamController<GatewayRouteSnapshot> _stateController =
      StreamController<GatewayRouteSnapshot>.broadcast();
  final StreamController<({String oldIdentityKey, String newIdentityKey})>
      _rotationController = StreamController<
          ({String oldIdentityKey, String newIdentityKey})>.broadcast();
  final Set<String> _blacklistedEndpoints = <String>{};
  final Map<String, String> _pinnedServerMldsaBySpki = <String, String>{};
  final Set<String> _persistedScopedSpkis = <String>{};
  final List<_ManagedChannel> _retiredChannels = <_ManagedChannel>[];
  final List<_ManagedChannel> _auxChannels = <_ManagedChannel>[];
  final Queue<_AuxWaiter> _auxWaitQueue = Queue<_AuxWaiter>();
  final Map<String, String> _rotatedIdentityAliases = <String, String>{};
  Set<String> _lastSyncedLanEndpointsLower = <String>{};
  bool _syncedProvenanceLoaded = false;
  bool _hasReconciledWanDiscovery = false;

  GatewayRouteSnapshot _snapshot = GatewayRouteSnapshot.initial;
  _ManagedChannel? _activeManaged;
  ({
    int generation,
    String identityKey,
    int epoch,
    Future<PinnedPqChannel?> future,
  })? _inflightFailover;
  _InflightRefresh? _inflightSessionRefresh;
  Timer? _auxIdleTimer;
  int _activeBulkLeases = 0;
  int _activeThumbLeases = 0;
  final Set<_AuxDialTicket> _activeAuxDials = <_AuxDialTicket>{};
  int get _dialingAuxCount => _activeAuxDials
      .where(
        (d) =>
            d.generation == _securityGeneration &&
            d.identityKey == _activeIdentityKey &&
            d.epoch == _epoch,
      )
      .length;
  bool _auxDialPausedForFailure = false;
  Object? _lastAuxDialError;
  int _consecutiveAuxDialFailures = 0;
  int _sessionSeq = 0;
  int _refreshAttemptsOnEpisode = 0;
  int _lastRefreshSessionSeq = -1;
  int _validatingConnectEpoch = -1;
  bool get _isConnectValidating =>
      _validatingConnectEpoch != -1 && _validatingConnectEpoch == _epoch;
  int _pinValidatingEpoch = -1;
  bool get _isPinValidating =>
      _pinValidatingEpoch != -1 && _pinValidatingEpoch == _epoch;
  bool _rotationInFlight = false;
  ({Object token, int generation, String identityKey})? _rotationCommitOwner;
  bool get _rotationCommitting =>
      _rotationCommitOwner != null &&
      _rotationCommitOwner!.generation == _securityGeneration &&
      _rotationCommitOwner!.identityKey == _activeIdentityKey;
  Object? _activeConnectToken;
  final Set<String> _supersededIdentityKeys = <String>{};
  int _lockRequestSeq = 0;
  Future<void>? _teardownInFlight;
  bool _teardownIncludesGlobalZeroize = false;
  Future<void>? _globalUpgradeInFlight;
  static Future<void>? _globalZeroizeInFlight;
  static int _globalLockGeneration = 0;

  bool _isGlobalLockCurrent(int startGlobalLockGen) =>
      _globalLockGeneration == startGlobalLockGen &&
      _globalZeroizeInFlight == null;
  final Map<int, Future<void>> _primarySerialTails = <int, Future<void>>{};
  final Set<({int sessionHandle, Future<void> Function()? bridgeCloser})>
      _provisionalChannels =
      <({int sessionHandle, Future<void> Function()? bridgeCloser})>{};
  // Reference cache for same-session aux dials and refreshes; clearing sets the
  // reference to null only (immutable Dart String seeds cannot be zeroized in
  // place; native key zeroization happens in `_ffi.zeroizeAll()` / session close).
  DevicePqcKeyBundle? _activeSessionKeyBundle;

  bool get _isSessionRefreshing {
    final holder = _inflightSessionRefresh;
    if (holder == null) return false;
    return !_disposed &&
        !_locked &&
        holder.generation == _securityGeneration &&
        holder.identityKey == _activeIdentityKey &&
        holder.refreshEpoch == _epoch;
  }
  AuthPrincipal? _currentPrincipal;
  String? _sessionToken;
  String _activeIdentityKey = '';
  bool _fsStrongSnapshot = false;
  int _epoch = 0;
  int _securityGeneration = 0;
  int _trustConfigSeq = 0;
  bool _locked = false;
  bool _disposed = false;

  String? _lastWanEndpoint;
  List<String> _lastLanEndpoints = const <String>[];
  String _lastServerSpkiSha256 = '';
  String? _lastServerMldsa65Sha256;
  NetworkProxyMode _lastProxyMode = NetworkProxyMode.bypassVpnForLan;

  final List<Future<void> Function()> _activeBridgeClosers =
      <Future<void> Function()>[];

  Set<String> get blacklistedEndpoints =>
      Set<String>.unmodifiable(_blacklistedEndpoints);

  @visibleForTesting
  int get auxChannelCount => _auxChannels.length;

  @visibleForTesting
  int get activeBulkLeases => _activeBulkLeases;

  @visibleForTesting
  int get activeThumbLeases => _activeThumbLeases;

  @visibleForTesting
  int get dialingAuxCount => _dialingAuxCount;

  @visibleForTesting
  int get pendingAuxWaitersCount => _auxWaitQueue.length;

  @visibleForTesting
  int get provisionalChannelCount => _provisionalChannels.length;

  @visibleForTesting
  bool get isRotationInFlightForTesting => _rotationInFlight;

  @visibleForTesting
  int get securityGenerationForTesting => _securityGeneration;

  @visibleForTesting
  bool get isAuxIdleTimerActive => _auxIdleTimer?.isActive ?? false;

  @override
  GatewayRouteSnapshot get routeSnapshot => _snapshot;

  @override
  Stream<GatewayRouteSnapshot> get routeSnapshots => _stateController.stream;

  @override
  Stream<({String oldIdentityKey, String newIdentityKey})>
      get identityRotations => _rotationController.stream;

  @override
  AuthPrincipal? get currentPrincipal => _currentPrincipal;

  @override
  PinnedPqChannel? get activeChannel => _activeManaged?.channel;

  String _composeIdentityKey(String spkiHex, String deviceKeyId) =>
      '${spkiHex.toLowerCase()}|${deviceKeyId.toLowerCase()}';

  void _emit(GatewayRouteSnapshot next) {
    _snapshot = next;
    if (!_stateController.isClosed) {
      _stateController.add(next);
    }
  }

  void _emitConnectedSnapshot({
    required PinnedPqChannel channel,
    required int epoch,
    required String identityKey,
    bool isProbingLan = false,
  }) =>
      _emit(GatewayRouteSnapshot(
        state: channel.routeKind == PqRouteKind.lanDirect
            ? GatewayConnectionState.lanDirect
            : GatewayConnectionState.wanFrp,
        epoch: epoch,
        activeEndpoint: channel.endpoint,
        identityKey: identityKey,
        isProbingLan: isProbingLan,
        rejectedLanEndpoints: List<String>.unmodifiable(_blacklistedEndpoints),
        negotiatedKexGroup: channel.negotiatedKexGroup,
        spkiVerified: true,
        serverMldsaVerified: channel.serverMldsaVerified,
        fsStrongSnapshot: _fsStrongSnapshot,
        lastSwitchedAt: DateTime.now(),
      ));

  void _emitCurrentState() => _emit(GatewayRouteSnapshot(
        state: _snapshot.state,
        epoch: _epoch,
        activeEndpoint: _snapshot.activeEndpoint,
        identityKey: _snapshot.identityKey,
        rejectedLanEndpoints: List<String>.unmodifiable(_blacklistedEndpoints),
        negotiatedKexGroup: _snapshot.negotiatedKexGroup,
        spkiVerified: _snapshot.spkiVerified,
        serverMldsaVerified: _snapshot.serverMldsaVerified,
        fsStrongSnapshot: _fsStrongSnapshot,
        lastSwitchedAt: _snapshot.lastSwitchedAt,
      ));

  void _emitDisconnected(int epoch, String? lastError, {String identityKey = ''}) =>
      _emit(GatewayRouteSnapshot(
        state: GatewayConnectionState.disconnected,
        epoch: epoch,
        identityKey: identityKey,
        lastError: lastError,
        rejectedLanEndpoints: List<String>.unmodifiable(_blacklistedEndpoints),
      ));

  void _requireHex32Id(String value, String label) {
    if (!_hex32Pattern.hasMatch(value)) {
      throw FormatException('$label must be exactly 32 lowercase hex chars');
    }
  }

  String _requireSafePathSegment(String value, String label) {
    if (value.isEmpty ||
        value.contains('/') ||
        value.contains('\\') ||
        value.contains('..') ||
        value.codeUnits.any((u) => u <= 0x20 || u == 0x7f)) {
      throw FormatException('Invalid $label path segment');
    }
    return Uri.encodeComponent(value);
  }

  Future<void> _closeBridgeCloser(Future<void> Function()? closer) async {
    if (closer == null) return;
    _activeBridgeClosers.remove(closer);
    try {
      await closer();
    } on Object {
      // Best-effort bridge teardown.
    }
  }

  Future<void> _drainProvisionalChannels() async {
    if (_provisionalChannels.isEmpty) return;
    final items =
        List<({int sessionHandle, Future<void> Function()? bridgeCloser})>.from(
      _provisionalChannels,
    );
    _provisionalChannels.clear();
    for (final item in items) {
      _ffi.closeSession(item.sessionHandle);
    }
    await Future.wait(
      items.map((item) => _closeBridgeCloser(item.bridgeCloser)),
    );
  }

  Future<T> _runPrimarySerial<T>(
    int generation,
    Future<T> Function() action, {
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) {
    final prev = _primarySerialTails[generation];
    final done = Completer<void>();
    final mine = done.future;
    _primarySerialTails[generation] = mine;
    void releaseSlot() {
      if (identical(_primarySerialTails[generation], mine)) {
        final _ = _primarySerialTails.remove(generation);
      }
      if (!done.isCompleted) done.complete();
    }

    Future<T> run() async {
      var handedOff = false;
      var prevDone = prev == null;
      try {
        if (prev != null) {
          // Wake queued transfers immediately on cancel/pause while keeping the
          // serial chain anchored on `prev` so later requests never overtake it.
          final stopWake = Completer<void>();
          void onStop() {
            if (!stopWake.isCompleted) stopWake.complete();
          }
          final hasStop = registerStopListener != null;
          if (hasStop) registerStopListener(onStop);
          try {
            if (isCancelled?.call() == true) {
              handedOff = true;
              unawaited(
                prev.then<void>((_) {}, onError: (Object _) {}).whenComplete(releaseSlot),
              );
              throw const TransferCancelledException();
            }
            if (isPaused?.call() == true) {
              handedOff = true;
              unawaited(
                prev.then<void>((_) {}, onError: (Object _) {}).whenComplete(releaseSlot),
              );
              throw const TransferPausedException();
            }
            final precedingFinished = await Future.any<bool>(<Future<bool>>[
              prev.then<bool>((_) => true, onError: (Object _) => true),
              if (hasStop) stopWake.future.then<bool>((_) => false),
            ]);
            if (!precedingFinished) {
              // Keep the serial tail anchored on `prev` so queued followers cannot overtake it.
              handedOff = true;
              unawaited(
                prev.then<void>((_) {}, onError: (Object _) {}).whenComplete(releaseSlot),
              );
              if (isPaused?.call() == true && isCancelled?.call() != true) {
                throw const TransferPausedException();
              }
              throw const TransferCancelledException();
            }
            prevDone = true;
          } finally {
            if (hasStop) unregisterStopListener?.call(onStop);
          }
        }
        if (isCancelled?.call() == true) {
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        return await action();
      } finally {
        if (!handedOff) {
          if (prev != null && !prevDone) {
            unawaited(
              prev.then<void>((_) {}, onError: (Object _) {}).whenComplete(releaseSlot),
            );
          } else {
            releaseSlot();
          }
        }
      }
    }
    return run();
  }

  void _stopAuxIdleTimer() {
    _auxIdleTimer?.cancel();
    _auxIdleTimer = null;
  }

  bool _hasIdleAuxChannel() =>
      _auxChannels.any((c) => !c.retired && !c.closed && c.leases <= 0);

  void _ensureAuxIdleTimer() {
    if (_disposed) return;
    DateTime? oldestReleasedAt;
    for (final ch in _auxChannels) {
      if (ch.retired || ch.closed || ch.leases > 0) continue;
      final released = ch.lastReleasedAt ?? DateTime.now();
      if (oldestReleasedAt == null || released.isBefore(oldestReleasedAt)) {
        oldestReleasedAt = released;
      }
    }
    if (oldestReleasedAt == null) {
      _stopAuxIdleTimer();
      return;
    }
    _auxIdleTimer?.cancel();
    final elapsed = DateTime.now().difference(oldestReleasedAt);
    final remaining = auxIdleTtl - elapsed;
    final delay = remaining.isNegative ? Duration.zero : remaining;
    _auxIdleTimer = Timer(delay, _evictIdleAuxChannels);
  }

  void _evictIdleAuxChannels() {
    _auxIdleTimer = null;
    if (_disposed) return;
    final now = DateTime.now();
    final stale = <_ManagedChannel>[];
    for (final ch in _auxChannels) {
      if (ch.retired || ch.closed || ch.leases > 0) continue;
      final released = ch.lastReleasedAt ?? now;
      if (now.difference(released) >= auxIdleTtl) {
        stale.add(ch);
      }
    }
    for (final ch in stale) {
      _auxChannels.remove(ch);
      unawaited(_retireManaged(ch, forceClose: true));
    }
    _ensureAuxIdleTimer();
  }

  void _failAllAuxWaiters(Object error) {
    while (_auxWaitQueue.isNotEmpty) {
      final waiter = _auxWaitQueue.removeFirst();
      if (!waiter.completer.isCompleted) {
        waiter.completer.completeError(error);
      }
    }
  }

  void _failMatchingAuxWaiters(
    Object error, {
    required int generation,
    required String identityKey,
  }) {
    final kept = Queue<_AuxWaiter>();
    while (_auxWaitQueue.isNotEmpty) {
      final waiter = _auxWaitQueue.removeFirst();
      if (waiter.completer.isCompleted) continue;
      if (waiter.generation == generation && waiter.identityKey == identityKey) {
        waiter.completer.completeError(error);
      } else {
        kept.addLast(waiter);
      }
    }
    _auxWaitQueue.addAll(kept);
  }

  bool _canGrantLane(_ChannelLane lane) => switch (lane) {
        _ChannelLane.bulkTransfer =>
          _activeBulkLeases < _maxBulkLeases &&
              (_activeBulkLeases + _activeThumbLeases) < _maxAuxChannels,
        _ChannelLane.thumbnail =>
          _activeThumbLeases < _maxThumbLeases &&
              (_activeBulkLeases + _activeThumbLeases) < _maxAuxChannels,
        _ChannelLane.control => true,
      };

  _ManagedChannel? _takeIdleAuxChannel() {
    for (final ch in _auxChannels) {
      if (!ch.retired && !ch.closed && ch.leases == 0) {
        return ch;
      }
    }
    return null;
  }

  void _grantAuxChannel(_ManagedChannel ch, _ChannelLane lane) {
    ch.leases++;
    ch.lastReleasedAt = null;
    if (lane == _ChannelLane.bulkTransfer) {
      _activeBulkLeases++;
    } else if (lane == _ChannelLane.thumbnail) {
      _activeThumbLeases++;
    }
    if (!_hasIdleAuxChannel()) {
      _stopAuxIdleTimer();
    }
  }

  void _releaseAuxLease(_ManagedChannel ch, _ChannelLane lane) {
    if (lane == _ChannelLane.bulkTransfer && _activeBulkLeases > 0) {
      _activeBulkLeases--;
    } else if (lane == _ChannelLane.thumbnail && _activeThumbLeases > 0) {
      _activeThumbLeases--;
    }
    ch.leases--;
    if (ch.retired || ch.closed) {
      if (ch.leases <= 0 && !ch.closed) {
        final drainedCb = ch.onDrained;
        ch.onDrained = null;
        unawaited(_closeManaged(ch));
        if (drainedCb != null) {
          unawaited(drainedCb());
        }
      }
    } else if (ch.leases <= 0) {
      ch.lastReleasedAt = DateTime.now();
      _ensureAuxIdleTimer();
    }
    _dispatchAuxWaiters();
  }

  void _pruneStoppedAuxWaiters() {
    if (_auxWaitQueue.isEmpty) return;
    final kept = Queue<_AuxWaiter>();
    while (_auxWaitQueue.isNotEmpty) {
      final candidate = _auxWaitQueue.removeFirst();
      if (candidate.completer.isCompleted) continue;
      if (candidate.isCancelled?.call() == true) {
        candidate.completer.completeError(const TransferCancelledException());
        continue;
      }
      if (candidate.isPaused?.call() == true) {
        candidate.completer.completeError(const TransferPausedException());
        continue;
      }
      kept.addLast(candidate);
    }
    _auxWaitQueue.addAll(kept);
  }

  void _dispatchAuxWaiters() {
    // Always prune cancelled/paused waiters BEFORE checking refresh or idle pool
    // so stopped callers never remain queued in an empty pool.
    _pruneStoppedAuxWaiters();
    if (_globalZeroizeInFlight != null) {
      _failAllAuxWaiters(const IdentityChangedException('连接期间应用已全局锁定清零'));
      return;
    }
    if (_auxWaitQueue.isNotEmpty) {
      final kept = <_AuxWaiter>[];
      while (_auxWaitQueue.isNotEmpty) {
        final waiter = _auxWaitQueue.removeFirst();
        if (waiter.completer.isCompleted) continue;
        if (waiter.globalLockGeneration != _globalLockGeneration) {
          waiter.completer.completeError(
            const IdentityChangedException('连接期间应用已全局锁定清零'),
          );
          continue;
        }
        kept.add(waiter);
      }
      _auxWaitQueue.addAll(kept);
    }
    if (_disposed ||
        _locked ||
        !_snapshot.isConnected ||
        _isSessionRefreshing ||
        _rotationCommitting ||
        _isConnectValidating) {
      return;
    }
    while (_auxWaitQueue.isNotEmpty) {
      final idle = _takeIdleAuxChannel();
      if (idle == null) break;
      _AuxWaiter? chosen;
      final skipped = <_AuxWaiter>[];
      while (_auxWaitQueue.isNotEmpty) {
        final candidate = _auxWaitQueue.removeFirst();
        if (candidate.completer.isCompleted) continue;
        if (candidate.isCancelled?.call() == true) {
          candidate.completer.completeError(const TransferCancelledException());
          continue;
        }
        if (candidate.isPaused?.call() == true) {
          candidate.completer.completeError(const TransferPausedException());
          continue;
        }
        if (_canGrantLane(candidate.lane)) {
          chosen = candidate;
          break;
        }
        skipped.add(candidate);
      }
      for (var i = skipped.length - 1; i >= 0; i--) {
        _auxWaitQueue.addFirst(skipped[i]);
      }
      if (chosen == null) break;
      _grantAuxChannel(idle, chosen.lane);
      chosen.completer.complete(idle);
    }
    if (_auxWaitQueue.isNotEmpty) {
      _maybeDialAuxChannel();
    }
  }

  int _liveAuxCount() =>
      _auxChannels.where((c) => !c.retired && !c.closed).length;

  int _idleAuxCount() =>
      _auxChannels.where((c) => !c.retired && !c.closed && c.leases == 0).length;

  void _maybeDialAuxChannel() {
    if (_disposed ||
        _locked ||
        _globalZeroizeInFlight != null ||
        !_snapshot.isConnected ||
        _isSessionRefreshing ||
        _rotationCommitting ||
        _isConnectValidating ||
        _auxWaitQueue.isEmpty ||
        _auxDialPausedForFailure) {
      return;
    }
    if (_liveAuxCount() > 0 && _consecutiveAuxDialFailures >= 3) {
      return;
    }
    final primary = _activeManaged;
    final token = _sessionToken;
    if (primary == null ||
        primary.retired ||
        primary.closed ||
        token == null ||
        token.isEmpty) {
      return;
    }
    var eligibleWaiters = 0;
    for (final waiter in _auxWaitQueue) {
      if (waiter.completer.isCompleted) continue;
      if (waiter.isCancelled?.call() == true ||
          waiter.isPaused?.call() == true) {
        continue;
      }
      if (_canGrantLane(waiter.lane)) {
        eligibleWaiters++;
      }
    }
    if (eligibleWaiters == 0) return;

    while (_liveAuxCount() + _dialingAuxCount < _maxAuxChannels &&
        _dialingAuxCount < _maxConcurrentAuxDials &&
        _idleAuxCount() + _dialingAuxCount < eligibleWaiters) {
      final ticket = _AuxDialTicket(
        generation: _securityGeneration,
        identityKey: _activeIdentityKey,
        epoch: _epoch,
      );
      _activeAuxDials.add(ticket);
      unawaited(
        _dialOneAuxChannel(
          ticket: ticket,
          endpoint: EndpointAddress.parse(primary.channel.endpoint),
          routeKind: primary.channel.routeKind,
          serverSpkiSha256: primary.channel.verifiedSpkiSha256,
          expectedServerMldsa65Sha256: primary.channel.serverMldsa65Sha256,
          dialEpoch: ticket.epoch,
          dialGen: ticket.generation,
          dialIdentity: ticket.identityKey,
          dialToken: token,
          dialSessionSeq: _sessionSeq,
        ),
      );
    }
  }

  Future<DevicePqcKeyBundle?> _resolveSessionKeyBundle({
    required String serverSpkiSha256,
    required String expectedIdentity,
  }) async {
    final cached = _activeSessionKeyBundle;
    if (cached != null &&
        _composeIdentityKey(serverSpkiSha256, cached.keyId) == expectedIdentity) {
      return cached;
    }
    return _keyBundleProvider();
  }

  Future<void> _dialOneAuxChannel({
    required _AuxDialTicket ticket,
    required EndpointAddress endpoint,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    required String expectedServerMldsa65Sha256,
    required int dialEpoch,
    required int dialGen,
    required String dialIdentity,
    required String dialToken,
    required int dialSessionSeq,
  }) async {
    final startGlobalLockGen = _globalLockGeneration;
    bool isStillCurrent() =>
        !_disposed &&
        !_locked &&
        _snapshot.isConnected &&
        _epoch == dialEpoch &&
        _securityGeneration == dialGen &&
        _activeIdentityKey == dialIdentity &&
        _sessionToken == dialToken &&
        _sessionSeq == dialSessionSeq &&
        _isGlobalLockCurrent(startGlobalLockGen);

    bool isStillSameGenIdentity() =>
        !_disposed &&
        !_locked &&
        _securityGeneration == dialGen &&
        _activeIdentityKey == dialIdentity &&
        _isGlobalLockCurrent(startGlobalLockGen);

    bool isRefreshEpisodeCurrent(int refreshEpoch, int refreshSessionSeq) =>
        !_disposed &&
        !_locked &&
        _snapshot.isConnected &&
        _securityGeneration == dialGen &&
        _activeIdentityKey == dialIdentity &&
        _epoch == refreshEpoch &&
        _sessionSeq == refreshSessionSeq &&
        dialSessionSeq == refreshSessionSeq &&
        _isGlobalLockCurrent(startGlobalLockGen);

    Object? dialErr;
    var terminalErr = false;
    var handledAuthRefresh = false;
    try {
      final keys = await _resolveSessionKeyBundle(
        serverSpkiSha256: serverSpkiSha256,
        expectedIdentity: dialIdentity,
      );
      if (!isStillCurrent()) return;
      if (keys == null) {
        terminalErr = true;
        throw const IdentityChangedException('当前会话缺少可用设备密钥，已中止辅助建连');
      }
      if (_composeIdentityKey(serverSpkiSha256, keys.keyId) != dialIdentity) {
        terminalErr = true;
        throw const IdentityChangedException('辅助通道密钥与当前会话身份不一致');
      }
      final dialed = await _dialVerifiedEndpoint(
        endpoint: endpoint,
        routeKind: routeKind,
        serverSpkiSha256: serverSpkiSha256,
        expectedServerMldsa65Sha256: expectedServerMldsa65Sha256,
        keys: keys,
        proxyMode: _lastProxyMode,
        timeout: routeKind == PqRouteKind.lanDirect
            ? lanProbeTimeout
            : wanConnectTimeout,
        expectedEpoch: dialEpoch,
        existingSessionToken: dialToken,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      if (!isStillCurrent() ||
          dialed.outcome.keyId.toLowerCase() != keys.keyId.toLowerCase() ||
          dialed.outcome.sessionToken != dialToken ||
          _liveAuxCount() >= _maxAuxChannels) {
        final identityOrTokenMismatch = isStillCurrent() &&
            (dialed.outcome.keyId.toLowerCase() != keys.keyId.toLowerCase() ||
                dialed.outcome.sessionToken != dialToken);
        _ffi.closeSession(dialed.outcome.channel.sessionHandle);
        await _closeBridgeCloser(dialed.bridgeCloser);
        if (identityOrTokenMismatch) {
          terminalErr = true;
          throw const IdentityChangedException('辅助通道握手身份或令牌与当前会话不一致');
        }
        return;
      }
      final aux = _ManagedChannel(
        channel: dialed.outcome.channel,
        identityKey: dialIdentity,
        bridgeCloser: dialed.bridgeCloser,
        isPrimary: false,
        sessionSeq: dialSessionSeq,
      )..lastReleasedAt = DateTime.now();
      _auxChannels.add(aux);
      _consecutiveAuxDialFailures = 0;
      _auxDialPausedForFailure = false;
      _lastAuxDialError = null;
      _ensureAuxIdleTimer();
    } on PqcCoreException catch (err) {
      final existingRefresh = _inflightSessionRefresh;
      final matchesActiveRefresh = existingRefresh != null &&
          existingRefresh.generation == dialGen &&
          existingRefresh.identityKey == dialIdentity &&
          existingRefresh.failedToken == dialToken &&
          existingRefresh.refreshEpoch == _epoch &&
          existingRefresh.sessionSeq == _sessionSeq;
      if (err.errorCode == 'AUTH_REJECTED' &&
          err.httpStatus == HttpStatus.unauthorized &&
          (isStillCurrent() ||
              (isStillSameGenIdentity() && matchesActiveRefresh))) {
        // Release dial slot before awaiting refresh so superseded/slow refreshes
        // never starve subsequent session dials.
        _activeAuxDials.remove(ticket);
        final refreshResult = await _refreshOrJoinForAux401(
          callGen: dialGen,
          callIdentity: dialIdentity,
          callToken: dialToken,
          callSessionSeq: dialSessionSeq,
        );
        if (refreshResult == null) {
          terminalErr = true;
          dialErr = err;
        } else {
          handledAuthRefresh = true;
          final isSameRefreshOwner = isRefreshEpisodeCurrent(
            refreshResult.refreshEpoch,
            refreshResult.sessionSeq,
          );
          if ((refreshResult.outcome == _RefreshOutcome.authFailed ||
                  refreshResult.outcome == _RefreshOutcome.transientFailed) &&
              isSameRefreshOwner) {
            _failMatchingAuxWaiters(
              err,
              generation: dialGen,
              identityKey: dialIdentity,
            );
          }
        }
      } else {
        dialErr = err;
        if (_isVerificationFailure(err)) {
          final isTransientAuthHttp = err.errorCode == 'AUTH_REJECTED' &&
              (err.httpStatus == HttpStatus.tooManyRequests ||
                  err.httpStatus == HttpStatus.serviceUnavailable ||
                  err.httpStatus == HttpStatus.badGateway ||
                  err.httpStatus == HttpStatus.gatewayTimeout);
          if (!isTransientAuthHttp) {
            terminalErr = true;
          }
        }
      }
    } on IdentityChangedException catch (err) {
      dialErr = err;
      terminalErr = true;
    } on Object catch (err) {
      dialErr = err;
    } finally {
      _activeAuxDials.remove(ticket);
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        // Stop redispatching unchanged waiters once a global zeroize barrier
        // starts or advances so cached-key dials cannot spin the microtask queue.
        _auxDialPausedForFailure = false;
        _lastAuxDialError = null;
        _failMatchingAuxWaiters(
          const IdentityChangedException('连接期间应用已全局锁定清零'),
          generation: dialGen,
          identityKey: dialIdentity,
        );
      } else {
        if (!handledAuthRefresh && dialErr != null && isStillCurrent()) {
          _consecutiveAuxDialFailures++;
          _auxDialPausedForFailure = true;
          _lastAuxDialError = dialErr;
        }
        if (terminalErr && isStillCurrent() && !_rotationCommitting) {
          _auxDialPausedForFailure = false;
          _lastAuxDialError = null;
          if (dialErr != null) {
            _failMatchingAuxWaiters(
              dialErr,
              generation: dialGen,
              identityKey: dialIdentity,
            );
          }
        } else if (_dialingAuxCount == 0) {
          final pendingErr = _lastAuxDialError;
          _auxDialPausedForFailure = false;
          _lastAuxDialError = null;
          if (!_isSessionRefreshing && !_rotationCommitting) {
            if (pendingErr != null &&
                _liveAuxCount() == 0 &&
                isStillCurrent()) {
              _failMatchingAuxWaiters(
                pendingErr,
                generation: dialGen,
                identityKey: dialIdentity,
              );
            } else {
              _dispatchAuxWaiters();
            }
          }
        } else if (!handledAuthRefresh &&
            !_isSessionRefreshing &&
            !_rotationCommitting &&
            !_auxDialPausedForFailure) {
          _dispatchAuxWaiters();
        }
      }
    }
  }

  Future<_ManagedChannel> _acquireAuxChannel(
    _ChannelLane lane, {
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    _requireManagedChannel();
    if (_globalZeroizeInFlight != null) {
      throw const IdentityChangedException('连接期间应用已全局锁定清零');
    }
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    if (isPaused?.call() == true) {
      throw const TransferPausedException();
    }
    if (!_isSessionRefreshing &&
        !_rotationCommitting &&
        !_isConnectValidating &&
        _auxWaitQueue.isEmpty &&
        _canGrantLane(lane)) {
      final idle = _takeIdleAuxChannel();
      if (idle != null) {
        _grantAuxChannel(idle, lane);
        return idle;
      }
    }
    final completer = Completer<_ManagedChannel>();
    final waiter = _AuxWaiter(
      lane: lane,
      completer: completer,
      generation: _securityGeneration,
      globalLockGeneration: _globalLockGeneration,
      identityKey: _activeIdentityKey,
      isCancelled: isCancelled,
      isPaused: isPaused,
    );
    void onStopped() {
      if (waiter.completer.isCompleted) return;
      _auxWaitQueue.remove(waiter);
      if (isCancelled?.call() == true) {
        waiter.completer.completeError(const TransferCancelledException());
      } else if (isPaused?.call() == true) {
        waiter.completer.completeError(const TransferPausedException());
      } else {
        waiter.completer.completeError(const TransferCancelledException());
      }
    }
    _auxWaitQueue.addLast(waiter);
    final _ManagedChannel acquired;
    try {
      registerStopListener?.call(onStopped);
      if (!waiter.completer.isCompleted) {
        _dispatchAuxWaiters();
      }
      acquired = await completer.future;
    } finally {
      unregisterStopListener?.call(onStopped);
    }
    if (isCancelled?.call() == true) {
      _releaseAuxLease(acquired, lane);
      throw const TransferCancelledException();
    }
    if (isPaused?.call() == true) {
      _releaseAuxLease(acquired, lane);
      throw const TransferPausedException();
    }
    return acquired;
  }

  Future<void> _retireAuxChannels({required bool forceClose}) async {
    _stopAuxIdleTimer();
    if (_auxChannels.isEmpty) return;
    final oldAux = List<_ManagedChannel>.from(_auxChannels);
    _auxChannels.clear();
    // Synchronously mark retired and register every detached channel BEFORE
    // the first await so concurrent identity switches or locks see all handles.
    for (final ch in oldAux) {
      ch.retired = true;
      if (!ch.closed && !_retiredChannels.contains(ch)) {
        _retiredChannels.add(ch);
      }
    }
    await Future.wait(
      oldAux.map((ch) => _retireManaged(ch, forceClose: forceClose)),
    );
  }

  Future<void> _closeManaged(_ManagedChannel managed) async {
    if (managed.closed) return;
    managed.closed = true;
    managed.retired = true;
    _retiredChannels.remove(managed);
    _auxChannels.remove(managed);
    if (!_hasIdleAuxChannel()) {
      _stopAuxIdleTimer();
    }
    final drainedCb = managed.onDrained;
    managed.onDrained = null;
    _ffi.closeSession(managed.channel.sessionHandle);
    await _closeBridgeCloser(managed.bridgeCloser);
    if (drainedCb != null) {
      unawaited(drainedCb());
    }
  }

  Future<void> _retireManaged(
    _ManagedChannel? managed, {
    required bool forceClose,
  }) async {
    if (managed == null) return;
    managed.retired = true;
    if (forceClose || managed.leases <= 0) {
      await _closeManaged(managed);
    } else if (!_retiredChannels.contains(managed)) {
      _retiredChannels.add(managed);
    }
  }

  void _releaseLease(_ManagedChannel managed) {
    managed.leases--;
    if (managed.leases <= 0 && managed.retired && !managed.closed) {
      final drainedCb = managed.onDrained;
      managed.onDrained = null;
      unawaited(_closeManaged(managed));
      if (drainedCb != null) {
        unawaited(drainedCb());
      }
    }
  }

  /// Drops active, auxiliary, and retired channels. Force-closes in-flight
  /// leases when switching identities or locking the app.
  /// All owned native sessions are closed synchronously BEFORE the first await
  /// so overlapping teardowns can neither miss detached handles nor drain newer
  /// handles created after suspension.
  Future<void> _clearActiveChannel({
    bool clearIdentity = false,
    bool forceCloseLeases = true,
  }) async {
    _stopAuxIdleTimer();
    final oldManaged = _activeManaged;
    _activeManaged = null;
    final oldAux = List<_ManagedChannel>.from(_auxChannels);
    _auxChannels.clear();
    if (clearIdentity) {
      _activeConnectToken = null;
      _sessionToken = null;
      _currentPrincipal = null;
      _activeIdentityKey = '';
      _activeSessionKeyBundle = null;
      _refreshAttemptsOnEpisode = 0;
      _lastRefreshSessionSeq = -1;
      _rotatedIdentityAliases.clear();
      _loopbackProxy.setActiveIdentityKey('');
    }
    if (forceCloseLeases || clearIdentity) {
      _inflightSessionRefresh = null;
      _failAllAuxWaiters(const IdentityChangedException('连接已断开或身份已切换'));
    } else {
      final holder = _inflightSessionRefresh;
      if (holder != null && holder.refreshEpoch != _epoch) {
        _inflightSessionRefresh = null;
      }
    }

    final provisionalSnapshot = (forceCloseLeases || clearIdentity)
        ? List<({int sessionHandle, Future<void> Function()? bridgeCloser})>.from(
            _provisionalChannels,
          )
        : const <({int sessionHandle, Future<void> Function()? bridgeCloser})>[];
    if (forceCloseLeases || clearIdentity) {
      _provisionalChannels.clear();
      for (final item in provisionalSnapshot) {
        _ffi.closeSession(item.sessionHandle);
      }
    }

    final closersToAwait = <Future<void> Function()>[];
    final drainedCallbacks = <Future<void> Function()>[];
    if (forceCloseLeases) {
      final managedToClose = <_ManagedChannel>{
        ?oldManaged,
        ...oldAux,
        ..._retiredChannels,
      };
      _retiredChannels.clear();
      for (final ch in managedToClose) {
        ch.retired = true;
        if (ch.closed) continue;
        ch.closed = true;
        final drainedCb = ch.onDrained;
        ch.onDrained = null;
        if (drainedCb != null) {
          drainedCallbacks.add(drainedCb);
        }
        _ffi.closeSession(ch.channel.sessionHandle);
        if (ch.bridgeCloser != null) {
          closersToAwait.add(ch.bridgeCloser!);
        }
      }
    } else {
      final owned = <_ManagedChannel>{
        ?oldManaged,
        ...oldAux,
      };
      for (final ch in owned) {
        ch.retired = true;
        if (ch.closed) continue;
        if (ch.leases <= 0) {
          ch.closed = true;
          _retiredChannels.remove(ch);
          final drainedCb = ch.onDrained;
          ch.onDrained = null;
          if (drainedCb != null) {
            drainedCallbacks.add(drainedCb);
          }
          _ffi.closeSession(ch.channel.sessionHandle);
          if (ch.bridgeCloser != null) {
            closersToAwait.add(ch.bridgeCloser!);
          }
        } else if (!_retiredChannels.contains(ch)) {
          _retiredChannels.add(ch);
        }
      }
    }
    for (final item in provisionalSnapshot) {
      if (item.bridgeCloser != null) {
        closersToAwait.add(item.bridgeCloser!);
      }
    }
    if (closersToAwait.isNotEmpty) {
      await Future.wait(closersToAwait.map(_closeBridgeCloser));
    }
    for (final drainedCb in drainedCallbacks) {
      unawaited(drainedCb());
    }
  }

  /// Accepts either the exact live `_activeIdentityKey` or a same-server
  /// predecessor recorded strictly during an in-place `rotateOwnDeviceKey`
  /// transition (never across server changes or locks).
  bool _matchesActiveOrRotatedIdentity(String candidateIdentityKey) {
    if (candidateIdentityKey.isEmpty || _activeIdentityKey.isEmpty) return false;
    var cursor = candidateIdentityKey;
    final visited = <String>{};
    while (visited.add(cursor)) {
      if (cursor == _activeIdentityKey) return true;
      final next = _rotatedIdentityAliases[cursor];
      if (next == null || next == cursor) return false;
      cursor = next;
    }
    return false;
  }

  Future<void> _persistDiscoveredLanEndpoints(
    List<String> advertisedEndpoints, {
    required int expectedGeneration,
    Object? expectedConnectToken,
  }) async {
    bool stale() =>
        _disposed ||
        _locked ||
        expectedGeneration != _securityGeneration ||
        _isConnectValidating ||
        (expectedConnectToken != null &&
            !identical(_activeConnectToken, expectedConnectToken));
    if (stale()) return;
    if (!_syncedProvenanceLoaded) {
      try {
        final loaded = await _loadSyncedLanEndpoints?.call() ?? const <String>[];
        _lastSyncedLanEndpointsLower = loaded.map((e) => e.trim().toLowerCase()).where((e) => e.isNotEmpty).toSet();
        _syncedProvenanceLoaded = true;
      } on Object {
        // Retry on next discovery.
      }
    }
    if (stale()) return;
    final filtered = EndpointAddress.filterPrivateLanEndpoints(
      advertisedEndpoints.where((raw) => !_blacklistedEndpoints.contains(raw.trim().toLowerCase())),
    );
    final freshLower = filtered.map((e) => e.toLowerCase()).toSet();
    final changed = !_lastSyncedLanEndpointsLower.containsAll(freshLower) ||
        !freshLower.containsAll(_lastSyncedLanEndpointsLower);
    if (!changed && _hasReconciledWanDiscovery) return;

    List<String> merge(Iterable<String> synced) {
      final manual = _lastLanEndpoints.where((e) => !_lastSyncedLanEndpointsLower.contains(e.toLowerCase())).toList();
      final seen = manual.map((e) => e.toLowerCase()).toSet();
      return List<String>.unmodifiable(<String>[...manual, for (final ep in synced) if (seen.add(ep.toLowerCase())) ep]);
    }
    final saver = _onVerifiedLanEndpointsChanged;
    try {
      final retained = saver == null ? filtered : await saver(filtered);
      if (stale()) return;
      _hasReconciledWanDiscovery = true;
      _lastLanEndpoints = merge(retained);
      _lastSyncedLanEndpointsLower = retained.map((e) => e.trim().toLowerCase()).toSet();
    } on Object {
      // Retry persistence on next WAN discovery.
    }
  }

  bool _isVerificationFailure(Object err) {
    if (err is PqcCoreException) {
      return err.errorCode == 'SPKI_MISMATCH' ||
          err.errorCode == 'KEX_DOWNGRADE' ||
          err.errorCode == 'TLS_HANDSHAKE_FAILED' ||
          err.errorCode == 'SERVER_MLDSA_INVALID' ||
          err.errorCode == 'BRIDGE_TOKEN_INVALID' ||
          err.errorCode == 'AUTH_REJECTED';
    }
    return false;
  }

  Future<({PqcConnectOutcome outcome, Future<void> Function()? bridgeCloser})>
      _dialVerifiedEndpoint({
    required EndpointAddress endpoint,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required DevicePqcKeyBundle keys,
    required NetworkProxyMode proxyMode,
    required Duration timeout,
    required int expectedEpoch,
    String? existingSessionToken,
    int? expectedGlobalLockGen,
  }) async {
    final startGlobalLockGen = expectedGlobalLockGen ?? _globalLockGeneration;
    bool isDialGlobalCurrent() => _isGlobalLockCurrent(startGlobalLockGen);
    final isLan = routeKind == PqRouteKind.lanDirect || endpoint.isPrivateLanIp;
    final useBridge = shouldBypassVpn(
      mode: proxyMode,
      target: endpoint,
      isLanRoute: isLan,
    );

    String dialHost = endpoint.host;
    int dialPort = endpoint.port;
    bool usingBridgeSocket = false;
    String? bridgeTokenHex;
    Future<void> Function()? bridgeCloser;

    if (useBridge) {
      final handle = await _directTunnelBridge.openTunnel(
        host: endpoint.host,
        port: endpoint.port,
        isLan: isLan,
        timeout: timeout,
      );
      if (handle != null) {
        bridgeCloser = handle.onClose;
        _activeBridgeClosers.add(handle.onClose);
        try {
          validateAndDecodeBridgeAuthToken(handle.authToken);
        } on Object {
          await _closeBridgeCloser(bridgeCloser);
          rethrow;
        }
        dialHost = '127.0.0.1';
        dialPort = handle.bridgePort;
        usingBridgeSocket = true;
        bridgeTokenHex = handle.authToken!.trim();
      }
      if (_disposed || _locked || expectedEpoch != _epoch || !isDialGlobalCurrent()) {
        await _closeBridgeCloser(bridgeCloser);
        throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
      }
    }

    final effectivePin =
        expectedServerMldsa65Sha256 ?? _pinnedServerMldsaBySpki[serverSpkiSha256];

    PqcConnectOutcome? outcome;
    ({int sessionHandle, Future<void> Function()? bridgeCloser})?
        tofuProvisionalEntry;
    try {
      Future<PqcConnectOutcome> callConnect() => useAsyncIsolates
          ? _ffi.connectAndAuthAsync(
              dialHost: dialHost,
              dialPort: dialPort,
              endpointDisplay: endpoint.toAddressString(),
              routeKind: routeKind,
              serverSpkiSha256: serverSpkiSha256,
              expectedServerMldsa65Sha256: effectivePin,
              ed25519SeedB64: keys.ed25519SeedB64,
              mldsa65SeedB64: keys.mldsa65SeedB64,
              useBridge: usingBridgeSocket,
              bridgeAuthTokenHex: bridgeTokenHex,
              timeoutMs: timeout.inMilliseconds.clamp(250, 60000),
              existingSessionToken: existingSessionToken,
            )
          : Future<PqcConnectOutcome>.value(
              _ffi.connectAndAuth(
                dialHost: dialHost,
                dialPort: dialPort,
                endpointDisplay: endpoint.toAddressString(),
                routeKind: routeKind,
                serverSpkiSha256: serverSpkiSha256,
                expectedServerMldsa65Sha256: effectivePin,
                ed25519SeedB64: keys.ed25519SeedB64,
                mldsa65SeedB64: keys.mldsa65SeedB64,
                useBridge: usingBridgeSocket,
                bridgeAuthTokenHex: bridgeTokenHex,
                timeoutMs: timeout.inMilliseconds.clamp(250, 60000),
                existingSessionToken: existingSessionToken,
              ),
            );
      outcome = await callConnect();
      final provisional = (
        sessionHandle: outcome.channel.sessionHandle,
        bridgeCloser: bridgeCloser,
      );
      tofuProvisionalEntry = provisional;
      _provisionalChannels.add(provisional);

      // Verify returned authenticated key_id matches signing bundle strictly.
      if (outcome.keyId.toLowerCase() != keys.keyId.toLowerCase()) {
        throw const PqcCoreException(
          errorCode: 'AUTH_REJECTED',
          message: 'Authenticated key_id does not match signing device bundle',
        );
      }

      // Enforce pin monotonicity BEFORE persisting, and never persist for stale epoch/lock.
      final learnedPin = _pinnedServerMldsaBySpki[serverSpkiSha256];
      if (learnedPin != null &&
          learnedPin != outcome.channel.serverMldsa65Sha256) {
        throw const PqcCoreException(
          errorCode: 'SERVER_MLDSA_INVALID',
          message: 'Server ML-DSA-65 pin changed after initial trust',
        );
      }
      if (_disposed || _locked || expectedEpoch != _epoch || !isDialGlobalCurrent()) {
        throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
      }
      if (outcome.channel.serverMldsa65Tofu ||
          learnedPin == null ||
          !_persistedScopedSpkis.contains(serverSpkiSha256)) {
        final saver = _onServerMldsaPinTofu;
        if (saver != null) {
          await saver(serverSpkiSha256, outcome.channel.serverMldsa65Sha256);
        }
        if (_disposed || _locked || expectedEpoch != _epoch || !isDialGlobalCurrent()) {
          throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
        }
        _persistedScopedSpkis.add(serverSpkiSha256);
        _pinnedServerMldsaBySpki[serverSpkiSha256] =
            outcome.channel.serverMldsa65Sha256;
        _lastServerMldsa65Sha256 = outcome.channel.serverMldsa65Sha256;
      }
      if (!_provisionalChannels.remove(provisional)) {
        throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
      }
      tofuProvisionalEntry = null;
      final finalOutcome = outcome;
      outcome = null; // Ownership transferred.
      return (outcome: finalOutcome, bridgeCloser: bridgeCloser);
    } on Object catch (err) {
      final held = tofuProvisionalEntry;
      tofuProvisionalEntry = null;
      if (held != null) {
        if (_provisionalChannels.remove(held)) {
          _ffi.closeSession(held.sessionHandle);
          await _closeBridgeCloser(held.bridgeCloser);
        }
      } else {
        if (outcome != null) {
          _ffi.closeSession(outcome.channel.sessionHandle);
        }
        await _closeBridgeCloser(bridgeCloser);
      }
      if (_isVerificationFailure(err)) {
        final isTransientAuthHttp = err is PqcCoreException &&
            err.errorCode == 'AUTH_REJECTED' &&
            (err.httpStatus == HttpStatus.tooManyRequests ||
                err.httpStatus == HttpStatus.serviceUnavailable ||
                err.httpStatus == HttpStatus.badGateway ||
                err.httpStatus == HttpStatus.gatewayTimeout);
        final isReusableTokenExpired = existingSessionToken != null &&
            err is PqcCoreException &&
            err.errorCode == 'AUTH_REJECTED' &&
            err.httpStatus == HttpStatus.unauthorized;
        if (!isReusableTokenExpired && !isTransientAuthHttp) {
          _blacklistedEndpoints.add(endpoint.toAddressString().toLowerCase());
        }
      }
      rethrow;
    }
  }

  Future<void> _installChannel({
    required PqcConnectOutcome outcome,
    required Future<void> Function()? bridgeCloser,
    required int epoch,
    required String identityKey,
    bool isProbingLan = false,
    DevicePqcKeyBundle? sessionKeys,
    int? expectedGlobalLockGen,
  }) async {
    if (expectedGlobalLockGen != null &&
        !_isGlobalLockCurrent(expectedGlobalLockGen)) {
      _ffi.closeSession(outcome.channel.sessionHandle);
      await _closeBridgeCloser(bridgeCloser);
      throw const IdentityChangedException('连接期间应用已全局锁定清零');
    }
    final oldManaged = _activeManaged;
    final sameIdentity =
        oldManaged != null && oldManaged.identityKey == identityKey;

    // Never overwrite real principal metadata with fabricated defaults on token reuse.
    final nextPrincipal = outcome.principal ??
        ((outcome.sessionReused &&
                _currentPrincipal != null &&
                _currentPrincipal!.keyId == outcome.keyId)
            ? _currentPrincipal
            : null);
    if (nextPrincipal == null) {
      _ffi.closeSession(outcome.channel.sessionHandle);
      await _closeBridgeCloser(bridgeCloser);
      throw const PqcCoreException(
        errorCode: 'AUTH_REJECTED',
        message: 'Cannot reuse session token without verified AuthPrincipal',
      );
    }

    _sessionSeq++;
    _activeManaged = _ManagedChannel(
      channel: outcome.channel,
      identityKey: identityKey,
      bridgeCloser: bridgeCloser,
      isPrimary: true,
      sessionSeq: _sessionSeq,
    );
    _currentPrincipal = nextPrincipal;
    _sessionToken = outcome.sessionToken;
    _activeIdentityKey = identityKey;
    if (sessionKeys != null &&
        _composeIdentityKey(outcome.channel.verifiedSpkiSha256, sessionKeys.keyId) ==
            identityKey) {
      _activeSessionKeyBundle = sessionKeys;
    }
    _consecutiveAuxDialFailures = 0;
    _auxDialPausedForFailure = false;
    _lastAuxDialError = null;
    if (!sameIdentity) {
      _refreshAttemptsOnEpisode = 0;
      _lastRefreshSessionSeq = -1;
    }
    final refreshHolder = _inflightSessionRefresh;
    if (refreshHolder != null &&
        (refreshHolder.refreshEpoch != epoch ||
            refreshHolder.identityKey != identityKey ||
            refreshHolder.generation != _securityGeneration)) {
      _inflightSessionRefresh = null;
    }
    _loopbackProxy.setActiveIdentityKey(identityKey);
    // Clear connect-validation guard BEFORE publishing connected state so
    // concurrent closing 401s during async old-channel retirement refresh
    // normally and queued waiters dispatch immediately.
    if (_validatingConnectEpoch == epoch) {
      _validatingConnectEpoch = -1;
    }

    _emitConnectedSnapshot(
      channel: outcome.channel,
      epoch: epoch,
      identityKey: identityKey,
      isProbingLan: isProbingLan,
    );

    if (oldManaged != null &&
        oldManaged.channel.sessionHandle != outcome.channel.sessionHandle) {
      oldManaged.retired = true;
      if (!oldManaged.closed && !_retiredChannels.contains(oldManaged)) {
        _retiredChannels.add(oldManaged);
      }
      // Same-identity hot-swaps and session refreshes drain in-flight leases
      // gracefully; cross-identity replacements force-close immediately.
      await _retireAuxChannels(forceClose: !sameIdentity);
      await _retireManaged(oldManaged, forceClose: !sameIdentity);
      if (!sameIdentity && _retiredChannels.isNotEmpty) {
        final toClose = List<_ManagedChannel>.from(_retiredChannels);
        _retiredChannels.clear();
        await Future.wait(toClose.map(_closeManaged));
      }
    } else if (_auxChannels.isNotEmpty) {
      await _retireAuxChannels(forceClose: !sameIdentity);
    }
    _dispatchAuxWaiters();
  }

  /// Applies the shared auxiliary episode admission budget before starting a
  /// new session refresh. Joining an already active matching refresh does not
  /// consume the budget. Returns `null` when the episode budget is exhausted.
  Future<({_RefreshOutcome outcome, int refreshEpoch, int sessionSeq})?>
      _refreshOrJoinForAux401({
    required int callGen,
    required String callIdentity,
    required String? callToken,
    required int callSessionSeq,
  }) async {
    if (_disposed ||
        _locked ||
        !_snapshot.isConnected ||
        _rotationCommitting ||
        _isConnectValidating ||
        callGen != _securityGeneration ||
        callIdentity != _activeIdentityKey) {
      return (
        outcome: _RefreshOutcome.superseded,
        refreshEpoch: _epoch,
        sessionSeq: _sessionSeq,
      );
    }
    if (callSessionSeq != _sessionSeq) {
      return (
        outcome: _RefreshOutcome.superseded,
        refreshEpoch: _epoch,
        sessionSeq: _sessionSeq,
      );
    }
    final existingRefresh = _inflightSessionRefresh;
    if (existingRefresh != null &&
        existingRefresh.generation == callGen &&
        existingRefresh.identityKey == callIdentity &&
        existingRefresh.failedToken == callToken &&
        existingRefresh.refreshEpoch == _epoch &&
        existingRefresh.sessionSeq == _sessionSeq) {
      final outcome = await existingRefresh.future;
      return (
        outcome: outcome,
        refreshEpoch: existingRefresh.refreshEpoch,
        sessionSeq: existingRefresh.sessionSeq,
      );
    }
    if (_sessionToken != null &&
        callToken != null &&
        _sessionToken != callToken) {
      return (
        outcome: _RefreshOutcome.refreshed,
        refreshEpoch: _epoch,
        sessionSeq: _sessionSeq,
      );
    }
    if (_lastRefreshSessionSeq == callSessionSeq ||
        _refreshAttemptsOnEpisode >= 1) {
      return null;
    }
    _lastRefreshSessionSeq = callSessionSeq;
    _refreshAttemptsOnEpisode++;
    return _refreshSessionSingleFlightWithMeta(
      callToken,
      callGen,
      callIdentity,
      callSessionSeq: callSessionSeq,
    );
  }

  /// Single-flight session refresh triggered on HTTP 401 token expiry.
  /// Always performs a fresh challenge/verify handshake without reusing the
  /// expired token, bound strictly to `(generation, identityKey, failedToken, epoch, sessionSeq)`.
  Future<_RefreshOutcome> _refreshSessionSingleFlight(
    String? failedToken,
    int callGen,
    String callIdentity, {
    int? callSessionSeq,
  }) async {
    final result = await _refreshSessionSingleFlightWithMeta(
      failedToken,
      callGen,
      callIdentity,
      callSessionSeq: callSessionSeq ?? _sessionSeq,
    );
    return result.outcome;
  }

  Future<({_RefreshOutcome outcome, int refreshEpoch, int sessionSeq})>
      _refreshSessionSingleFlightWithMeta(
    String? failedToken,
    int callGen,
    String callIdentity, {
    required int callSessionSeq,
  }) async {
    if (_disposed ||
        _locked ||
        !_snapshot.isConnected ||
        _rotationCommitting ||
        _isConnectValidating ||
        callGen != _securityGeneration ||
        callIdentity != _activeIdentityKey) {
      return (
        outcome: _RefreshOutcome.superseded,
        refreshEpoch: _epoch,
        sessionSeq: _sessionSeq,
      );
    }
    if (callSessionSeq != _sessionSeq) {
      return (
        outcome: _RefreshOutcome.superseded,
        refreshEpoch: _epoch,
        sessionSeq: _sessionSeq,
      );
    }
    final existing = _inflightSessionRefresh;
    if (existing != null &&
        existing.generation == callGen &&
        existing.identityKey == callIdentity &&
        existing.failedToken == failedToken &&
        existing.refreshEpoch == _epoch &&
        existing.sessionSeq == _sessionSeq) {
      final outcome = await existing.future;
      return (
        outcome: outcome,
        refreshEpoch: existing.refreshEpoch,
        sessionSeq: existing.sessionSeq,
      );
    }
    if (_sessionToken != null &&
        failedToken != null &&
        _sessionToken != failedToken) {
      return (
        outcome: _RefreshOutcome.refreshed,
        refreshEpoch: _epoch,
        sessionSeq: _sessionSeq,
      );
    }
    if (_lastServerSpkiSha256.isEmpty) {
      return (
        outcome: _RefreshOutcome.authFailed,
        refreshEpoch: _epoch,
        sessionSeq: callSessionSeq,
      );
    }
    final refreshEpoch = ++_epoch;
    final refreshSessionSeq = _sessionSeq;
    final completer = Completer<_RefreshOutcome>();
    final holder = _InflightRefresh(
      generation: callGen,
      identityKey: callIdentity,
      failedToken: failedToken,
      refreshEpoch: refreshEpoch,
      sessionSeq: refreshSessionSeq,
      future: completer.future,
    );
    _inflightSessionRefresh = holder;
    unawaited(
      _performSessionRefresh(
        failedToken: failedToken,
        callGen: callGen,
        expectedIdentity: callIdentity,
        refreshEpoch: refreshEpoch,
        callSessionSeq: refreshSessionSeq,
      )
          .then(
            completer.complete,
            onError: (Object _) => completer.complete(_RefreshOutcome.transientFailed),
          )
          .whenComplete(() {
        if (identical(_inflightSessionRefresh, holder)) {
          _inflightSessionRefresh = null;
          if (!_reconcileUnusablePrimaryIfIdle() &&
              !_disposed &&
              !_locked &&
              _snapshot.isConnected &&
              _dialingAuxCount == 0) {
            _auxDialPausedForFailure = false;
            _lastAuxDialError = null;
            _dispatchAuxWaiters();
          }
        }
      }),
    );
    final outcome = await completer.future;
    return (
      outcome: outcome,
      refreshEpoch: refreshEpoch,
      sessionSeq: refreshSessionSeq,
    );
  }

  Future<_RefreshOutcome> _performSessionRefresh({
    required String? failedToken,
    required int callGen,
    required String expectedIdentity,
    required int refreshEpoch,
    required int callSessionSeq,
  }) async {
    final startGlobalLockGen = _globalLockGeneration;
    bool isRefreshOwner() =>
        !_disposed &&
        !_locked &&
        _snapshot.isConnected &&
        !_rotationCommitting &&
        !_isConnectValidating &&
        _epoch == refreshEpoch &&
        _securityGeneration == callGen &&
        _activeIdentityKey == expectedIdentity &&
        _sessionSeq == callSessionSeq &&
        _isGlobalLockCurrent(startGlobalLockGen);

    if (!isRefreshOwner()) {
      return _RefreshOutcome.superseded;
    }
    if (_sessionToken != null &&
        failedToken != null &&
        _sessionToken != failedToken) {
      return _RefreshOutcome.refreshed;
    }
    final primaryChannel = _activeManaged?.channel;
    final endpointRaw =
        primaryChannel?.endpoint ?? _snapshot.activeEndpoint ?? _lastWanEndpoint;
    if (endpointRaw == null || endpointRaw.isEmpty) {
      return _RefreshOutcome.transientFailed;
    }
    final routeKind = primaryChannel?.routeKind ??
        (_snapshot.state == GatewayConnectionState.lanDirect
            ? PqRouteKind.lanDirect
            : PqRouteKind.wanFrp);
    final spki = primaryChannel?.verifiedSpkiSha256 ?? _lastServerSpkiSha256;
    final mldsaPin =
        primaryChannel?.serverMldsa65Sha256 ?? _lastServerMldsa65Sha256;
    final keys = await _resolveSessionKeyBundle(
      serverSpkiSha256: spki,
      expectedIdentity: expectedIdentity,
    );
    if (!isRefreshOwner()) {
      return _RefreshOutcome.superseded;
    }
    if (keys == null || _composeIdentityKey(spki, keys.keyId) != expectedIdentity) {
      return _RefreshOutcome.superseded;
    }
    try {
      final dialed = await _dialVerifiedEndpoint(
        endpoint: EndpointAddress.parse(endpointRaw),
        routeKind: routeKind,
        serverSpkiSha256: spki,
        expectedServerMldsa65Sha256: mldsaPin,
        keys: keys,
        proxyMode: _lastProxyMode,
        timeout: routeKind == PqRouteKind.lanDirect
            ? lanProbeTimeout
            : wanConnectTimeout,
        expectedEpoch: refreshEpoch,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      if (!isRefreshOwner()) {
        _ffi.closeSession(dialed.outcome.channel.sessionHandle);
        await _closeBridgeCloser(dialed.bridgeCloser);
        return _RefreshOutcome.superseded;
      }
      if (failedToken != null && dialed.outcome.sessionToken == failedToken) {
        _ffi.closeSession(dialed.outcome.channel.sessionHandle);
        await _closeBridgeCloser(dialed.bridgeCloser);
        if (!isRefreshOwner()) {
          return _RefreshOutcome.superseded;
        }
        return _RefreshOutcome.authFailed;
      }
      await _installChannel(
        outcome: dialed.outcome,
        bridgeCloser: dialed.bridgeCloser,
        epoch: refreshEpoch,
        identityKey: expectedIdentity,
        sessionKeys: keys,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      return _RefreshOutcome.refreshed;
    } on IdentityChangedException {
      return _RefreshOutcome.superseded;
    } on PqcCoreException catch (err) {
      if (!isRefreshOwner()) {
        return _RefreshOutcome.superseded;
      }
      final isChallengeRejection = err.message
          .toLowerCase()
          .startsWith('challenge endpoint returned http ');
      if (!isChallengeRejection &&
          (err.httpStatus == HttpStatus.unauthorized ||
              err.httpStatus == HttpStatus.forbidden)) {
        // Confirmed verify-stage revocation: invalidate security generation and
        // clear reconnect anchors so concurrent transfers cannot auto-retry.
        _securityGeneration++;
        final revokedEpoch = ++_epoch;
        _lastServerSpkiSha256 = '';
        _lastServerMldsa65Sha256 = null;
        _failMatchingAuxWaiters(
          err,
          generation: callGen,
          identityKey: expectedIdentity,
        );
        await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
        if (!_disposed && !_locked && _epoch == revokedEpoch) {
          _emitDisconnected(revokedEpoch, '设备会话已被拒绝或密钥已吊销');
        }
        return _RefreshOutcome.authFailed;
      }
      return isRefreshOwner()
          ? _RefreshOutcome.transientFailed
          : _RefreshOutcome.superseded;
    } on Object {
      return isRefreshOwner()
          ? _RefreshOutcome.transientFailed
          : _RefreshOutcome.superseded;
    }
  }

  @override
  Future<GatewayRouteSnapshot> connect({
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  }) =>
      _connectInternal(
        wanEndpoint: wanEndpoint,
        lanEndpoints: lanEndpoints,
        serverSpkiSha256: serverSpkiSha256,
        expectedServerMldsa65Sha256: expectedServerMldsa65Sha256,
        proxyMode: proxyMode,
      );

  @override
  Future<GatewayRouteSnapshot> connectWithTemporaryBundle({
    required DevicePqcKeyBundle temporaryBundle,
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    required String expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
  }) {
    final normMldsa = expectedServerMldsa65Sha256.trim().toLowerCase();
    if (normMldsa.isEmpty || !_hex64Pattern.hasMatch(normMldsa)) {
      throw const PqcCoreException(errorCode: 'SERVER_MLDSA_INVALID', message: '扫码临时握手必须携带合法的 64 位服务端签名指纹');
    }
    return _connectInternal(
      wanEndpoint: wanEndpoint, lanEndpoints: lanEndpoints,
      serverSpkiSha256: serverSpkiSha256, expectedServerMldsa65Sha256: normMldsa,
      proxyMode: proxyMode, overrideKeys: temporaryBundle,
    );
  }

  Future<GatewayRouteSnapshot> _connectInternal({
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
    DevicePqcKeyBundle? overrideKeys,
    int? expectedGeneration,
    String? expectedIdentityKey,
  }) async {
    final startLockSeq = _lockRequestSeq;
    while (_teardownInFlight != null || _globalZeroizeInFlight != null) {
      if (_disposed) return _snapshot;
      final pending = _teardownInFlight ?? _globalZeroizeInFlight;
      if (pending != null) {
        await pending.catchError((Object _) {});
      }
      if (_disposed || _lockRequestSeq != startLockSeq) return _snapshot;
    }
    if (_disposed || _lockRequestSeq != startLockSeq) return _snapshot;
    final startGlobalLockGen = _globalLockGeneration;
    int? startedEpoch;
    GatewayRouteSnapshot resultSnapshot = _snapshot;
    try {
      resultSnapshot = await _connectInternalBody(
        wanEndpoint: wanEndpoint,
        lanEndpoints: lanEndpoints,
        serverSpkiSha256: serverSpkiSha256,
        expectedServerMldsa65Sha256: expectedServerMldsa65Sha256,
        proxyMode: proxyMode,
        overrideKeys: overrideKeys,
        expectedGeneration: expectedGeneration,
        expectedIdentityKey: expectedIdentityKey,
        startGlobalLockGen: startGlobalLockGen,
        onEpochStarted: (e) {
          startedEpoch = e;
          _validatingConnectEpoch = e;
        },
      );
    } finally {
      if (startedEpoch != null && _validatingConnectEpoch == startedEpoch) {
        _validatingConnectEpoch = -1;
      }
      if (!_isConnectValidating && !_disposed && !_locked) {
        if (_reconcileUnusablePrimaryIfIdle()) {
          resultSnapshot = _snapshot;
        } else if (_snapshot.isConnected) {
          _dispatchAuxWaiters();
        }
      }
    }
    return resultSnapshot;
  }

  bool _reconcileUnusablePrimaryIfIdle() {
    if (_isConnectValidating || _disposed || _locked) return false;
    final livePrimary = _activeManaged;
    final primaryUnusable = livePrimary == null ||
        ((livePrimary.retired || livePrimary.closed) &&
            !livePrimary.authRefreshing &&
            !_isSessionRefreshing &&
            !_rotationCommitting);
    if (!primaryUnusable ||
        (!_snapshot.isConnected &&
            _snapshot.state != GatewayConnectionState.connecting)) {
      return false;
    }
    if (livePrimary != null) {
      _activeManaged = null;
      if (!livePrimary.closed && !_retiredChannels.contains(livePrimary)) {
        _retiredChannels.add(livePrimary);
      }
      unawaited(_retireManaged(livePrimary, forceClose: false));
    }
    _emitDisconnected(_epoch, '连接已失效，请重新连接');
    unawaited(_retireAuxChannels(forceClose: false));
    _failAllAuxWaiters(const ConnectionFailedException('连接已失效，请重新连接'));
    return true;
  }

  Future<GatewayRouteSnapshot> _connectInternalBody({
    String? wanEndpoint,
    List<String> lanEndpoints = const <String>[],
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required NetworkProxyMode proxyMode,
    DevicePqcKeyBundle? overrideKeys,
    int? expectedGeneration,
    String? expectedIdentityKey,
    required int startGlobalLockGen,
    required void Function(int epoch) onEpochStarted,
  }) async {
    if (_disposed || !_isGlobalLockCurrent(startGlobalLockGen)) {
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      return _snapshot;
    }
    if (expectedGeneration != null &&
        (_locked || _securityGeneration != expectedGeneration)) {
      return _snapshot;
    }
    if (expectedIdentityKey != null &&
        expectedIdentityKey.isNotEmpty &&
        _activeIdentityKey != expectedIdentityKey) {
      return _snapshot;
    }
    final normalizedSpki = serverSpkiSha256.trim().toLowerCase();
    if (!_hex64Pattern.hasMatch(normalizedSpki)) {
      const spkiErr = PqcCoreException(
        errorCode: 'SPKI_MISMATCH',
        message: 'SERVER_SPKI_SHA256 格式非法（必须为 64 位小写 hex）',
      );
      _emitDisconnected(++_epoch, spkiErr.message);
      unawaited(_retireAuxChannels(forceClose: false));
      _failAllAuxWaiters(spkiErr);
      throw spkiErr;
    }

    // Revoke prior identity IMMEDIATELY when server SPKI is known to differ.
    _locked = false;
    final myEpoch = ++_epoch;
    _activeConnectToken = null;
    onEpochStarted(myEpoch);
    if (_lastServerSpkiSha256.isNotEmpty &&
        _lastServerSpkiSha256 != normalizedSpki) {
      _securityGeneration++;
      _trustConfigSeq++;
      _syncedProvenanceLoaded = false;
      _hasReconciledWanDiscovery = false;
      _lastSyncedLanEndpointsLower = <String>{};
      await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
    }
    final DevicePqcKeyBundle? keys;
    try {
      keys = overrideKeys ?? await _keyBundleProvider();
    } on Object catch (err) {
      if (_disposed || _locked || myEpoch != _epoch) {
        return _snapshot;
      }
      _securityGeneration++;
      await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
      if (!_disposed && !_locked && myEpoch == _epoch) {
        _emit(
          GatewayRouteSnapshot(
            state: GatewayConnectionState.disconnected,
            epoch: myEpoch,
            lastError: err.toString(),
          ),
        );
      }
      rethrow;
    }
    if (_disposed || _locked || myEpoch != _epoch || !_isGlobalLockCurrent(startGlobalLockGen)) {
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      return _snapshot;
    }
    if (keys == null) {
      _securityGeneration++;
      await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
      if (!_disposed && !_locked && myEpoch == _epoch) {
        _emit(
          GatewayRouteSnapshot(
            state: GatewayConnectionState.disconnected,
            epoch: myEpoch,
            lastError: '尚未配置本机双抗量子密钥',
          ),
        );
      }
      throw const ConnectionFailedException('尚未配置本机双抗量子密钥');
    }

    final identityKey = _composeIdentityKey(normalizedSpki, keys.keyId);
    if (_supersededIdentityKeys.contains(identityKey)) {
      throw const IdentityChangedException('该设备密钥已被轮换取代，请使用新密钥重新连接');
    }
    final identityChanged =
        _activeIdentityKey.isNotEmpty && _activeIdentityKey != identityKey;
    if (identityChanged) {
      _securityGeneration++;
      await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
      _blacklistedEndpoints.clear();
    } else if (_activeManaged == null) {
      // Keep `_rotatedIdentityAliases` across same-identity reconnects so
      // in-flight transfers recover cleanly after failover.
      final isSameRotatedLineage =
          _lastServerSpkiSha256 == normalizedSpki &&
              _rotatedIdentityAliases.values.contains(identityKey);
      if (!isSameRotatedLineage) {
        _rotatedIdentityAliases.clear();
      }
      _emit(
        GatewayRouteSnapshot(
          state: GatewayConnectionState.connecting,
          epoch: myEpoch,
          identityKey: _activeIdentityKey,
          isProbingLan: true,
        ),
      );
    }
    if (_disposed || _locked || myEpoch != _epoch || !_isGlobalLockCurrent(startGlobalLockGen)) {
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      return _snapshot;
    }
    // Mint connectToken AFTER identity-clearing calls so identity switches do
    // not erase their own discovery ownership token.
    final connectToken = Object();
    _activeConnectToken = connectToken;
    final connectGen = _securityGeneration;

    // Load persisted TOFU pin and validate explicit override BEFORE mutating
    // cached reconnect parameters so a conflict can never weaken network recovery.
    final String? persistedPin;
    String? resolvedMldsaPin;
    _pinValidatingEpoch = myEpoch;
    try {
      persistedPin = await _loadPersistedServerMldsaPin?.call(normalizedSpki);
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      if (_disposed ||
          _locked ||
          myEpoch != _epoch ||
          connectGen != _securityGeneration) {
        return _snapshot;
      }
      if (persistedPin != null) {
        final normPersisted = persistedPin.trim().toLowerCase();
        if (!_hex64Pattern.hasMatch(normPersisted)) {
          throw const PqcCoreException(
            errorCode: 'SERVER_MLDSA_INVALID',
            message: 'Persisted SERVER_MLDSA65_SHA256 pin is corrupted',
          );
        }
        _persistedScopedSpkis.add(normalizedSpki);
        _pinnedServerMldsaBySpki[normalizedSpki] = normPersisted;
      } else if (expectedServerMldsa65Sha256 == null ||
          expectedServerMldsa65Sha256.trim().isEmpty) {
        // Fail-closed: evaluate legacy unscoped global pin strictly
        // against THIS request's immutable `expectedServerMldsa65Sha256`.
        final legacyGlobal = await _loadLegacyGlobalMldsaPin?.call();
        if (!_isGlobalLockCurrent(startGlobalLockGen)) {
          throw const IdentityChangedException('连接期间应用已全局锁定清零');
        }
        if (_disposed ||
            _locked ||
            myEpoch != _epoch ||
            connectGen != _securityGeneration) {
          return _snapshot;
        }
        if (legacyGlobal != null) {
          throw const PqcCoreException(
            errorCode: 'SERVER_MLDSA_MIGRATION_REQUIRED',
            message: '检测到历史全局服务端 ML-DSA-65 钉扎记录，请核对并在设置中显式填写服务端 ML-DSA-65 指纹以完成迁移',
          );
        }
      }
      if (expectedServerMldsa65Sha256 != null &&
          expectedServerMldsa65Sha256.trim().isNotEmpty) {
        final normPin = expectedServerMldsa65Sha256.trim().toLowerCase();
        if (!_hex64Pattern.hasMatch(normPin)) {
          throw const PqcCoreException(
            errorCode: 'SERVER_MLDSA_INVALID',
            message: 'SERVER_MLDSA65_SHA256 格式非法',
          );
        }
        final existingLearned = _pinnedServerMldsaBySpki[normalizedSpki];
        if (existingLearned != null && existingLearned != normPin) {
          throw const PqcCoreException(
            errorCode: 'SERVER_MLDSA_INVALID',
            message: 'Explicit SERVER_MLDSA65_SHA256 conflicts with previously trusted pin',
          );
        }
        // Do NOT cache unverified explicit pins prior to handshake success
        // A mistyped pin must not poison subsequent retries.
        resolvedMldsaPin = normPin;
      } else {
        resolvedMldsaPin = _pinnedServerMldsaBySpki[normalizedSpki];
      }
    } on Object catch (err) {
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      if (!_disposed && !_locked && myEpoch == _epoch) {
        // Disable automatic reconnect until a valid non-conflicting config arrives.
        _trustConfigSeq++;
        _lastServerSpkiSha256 = '';
        _lastServerMldsa65Sha256 = null;
        _emit(
          GatewayRouteSnapshot(
            state: GatewayConnectionState.disconnected,
            epoch: myEpoch,
            lastError: err.toString(),
          ),
        );
        unawaited(_retireAuxChannels(forceClose: false));
        _failAllAuxWaiters(
          err is Exception ? err : ConnectionFailedException(err.toString()),
        );
      }
      rethrow;
    } finally {
      if (_pinValidatingEpoch == myEpoch) {
        _pinValidatingEpoch = -1;
      }
    }
    if (_disposed ||
        _locked ||
        myEpoch != _epoch ||
        connectGen != _securityGeneration ||
        _supersededIdentityKeys.contains(identityKey) ||
        !_isGlobalLockCurrent(startGlobalLockGen)) {
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      return _snapshot;
    }
    _lastWanEndpoint = (wanEndpoint != null && wanEndpoint.trim().isNotEmpty)
        ? wanEndpoint.trim()
        : null;
    _lastLanEndpoints = List<String>.unmodifiable(lanEndpoints);
    _lastServerSpkiSha256 = normalizedSpki;
    _lastServerMldsa65Sha256 = resolvedMldsaPin;
    _lastProxyMode = proxyMode;
    _blacklistedEndpoints.clear();

    PqcCoreException? lastLanAuthError;
    for (final raw in lanEndpoints) {
      final ep = EndpointAddress.tryParse(raw);
      final lanAllowed = ep != null &&
          (ep.isValidUserLanEndpoint ||
              (allowLoopbackLanForTesting && ep.isLoopbackOrUnspecified));
      if (!lanAllowed) {
        _blacklistedEndpoints.add(raw.toLowerCase());
        continue;
      }
      try {
        final dialed = await _dialVerifiedEndpoint(
          endpoint: ep,
          routeKind: PqRouteKind.lanDirect,
          serverSpkiSha256: normalizedSpki,
          expectedServerMldsa65Sha256: _lastServerMldsa65Sha256,
          keys: keys,
          proxyMode: proxyMode,
          timeout: lanProbeTimeout,
          expectedEpoch: myEpoch,
          expectedGlobalLockGen: startGlobalLockGen,
        );
        if (!_isGlobalLockCurrent(startGlobalLockGen)) {
          _ffi.closeSession(dialed.outcome.channel.sessionHandle);
          await _closeBridgeCloser(dialed.bridgeCloser);
          throw const IdentityChangedException('连接期间应用已全局锁定清零');
        }
        if (_disposed ||
            _locked ||
            myEpoch != _epoch ||
            connectGen != _securityGeneration ||
            _supersededIdentityKeys.contains(identityKey)) {
          _ffi.closeSession(dialed.outcome.channel.sessionHandle);
          await _closeBridgeCloser(dialed.bridgeCloser);
          return _snapshot;
        }
        await _installChannel(
          outcome: dialed.outcome,
          bridgeCloser: dialed.bridgeCloser,
          epoch: myEpoch,
          identityKey: identityKey,
          sessionKeys: keys,
          expectedGlobalLockGen: startGlobalLockGen,
        );
        if (_validatingConnectEpoch == myEpoch) {
          _validatingConnectEpoch = -1;
        }
        unawaited(
          _discoverAndMaybeUpgradeLan(
            myEpoch: myEpoch,
            keys: keys,
            connectToken: connectToken,
            expectedGlobalLockGen: startGlobalLockGen,
          ),
        );
        return _snapshot;
      } on IdentityChangedException {
        rethrow;
      } on PqcCoreException catch (err) {
        if (_disposed || _locked || myEpoch != _epoch) return _snapshot;
        // Preserve explicit auth rejections so LAN-only invalid
        // or replayed pairing codes report 401/403 instead of unreachable LAN.
        if (err.errorCode == 'AUTH_REJECTED' || err.httpStatus == 401 || err.httpStatus == 403) {
          final hasHttpAuth = lastLanAuthError?.httpStatus == 401 || lastLanAuthError?.httpStatus == 403;
          final isHttpAuth = err.httpStatus == 401 || err.httpStatus == 403;
          if (!hasHttpAuth || isHttpAuth) lastLanAuthError = err;
        }
      } on Object {
        if (_disposed || _locked || myEpoch != _epoch) return _snapshot;
      }
    }

    if (_lastWanEndpoint == null) {
      final activeIsWan = _activeManaged != null &&
          !_activeManaged!.retired &&
          _activeManaged!.channel.routeKind == PqRouteKind.wanFrp;
      if (_activeManaged == null || _activeManaged!.retired || activeIsWan) {
        await _clearActiveChannel(clearIdentity: false, forceCloseLeases: true);
        if (_disposed || _locked || myEpoch != _epoch) return _snapshot;
        final errMsg = lastLanAuthError != null
            ? '局域网鉴权失败（${lastLanAuthError.httpStatus ?? lastLanAuthError.errorCode}）：${lastLanAuthError.message}'
            : '局域网不可达且未配置外网引导地址';
        _emitDisconnected(myEpoch, errMsg);
      }
      return _snapshot;
    }

    final EndpointAddress wanEp;
    try {
      wanEp = EndpointAddress.parse(_lastWanEndpoint!);
    } on Object catch (err) {
      if (!_disposed && !_locked && myEpoch == _epoch) {
        _emit(
          GatewayRouteSnapshot(
            state: GatewayConnectionState.disconnected,
            epoch: myEpoch,
            lastError: err.toString(),
          ),
        );
        unawaited(_retireAuxChannels(forceClose: false));
        _failAllAuxWaiters(
          err is Exception ? err : ConnectionFailedException(err.toString()),
        );
      }
      rethrow;
    }
    try {
      final dialed = await _dialVerifiedEndpoint(
        endpoint: wanEp,
        routeKind: PqRouteKind.wanFrp,
        serverSpkiSha256: normalizedSpki,
        expectedServerMldsa65Sha256: _lastServerMldsa65Sha256,
        keys: keys,
        proxyMode: proxyMode,
        timeout: wanConnectTimeout,
        expectedEpoch: myEpoch,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        _ffi.closeSession(dialed.outcome.channel.sessionHandle);
        await _closeBridgeCloser(dialed.bridgeCloser);
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      if (_disposed ||
          _locked ||
          myEpoch != _epoch ||
          connectGen != _securityGeneration ||
          _supersededIdentityKeys.contains(identityKey)) {
        _ffi.closeSession(dialed.outcome.channel.sessionHandle);
        await _closeBridgeCloser(dialed.bridgeCloser);
        return _snapshot;
      }
      await _installChannel(
        outcome: dialed.outcome,
        bridgeCloser: dialed.bridgeCloser,
        epoch: myEpoch,
        identityKey: identityKey,
        isProbingLan: true,
        sessionKeys: keys,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      if (_validatingConnectEpoch == myEpoch) {
        _validatingConnectEpoch = -1;
      }
      await _discoverAndMaybeUpgradeLan(
        myEpoch: myEpoch,
        keys: keys,
        connectToken: connectToken,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      return _snapshot;
    } on Object catch (err) {
      if (!_isGlobalLockCurrent(startGlobalLockGen)) {
        throw const IdentityChangedException('连接期间应用已全局锁定清零');
      }
      if (_disposed || _locked || myEpoch != _epoch) return _snapshot;
      if (_activeManaged == null || _activeManaged!.retired) {
        await _clearActiveChannel(clearIdentity: false, forceCloseLeases: true);
        if (_disposed || _locked || myEpoch != _epoch) return _snapshot;
        _emitDisconnected(myEpoch, err.toString());
      }
      rethrow;
    }
  }

  Future<void> _discoverAndMaybeUpgradeLan({
    required int myEpoch,
    required DevicePqcKeyBundle keys,
    required Object connectToken,
    int? expectedGlobalLockGen,
  }) async {
    final startGlobalLockGen = expectedGlobalLockGen ?? _globalLockGeneration;
    if (_activeManaged == null ||
        _disposed ||
        _locked ||
        !_isGlobalLockCurrent(startGlobalLockGen) ||
        myEpoch != _epoch ||
        !identical(_activeConnectToken, connectToken) ||
        _isConnectValidating ||
        _rotationCommitting) {
      return;
    }
    final startGen = _securityGeneration;
    final startIdentity = _activeIdentityKey;
    final isWanRoute = _activeManaged?.channel.routeKind == PqRouteKind.wanFrp;
    bool isDiscoveryOwner() =>
        !_disposed &&
        !_locked &&
        _snapshot.isConnected &&
        _isGlobalLockCurrent(startGlobalLockGen) &&
        identical(_activeConnectToken, connectToken) &&
        !_isConnectValidating &&
        !_rotationCommitting &&
        _securityGeneration == startGen &&
        _activeIdentityKey == startIdentity;
    final SystemEndpointsInfo info;
    try {
      info = await _fetchSystemEndpointsInternal(
        persistLanCache: isWanRoute,
        expectedConnectToken: connectToken,
      );
    } on Object {
      if (isDiscoveryOwner()) {
        _emitCurrentState();
      }
      return;
    }
    if (!isDiscoveryOwner()) {
      return;
    }
    // Use the live epoch after discovery so a same-identity 401 refresh during
    // discovery does not cause LAN upgrade candidates to be skipped.
    final probeEpoch = _epoch;
    final fsChanged = _fsStrongSnapshot != info.fsStrongSnapshot;
    _fsStrongSnapshot = info.fsStrongSnapshot;
    if (!isWanRoute) {
      if (fsChanged && isDiscoveryOwner() && probeEpoch == _epoch) {
        _emitCurrentState();
      }
      return;
    }

    await _probeCandidatesAndMaybeUpgradeLan(
      info.lanEndpoints,
      myEpoch: probeEpoch,
      keys: keys,
      connectToken: connectToken,
      fallbackMldsaPin: info.serverMldsa65Sha256,
      strictPrivateIpOnly: true,
      expectedGlobalLockGen: startGlobalLockGen,
    );
  }

  Future<void> _probeCandidatesAndMaybeUpgradeLan(
    List<String> candidates, {
    required int myEpoch,
    required DevicePqcKeyBundle keys,
    Object? connectToken,
    String? fallbackMldsaPin,
    bool strictPrivateIpOnly = true,
    int? expectedGlobalLockGen,
  }) async {
    final startGlobalLockGen = expectedGlobalLockGen ?? _globalLockGeneration;
    bool isProbeOwner() =>
        !_disposed &&
        !_locked &&
        myEpoch == _epoch &&
        !_isConnectValidating &&
        !_rotationCommitting &&
        _isGlobalLockCurrent(startGlobalLockGen) &&
        (connectToken == null || identical(_activeConnectToken, connectToken));
    for (final raw in candidates) {
      if (!isProbeOwner()) return;
      final keyLower = raw.toLowerCase();
      if (_blacklistedEndpoints.contains(keyLower)) continue;
      final ep = EndpointAddress.tryParse(raw);
      final lanAllowed = ep != null &&
          ((strictPrivateIpOnly ? ep.isRfc1918Ipv4 : ep.isValidUserLanEndpoint) ||
              (allowLoopbackLanForTesting && ep.isLoopbackOrUnspecified));
      if (!lanAllowed) {
        // Do not pollute the shared verification blacklist with
        // discovery-rejected hostnames so manual hostnames still probe later.
        if (!strictPrivateIpOnly) {
          _blacklistedEndpoints.add(keyLower);
        }
        continue;
      }
      try {
        final dialed = await _dialVerifiedEndpoint(
          endpoint: ep,
          routeKind: PqRouteKind.lanDirect,
          serverSpkiSha256: _lastServerSpkiSha256,
          expectedServerMldsa65Sha256:
              _lastServerMldsa65Sha256 ?? fallbackMldsaPin,
          keys: keys,
          proxyMode: _lastProxyMode,
          timeout: lanProbeTimeout,
          expectedEpoch: myEpoch,
          existingSessionToken: _sessionToken,
          expectedGlobalLockGen: startGlobalLockGen,
        );
        if (!isProbeOwner()) {
          _ffi.closeSession(dialed.outcome.channel.sessionHandle);
          await _closeBridgeCloser(dialed.bridgeCloser);
          return;
        }
        final nextEpoch = ++_epoch;
        await _installChannel(
          outcome: dialed.outcome,
          bridgeCloser: dialed.bridgeCloser,
          epoch: nextEpoch,
          identityKey: _activeIdentityKey,
          sessionKeys: keys,
          expectedGlobalLockGen: startGlobalLockGen,
        );
        return;
      } on Object {
        // Failed verification candidate already blacklisted; WAN_FRP stays intact.
      }
    }

    if (isProbeOwner()) _emitCurrentState();
  }

  @override
  Future<GatewayRouteSnapshot> handleNetworkOrIpChange() async {
    if (_disposed ||
        _locked ||
        _globalZeroizeInFlight != null ||
        _lastServerSpkiSha256.isEmpty ||
        _isConnectValidating ||
        _rotationCommitting) {
      return _snapshot;
    }
    final startGlobalLockGen = _globalLockGeneration;
    final startConnectToken = _activeConnectToken;
    final startEpoch = _epoch;
    final startGen = _securityGeneration;
    final startIdentity = _activeIdentityKey;
    final keys = await _keyBundleProvider();
    if (_disposed ||
        _locked ||
        !_isGlobalLockCurrent(startGlobalLockGen) ||
        keys == null ||
        _isConnectValidating ||
        _rotationCommitting ||
        !identical(_activeConnectToken, startConnectToken) ||
        _epoch != startEpoch ||
        _securityGeneration != startGen ||
        _activeIdentityKey != startIdentity) {
      return _snapshot;
    }
    if (_snapshot.state == GatewayConnectionState.wanFrp &&
        _activeManaged != null) {
      // Minimal design: probe locally cached LAN endpoints directly on network
      // change (server discovery runs only on WAN_FRP connect/reconnect and
      // before opening pairing QR).
      await _probeCandidatesAndMaybeUpgradeLan(
        _lastLanEndpoints,
        myEpoch: startEpoch,
        keys: keys,
        connectToken: startConnectToken,
        strictPrivateIpOnly: false,
        expectedGlobalLockGen: startGlobalLockGen,
      );
      return _snapshot;
    }
    return connect(
      wanEndpoint: _lastWanEndpoint,
      lanEndpoints: _lastLanEndpoints,
      serverSpkiSha256: _lastServerSpkiSha256,
      expectedServerMldsa65Sha256: _lastServerMldsa65Sha256,
      proxyMode: _lastProxyMode,
    );
  }

  @override
  Future<PinnedPqChannel?> failoverAndReconnect() async {
    try {
      return await _failoverAndReconnectInternal(forceReprobe: false);
    } on IdentityChangedException {
      return null;
    }
  }

  Future<PinnedPqChannel?> _failoverAndReconnectInternal({
    required bool forceReprobe,
  }) async {
    if (_disposed || _locked || _lastServerSpkiSha256.isEmpty) return null;
    if (_isConnectValidating) {
      return _activeManaged?.channel;
    }
    if (!forceReprobe) {
      final active = _activeManaged;
      if (active != null && !active.retired && _snapshot.isConnected) {
        return active.channel;
      }
    }
    final existing = _inflightFailover;
    if (existing != null &&
        existing.generation == _securityGeneration &&
        existing.identityKey == _activeIdentityKey &&
        existing.epoch == _epoch) {
      return existing.future;
    }
    final startGen = _securityGeneration;
    final startEpoch = _epoch;
    final expectedIdentity = _activeIdentityKey;
    final spki = _lastServerSpkiSha256;
    final future = () async {
      DevicePqcKeyBundle? overrideKeys;
      if (expectedIdentity.isNotEmpty) {
        final resolved = await _resolveSessionKeyBundle(
          serverSpkiSha256: spki,
          expectedIdentity: expectedIdentity,
        );
        if (_disposed ||
            _locked ||
            _securityGeneration != startGen ||
            _activeIdentityKey != expectedIdentity ||
            _epoch != startEpoch) {
          return _activeManaged?.channel;
        }
        if (resolved == null ||
            _composeIdentityKey(spki, resolved.keyId) != expectedIdentity) {
          throw const IdentityChangedException('当前会话缺少可用设备密钥，已中止自动重探');
        }
        overrideKeys = resolved;
      }
      try {
        final snap = await _connectInternal(
          wanEndpoint: _lastWanEndpoint,
          lanEndpoints: _lastLanEndpoints,
          serverSpkiSha256: spki,
          expectedServerMldsa65Sha256: _lastServerMldsa65Sha256,
          proxyMode: _lastProxyMode,
          overrideKeys: overrideKeys,
          expectedGeneration: expectedIdentity.isNotEmpty ? startGen : null,
          expectedIdentityKey:
              expectedIdentity.isNotEmpty ? expectedIdentity : null,
        );
        return snap.isConnected ? _activeManaged?.channel : null;
      } on Object {
        return null;
      }
    }();
    final failoverEntry = (
      generation: startGen,
      identityKey: expectedIdentity,
      epoch: startEpoch,
      future: future,
    );
    _inflightFailover = failoverEntry;
    try {
      return await future;
    } finally {
      if (identical(_inflightFailover?.future, future)) {
        _inflightFailover = null;
      }
    }
  }

  @override
  Future<void> lockAndZeroize() =>
      _teardownInstance(invokeGlobalZeroize: !isTemporaryGateway);

  Future<void> _teardownInstance({required bool invokeGlobalZeroize}) {
    // Advance lock-request generation on EVERY lock invocation so reconnects
    // queued behind an ongoing teardown are invalidated by newer locks.
    _lockRequestSeq++;
    _locked = true;
    final existing = _teardownInFlight;
    if (existing != null) {
      if (!invokeGlobalZeroize || _teardownIncludesGlobalZeroize) {
        return existing;
      }
      final existingUpgrade = _globalUpgradeInFlight;
      if (existingUpgrade != null) {
        return existingUpgrade;
      }
      final prevGlobal = _globalZeroizeInFlight;
      final upgradeCompleter = Completer<void>();
      _globalUpgradeInFlight = upgradeCompleter.future;
      _globalZeroizeInFlight = upgradeCompleter.future;
      _globalLockGeneration++;
      () async {
        Object? failure;
        StackTrace? failureStack;
        try {
          await existing.catchError((Object _) {});
          if (prevGlobal != null) {
            await prevGlobal.catchError((Object _) {});
          }
          _ffi.zeroizeAll();
        } on Object catch (err, st) {
          failure = err;
          failureStack = st;
        } finally {
          if (identical(_globalUpgradeInFlight, upgradeCompleter.future)) {
            _globalUpgradeInFlight = null;
          }
          if (identical(_globalZeroizeInFlight, upgradeCompleter.future)) {
            _globalZeroizeInFlight = null;
          }
          if (!upgradeCompleter.isCompleted) {
            if (failure != null) {
              upgradeCompleter.completeError(failure, failureStack);
            } else {
              upgradeCompleter.complete();
            }
          }
        }
      }();
      return upgradeCompleter.future;
    }
    final lockEpoch = ++_epoch;
    _securityGeneration++;
    _activeConnectToken = null;
    _validatingConnectEpoch = -1;
    _rotationCommitOwner = null;
    _lastWanEndpoint = null;
    _lastLanEndpoints = const <String>[];
    _lastServerSpkiSha256 = '';
    _lastServerMldsa65Sha256 = null;
    _blacklistedEndpoints.clear();
    _syncedProvenanceLoaded = false;
    _hasReconciledWanDiscovery = false;
    _lastSyncedLanEndpointsLower = <String>{};
    final completer = Completer<void>();
    _teardownInFlight = completer.future;
    _teardownIncludesGlobalZeroize = invokeGlobalZeroize;
    final prevGlobal = invokeGlobalZeroize ? _globalZeroizeInFlight : null;
    if (invokeGlobalZeroize) {
      _globalZeroizeInFlight = completer.future;
      _globalLockGeneration++;
    }

    () async {
      Object? failure;
      StackTrace? failureStack;
      var zeroized = false;
      try {
        await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
        await _drainProvisionalChannels();
        await _loopbackProxy.stop();
        // Only explicit global lock on a primary gateway may invoke
        // process-global `_ffi.zeroizeAll()`; adapter dispose closes only owned handles.
        if (invokeGlobalZeroize) {
          if (prevGlobal != null) {
            await prevGlobal.catchError((Object _) {});
          }
          _ffi.zeroizeAll();
          zeroized = true;
        }
        final remainingClosers =
            List<Future<void> Function()>.from(_activeBridgeClosers);
        _activeBridgeClosers.clear();
        await Future.wait(remainingClosers.map((fn) async {
          try {
            await fn();
          } on Object {
            // Best-effort bridge teardown.
          }
        }));
        if (_epoch == lockEpoch) {
          _failAllAuxWaiters(const IdentityChangedException('连接已断开或身份已切换'));
          _emitDisconnected(lockEpoch, null);
        }
      } on Object catch (err, st) {
        failure = err;
        failureStack = st;
      } finally {
        if (invokeGlobalZeroize) {
          if (prevGlobal != null) {
            await prevGlobal.catchError((Object _) {});
          }
          if (!zeroized) {
            try {
              _ffi.zeroizeAll();
            } on Object {
              // Best-effort global zeroize after teardown error.
            }
          }
        }
        if (identical(_teardownInFlight, completer.future)) {
          _teardownInFlight = null;
          _teardownIncludesGlobalZeroize = false;
        }
        if (invokeGlobalZeroize &&
            identical(_globalZeroizeInFlight, completer.future)) {
          _globalZeroizeInFlight = null;
        }
        if (!completer.isCompleted) {
          if (failure != null) {
            completer.completeError(failure, failureStack);
          } else {
            completer.complete();
          }
        }
      }
    }();
    return completer.future;
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await _teardownInstance(invokeGlobalZeroize: false);
    await _stateController.close();
    await _rotationController.close();
  }

  _ManagedChannel _requireManagedChannel() {
    final m = _activeManaged;
    if (_locked ||
        _disposed ||
        m == null ||
        m.retired ||
        !_snapshot.isConnected ||
        _activeIdentityKey.isEmpty ||
        _sessionToken == null ||
        _sessionToken!.isEmpty) {
      throw const ConnectionFailedException('尚未建立已验证的抗量子安全通道');
    }
    return m;
  }

  PinnedPqChannel _requireChannel() => _requireManagedChannel().channel;

  Future<PqcHttpResponse> _executeHttp({
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    _ChannelLane lane = _ChannelLane.control,
    bool allowAuthRetry = true,
    bool allowAuxReconnectRetry = false,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    Object? expectedConnectToken,
  }) {
    final isAux = lane != _ChannelLane.control;
    // Serialize primary-channel requests so concurrent calls on the same
    // session handle cannot invert 401 vs SESSION_CLOSED delivery order.
    // Capture security identity BEFORE enqueueing so queued mutations never
    // execute against a replacement session after lock/identity switch.
    if (!isAux) {
      if (isCancelled?.call() == true) {
        return Future<PqcHttpResponse>.error(const TransferCancelledException());
      }
      if (isPaused?.call() == true) {
        return Future<PqcHttpResponse>.error(const TransferPausedException());
      }
      final _ManagedChannel queuedManaged;
      try {
        queuedManaged = _requireManagedChannel();
      } on Object catch (err) {
        return Future<PqcHttpResponse>.error(err);
      }
      final queuedGen = _securityGeneration;
      final queuedIdentity = _activeIdentityKey;
      final queuedSessionIdentity = queuedManaged.identityKey;
      return _runPrimarySerial(
        queuedGen,
        () {
          if (_disposed ||
              _locked ||
              _securityGeneration != queuedGen ||
              !_matchesActiveOrRotatedIdentity(queuedSessionIdentity) ||
              (queuedIdentity.isNotEmpty &&
                  !_matchesActiveOrRotatedIdentity(queuedIdentity)) ||
              (expectedConnectToken != null &&
                  !identical(_activeConnectToken, expectedConnectToken))) {
            throw const IdentityChangedException('请求排队期间应用已锁定或身份已切换');
          }
          return _executeHttpBody(
            method: method,
            path: path,
            headers: headers,
            bodyBytes: bodyBytes,
            bodyFilePath: bodyFilePath,
            responseFilePath: responseFilePath,
            computeResponseSha256: computeResponseSha256,
            lane: lane,
            allowAuthRetry: allowAuthRetry,
            allowAuxReconnectRetry: allowAuxReconnectRetry,
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
            expectedConnectToken: expectedConnectToken,
          );
        },
        isCancelled: isCancelled,
        isPaused: isPaused,
        registerStopListener: registerStopListener,
        unregisterStopListener: unregisterStopListener,
      );
    }
    return _executeHttpBody(
      method: method,
      path: path,
      headers: headers,
      bodyBytes: bodyBytes,
      bodyFilePath: bodyFilePath,
      responseFilePath: responseFilePath,
      computeResponseSha256: computeResponseSha256,
      lane: lane,
      allowAuthRetry: allowAuthRetry,
      allowAuxReconnectRetry: allowAuxReconnectRetry,
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
      expectedConnectToken: expectedConnectToken,
    );
  }

  Future<PqcHttpResponse> _executeHttpBody({
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    _ChannelLane lane = _ChannelLane.control,
    bool allowAuthRetry = true,
    bool allowAuxReconnectRetry = false,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    Object? expectedConnectToken,
  }) async {
    bool ownsRouteState() =>
        !_disposed &&
        !_locked &&
        !_isConnectValidating &&
        (expectedConnectToken == null ||
            identical(_activeConnectToken, expectedConnectToken));
    bool shouldPublishChannelClose() =>
        !_disposed && !_locked && !_isConnectValidating;
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    if (isPaused?.call() == true) {
      throw const TransferPausedException();
    }
    final isAux = lane != _ChannelLane.control;
    final managed = isAux
        ? await _acquireAuxChannel(
            lane,
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          )
        : _requireManagedChannel();
    final callIdentity = managed.identityKey;
    final callGen = _securityGeneration;
    final callToken = _sessionToken;
    if (!isAux) {
      managed.leases++;
    }
    PqcHttpResponse? resp;
    var needAuthRefresh = false;
    var claimedAuthRefresh = false;
    var needAuxRetry = false;
    var disconnectAfterRelease = false;
    String? disconnectMessage;
    Object? disconnectErr;

    try {
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      resp = await (useAsyncIsolates
          ? _ffi.httpRequestAsync(
              sessionHandle: managed.channel.sessionHandle,
              method: method,
              path: path,
              headers: headers,
              bodyBytes: bodyBytes,
              bodyFilePath: bodyFilePath,
              responseFilePath: responseFilePath,
              computeResponseSha256: computeResponseSha256,
              timeoutMs: ioTimeout.inMilliseconds,
            )
          : Future<PqcHttpResponse>.value(
              _ffi.httpRequest(
                sessionHandle: managed.channel.sessionHandle,
                method: method,
                path: path,
                headers: headers,
                bodyBytes: bodyBytes,
                bodyFilePath: bodyFilePath,
                responseFilePath: responseFilePath,
                computeResponseSha256: computeResponseSha256,
                timeoutMs: ioTimeout.inMilliseconds,
              ),
            ));
      // Only lock/dispose, security-generation advance, or identityKey change
      // aborts an in-flight lease. Same-identity hot-swaps keep
      // `_securityGeneration` stable so drained leases finish cleanly.
      if (_disposed ||
          _locked ||
          callGen != _securityGeneration ||
          !_matchesActiveOrRotatedIdentity(callIdentity)) {
        throw const IdentityChangedException('请求期间应用已锁定或身份已切换');
      }
      if (resp.status == HttpStatus.unauthorized) {
        if (isAux) {
          // Always retire rejected auxiliary handles regardless of retry budget.
          managed.retired = true;
          _auxChannels.remove(managed);
          if (!_hasIdleAuxChannel()) {
            _stopAuxIdleTimer();
          }
        } else if (allowAuthRetry && ownsRouteState()) {
          // Mark primary before releasing initiating lease so concurrent
          // followers observing SESSION_CLOSED join refresh without resetting epoch.
          managed.authRefreshingCount++;
          claimedAuthRefresh = true;
          needAuthRefresh = true;
        }
        if (isAux && allowAuthRetry) {
          needAuthRefresh = true;
        }
      } else if (isAux && resp.status < 400 && managed.sessionSeq == _sessionSeq) {
        _refreshAttemptsOnEpisode = 0;
        _lastRefreshSessionSeq = -1;
      }
      if (resp.connectionClosed) {
        managed.retired = true;
        if (isAux) {
          _auxChannels.remove(managed);
          if (!_hasIdleAuxChannel()) {
            _stopAuxIdleTimer();
          }
        } else if (!needAuthRefresh &&
            !managed.authRefreshing &&
            identical(_activeManaged, managed) &&
            shouldPublishChannelClose()) {
          _activeManaged = null;
          disconnectAfterRelease = true;
          disconnectMessage = '远端已关闭安全通道';
        }
      }
    } on PqcCoreException catch (err) {
      if (err.errorCode == 'SESSION_CLOSED' || err.errorCode == 'IO_ERROR') {
        managed.retired = true;
        if (isAux) {
          _auxChannels.remove(managed);
          if (!_hasIdleAuxChannel()) {
            _stopAuxIdleTimer();
          }
          if (allowAuxReconnectRetry &&
              !_disposed &&
              !_locked &&
              callGen == _securityGeneration &&
              _matchesActiveOrRotatedIdentity(callIdentity) &&
              _snapshot.isConnected) {
            needAuxRetry = true;
          } else {
            rethrow;
          }
        } else if (err.errorCode == 'SESSION_CLOSED' &&
            managed.authRefreshing &&
            identical(_activeManaged, managed) &&
            allowAuthRetry &&
            ownsRouteState() &&
            (method.toUpperCase() == 'GET' ||
                method.toUpperCase() == 'HEAD' ||
                method.toUpperCase() == 'OPTIONS') &&
            callGen == _securityGeneration) {
          managed.authRefreshingCount++;
          claimedAuthRefresh = true;
          needAuthRefresh = true;
        } else if (managed.authRefreshing &&
            identical(_activeManaged, managed)) {
          rethrow;
        } else {
          if (identical(_activeManaged, managed) && shouldPublishChannelClose()) {
            _activeManaged = null;
            disconnectAfterRelease = true;
            disconnectMessage = err.message;
            disconnectErr = err;
          }
          rethrow;
        }
      } else {
        rethrow;
      }
    } finally {
      if (isAux) {
        _releaseAuxLease(managed, lane);
      } else {
        _releaseLease(managed);
      }
      if (disconnectAfterRelease && shouldPublishChannelClose()) {
        _emitDisconnected(
          ++_epoch,
          disconnectMessage,
          identityKey: _activeIdentityKey,
        );
        unawaited(_retireAuxChannels(forceClose: false));
        _failAllAuxWaiters(
          disconnectErr ?? ConnectionFailedException(disconnectMessage ?? '连接已断开'),
        );
      }
    }

    if (needAuthRefresh) {
      _RefreshOutcome? refreshOutcome;
      var exitedByStop = false;
      try {
        final refreshFuture = isAux
            ? _refreshOrJoinForAux401(
                callGen: callGen,
                callIdentity: callIdentity,
                callToken: callToken,
                callSessionSeq: managed.sessionSeq,
              ).then((res) => res?.outcome)
            : _refreshSessionSingleFlight(
                callToken,
                callGen,
                callIdentity,
                callSessionSeq: managed.sessionSeq,
              );
        final hasStop = registerStopListener != null;
        final stopWake = Completer<void>();
        void onStop() {
          if (!stopWake.isCompleted) stopWake.complete();
        }
        if (hasStop) registerStopListener(onStop);
        try {
          if (isCancelled?.call() == true) {
            exitedByStop = true;
            throw const TransferCancelledException();
          }
          if (isPaused?.call() == true) {
            exitedByStop = true;
            throw const TransferPausedException();
          }
          await Future.any<void>(<Future<void>>[
            refreshFuture.then<void>((_) {}, onError: (Object _) {}),
            if (hasStop) stopWake.future,
          ]);
        } finally {
          if (hasStop) unregisterStopListener?.call(onStop);
        }
        if (isCancelled?.call() == true) {
          exitedByStop = true;
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          exitedByStop = true;
          throw const TransferPausedException();
        }
        refreshOutcome = await refreshFuture;
      } finally {
        if (claimedAuthRefresh && managed.authRefreshingCount > 0) {
          managed.authRefreshingCount--;
        }
        if (claimedAuthRefresh &&
            !managed.authRefreshing &&
            (exitedByStop ||
                refreshOutcome == null ||
                refreshOutcome == _RefreshOutcome.superseded ||
                !ownsRouteState())) {
          _reconcileUnusablePrimaryIfIdle();
        }
      }
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      if (refreshOutcome == null) {
        if (resp == null) {
          throw const PqcCoreException(
            errorCode: 'SESSION_CLOSED',
            message: '辅助通道鉴权刷新额度已耗尽',
          );
        }
        return resp;
      }
      if (refreshOutcome == _RefreshOutcome.refreshed &&
          ownsRouteState() &&
          callGen == _securityGeneration &&
          _snapshot.isConnected) {
        if (isCancelled?.call() == true) {
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        return _executeHttpBody(
          method: method,
          path: path,
          headers: headers,
          bodyBytes: bodyBytes,
          bodyFilePath: bodyFilePath,
          responseFilePath: responseFilePath,
          computeResponseSha256: computeResponseSha256,
          lane: lane,
          allowAuthRetry: false,
          allowAuxReconnectRetry: allowAuxReconnectRetry,
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
          expectedConnectToken: expectedConnectToken,
        );
      }
      if (refreshOutcome == _RefreshOutcome.superseded) {
        // Reconcile if the superseded refresh released the final guard on a
        // retired/closed primary, while respecting newer validation/rotation owners.
        _reconcileUnusablePrimaryIfIdle();
        if (resp == null) {
          throw const PqcCoreException(
            errorCode: 'SESSION_CLOSED',
            message: '主通道鉴权刷新期间连接已切换',
          );
        }
        return resp;
      }
      if (((resp?.connectionClosed ?? true) || managed.retired) &&
          !isAux &&
          !managed.authRefreshing &&
          identical(_activeManaged, managed) &&
          ownsRouteState()) {
        managed.retired = true;
        _activeManaged = null;
        _emitDisconnected(
          ++_epoch,
          '远端已关闭安全通道',
          identityKey: _activeIdentityKey,
        );
        unawaited(_retireAuxChannels(forceClose: false));
        _failAllAuxWaiters(const ConnectionFailedException('远端已关闭安全通道'));
      }
      if (resp == null) {
        throw const PqcCoreException(
          errorCode: 'SESSION_CLOSED',
          message: '主通道鉴权刷新期间连接已关闭',
        );
      }
      return resp;
    }

    if (needAuxRetry) {
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      if (!_disposed &&
          !_locked &&
          callGen == _securityGeneration &&
          _matchesActiveOrRotatedIdentity(callIdentity) &&
          _snapshot.isConnected) {
        return _executeHttpBody(
          method: method,
          path: path,
          headers: headers,
          bodyBytes: bodyBytes,
          bodyFilePath: bodyFilePath,
          responseFilePath: responseFilePath,
          computeResponseSha256: computeResponseSha256,
          lane: lane,
          allowAuthRetry: allowAuthRetry,
          allowAuxReconnectRetry: false,
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
      }
      if (resp == null) {
        throw const IdentityChangedException('重试期间应用已锁定或身份已切换');
      }
    }

    return resp!;
  }

  Future<PqcHttpResponse> _sendJson({
    required String method,
    required String path,
    Object? jsonBody,
    Map<String, String> headers = const <String, String>{},
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    Object? expectedConnectToken,
  }) {
    final mergedHeaders = <String, String>{...headers};
    Uint8List? bodyBytes;
    if (jsonBody != null) {
      mergedHeaders['Content-Type'] = 'application/json';
      bodyBytes = Uint8List.fromList(utf8.encode(jsonEncode(jsonBody)));
    }
    return _executeHttp(
      method: method,
      path: path,
      headers: mergedHeaders,
      bodyBytes: bodyBytes,
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
      expectedConnectToken: expectedConnectToken,
    );
  }

  void _ensureStatus(PqcHttpResponse resp, Set<int> accepted, String action) {
    if (!accepted.contains(resp.status)) {
      throw PqcCoreException(
        errorCode: 'HTTP_${resp.status}',
        message: '$action 失败（HTTP ${resp.status}）',
        httpStatus: resp.status,
      );
    }
  }

  void _requireSameIdentity(String expectedIdentityKey, int expectedGen) {
    if (expectedIdentityKey.isEmpty ||
        _activeIdentityKey.isEmpty ||
        !_matchesActiveOrRotatedIdentity(expectedIdentityKey) ||
        _securityGeneration != expectedGen ||
        _locked ||
        _disposed) {
      throw const IdentityChangedException();
    }
  }

  bool _isTransientRouteError(Object err) {
    if (err is PqcCoreException) {
      return err.errorCode == 'IO_ERROR' ||
          err.errorCode == 'SESSION_CLOSED' ||
          err.errorCode == 'TIMEOUT' ||
          err.errorCode == 'CONNECT_FAILED';
    }
    return err is ConnectionFailedException;
  }

  Future<T> _awaitWithStop<T>(
    Future<T> future, {
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    // Attach error handler up front so already-stopped callers never leak an
    // unhandled async error from `future`.
    final settled = future.then<void>((_) {}, onError: (Object _) {});
    final hasStop = registerStopListener != null;
    final stopWake = Completer<void>();
    void onStop() {
      if (!stopWake.isCompleted) stopWake.complete();
    }
    if (hasStop) registerStopListener(onStop);
    try {
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      await Future.any<void>(<Future<void>>[
        settled,
        if (hasStop) stopWake.future,
      ]);
    } finally {
      if (hasStop) unregisterStopListener?.call(onStop);
    }
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    if (isPaused?.call() == true) {
      throw const TransferPausedException();
    }
    return await future;
  }

  Future<T> _runWithRouteFailover<T>({
    required String expectedIdentityKey,
    required int expectedGeneration,
    required Future<T> Function() action,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    for (var attempt = 0; ; attempt++) {
      _requireSameIdentity(expectedIdentityKey, expectedGeneration);
      if (isCancelled?.call() == true) {
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      try {
        final result = await action();
        _requireSameIdentity(expectedIdentityKey, expectedGeneration);
        return result;
      } on Object catch (err) {
        _requireSameIdentity(expectedIdentityKey, expectedGeneration);
        if (!_isTransientRouteError(err) || attempt >= maxReconnectAttempts) {
          rethrow;
        }
        final delayMs =
            reconnectBackoff.inMilliseconds * (1 << (attempt > 3 ? 3 : attempt));
        if (delayMs > 0) {
          await _awaitWithStop<void>(
            Future<void>.delayed(Duration(milliseconds: delayMs)),
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          );
        }
        _requireSameIdentity(expectedIdentityKey, expectedGeneration);
        if (isCancelled?.call() == true) {
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        final reconnected = await _awaitWithStop<PinnedPqChannel?>(
          _failoverAndReconnectInternal(forceReprobe: attempt >= 1),
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
        _requireSameIdentity(expectedIdentityKey, expectedGeneration);
        if (isCancelled?.call() == true) {
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        if (reconnected == null && attempt + 1 >= maxReconnectAttempts) {
          rethrow;
        }
      }
    }
  }

  @override
  Future<DeviceKeyRotationResult> rotateOwnDeviceKey({
    required String keyLabel,
    required Future<void> Function(DevicePqcKeyBundle newBundle) persistNewBundle,
    Future<void> Function(DevicePqcKeyBundle newBundle)? rollbackPersistedBundle,
    void Function(String spkiSha256, String oldKeyId, String newKeyId)? onRotationPairReady,
  }) async {
    if (_rotationInFlight) {
      throw const ConnectionFailedException('设备密钥轮换正在进行中，请勿重复发起');
    }
    _rotationInFlight = true;
    try {
      final cleanLabel = keyLabel.trim();
      if (cleanLabel.isEmpty || isTempHandshakeKeyLabel(cleanLabel)) {
        throw ArgumentError.value(keyLabel, 'keyLabel', '正式设备备注不能为空且不能使用「$kTempHandshakeLabelPrefix」前缀');
      }
      final oldManaged = _requireManagedChannel();
      final oldPrincipal = _currentPrincipal ?? (throw const ConnectionFailedException('当前会话缺少已验证设备身份'));
      final oldKeyId = oldPrincipal.keyId, oldIdentityKey = _activeIdentityKey;
      final oldSpki = oldManaged.channel.verifiedSpkiSha256, startGen = _securityGeneration;
      final startTrustSeq = _trustConfigSeq;
      final startGlobalLockGen = _globalLockGeneration;
      final newBundle = _ffi.generateDeviceKeys();
      if (newBundle.keyId.toLowerCase() == oldKeyId.toLowerCase()) {
        throw const PqcCoreException(errorCode: 'CRYPTO_ERROR', message: '新生成密钥与当前密钥冲突，已中止换钥');
      }
      var serverKeyAttempted = false, persisted = false;
      PqcConnectOutcome? dialedOutcome;
      Future<void> Function()? dialedCloser;
      ({int sessionHandle, Future<void> Function()? bridgeCloser})? provisionalEntry;
      bool stillBound() => !_disposed && !_locked && _securityGeneration == startGen &&
          _isGlobalLockCurrent(startGlobalLockGen) &&
          _activeManaged != null && !_activeManaged!.retired && _activeManaged!.channel.verifiedSpkiSha256 == oldSpki;
      try {
        serverKeyAttempted = true;
        bool sameOldSession() =>
            stillBound() &&
            _activeIdentityKey == oldIdentityKey &&
            _currentPrincipal?.keyId.toLowerCase() == oldKeyId.toLowerCase() &&
            _activeManaged!.channel.serverMldsa65Sha256 ==
                oldManaged.channel.serverMldsa65Sha256;
        final newRec = await addDeviceKey(
          keyLabel: cleanLabel, ed25519PubB64: newBundle.ed25519PubB64, mldsa65PubB64: newBundle.mldsa65PubB64,
        );
        if (!sameOldSession()) throw const IdentityChangedException('换钥期间应用已锁定或身份已切换');
        final activeBeforeDial = _activeManaged!;
        final route = activeBeforeDial.channel.routeKind;
        final dialed = await _dialVerifiedEndpoint(
          endpoint: EndpointAddress.parse(activeBeforeDial.channel.endpoint), routeKind: route, serverSpkiSha256: oldSpki,
          expectedServerMldsa65Sha256: activeBeforeDial.channel.serverMldsa65Sha256, keys: newBundle, proxyMode: _lastProxyMode,
          timeout: route == PqRouteKind.lanDirect ? lanProbeTimeout : wanConnectTimeout, expectedEpoch: _epoch,
          expectedGlobalLockGen: startGlobalLockGen,
        );
        dialedOutcome = dialed.outcome;
        dialedCloser = dialed.bridgeCloser;
        final entry = (
          sessionHandle: dialedOutcome.channel.sessionHandle,
          bridgeCloser: dialedCloser,
        );
        provisionalEntry = entry;
        _provisionalChannels.add(entry);
        if (dialedOutcome.principal == null || dialedOutcome.keyId.toLowerCase() != newBundle.keyId.toLowerCase()) {
          throw const PqcCoreException(errorCode: 'AUTH_REJECTED', message: '新密钥握手验通结果异常，已中止换钥');
        }
        if (!sameOldSession()) throw const IdentityChangedException('换钥期间应用已锁定或身份已切换');
        onRotationPairReady?.call(oldSpki, oldKeyId, newBundle.keyId);
        final commitOwner = (
          token: Object(),
          generation: startGen,
          identityKey: oldIdentityKey,
        );
        _rotationCommitOwner = commitOwner;
        bool canInstallNew;
        try {
          await persistNewBundle(newBundle);
          persisted = true;
          // Blacklist oldIdentityKey immediately after persistence succeeds,
          // regardless of promotion outcome, while lease-drain aliases stay separate.
          _supersededIdentityKeys.add(oldIdentityKey);
          final curCheck = _activeManaged;
          canInstallNew = !_disposed &&
              !_locked &&
              !_isPinValidating &&
              _isGlobalLockCurrent(startGlobalLockGen) &&
              _trustConfigSeq == startTrustSeq &&
              _securityGeneration == startGen &&
              _activeIdentityKey == oldIdentityKey &&
              _provisionalChannels.contains(entry) &&
              (curCheck == null || curCheck.channel.verifiedSpkiSha256 == oldSpki);
          if (canInstallNew) {
            // Advance epoch strictly when installing B so stale persistence
            // completions cannot disrupt newer sessions.
            _epoch++;
          }
        } finally {
          if (identical(_rotationCommitOwner?.token, commitOwner.token)) {
            _rotationCommitOwner = null;
          }
        }
        void evictSupersededAfterPersisted() {
          // Track superseded credential identity unconditionally even if
          // _activeIdentityKey was transiently cleared before B committed.
          _supersededIdentityKeys.add(oldIdentityKey);
          if (_activeIdentityKey != oldIdentityKey) return;
          // Replacement bundle is already persisted while promotion lost ownership:
          // synchronously evict superseded A credentials AND retire live A channels
          // before any asynchronous bridge cleanup so suspended pin validations or
          // queued callers can never observe or reuse A.
          _securityGeneration++;
          _activeIdentityKey = '';
          _activeSessionKeyBundle = null;
          _sessionToken = null;
          _currentPrincipal = null;
          _lastServerSpkiSha256 = '';
          _lastServerMldsa65Sha256 = null;
          _rotatedIdentityAliases.clear();
          _loopbackProxy.setActiveIdentityKey('');
          final detached = _activeManaged;
          _activeManaged = null;
          if (detached != null) {
            detached.retired = true;
            if (!detached.closed && !_retiredChannels.contains(detached)) {
              _retiredChannels.add(detached);
            }
          }
          _failAllAuxWaiters(
            const IdentityChangedException('密钥轮换已落盘，请使用新密钥重新连接'),
          );
          if (!_isPinValidating &&
              !_disposed &&
              !_locked &&
              _snapshot.isConnected) {
            _emitDisconnected(++_epoch, '密钥轮换已落盘，请使用新密钥重新连接');
          }
          if (detached != null) {
            unawaited(_retireManaged(detached, forceClose: false));
          }
          unawaited(_retireAuxChannels(forceClose: false));
        }
        final cur = _activeManaged;
        if (!canInstallNew) {
          final removedProvisional = _provisionalChannels.remove(entry);
          if (removedProvisional) {
            _ffi.closeSession(entry.sessionHandle);
          }
          provisionalEntry = null;
          dialedOutcome = null;
          dialedCloser = null;
          // Evict superseded credentials synchronously BEFORE awaiting bridge close.
          if (persisted) {
            evictSupersededAfterPersisted();
          }
          if (removedProvisional) {
            await _closeBridgeCloser(entry.bridgeCloser);
          }
          // Wake or finalize waiters if the active primary retired during commit.
          final live = _activeManaged;
          if (live != null &&
              live.retired &&
              !live.authRefreshing &&
              !_isPinValidating &&
              !_disposed &&
              !_locked &&
              _snapshot.isConnected) {
            _activeManaged = null;
            if (!live.closed && !_retiredChannels.contains(live)) {
              _retiredChannels.add(live);
            }
            _emitDisconnected(
              ++_epoch,
              '远端已关闭安全通道',
              identityKey: _activeIdentityKey,
            );
            unawaited(_retireManaged(live, forceClose: false));
            unawaited(_retireAuxChannels(forceClose: false));
            _failAllAuxWaiters(const ConnectionFailedException('远端已关闭安全通道'));
          } else {
            _dispatchAuxWaiters();
          }
          return DeviceKeyRotationResult(
            oldKeyId: oldKeyId, newBundle: newBundle, newKeyRecord: newRec,
            oldKeyDeleted: false, oldKeyDeletionDeferred: false, routeSnapshot: _snapshot,
          );
        }
        final newId = _composeIdentityKey(oldSpki, newBundle.keyId);
        if (!_provisionalChannels.remove(entry)) {
          provisionalEntry = null;
          dialedOutcome = null;
          dialedCloser = null;
          if (persisted) {
            evictSupersededAfterPersisted();
          }
          _dispatchAuxWaiters();
          return DeviceKeyRotationResult(
            oldKeyId: oldKeyId, newBundle: newBundle, newKeyRecord: newRec,
            oldKeyDeleted: false, oldKeyDeletionDeferred: false, routeSnapshot: _snapshot,
          );
        }
        _sessionSeq++;
        provisionalEntry = null;
        final newManaged = _ManagedChannel(
          channel: dialedOutcome.channel,
          identityKey: newId,
          bridgeCloser: dialedCloser,
          isPrimary: true,
          sessionSeq: _sessionSeq,
        );
        final transferred = dialedOutcome;
        dialedOutcome = null;
        dialedCloser = null;
        bool sameNewIdentity() => stillBound() && _activeIdentityKey == newId &&
            _currentPrincipal?.keyId.toLowerCase() == newBundle.keyId.toLowerCase();
        _stopAuxIdleTimer();
        final drainedAux = List<_ManagedChannel>.from(_auxChannels);
        _auxChannels.clear();
        final foreignAux =
            drainedAux.where((c) => !c.closed && c.identityKey != oldIdentityKey).toList(growable: false);
        final toDrain = <_ManagedChannel>{
          if (!oldManaged.closed) oldManaged,
          if (cur != null && !cur.closed && cur.identityKey == oldIdentityKey) cur,
          ...drainedAux.where((c) => !c.closed && c.identityKey == oldIdentityKey),
          ..._retiredChannels.where((c) => !c.closed && c.identityKey == oldIdentityKey),
        }.toList(growable: false);
        // Synchronously mark retired and register every handle before any await.
        for (final ch in <Iterable<_ManagedChannel>>[foreignAux, toDrain].expand((x) => x)) {
          ch.retired = true;
          if (!ch.closed && !_retiredChannels.contains(ch)) {
            _retiredChannels.add(ch);
          }
        }
        _rotatedIdentityAliases[oldIdentityKey] = newId;
        // Atomically rebind queued waiters from old identity A to rotated identity B.
        for (final waiter in _auxWaitQueue) {
          if (waiter.generation == startGen && waiter.identityKey == oldIdentityKey) {
            waiter.identityKey = newId;
          }
        }
        _activeConnectToken = null;
        _activeManaged = newManaged;
        _inflightSessionRefresh = null;
        _currentPrincipal = transferred.principal;
        _sessionToken = transferred.sessionToken;
        _activeIdentityKey = newId;
        _activeSessionKeyBundle = newBundle;
        _lastServerSpkiSha256 = oldSpki;
        _lastServerMldsa65Sha256 = transferred.channel.serverMldsa65Sha256;
        _consecutiveAuxDialFailures = 0;
        _auxDialPausedForFailure = false;
        _lastAuxDialError = null;
        _refreshAttemptsOnEpisode = 0;
        _lastRefreshSessionSeq = -1;
        _loopbackProxy.rebindActiveIdentityKey(oldIdentityKey, newId);
        if (!_rotationController.isClosed) _rotationController.add((oldIdentityKey: oldIdentityKey, newIdentityKey: newId));
        _emitConnectedSnapshot(channel: transferred.channel, epoch: ++_epoch, identityKey: newId);
        for (final ch in foreignAux) {
          unawaited(_retireManaged(ch, forceClose: true));
        }
        _dispatchAuxWaiters();
        final deadline = DateTime.now().add(const Duration(seconds: 3));
        while (toDrain.any((ch) => ch.leases > 0) && DateTime.now().isBefore(deadline) && sameNewIdentity()) {
          await Future<void>.delayed(const Duration(milliseconds: 25));
        }
        final busy = toDrain.where((ch) => ch.leases > 0).toList(), idle = toDrain.where((ch) => ch.leases <= 0).toList();
        var remaining = busy.length, oldDeleted = false;
        for (final ch in busy) {
          final prev = ch.onDrained;
          var fired = false;
          ch.onDrained = () async {
            if (fired) return;
            fired = true;
            await prev?.call();
            if (--remaining == 0 && sameNewIdentity()) await _deleteDeviceKeyIdempotent(oldKeyId).catchError((_) {});
          };
        }
        for (final ch in idle) { await _retireManaged(ch, forceClose: true); }
        for (final ch in busy) { await _retireManaged(ch, forceClose: false); }
        if (busy.isEmpty && sameNewIdentity()) {
          try { await _deleteDeviceKeyIdempotent(oldKeyId); oldDeleted = true; } on Object { /* best-effort */ }
        }
        return DeviceKeyRotationResult(
          oldKeyId: oldKeyId, newBundle: newBundle, newKeyRecord: newRec,
          oldKeyDeleted: oldDeleted, oldKeyDeletionDeferred: busy.isNotEmpty, routeSnapshot: _snapshot,
        );
      } on Object catch (err) {
        final heldProvisional = provisionalEntry;
        provisionalEntry = null;
        if (heldProvisional != null) {
          if (_provisionalChannels.remove(heldProvisional)) {
            _ffi.closeSession(heldProvisional.sessionHandle);
            await _closeBridgeCloser(heldProvisional.bridgeCloser);
          }
        } else {
          if (dialedOutcome != null) _ffi.closeSession(dialedOutcome.channel.sessionHandle);
          await _closeBridgeCloser(dialedCloser);
        }
        if (!persisted && serverKeyAttempted && stillBound() && !err.toString().contains('LOCAL_KEY_UNCERTAIN')) {
          await _deleteDeviceKeyIdempotent(newBundle.keyId).catchError((_) {});
        } else if (persisted && rollbackPersistedBundle != null) {
          await rollbackPersistedBundle(newBundle);
          _supersededIdentityKeys.remove(oldIdentityKey);
        }
        final cur = _activeManaged;
        if (cur != null &&
            cur.retired &&
            !cur.authRefreshing &&
            !_isPinValidating &&
            !_disposed &&
            !_locked &&
            _securityGeneration == startGen &&
            _activeIdentityKey == oldIdentityKey) {
          _activeManaged = null;
          if (!cur.closed && !_retiredChannels.contains(cur)) {
            _retiredChannels.add(cur);
          }
          _emitDisconnected(
            ++_epoch,
            '换钥提交失败且原安全通道已关闭',
            identityKey: _activeIdentityKey,
          );
          unawaited(_retireManaged(cur, forceClose: false));
          unawaited(_retireAuxChannels(forceClose: false));
          _failAllAuxWaiters(
            const ConnectionFailedException('换钥提交失败且原安全通道已关闭'),
          );
        } else {
          _dispatchAuxWaiters();
        }
        rethrow;
      }
    } finally {
      _rotationInFlight = false;
    }
  }

  Future<void> _idRequest(
    String method,
    String prefix,
    String id,
    String label,
    String action, {
    String suffix = '',
    Set<int> accepted = const <int>{200, 204},
  }) async {
    final safeId = _requireSafePathSegment(id, label);
    final resp = await _sendJson(method: method, path: '$prefix/$safeId$suffix');
    _ensureStatus(resp, accepted, action);
  }

  Future<List<T>> _listJson<T>(
    String path,
    String field,
    String action,
    T Function(Map<String, dynamic>) decode, {
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    final resp = await _sendJson(
      method: 'GET',
      path: path,
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    _ensureStatus(resp, const <int>{200}, action);
    final raw = resp.bodyJson[field];
    if (raw is! List) throw FormatException('Malformed $path payload');
    return raw.cast<Map<String, dynamic>>().map(decode).toList(growable: false);
  }

  Future<void> _deleteDeviceKeyIdempotent(String keyId) => _idRequest(
        'DELETE', '/drive/v1/keys', keyId, 'keyId', '删除授权设备密钥',
        accepted: const <int>{200, 204, 404},
      );

  @override
  Future<SystemEndpointsInfo> fetchSystemEndpoints({bool persistLanCache = false}) =>
      _fetchSystemEndpointsInternal(persistLanCache: persistLanCache);

  Future<SystemEndpointsInfo> _fetchSystemEndpointsInternal({
    bool persistLanCache = false,
    Object? expectedConnectToken,
  }) async {
    final ch = _requireChannel();
    final resp = await _sendJson(
      method: 'GET',
      path: '/drive/v1/system/endpoints',
      expectedConnectToken: expectedConnectToken,
    );
    _ensureStatus(resp, const <int>{200}, '获取局域网发现清单');
    final json = resp.bodyJson;
    final lanRaw = json['lan_endpoints'];
    final spki = json['server_spki_sha256'];
    final mldsa = json['server_mldsa65_sha256'];
    final strong = json['fs_strong_snapshot'];
    if (lanRaw is! List || spki is! String || mldsa is! String || strong is! bool) {
      throw const FormatException('Malformed /drive/v1/system/endpoints payload');
    }
    if (spki.toLowerCase() != ch.verifiedSpkiSha256 ||
        mldsa.toLowerCase() != ch.serverMldsa65Sha256) {
      throw const PqcCoreException(errorCode: 'SERVER_MLDSA_INVALID', message: '发现清单中的服务端指纹与当前已钉扎通道不一致');
    }
    final info = SystemEndpointsInfo(
      lanEndpoints: lanRaw.whereType<String>().toList(growable: false),
      serverSpkiSha256: spki.toLowerCase(),
      serverMldsa65Sha256: mldsa.toLowerCase(),
      fsStrongSnapshot: strong,
    );
    if (persistLanCache) {
      await _persistDiscoveredLanEndpoints(
        info.lanEndpoints,
        expectedGeneration: _securityGeneration,
        expectedConnectToken: expectedConnectToken,
      );
    }
    return info;
  }

  @override
  Future<GatewayThumbnailResult?> fetchThumbnail(
    String path, {
    int maxPx = 480,
    int quality = 72,
  }) async {
    final encoded = Uri.encodeComponent(path);
    final resp = await _executeHttp(
      method: 'GET',
      path: '/drive/v1/fs/thumbnail?path=$encoded&max_px=${maxPx.clamp(128, 1024)}&q=${quality.clamp(40, 90)}',
      lane: _ChannelLane.thumbnail,
      allowAuxReconnectRetry: true,
    );
    if (resp.status == HttpStatus.notFound || resp.status == HttpStatus.unsupportedMediaType) {
      return null;
    }
    _ensureStatus(resp, const <int>{200}, '获取压缩缩略图');
    final bytes = resp.bodyBytes;
    if (bytes == null || bytes.isEmpty || bytes.length > 4 * 1024 * 1024) {
      throw const FormatException('压缩缩略图响应为空或超出安全体积上限');
    }
    final etag = _parseStrongEtag(resp.header('etag'));
    final reliableRaw = resp.header('x-snapshot-reliable')?.trim().toLowerCase();
    final snapshotReliable = switch (reliableRaw) {
      'true' => true,
      'false' => false,
      null || '' => etag != null && etag.startsWith('"v1thumb-'),
      _ => throw FormatException('压缩缩略图响应 X-Snapshot-Reliable 头格式非法: $reliableRaw'),
    };
    return GatewayThumbnailResult(bytes: bytes, strongEtag: etag, snapshotReliable: snapshotReliable);
  }

  @override
  Future<List<GatewayFileEntry>> listDirectory(String path) async {
    final encoded = Uri.encodeComponent(path);
    final resp = await _sendJson(
      method: 'GET',
      path: '/drive/v1/fs/list?path=$encoded',
    );
    _ensureStatus(resp, const <int>{200}, '读取目录');
    final entriesRaw = resp.bodyJson['entries'];
    if (entriesRaw is! List) {
      throw const FormatException('Malformed directory list response');
    }
    return entriesRaw
        .cast<Map<String, dynamic>>()
        .map(GatewayFileEntry.fromJson)
        .toList(growable: false);
  }

  @override
  Future<GatewayFileEntry> stat(String path) => _statInternal(path);

  Future<GatewayFileEntry> _statInternal(
    String path, {
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    final encoded = Uri.encodeComponent(path);
    final resp = await _executeHttp(
      method: 'HEAD',
      path: '/drive/v1/fs/content?path=$encoded',
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    _ensureStatus(resp, const <int>{200}, '查询文件元数据');
    final lenHeader = resp.header('content-length');
    final parsedLen = lenHeader != null ? int.tryParse(lenHeader) : null;
    final slashIdx = path.lastIndexOf('/');
    final name = slashIdx >= 0 ? path.substring(slashIdx + 1) : path;
    final etag = _parseStrongEtag(resp.header('etag'));
    final reliableHeader = resp.header('x-snapshot-reliable')?.toLowerCase();
    final contentSha = _parseStrictContentSha256Header(
      resp.header('x-content-sha256'),
    );
    // Fail-safe parity with readRange(): missing/malformed X-Snapshot-Reliable defaults to false.
    final snapshotReliable = reliableHeader == 'true';
    return GatewayFileEntry(
      name: name,
      relPath: path,
      isDir: false,
      sizeBytes: parsedLen,
      strongEtag: etag,
      contentSha256: contentSha,
      snapshotReliable: snapshotReliable,
    );
  }

  String? _parseStrictContentSha256Header(String? rawHeader) {
    if (rawHeader == null) return null;
    final norm = rawHeader.trim().toLowerCase();
    if (!_hex64Pattern.hasMatch(norm)) {
      throw FormatException('Malformed X-Content-SHA256 header: $rawHeader');
    }
    return norm;
  }

  @override
  Future<void> createDirectory(String path) async => _ensureStatus(
        await _sendJson(method: 'POST', path: '/drive/v1/fs/mkdir', jsonBody: <String, String>{'path': path}),
        const <int>{200, 201}, '创建目录',
      );

  @override
  Future<void> renameEntry(String fromPath, String toPath) async => _ensureStatus(
        await _sendJson(method: 'POST', path: '/drive/v1/fs/rename', jsonBody: <String, String>{'from_path': fromPath, 'to_path': toPath}),
        const <int>{200}, '重命名或移动',
      );

  @override
  Future<void> deleteEntry(String path) async => _ensureStatus(
        await _sendJson(method: 'DELETE', path: '/drive/v1/fs/entry?path=${Uri.encodeComponent(path)}'),
        const <int>{200, 204}, '删除条目',
      );

  @override
  Future<GatewayRangeReadResult> readRange({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
  }) =>
      _readRangeInternal(
        path: path,
        offset: offset,
        length: length,
        ifRange: ifRange,
        lane: (offset == 0 && length <= 4096)
            ? _ChannelLane.thumbnail
            : _ChannelLane.bulkTransfer,
      );

  Future<GatewayRangeReadResult> _readRangeInternal({
    required String path,
    required int offset,
    required int length,
    String? ifRange,
    required _ChannelLane lane,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    if (offset < 0 || length <= 0) {
      throw ArgumentError('offset must be >= 0 and length must be > 0');
    }
    final safeIfRange = _parseStrongEtag(ifRange);
    final end = offset + length - 1;
    final headers = <String, String>{
      'Range': 'bytes=$offset-$end',
      'If-Range': ?safeIfRange,
    };
    final encoded = Uri.encodeComponent(path);
    final resp = await _executeHttp(
      method: 'GET',
      path: '/drive/v1/fs/content?path=$encoded',
      headers: headers,
      lane: lane,
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    _ensureStatus(resp, const <int>{200, 206}, '区间读取');
    final reliableHeader = resp.header('x-snapshot-reliable')?.toLowerCase();
    // Fail-safe: missing or malformed X-Snapshot-Reliable defaults to false (enforces SHA-256 verification).
    final snapshotReliable = reliableHeader == 'true';
    final rawEtag = resp.header('etag');
    final strongEtag = _parseStrongEtag(rawEtag);
    final contentSha = _parseStrictContentSha256Header(
      resp.header('x-content-sha256'),
    );

    if (resp.ifRange200Oversized) {
      final cl = resp.header('content-length');
      final parsedCl = cl != null ? int.tryParse(cl) : null;
      return GatewayRangeReadResult(
        statusCode: resp.status,
        bytes: null,
        strongEtag: strongEtag,
        contentSha256: contentSha,
        snapshotReliable: snapshotReliable,
        totalSizeBytes: parsedCl,
        bodySkippedOversized: true,
      );
    }

    final body = resp.bodyBytes;
    if (body == null) {
      throw const FormatException('Missing body in range read response');
    }

    int? totalSize;
    final cr = resp.header('content-range');
    if (resp.status == HttpStatus.partialContent) {
      if (cr == null) {
        throw const FormatException('206 response missing Content-Range header');
      }
      final match =
          RegExp(r'^bytes\s+(\d+)-(\d+)/(\d+)$').firstMatch(cr.trim());
      if (match == null) {
        throw FormatException('Malformed Content-Range header: $cr');
      }
      final rStart = int.parse(match.group(1)!);
      final rEnd = int.parse(match.group(2)!);
      final rTotal = int.parse(match.group(3)!);
      if (rTotal <= 0 ||
          rStart != offset ||
          rEnd < rStart ||
          rEnd >= rTotal ||
          rEnd > end ||
          (rEnd - rStart + 1) != body.length) {
        throw FormatException(
          'Content-Range mismatch (wanted offset=$offset..$end, got $cr len=${body.length})',
        );
      }
      totalSize = rTotal;
    } else {
      final cl = resp.header('content-length');
      totalSize = cl != null ? int.tryParse(cl) : body.length;
    }

    return GatewayRangeReadResult(
      statusCode: resp.status,
      bytes: body,
      strongEtag: strongEtag,
      contentRange: cr,
      contentSha256: contentSha,
      snapshotReliable: snapshotReliable,
      totalSizeBytes: totalSize,
    );
  }

  @override
  Future<void> uploadSmallFile({
    required String path,
    required Uint8List bytes,
    required String contentSha256Hex,
  }) async {
    final encoded = Uri.encodeComponent(path);
    final resp = await _executeHttp(
      method: 'PUT',
      path: '/drive/v1/fs/upload?path=$encoded',
      headers: <String, String>{
        'X-Content-SHA256': contentSha256Hex.toLowerCase(),
      },
      bodyBytes: bytes,
      lane: _ChannelLane.bulkTransfer,
    );
    _ensureStatus(resp, const <int>{200, 201}, '小文件直传');
  }

  /// Strict shared bitmap shape validator:
  /// - Zero chunks: ONLY `null` or `''` is accepted (non-empty rejected).
  /// - Positive chunks: non-null, non-empty, valid Base64, byte length >= ceil(chunks/8).
  static Uint8List parseExpectedBitmapB64({
    required String? raw,
    required int expectedChunks,
  }) {
    if (expectedChunks == 0) {
      if (raw != null && raw.isNotEmpty) {
        throw const FormatException(
          'Zero-chunk upload task must not carry a non-empty received_bitmap_b64',
        );
      }
      return Uint8List(0);
    }
    if (raw == null || raw.isEmpty) {
      throw const FormatException(
        'Positive-chunk upload task missing received_bitmap_b64',
      );
    }
    final decoded = base64Decode(raw);
    final minBmBytes = (expectedChunks + 7) ~/ 8;
    if (decoded.length < minBmBytes) {
      throw const FormatException(
        'received_bitmap_b64 length shorter than expected chunks',
      );
    }
    return Uint8List.fromList(decoded);
  }

  @override
  Future<UploadSessionInit> initChunkedUpload({
    required String targetPath,
    required int totalBytes,
    required int chunkBytes,
    required String expectedSha256Hex,
  }) =>
      _initChunkedUploadInternal(
        targetPath: targetPath,
        totalBytes: totalBytes,
        chunkBytes: chunkBytes,
        expectedSha256Hex: expectedSha256Hex,
      );

  Future<UploadSessionInit> _initChunkedUploadInternal({
    required String targetPath,
    required int totalBytes,
    required int chunkBytes,
    required String expectedSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    if (totalBytes < 0) {
      throw ArgumentError.value(totalBytes, 'totalBytes', 'must not be negative');
    }
    if (chunkBytes < 4 * 1024 * 1024 || chunkBytes > 8 * 1024 * 1024) {
      throw ArgumentError.value(chunkBytes, 'chunkBytes', 'must be 4-8 MiB');
    }
    final resp = await _sendJson(
      method: 'POST',
      path: '/drive/v1/uploads',
      jsonBody: <String, Object>{
        'target_path': targetPath,
        'total_bytes': totalBytes,
        'chunk_bytes': chunkBytes,
        'expected_sha256': expectedSha256Hex.toLowerCase(),
      },
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    _ensureStatus(resp, const <int>{201}, '初始化分片上传');
    final json = resp.bodyJson;
    final id = json['upload_id'];
    final cb = json['chunk_bytes'];
    final totalChunks = json['total_chunks'];
    final bitmap = json['received_bitmap_b64'];
    if (id is! String ||
        !_hex32Pattern.hasMatch(id) ||
        cb is! int ||
        cb < 4 * 1024 * 1024 ||
        cb > 8 * 1024 * 1024 ||
        totalChunks is! int ||
        totalChunks < 0 ||
        (bitmap != null && bitmap is! String)) {
      throw const FormatException('Malformed upload init response');
    }
    final expectedChunks =
        totalBytes == 0 ? 0 : ((totalBytes + cb - 1) ~/ cb);
    if (totalChunks != expectedChunks) {
      throw FormatException(
        'Server total_chunks mismatch: expected $expectedChunks, got $totalChunks',
      );
    }
    final bmStr = bitmap is String ? bitmap : '';
    parseExpectedBitmapB64(
      raw: bitmap as String?,
      expectedChunks: expectedChunks,
    );
    return UploadSessionInit(
      uploadId: id,
      chunkBytes: cb,
      totalChunks: totalChunks,
      receivedBitmapB64: bmStr,
    );
  }

  @override
  Future<void> uploadChunk({
    required String uploadId,
    required int chunkIndex,
    required Uint8List bytes,
    required String chunkSha256Hex,
  }) =>
      _uploadChunkInternal(
        uploadId: uploadId,
        chunkIndex: chunkIndex,
        bytes: bytes,
        chunkSha256Hex: chunkSha256Hex,
      );

  Future<void> _uploadChunkInternal({
    required String uploadId,
    required int chunkIndex,
    required Uint8List bytes,
    required String chunkSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    _requireHex32Id(uploadId, 'uploadId');
    if (chunkIndex < 0) {
      throw ArgumentError.value(chunkIndex, 'chunkIndex', 'must be >= 0');
    }
    final resp = await _executeHttp(
      method: 'PUT',
      path: '/drive/v1/uploads/$uploadId/chunks/$chunkIndex',
      headers: <String, String>{
        'X-Chunk-SHA256': chunkSha256Hex.toLowerCase(),
      },
      bodyBytes: bytes,
      lane: _ChannelLane.bulkTransfer,
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    _ensureStatus(resp, const <int>{200}, '上传分片 #$chunkIndex');
  }

  @override
  Future<void> completeChunkedUpload(String uploadId) =>
      _completeChunkedUploadInternal(uploadId);

  Future<void> _completeChunkedUploadInternal(
    String uploadId, {
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) async {
    _requireHex32Id(uploadId, 'uploadId');
    final resp = await _sendJson(
      method: 'POST',
      path: '/drive/v1/uploads/$uploadId/complete',
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    _ensureStatus(resp, const <int>{200}, '提交合并分片上传');
  }

  bool _isChunkReceived(Uint8List bitmap, int chunkIndex) {
    final byteIdx = chunkIndex >> 3;
    if (byteIdx >= bitmap.length) return false;
    return (bitmap[byteIdx] & (1 << (chunkIndex & 7))) != 0;
  }

  Future<String> _computeFileSha256Streaming(File file) async {
    final digest = await sha256.bind(file.openRead()).first;
    return digest.toString().toLowerCase();
  }

  Future<String> _computeRafSha256Streaming(RandomAccessFile raf) async {
    Digest? result;
    final sink = sha256.startChunkedConversion(
      _SingleDigestSink((d) => result = d),
    );
    await raf.setPosition(0);
    while (true) {
      final buf = await raf.read(256 * 1024);
      if (buf.isEmpty) break;
      sink.add(buf);
    }
    sink.close();
    final digest = result;
    if (digest == null) {
      throw const SftpMetadataException('Failed to compute upload SHA-256');
    }
    return digest.toString().toLowerCase();
  }

  @override
  Future<int> uploadFileWithResume({
    required File localFile,
    required String targetPath,
    required String identityKey,
    int chunkBytes = 4 * 1024 * 1024,
    String? existingUploadId,
    bool allowInitialResume = false,
    String? expectedSourceSha256Hex,
    void Function(String uploadId)? onUploadIdAssigned,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    final startGen = _securityGeneration;
    _requireSameIdentity(identityKey, startGen);

    // Open a single inode-bound descriptor for BOTH hashing and chunk reads so
    // replacing the path after hashing can never desync `fullSha` from uploaded
    // bytes.
    final raf = await localFile.open(mode: FileMode.read);
    try {
      final totalBytes = await raf.length();
      final fullSha = await _computeRafSha256Streaming(raf);
      _requireSameIdentity(identityKey, startGen);
      if (expectedSourceSha256Hex != null) {
        final normExpected = expectedSourceSha256Hex.trim().toLowerCase();
        if (!_hex64Pattern.hasMatch(normExpected) || fullSha != normExpected) {
          throw const FormatException(
            'Upload source SHA-256 mismatch before gateway transfer started',
          );
        }
      }

      final String uploadId;
      int effectiveChunkBytes = chunkBytes;
      Uint8List receivedBitmap = Uint8List(0);

      Future<void> tryDeleteTaskBestEffort(String id) async {
        if (_disposed ||
            _locked ||
            _securityGeneration != startGen ||
            !_matchesActiveOrRotatedIdentity(identityKey)) {
          return;
        }
        // Never stall cancellation behind any active primary-channel operation,
        // refresh, rotation commit, or connection validation gate.
        if (_isSessionRefreshing ||
            _rotationCommitting ||
            _isConnectValidating ||
            _primarySerialTails.containsKey(startGen)) {
          unawaited(deleteTask(id).then((_) {}, onError: (Object _) {}));
          return;
        }
        try {
          await deleteTask(id);
        } on Object {
          // Never mask TransferCancelledException when disconnected.
        }
      }

      if (allowInitialResume && existingUploadId != null) {
        _requireHex32Id(existingUploadId, 'existingUploadId');
        uploadId = existingUploadId;
        final existingTasks = await _runWithRouteFailover(
          expectedIdentityKey: identityKey,
          expectedGeneration: startGen,
          action: () => _listTasksInternal(
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          ),
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
        final match = existingTasks.where((t) => t.taskId == uploadId).toList();
        if (match.isEmpty) {
          throw const FormatException('Cannot resume upload: task not found on server');
        }
        final task = match.first;
        if (task.taskKind != ServerTaskKind.clientUpload ||
            task.targetPath != targetPath ||
            task.totalBytes != totalBytes ||
            task.chunkBytes == null ||
            task.chunkBytes! < 4 * 1024 * 1024 ||
            task.chunkBytes! > 8 * 1024 * 1024) {
          throw const FormatException('Cannot resume upload: server task metadata mismatch');
        }
        effectiveChunkBytes = task.chunkBytes!;
        final expectedChunks = totalBytes == 0
            ? 0
            : ((totalBytes + effectiveChunkBytes - 1) ~/ effectiveChunkBytes);
        receivedBitmap = parseExpectedBitmapB64(
          raw: task.receivedBitmapB64,
          expectedChunks: expectedChunks,
        );
      } else {
        // Non-idempotent POST: check cancellation/pause right before creating task.
        if (isCancelled?.call() == true) {
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        // Only retry pre-send when no active channel exists.
        if (_activeManaged == null || _activeManaged!.retired) {
          await _awaitWithStop<PinnedPqChannel?>(
            failoverAndReconnect(),
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          );
          _requireSameIdentity(identityKey, startGen);
          if (isCancelled?.call() == true) {
            throw const TransferCancelledException();
          }
          if (isPaused?.call() == true) {
            throw const TransferPausedException();
          }
        }
        final init = await _initChunkedUploadInternal(
          targetPath: targetPath,
          totalBytes: totalBytes,
          chunkBytes: chunkBytes,
          expectedSha256Hex: fullSha,
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
        _requireSameIdentity(identityKey, startGen);
        uploadId = init.uploadId;
        effectiveChunkBytes = init.chunkBytes;
        receivedBitmap = init.receivedBitmapB64.isEmpty
            ? Uint8List(0)
            : Uint8List.fromList(base64Decode(init.receivedBitmapB64));
      }
      _requireHex32Id(uploadId, 'uploadId');
      onUploadIdAssigned?.call(uploadId);

      var offset = 0;
      var chunkIndex = 0;
      while (offset < totalBytes) {
        _requireSameIdentity(identityKey, startGen);
        if (isCancelled?.call() == true) {
          await tryDeleteTaskBestEffort(uploadId);
          throw const TransferCancelledException('传输已取消', true);
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        final remaining = totalBytes - offset;
        final chunkLen =
            remaining < effectiveChunkBytes ? remaining : effectiveChunkBytes;
        if (_isChunkReceived(receivedBitmap, chunkIndex)) {
          offset += chunkLen;
          chunkIndex++;
          onProgress?.call(offset, totalBytes);
          continue;
        }
        await raf.setPosition(offset);
        final chunk = await raf.read(chunkLen);
        if (chunk.length != chunkLen) {
          throw const SftpMetadataException('本地上传文件在读取期间发生变更');
        }
        final chunkSha = sha256.convert(chunk).toString();
        try {
          await _runWithRouteFailover(
            expectedIdentityKey: identityKey,
            expectedGeneration: startGen,
            action: () => _uploadChunkInternal(
              uploadId: uploadId,
              chunkIndex: chunkIndex,
              bytes: chunk,
              chunkSha256Hex: chunkSha,
              isCancelled: isCancelled,
              isPaused: isPaused,
              registerStopListener: registerStopListener,
              unregisterStopListener: unregisterStopListener,
            ),
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          );
        } on TransferCancelledException catch (err) {
          if (!err.remoteCleanupAttempted) {
            await tryDeleteTaskBestEffort(uploadId);
            throw const TransferCancelledException('传输已取消', true);
          }
          rethrow;
        }
        offset += chunk.length;
        chunkIndex++;
        onProgress?.call(offset, totalBytes);
      }
      if (isCancelled?.call() == true) {
        await tryDeleteTaskBestEffort(uploadId);
        throw const TransferCancelledException('传输已取消', true);
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      // Reconcile ambiguous completeChunkedUpload POST rather than blindly replaying.
      try {
        await _completeChunkedUploadInternal(
          uploadId,
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
      } on Object catch (err) {
        _requireSameIdentity(identityKey, startGen);
        if (isCancelled?.call() == true) {
          await tryDeleteTaskBestEffort(uploadId);
          throw const TransferCancelledException('传输已取消', true);
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        if (!_isTransientRouteError(err)) rethrow;
        final reconnected = await _awaitWithStop<PinnedPqChannel?>(
          failoverAndReconnect(),
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
        _requireSameIdentity(identityKey, startGen);
        if (isCancelled?.call() == true) {
          await tryDeleteTaskBestEffort(uploadId);
          throw const TransferCancelledException('传输已取消', true);
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        if (reconnected == null) rethrow;
        final tasks = await _listTasksInternal(
          isCancelled: isCancelled,
          isPaused: isPaused,
          registerStopListener: registerStopListener,
          unregisterStopListener: unregisterStopListener,
        );
        final stillExists = tasks.any((t) => t.taskId == uploadId);
        if (stillExists) {
          if (isCancelled?.call() == true) {
            await tryDeleteTaskBestEffort(uploadId);
            throw const TransferCancelledException('传输已取消', true);
          }
          if (isPaused?.call() == true) {
            throw const TransferPausedException();
          }
          await _completeChunkedUploadInternal(
            uploadId,
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          );
        } else {
          final remoteStat = await _statInternal(
            targetPath,
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          );
          if (remoteStat.sizeBytes != totalBytes ||
              remoteStat.contentSha256 == null ||
              remoteStat.contentSha256 != fullSha) {
            rethrow;
          }
        }
      }
      _requireSameIdentity(identityKey, startGen);
      return offset;
    } finally {
      await raf.close();
    }
  }

  Future<void> _writeMetaAtomic(
    File metaFile,
    Map<String, Object?> payload,
  ) async {
    final tmpMeta = File('${metaFile.path}.tmp');
    await tmpMeta.writeAsString(jsonEncode(payload), flush: true);
    await tmpMeta.rename(metaFile.path);
  }

  /// Returns isolated staging `.part` and `.part.meta.json` paths under a
  /// sibling `.pcd_part` directory keyed by SHA-256 of `(identityKey, remotePath, targetPath)`,
  /// preventing real files named `<name>.part` from colliding with temp staging files.
  static ({File partFile, File metaFile}) downloadStagingPaths({
    required File targetFile,
    required String remotePath,
    required String identityKey,
  }) {
    final digest = sha256
        .convert(utf8.encode('$identityKey|$remotePath|${targetFile.path}'))
        .toString()
        .substring(0, 32);
    final stagingDir = Directory('${targetFile.parent.path}${Platform.pathSeparator}.pcd_part');
    return (
      partFile: File('${stagingDir.path}${Platform.pathSeparator}$digest.part'),
      metaFile: File('${stagingDir.path}${Platform.pathSeparator}$digest.meta.json'),
    );
  }

  List<String> _lineageIdentityKeys(String identityKey) {
    final lineage = <String>[identityKey];
    var changed = true;
    while (changed) {
      changed = false;
      for (final entry in _rotatedIdentityAliases.entries) {
        if (lineage.contains(entry.value) && !lineage.contains(entry.key)) {
          lineage.add(entry.key);
          changed = true;
        }
      }
    }
    return lineage;
  }

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    final startGen = _securityGeneration;
    _requireSameIdentity(identityKey, startGen);

    final candidateKeys = _lineageIdentityKeys(identityKey);
    var stagingIdentityKey = identityKey;
    var staging = downloadStagingPaths(
      targetFile: targetFile,
      remotePath: remotePath,
      identityKey: identityKey,
    );
    if (!await staging.metaFile.exists()) {
      for (final predKey in candidateKeys.skip(1)) {
        final predStaging = downloadStagingPaths(
          targetFile: targetFile,
          remotePath: remotePath,
          identityKey: predKey,
        );
        if (await predStaging.metaFile.exists()) {
          staging = predStaging;
          stagingIdentityKey = predKey;
          break;
        }
      }
    }
    final partFile = staging.partFile;
    final metaFile = staging.metaFile;
    if (!await targetFile.parent.exists()) {
      await targetFile.parent.create(recursive: true);
    }
    if (FileSystemEntity.typeSync(partFile.parent.path, followLinks: false) ==
        FileSystemEntityType.link) {
      throw const SftpMetadataException('拒绝使用符号链接暂存目录');
    }
    if (!await partFile.parent.exists()) {
      await partFile.parent.create(recursive: true);
    }

    // Load, validate, and latch any existing saved digest BEFORE HEAD so an
    // early HEAD/network/stat failure cannot lose provenance on cancel/retry.
    ({
      String identityKey,
      String remotePath,
      int expectedSize,
      bool snapshotReliable,
      String? strongEtag,
      String? savedSha,
    })? savedMeta;
    if (await metaFile.exists()) {
      final Object? rawMeta;
      try {
        rawMeta = jsonDecode(await metaFile.readAsString());
      } on Object {
        throw const SftpMetadataException('暂存下载元数据损坏，已拒绝继续下载以防绕过校验');
      }
      if (rawMeta is! Map<String, dynamic>) {
        throw const SftpMetadataException('暂存下载元数据格式异常，已拒绝继续下载以防绕过校验');
      }
      final metaIdentity = rawMeta['identity_key'];
      final metaPath = rawMeta['remote_path'];
      final metaSize = rawMeta['expected_size'];
      final metaReliable = rawMeta['snapshot_reliable'];
      final metaEtag = rawMeta['strong_etag'];
      if (metaIdentity is! String ||
          metaIdentity.isEmpty ||
          metaPath is! String ||
          metaPath.isEmpty ||
          metaSize is! int ||
          metaSize < 0 ||
          metaReliable is! bool ||
          (metaEtag != null && (metaEtag is! String || metaEtag.isEmpty))) {
        throw const SftpMetadataException('暂存下载元数据字段异常，已拒绝继续下载以防绕过校验');
      }
      final savedShaRaw = rawMeta['content_sha256'];
      String? savedShaStr;
      if (savedShaRaw != null) {
        if (savedShaRaw is! String) {
          throw const SftpMetadataException('暂存下载元数据摘要格式异常，已拒绝继续下载以防绕过校验');
        }
        final normalized = savedShaRaw.trim().toLowerCase();
        if (normalized.isEmpty || !_hex64Pattern.hasMatch(normalized)) {
          throw const SftpMetadataException('暂存下载元数据摘要格式异常，已拒绝继续下载以防绕过校验');
        }
        savedShaStr = normalized;
      }
      savedMeta = (
        identityKey: metaIdentity,
        remotePath: metaPath,
        expectedSize: metaSize,
        snapshotReliable: metaReliable,
        strongEtag: metaEtag as String?,
        savedSha: savedShaStr,
      );
      if (metaIdentity != stagingIdentityKey || metaPath != remotePath) {
        throw const SftpMetadataException('暂存下载元数据身份或路径不匹配，已拒绝继续下载以防绕过校验');
      }
      if (savedShaStr != null) {
        onDigestEstablished?.call(savedShaStr);
      }
    }

    final initialStat = await _runWithRouteFailover(
      expectedIdentityKey: identityKey,
      expectedGeneration: startGen,
      action: () => _statInternal(
        remotePath,
        isCancelled: isCancelled,
        isPaused: isPaused,
        registerStopListener: registerStopListener,
        unregisterStopListener: unregisterStopListener,
      ),
      isCancelled: isCancelled,
      isPaused: isPaused,
      registerStopListener: registerStopListener,
      unregisterStopListener: unregisterStopListener,
    );
    final initialSize = initialStat.sizeBytes;
    if (initialSize == null || initialSize < 0) {
      throw const SftpMetadataException('服务端未返回有效文件大小，拒绝下载');
    }
    int totalSize = initialSize;

    var snapshotReliable = initialStat.snapshotReliable;
    var trackedEtag = snapshotReliable ? initialStat.strongEtag : null;
    final callerSha = expectedContentSha256Hex?.trim().toLowerCase();
    if (callerSha != null &&
        callerSha.isNotEmpty &&
        !_hex64Pattern.hasMatch(callerSha)) {
      throw const FormatException('Malformed expectedContentSha256Hex');
    }
    // Keep caller-supplied SHA-256 immutable across remote version resets.
    final immutableCallerSha =
        (callerSha != null && callerSha.isNotEmpty) ? callerSha : null;
    final statSha = initialStat.contentSha256?.toLowerCase();
    if (immutableCallerSha != null &&
        statSha != null &&
        immutableCallerSha != statSha) {
      throw const SftpMetadataException('远端文件摘要与目录声明冲突，已拒绝下载');
    }
    var trackedSha256 = statSha ?? immutableCallerSha;
    if (snapshotReliable && trackedEtag == null) {
      throw const SftpMetadataException('强快照文件缺失有效 ETag，已拒绝下载防撕裂');
    }
    if (!snapshotReliable && trackedSha256 == null) {
      throw const SftpMetadataException('弱快照文件缺失 X-Content-SHA256，已拒绝下载防撕裂');
    }
    var offset = 0;

    if (savedMeta != null) {
      final sameIdentity = savedMeta.identityKey == stagingIdentityKey;
      final samePath = savedMeta.remotePath == remotePath;
      final sameSize = savedMeta.expectedSize == totalSize;
      final sameMode = savedMeta.snapshotReliable == snapshotReliable;
      final sameStrong = snapshotReliable &&
          trackedEtag != null &&
          savedMeta.strongEtag == trackedEtag;
      final savedShaStr = savedMeta.savedSha;
      final sameWeakSha = !snapshotReliable &&
          trackedSha256 != null &&
          savedShaStr == trackedSha256;
      if (sameIdentity && samePath && sameMode && sameStrong && !sameSize) {
        throw const SftpMetadataException('远端文件在同一强 ETag 下返回不一致的文件大小，已中止下载');
      }
      if (sameIdentity && samePath && savedShaStr != null) {
        if (trackedSha256 == null) {
          // Reconcile established digest provenance BEFORE any staging reset or
          // partial-file length query so contradictions always fail closed.
          if (!sameMode || !sameSize || (!sameStrong && !sameWeakSha)) {
            throw const SftpMetadataException('远端文件已变更且缺失新的 SHA-256 摘要，已中止下载');
          }
          trackedSha256 = savedShaStr;
        } else if (sameMode && sameStrong && savedShaStr != trackedSha256) {
          throw const SftpMetadataException('远端文件在同一强 ETag 下声明了冲突的 SHA-256 摘要，已中止下载');
        }
      }
      final shaCompatible = trackedSha256 == null ||
          savedShaStr == null ||
          savedShaStr == trackedSha256;
      if (sameIdentity &&
          samePath &&
          sameSize &&
          sameMode &&
          shaCompatible &&
          (sameStrong || sameWeakSha)) {
        final int existingLen;
        try {
          existingLen = await partFile.exists() ? await partFile.length() : 0;
        } on Object {
          throw const SftpMetadataException('无法读取暂存文件大小，已拒绝继续下载以防绕过校验');
        }
        if (existingLen > 0 && existingLen < totalSize) {
          offset = existingLen;
        }
      }
    }

    // Only publish the HEAD/reconciled digest AFTER staging reconciliation succeeds.
    if (trackedSha256 != null && _hex64Pattern.hasMatch(trackedSha256)) {
      onDigestEstablished?.call(trackedSha256);
    }

    // Reject symlink targets for staging `.part` and `.meta.json.tmp` files.
    for (final p in <String>[partFile.path, metaFile.path, '${metaFile.path}.tmp', targetFile.path]) {
      if (FileSystemEntity.typeSync(p, followLinks: false) ==
          FileSystemEntityType.link) {
        throw const SftpMetadataException('拒绝写入符号链接目标路径');
      }
    }

    // Ordering guarantee: truncate/open stale `.part` BEFORE atomically writing metadata,
    // inside `try` so any metadata write failure still closes `raf`.
    RandomAccessFile raf = await partFile.open(
      mode: offset > 0 ? FileMode.append : FileMode.write,
    );
    try {
      await _writeMetaAtomic(metaFile, <String, Object?>{
        'remote_path': remotePath,
        'expected_size': totalSize,
        'strong_etag': trackedEtag,
        'content_sha256': trackedSha256,
        'snapshot_reliable': snapshotReliable,
        'identity_key': stagingIdentityKey,
      });
      const readChunk = 256 * 1024;
      const maxResets = 5;
      var resetCount = 0;
      var skipIfRangeOnce = false;
      while (offset < totalSize) {
        _requireSameIdentity(identityKey, startGen);
        if (isCancelled?.call() == true) {
          await raf.close();
          if (await partFile.exists()) await partFile.delete();
          if (await metaFile.exists()) await metaFile.delete();
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          await raf.flush();
          await raf.close();
          throw const TransferPausedException();
        }
        final remaining = totalSize - offset;
        final want = remaining < readChunk ? remaining : readChunk;
        final sendIfRange =
            (!skipIfRangeOnce && snapshotReliable) ? trackedEtag : null;
        skipIfRangeOnce = false;
        final GatewayRangeReadResult res;
        try {
          res = await _runWithRouteFailover(
            expectedIdentityKey: identityKey,
            expectedGeneration: startGen,
            action: () => _readRangeInternal(
              path: remotePath,
              offset: offset,
              length: want,
              ifRange: sendIfRange,
              lane: _ChannelLane.bulkTransfer,
              isCancelled: isCancelled,
              isPaused: isPaused,
              registerStopListener: registerStopListener,
              unregisterStopListener: unregisterStopListener,
            ),
            isCancelled: isCancelled,
            isPaused: isPaused,
            registerStopListener: registerStopListener,
            unregisterStopListener: unregisterStopListener,
          );
        } on TransferCancelledException {
          await raf.close();
          if (await partFile.exists()) await partFile.delete();
          if (await metaFile.exists()) await metaFile.delete();
          rethrow;
        } on TransferPausedException {
          await raf.flush();
          await raf.close();
          rethrow;
        }

        // Fail-closed: EVERY chunk must carry a valid mode-specific validator.
        if (res.snapshotReliable && res.strongEtag == null) {
          throw const SftpMetadataException('强快照响应缺失有效 ETag，已中止下载防撕裂');
        }
        if (!res.snapshotReliable && res.contentSha256 == null) {
          throw const SftpMetadataException('弱快照响应缺失 X-Content-SHA256，已中止下载防撕裂');
        }

        final modeFlipped = res.snapshotReliable != snapshotReliable;
        final etagDrifted =
            res.snapshotReliable && res.strongEtag != trackedEtag;
        final resSha = res.contentSha256?.toLowerCase();
        final sameVersionShaConflict = resSha != null &&
            trackedSha256 != null &&
            resSha != trackedSha256 &&
            (!res.snapshotReliable || res.strongEtag == trackedEtag);
        if (sameVersionShaConflict) {
          throw const SftpMetadataException('远端文件在同一版本下声明了冲突的 SHA-256 摘要，已中止下载');
        }
        final shaDrifted =
            (!res.snapshotReliable && resSha != trackedSha256) ||
            (resSha != null && trackedSha256 != null && resSha != trackedSha256);
        final sizeChanged =
            res.totalSizeBytes != null && res.totalSizeBytes != totalSize;
        final fullReset =
            (res.statusCode == HttpStatus.ok &&
                (offset > 0 || res.bodySkippedOversized)) ||
            modeFlipped ||
            etagDrifted ||
            shaDrifted ||
            sizeChanged;

        if (fullReset) {
          resetCount++;
          if (resetCount > maxResets) {
            throw const SftpMetadataException('远端文件在下载期间反复变更，超过安全重置上限');
          }
          final prevSnapshotReliable = snapshotReliable;
          final prevTrackedEtag = trackedEtag;
          final prevTrackedSha256 = trackedSha256;
          final prevTotalSize = totalSize;
          final resStrongEtag = res.snapshotReliable ? res.strongEtag : null;
          final resNormalizedSha = res.contentSha256?.trim().toLowerCase();
          final hasResSha =
              resNormalizedSha != null && resNormalizedSha.isNotEmpty;
          final sameStrongEtag = res.snapshotReliable == prevSnapshotReliable &&
              res.snapshotReliable &&
              prevTrackedEtag != null &&
              resStrongEtag == prevTrackedEtag;
          if (sameStrongEtag &&
              res.totalSizeBytes != null &&
              res.totalSizeBytes != prevTotalSize) {
            throw const SftpMetadataException('远端文件在同一强 ETag 下返回不一致的文件大小，已中止下载');
          }
          final String? nextTrackedSha256;
          if (immutableCallerSha != null) {
            if (hasResSha && resNormalizedSha != immutableCallerSha) {
              throw const SftpMetadataException('远端文件版本已变更且摘要与预期不符，已中止下载');
            }
            nextTrackedSha256 = immutableCallerSha;
          } else if (hasResSha) {
            if (!_hex64Pattern.hasMatch(resNormalizedSha)) {
              throw const SftpMetadataException('远端文件响应摘要格式异常，已中止下载');
            }
            nextTrackedSha256 = resNormalizedSha;
          } else if (prevTrackedSha256 != null) {
            if (sameStrongEtag) {
              // Preserve the established digest across same-version resets when
              // the server omits X-Content-SHA256 on the restarted response.
              nextTrackedSha256 = prevTrackedSha256;
            } else {
              // Never drop an established digest on a reset into a digest-free
              // response (e.g. changed ETag or weak-to-strong transition).
              throw const SftpMetadataException('远端文件已变更且缺失新的 SHA-256 摘要，已中止下载');
            }
          } else {
            nextTrackedSha256 = null;
          }
          await raf.close();
          raf = await partFile.open(mode: FileMode.write);
          offset = 0;
          snapshotReliable = res.snapshotReliable;
          trackedEtag = resStrongEtag;
          trackedSha256 = nextTrackedSha256;
          if (nextTrackedSha256 != null &&
              _hex64Pattern.hasMatch(nextTrackedSha256)) {
            onDigestEstablished?.call(nextTrackedSha256);
          }
          if (res.totalSizeBytes != null && res.totalSizeBytes! >= 0) {
            totalSize = res.totalSizeBytes!;
          }
          await _writeMetaAtomic(metaFile, <String, Object?>{
            'remote_path': remotePath,
            'expected_size': totalSize,
            'strong_etag': trackedEtag,
            'content_sha256': trackedSha256,
            'snapshot_reliable': snapshotReliable,
            'identity_key': stagingIdentityKey,
          });
          if (res.bodySkippedOversized) {
            skipIfRangeOnce = true;
            continue;
          }
          if (res.statusCode == HttpStatus.ok) {
            final resetBytes = res.requireBytes();
            if (resetBytes.isNotEmpty) {
              await raf.writeFrom(resetBytes);
              offset += resetBytes.length;
              onProgress?.call(offset, totalSize);
            }
          }
          continue;
        }

        // Only latch and persist a newly learned chunk digest AFTER version,
        // size, and reset eligibility checks have succeeded.
        if (resSha != null &&
            trackedSha256 == null &&
            _hex64Pattern.hasMatch(resSha)) {
          trackedSha256 = resSha;
          onDigestEstablished?.call(resSha);
          await _writeMetaAtomic(metaFile, <String, Object?>{
            'remote_path': remotePath,
            'expected_size': totalSize,
            'strong_etag': trackedEtag,
            'content_sha256': trackedSha256,
            'snapshot_reliable': snapshotReliable,
            'identity_key': stagingIdentityKey,
          });
        }

        final chunkBytes = res.requireBytes();
        if (chunkBytes.isEmpty) {
          throw const ConnectionFailedException('远端提前返回 EOF');
        }
        await raf.writeFrom(chunkBytes);
        offset += chunkBytes.length;
        onProgress?.call(offset, totalSize);
      }

      await raf.flush();
      await raf.close();
      _requireSameIdentity(identityKey, startGen);
      if (isCancelled?.call() == true) {
        if (await partFile.exists()) await partFile.delete();
        if (await metaFile.exists()) await metaFile.delete();
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }

      final finalLen = await partFile.length();
      if (finalLen != totalSize) {
        throw SftpMetadataException('下载字节数不完整（实际 $finalLen / 预期 $totalSize）');
      }

      // Verify actual bytes against declared SHA-256 on BOTH weak and strong
      // snapshots before atomic publication.
      if (!snapshotReliable && trackedSha256 == null) {
        throw const SftpMetadataException('弱快照文件系统缺失 X-Content-SHA256，已拒绝落盘防撕裂');
      }
      if (trackedSha256 != null && _hex64Pattern.hasMatch(trackedSha256)) {
        final actualSha = await _computeFileSha256Streaming(partFile);
        if (actualSha != trackedSha256.toLowerCase()) {
          // Keep metaFile intact so retrying the same version retains the
          // established digest even when subsequent HEAD/GET omit X-Content-SHA256.
          if (await partFile.exists()) await partFile.delete();
          throw const SftpMetadataException('下载文件 SHA-256 校验失败，已清理损坏临时文件');
        }
      }

      // Final lock/identity/cancel gate immediately before atomic publication.
      _requireSameIdentity(identityKey, startGen);
      if (isCancelled?.call() == true) {
        if (await partFile.exists()) await partFile.delete();
        if (await metaFile.exists()) await metaFile.delete();
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      await partFile.rename(targetFile.path);
      if (await metaFile.exists()) await metaFile.delete();
      return finalLen;
    } on Object {
      try {
        await raf.close();
      } on Object {
        // Already closed.
      }
      rethrow;
    }
  }

  @override
  Future<GatewayPreviewStreamHandle> registerPreviewStream({
    required String remotePath,
    required String filename,
    required int sizeBytes,
    String? contentType,
    String? expectedStrongEtag,
    String? expectedContentSha256,
  }) async {
    _requireChannel();
    var usedInitialProbe = false;
    final reg = await _loopbackProxy.registerStream(
      remotePath: remotePath,
      filename: filename,
      sizeBytes: sizeBytes,
      identityKey: _activeIdentityKey,
      contentType: contentType,
      strongEtag: expectedStrongEtag,
      contentSha256: expectedContentSha256,
      rangeReader: ({
        required String remotePath,
        required int offset,
        required int length,
        String? ifRange,
      }) {
        final lane = (!usedInitialProbe && offset == 0)
            ? _ChannelLane.control
            : _ChannelLane.bulkTransfer;
        if (offset == 0) {
          usedInitialProbe = true;
        }
        return _readRangeInternal(
          path: remotePath,
          offset: offset,
          length: length,
          ifRange: ifRange,
          lane: lane,
        );
      },
    );
    return GatewayPreviewStreamHandle(
      token: reg.token,
      url: reg.url,
      remotePath: reg.remotePath,
      sizeBytes: reg.sizeBytes,
      contentType: reg.contentType,
    );
  }

  @override
  void revokePreviewStream(String token) => _loopbackProxy.revokeStream(token);

  @override
  Future<void> stopAllPreviewStreams() => _loopbackProxy.stop();

  /// Parses `POST /drive/v1/downloads` strictly: converts only integer `-1`
  /// on `offline_download` (current Go server sentinel for unresolved magnets)
  /// to `null`, while rejecting floats such as `-1.0` and `-1` on uploads.
  static ServerTaskRecord parseOfflineDownloadPayload(Map<String, dynamic> raw) {
    final totalBytesRaw = raw['total_bytes'];
    if (raw['task_kind'] == ServerTaskKind.offlineDownload.wireValue &&
        totalBytesRaw is int &&
        totalBytesRaw == -1) {
      final normalized = Map<String, dynamic>.from(raw)..['total_bytes'] = null;
      return ServerTaskRecord.fromJson(normalized);
    }
    return ServerTaskRecord.fromJson(raw);
  }

  @override
  Future<ServerTaskRecord> submitOfflineDownload(OfflineDownloadRequest request) async {
    final resp = await _sendJson(method: 'POST', path: '/drive/v1/downloads', jsonBody: request.toJson());
    _ensureStatus(resp, const <int>{200, 201}, '提交离线下载任务');
    return parseOfflineDownloadPayload(resp.bodyJson);
  }

  @override
  Future<List<ServerTaskRecord>> listTasks() => _listTasksInternal();

  Future<List<ServerTaskRecord>> _listTasksInternal({
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
  }) =>
      _listJson(
        '/drive/v1/tasks',
        'tasks',
        '获取未完成任务列表',
        ServerTaskRecord.fromJson,
        isCancelled: isCancelled,
        isPaused: isPaused,
        registerStopListener: registerStopListener,
        unregisterStopListener: unregisterStopListener,
      );

  @override
  Future<void> pauseTask(String taskId) =>
      _idRequest('POST', '/drive/v1/tasks', taskId, 'taskId', '暂停任务', suffix: '/pause', accepted: const <int>{200});

  @override
  Future<void> resumeTask(String taskId) =>
      _idRequest('POST', '/drive/v1/tasks', taskId, 'taskId', '恢复任务', suffix: '/resume', accepted: const <int>{200});

  @override
  Future<void> deleteTask(String taskId) =>
      _idRequest('DELETE', '/drive/v1/tasks', taskId, 'taskId', '清理任务残留');

  @override
  Future<ShareLinkRecord> createShare({required String targetPath, required int ttlSeconds, required int maxDownloads}) async {
    final resp = await _sendJson(
      method: 'POST', path: '/drive/v1/shares',
      jsonBody: <String, Object>{'target_path': targetPath, 'ttl_seconds': ttlSeconds, 'max_downloads': maxDownloads},
    );
    _ensureStatus(resp, const <int>{200, 201}, '创建分享外链');
    return ShareLinkRecord.fromJson(resp.bodyJson, requireShareUrlPath: true);
  }

  @override
  Future<List<ShareLinkRecord>> listShares() =>
      _listJson('/drive/v1/shares', 'shares', '查询分享外链列表', (m) => ShareLinkRecord.fromJson(m, requireShareUrlPath: false));

  @override
  Future<void> revokeShare(String shareId) =>
      _idRequest('DELETE', '/drive/v1/shares', shareId, 'shareId', '吊销分享外链');

  /// Parses `GET /drive/v1/keys` response records and strictly excludes web keys
  /// when [includeWeb] is `false` so legacy device pairing never mistakes a web
  /// key for a newly joined peer device.
  @visibleForTesting
  static List<DeviceKeyRecord> parseDeviceKeysListResponse(
    List<dynamic> raw, {
    required bool includeWeb,
  }) {
    final parsed = <DeviceKeyRecord>[];
    for (final item in raw) {
      if (item is! Map<String, dynamic>) {
        throw const FormatException('Malformed device key item in keys response');
      }
      if (!includeWeb && item['key_kind'] == kWebEd25519KeyKind) {
        continue;
      }
      final rec = DeviceKeyRecord.fromJson(item);
      if (includeWeb || !rec.isWebKey) {
        parsed.add(rec);
      }
    }
    return List<DeviceKeyRecord>.unmodifiable(parsed);
  }

  /// Strictly validates the complete `POST /drive/v1/keys` receipt for a newly
  /// authorized `web_ed25519` key (fail-closed: zero default substitution).
  @visibleForTesting
  static DeviceKeyRecord parseAddWebKeyResponse(
    Map<String, dynamic> json, {
    required String expectedEd25519PubB64,
    required String expectedScope,
    required String expectedTtlMode,
  }) {
    final keyId = json['key_id'];
    final label = json['key_label'];
    final created = json['created_unix_ms'];
    final echoedKind = json['key_kind'];
    final echoedScope = json['scope'];
    final echoedTtl = json['ttl_mode'];
    final echoedEd = json['ed25519_pub'];
    final echoedMl = json['mldsa65_pub'];
    final expiresRaw = json['expires_unix_ms'];
    if (keyId is! String ||
        label is! String ||
        created is! int ||
        !isValidPositiveUnixMs(created)) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（基础字段缺失或越界）');
    }
    if (echoedKind is! String || echoedKind != kWebEd25519KeyKind) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（key_kind 缺失或不匹配）');
    }
    if (echoedScope is! String || echoedScope != expectedScope) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（scope 缺失或不匹配）');
    }
    if (echoedTtl is! String || echoedTtl != expectedTtlMode) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（ttl_mode 缺失或不匹配）');
    }
    if (expiresRaw is! int) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（expires_unix_ms 缺失或类型非法）');
    }
    if (expectedTtlMode == kSingleKeyTtlMode) {
      if (!isValidSingleWebKeyExpiry(
        createdUnixMs: created,
        expiresUnixMs: expiresRaw,
      )) {
        throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（single 过期时间非法或超出 12 小时）');
      }
    } else if (expiresRaw != 0) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（persistent 过期时间须为 0）');
    }
    if ((echoedEd != null && echoedEd != expectedEd25519PubB64) ||
        (echoedMl != null && echoedMl != '')) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（公钥回显不匹配）');
    }
    if (!verifyWebKeyIdMatchesPub(
      declaredKeyId: keyId,
      ed25519PubB64: expectedEd25519PubB64,
    )) {
      throw const FormatException('授权回执校验失败，请刷新密钥列表核实授权状态（key_id 与公钥不匹配）');
    }
    return DeviceKeyRecord(
      keyId: keyId,
      keyLabel: label,
      ed25519PubB64: expectedEd25519PubB64,
      mldsa65PubB64: null,
      createdUnixMs: created,
      keyKind: kWebEd25519KeyKind,
      scope: echoedScope,
      ttlMode: echoedTtl,
      expiresUnixMs: expiresRaw,
    );
  }

  @override
  Future<List<DeviceKeyRecord>> listDeviceKeys({bool includeWeb = false}) async {
    final path = includeWeb ? '/drive/v1/keys?include_web=1' : '/drive/v1/keys';
    final resp = await _sendJson(method: 'GET', path: path);
    _ensureStatus(resp, const <int>{200}, '查询授权设备密钥');
    final raw = resp.bodyJson['keys'];
    if (raw is! List) throw FormatException('Malformed $path payload');
    return parseDeviceKeysListResponse(raw, includeWeb: includeWeb);
  }

  @override
  Future<DeviceKeyRecord> addDeviceKey({required String keyLabel, required String ed25519PubB64, required String mldsa65PubB64}) async {
    final resp = await _sendJson(
      method: 'POST', path: '/drive/v1/keys',
      jsonBody: <String, String>{'key_label': keyLabel, 'ed25519_pub': ed25519PubB64, 'mldsa65_pub': mldsa65PubB64},
    );
    _ensureStatus(resp, const <int>{200, 201}, '新增授权设备密钥');
    final json = resp.bodyJson;
    final keyId = json['key_id'], label = json['key_label'], created = json['created_unix_ms'];
    if (keyId is! String ||
        label is! String ||
        created is! int ||
        !isValidPositiveUnixMs(created)) {
      throw const FormatException('Malformed addDeviceKey response');
    }
    if (!verifyDeviceKeyIdMatchesPubs(declaredKeyId: keyId, ed25519PubB64: ed25519PubB64, mldsa65PubB64: mldsa65PubB64)) {
      throw const FormatException('addDeviceKey response key_id does not match submitted public keys');
    }
    return DeviceKeyRecord(keyId: keyId, keyLabel: label, ed25519PubB64: ed25519PubB64, mldsa65PubB64: mldsa65PubB64, createdUnixMs: created);
  }

  @override
  Future<DeviceKeyRecord> addWebKey({
    required String keyLabel,
    required String ed25519PubB64,
    required String scope,
    required String ttlMode,
  }) async {
    final trimmedLabel = keyLabel.trim();
    if (trimmedLabel.isEmpty) {
      throw const FormatException('网页备注名称不能为空');
    }
    if (decodeStrictBase64WithLength(ed25519PubB64, kEd25519PubKeyBytes) == null) {
      throw const FormatException('网页 Ed25519 公钥格式无效（必须为 44 位标准 Base64）');
    }
    if (scope != kWebUploadKeyScope && scope != kWebRwKeyScope) {
      throw FormatException('非法的网页访问权限：$scope');
    }
    if (ttlMode != kSingleKeyTtlMode && ttlMode != kPersistentKeyTtlMode) {
      throw FormatException('非法的网页有效期限模式：$ttlMode');
    }
    final resp = await _sendJson(
      method: 'POST',
      path: '/drive/v1/keys',
      jsonBody: <String, String>{
        'key_kind': kWebEd25519KeyKind,
        'key_label': trimmedLabel,
        'ed25519_pub': ed25519PubB64,
        'scope': scope,
        'ttl_mode': ttlMode,
      },
    );
    _ensureStatus(resp, const <int>{200, 201}, '授权网页登录密钥');
    return parseAddWebKeyResponse(
      resp.bodyJson,
      expectedEd25519PubB64: ed25519PubB64,
      expectedScope: scope,
      expectedTtlMode: ttlMode,
    );
  }

  @override
  Future<void> deleteDeviceKey(String keyId) =>
      _idRequest('DELETE', '/drive/v1/keys', keyId, 'keyId', '删除授权设备密钥');
}

final class _SingleDigestSink implements Sink<Digest> {
  _SingleDigestSink(this._onDigest);
  final void Function(Digest digest) _onDigest;

  @override
  void add(Digest data) => _onDigest(data);

  @override
  void close() {}
}
