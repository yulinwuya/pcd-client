import 'dart:async';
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
final class _ManagedChannel {
  _ManagedChannel({
    required this.channel,
    required this.identityKey,
    required this.bridgeCloser,
  });

  final PinnedPqChannel channel;
  final String identityKey;
  final Future<void> Function()? bridgeCloser;
  Future<void> Function()? onDrained;
  int leases = 0;
  bool retired = false;
  bool closed = false;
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
  })  : _directTunnelBridge =
            directTunnelBridge ?? MethodChannelDirectTunnelBridge(),
        _loopbackProxy = loopbackProxy ?? LocalLoopbackRangeProxy() {
    _loopbackProxy.setActiveIdentityKeyProvider(
      () => _activeIdentityKey,
      overwrite: false,
    );
  }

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

  final StreamController<GatewayRouteSnapshot> _stateController =
      StreamController<GatewayRouteSnapshot>.broadcast();
  final StreamController<({String oldIdentityKey, String newIdentityKey})>
      _rotationController = StreamController<
          ({String oldIdentityKey, String newIdentityKey})>.broadcast();
  final Set<String> _blacklistedEndpoints = <String>{};
  final Map<String, String> _pinnedServerMldsaBySpki = <String, String>{};
  final Set<String> _persistedScopedSpkis = <String>{};
  final List<_ManagedChannel> _retiredChannels = <_ManagedChannel>[];
  final Map<String, String> _rotatedIdentityAliases = <String, String>{};
  Set<String> _lastSyncedLanEndpointsLower = <String>{};
  bool _syncedProvenanceLoaded = false;
  bool _hasReconciledWanDiscovery = false;

  GatewayRouteSnapshot _snapshot = GatewayRouteSnapshot.initial;
  _ManagedChannel? _activeManaged;
  Future<PinnedPqChannel?>? _inflightFailover;
  AuthPrincipal? _currentPrincipal;
  String? _sessionToken;
  String _activeIdentityKey = '';
  bool _fsStrongSnapshot = false;
  int _epoch = 0;
  int _securityGeneration = 0;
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

  Future<void> _closeManaged(_ManagedChannel managed) async {
    if (managed.closed) return;
    managed.closed = true;
    managed.retired = true;
    _retiredChannels.remove(managed);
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

  /// Drops active and retired channels. Force-closes in-flight leases when
  /// switching identities or locking the app.
  Future<void> _clearActiveChannel({
    bool clearIdentity = false,
    bool forceCloseLeases = true,
  }) async {
    final oldManaged = _activeManaged;
    _activeManaged = null;
    if (clearIdentity) {
      _sessionToken = null;
      _currentPrincipal = null;
      _activeIdentityKey = '';
      _rotatedIdentityAliases.clear();
      _loopbackProxy.setActiveIdentityKey('');
    }
    await _retireManaged(oldManaged, forceClose: forceCloseLeases);
    if (forceCloseLeases && _retiredChannels.isNotEmpty) {
      final toClose = List<_ManagedChannel>.from(_retiredChannels);
      _retiredChannels.clear();
      await Future.wait(toClose.map(_closeManaged));
    }
  }

  /// Accepts either the exact live `_activeIdentityKey` or a same-server
  /// predecessor recorded strictly during an in-place `rotateOwnDeviceKey`
  /// transition (never across server changes or locks).
  bool _matchesActiveOrRotatedIdentity(String candidateIdentityKey) {
    if (candidateIdentityKey.isEmpty || _activeIdentityKey.isEmpty) return false;
    var cursor = candidateIdentityKey;
    for (var hops = 0; hops < 16; hops++) {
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
  }) async {
    bool stale() => _disposed || _locked || expectedGeneration != _securityGeneration;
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
  }) async {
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
      if (_disposed || _locked || expectedEpoch != _epoch) {
        await _closeBridgeCloser(bridgeCloser);
        throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
      }
    }

    final effectivePin =
        expectedServerMldsa65Sha256 ?? _pinnedServerMldsaBySpki[serverSpkiSha256];

    PqcConnectOutcome? outcome;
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
      if (_disposed || _locked || expectedEpoch != _epoch) {
        throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
      }
      if (outcome.channel.serverMldsa65Tofu ||
          learnedPin == null ||
          !_persistedScopedSpkis.contains(serverSpkiSha256)) {
        final saver = _onServerMldsaPinTofu;
        if (saver != null) {
          await saver(serverSpkiSha256, outcome.channel.serverMldsa65Sha256);
        }
        if (_disposed || _locked || expectedEpoch != _epoch) {
          throw const IdentityChangedException('连接期间应用已锁定或身份已切换');
        }
        _persistedScopedSpkis.add(serverSpkiSha256);
        _pinnedServerMldsaBySpki[serverSpkiSha256] =
            outcome.channel.serverMldsa65Sha256;
        _lastServerMldsa65Sha256 = outcome.channel.serverMldsa65Sha256;
      }
      final finalOutcome = outcome;
      outcome = null; // Ownership transferred.
      return (outcome: finalOutcome, bridgeCloser: bridgeCloser);
    } on Object catch (err) {
      if (outcome != null) {
        _ffi.closeSession(outcome.channel.sessionHandle);
      }
      await _closeBridgeCloser(bridgeCloser);
      if (_isVerificationFailure(err)) {
        _blacklistedEndpoints.add(endpoint.toAddressString().toLowerCase());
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
  }) async {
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

    _activeManaged = _ManagedChannel(
      channel: outcome.channel,
      identityKey: identityKey,
      bridgeCloser: bridgeCloser,
    );
    _currentPrincipal = nextPrincipal;
    _sessionToken = outcome.sessionToken;
    _activeIdentityKey = identityKey;
    _loopbackProxy.setActiveIdentityKey(identityKey);

    _emitConnectedSnapshot(
      channel: outcome.channel,
      epoch: epoch,
      identityKey: identityKey,
      isProbingLan: isProbingLan,
    );

    if (oldManaged != null &&
        oldManaged.channel.sessionHandle != outcome.channel.sessionHandle) {
      // Same-identity WAN_FRP <-> LAN_DIRECT hot-swap drains in-flight leases gracefully.
      // Cross-identity replacement force-closes every prior handle immediately.
      await _retireManaged(oldManaged, forceClose: !sameIdentity);
      if (!sameIdentity && _retiredChannels.isNotEmpty) {
        final toClose = List<_ManagedChannel>.from(_retiredChannels);
        _retiredChannels.clear();
        await Future.wait(toClose.map(_closeManaged));
      }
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
  }) async {
    if (_disposed) return _snapshot;
    final normalizedSpki = serverSpkiSha256.trim().toLowerCase();
    if (!_hex64Pattern.hasMatch(normalizedSpki)) {
      _emitDisconnected(++_epoch, 'SERVER_SPKI_SHA256 格式非法（必须为 64 位小写 hex）');
      throw const PqcCoreException(
        errorCode: 'SPKI_MISMATCH',
        message: 'SERVER_SPKI_SHA256 格式非法（必须为 64 位小写 hex）',
      );
    }

    // Revoke prior identity IMMEDIATELY when server SPKI is known to differ.
    _locked = false;
    final myEpoch = ++_epoch;
    if (_lastServerSpkiSha256.isNotEmpty &&
        _lastServerSpkiSha256 != normalizedSpki) {
      _securityGeneration++;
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
      _emit(
        GatewayRouteSnapshot(
          state: GatewayConnectionState.disconnected,
          epoch: myEpoch,
          lastError: err.toString(),
        ),
      );
      rethrow;
    }
    if (_disposed || _locked || myEpoch != _epoch) {
      return _snapshot;
    }
    if (keys == null) {
      _securityGeneration++;
      await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
      _emit(
        GatewayRouteSnapshot(
          state: GatewayConnectionState.disconnected,
          epoch: myEpoch,
          lastError: '尚未配置本机双抗量子密钥',
        ),
      );
      throw const ConnectionFailedException('尚未配置本机双抗量子密钥');
    }

    final identityKey = _composeIdentityKey(normalizedSpki, keys.keyId);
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

    // Load persisted TOFU pin and validate explicit override BEFORE mutating
    // cached reconnect parameters so a conflict can never weaken network recovery.
    final String? persistedPin;
    String? resolvedMldsaPin;
    try {
      persistedPin = await _loadPersistedServerMldsaPin?.call(normalizedSpki);
      if (_disposed || _locked || myEpoch != _epoch) {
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
        if (_disposed || _locked || myEpoch != _epoch) {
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
      // Disable automatic reconnect until a valid non-conflicting config arrives.
      _lastServerSpkiSha256 = '';
      _lastServerMldsa65Sha256 = null;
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
        );
        if (_disposed || _locked || myEpoch != _epoch) {
          _ffi.closeSession(dialed.outcome.channel.sessionHandle);
          await _closeBridgeCloser(dialed.bridgeCloser);
          return _snapshot;
        }
        await _installChannel(
          outcome: dialed.outcome,
          bridgeCloser: dialed.bridgeCloser,
          epoch: myEpoch,
          identityKey: identityKey,
        );
        unawaited(_discoverAndMaybeUpgradeLan(myEpoch: myEpoch, keys: keys));
        return _snapshot;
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
      );
      if (_disposed || _locked || myEpoch != _epoch) {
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
      );
      await _discoverAndMaybeUpgradeLan(myEpoch: myEpoch, keys: keys);
      return _snapshot;
    } on Object catch (err) {
      if (_disposed || _locked || myEpoch != _epoch) return _snapshot;
      if (_activeManaged == null || _activeManaged!.retired) {
        await _clearActiveChannel(clearIdentity: false, forceCloseLeases: true);
        _emitDisconnected(myEpoch, err.toString());
      }
      rethrow;
    }
  }

  Future<void> _discoverAndMaybeUpgradeLan({
    required int myEpoch,
    required DevicePqcKeyBundle keys,
  }) async {
    if (_activeManaged == null || _disposed || _locked || myEpoch != _epoch) {
      return;
    }
    final isWanRoute = _activeManaged?.channel.routeKind == PqRouteKind.wanFrp;
    final SystemEndpointsInfo info;
    try {
      info = await fetchSystemEndpoints(persistLanCache: isWanRoute);
    } on Object {
      if (!_disposed && !_locked && myEpoch == _epoch) _emitCurrentState();
      return;
    }
    final fsChanged = _fsStrongSnapshot != info.fsStrongSnapshot;
    _fsStrongSnapshot = info.fsStrongSnapshot;
    if (!isWanRoute) {
      if (fsChanged && !_disposed && !_locked && myEpoch == _epoch) {
        _emitCurrentState();
      }
      return;
    }

    await _probeCandidatesAndMaybeUpgradeLan(
      info.lanEndpoints,
      myEpoch: myEpoch,
      keys: keys,
      fallbackMldsaPin: info.serverMldsa65Sha256,
      strictPrivateIpOnly: true,
    );
  }

  Future<void> _probeCandidatesAndMaybeUpgradeLan(
    List<String> candidates, {
    required int myEpoch,
    required DevicePqcKeyBundle keys,
    String? fallbackMldsaPin,
    bool strictPrivateIpOnly = true,
  }) async {
    for (final raw in candidates) {
      if (_disposed || _locked || myEpoch != _epoch) return;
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
        );
        if (_disposed || _locked || myEpoch != _epoch) {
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
        );
        return;
      } on Object {
        // Failed verification candidate already blacklisted; WAN_FRP stays intact.
      }
    }

    if (!_disposed && !_locked && myEpoch == _epoch) _emitCurrentState();
  }

  @override
  Future<GatewayRouteSnapshot> handleNetworkOrIpChange() async {
    if (_disposed || _locked || _lastServerSpkiSha256.isEmpty) return _snapshot;
    final keys = await _keyBundleProvider();
    if (_disposed || _locked || keys == null) return _snapshot;
    if (_snapshot.state == GatewayConnectionState.wanFrp &&
        _activeManaged != null) {
      // Minimal design: probe locally cached LAN endpoints directly on network
      // change (server discovery runs only on WAN_FRP connect/reconnect and
      // before opening pairing QR).
      await _probeCandidatesAndMaybeUpgradeLan(
        _lastLanEndpoints,
        myEpoch: _epoch,
        keys: keys,
        strictPrivateIpOnly: false,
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
    if (_disposed || _locked || _lastServerSpkiSha256.isEmpty) return null;
    final active = _activeManaged;
    if (active != null && !active.retired && _snapshot.isConnected) {
      return active.channel;
    }
    final existing = _inflightFailover;
    if (existing != null) {
      return existing;
    }
    final future = () async {
      try {
        final snap = await connect(
          wanEndpoint: _lastWanEndpoint,
          lanEndpoints: _lastLanEndpoints,
          serverSpkiSha256: _lastServerSpkiSha256,
          expectedServerMldsa65Sha256: _lastServerMldsa65Sha256,
          proxyMode: _lastProxyMode,
        );
        return snap.isConnected ? _activeManaged?.channel : null;
      } on Object {
        return null;
      }
    }();
    _inflightFailover = future;
    try {
      return await future;
    } finally {
      if (identical(_inflightFailover, future)) {
        _inflightFailover = null;
      }
    }
  }

  @override
  Future<void> lockAndZeroize() async {
    _locked = true;
    _epoch++;
    _securityGeneration++;
    _lastWanEndpoint = null;
    _lastLanEndpoints = const <String>[];
    _lastServerSpkiSha256 = '';
    _lastServerMldsa65Sha256 = null;
    _blacklistedEndpoints.clear();
    _syncedProvenanceLoaded = false;
    _hasReconciledWanDiscovery = false;
    _lastSyncedLanEndpointsLower = <String>{};
    await _clearActiveChannel(clearIdentity: true, forceCloseLeases: true);
    await _loopbackProxy.stop();
    // Temporary pairing gateways MUST close ONLY their own handles and
    // NEVER invoke process-global `_ffi.zeroizeAll()`.
    if (!isTemporaryGateway) {
      _ffi.zeroizeAll();
    }
    final closers = List<Future<void> Function()>.from(_activeBridgeClosers);
    _activeBridgeClosers.clear();
    await Future.wait(closers.map((fn) => fn()));
    _emitDisconnected(_epoch, null);
  }

  @override
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await lockAndZeroize();
    await _stateController.close();
    await _rotationController.close();
  }

  _ManagedChannel _requireManagedChannel() {
    final m = _activeManaged;
    if (_locked || _disposed || m == null || m.retired || !_snapshot.isConnected) {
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
  }) async {
    final managed = _requireManagedChannel();
    final callIdentity = managed.identityKey;
    final callGen = _securityGeneration;
    managed.leases++;
    try {
      final resp = await (useAsyncIsolates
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
      // aborts an in-flight lease. Same-identity WAN_FRP <-> LAN_DIRECT hot-swap
      // keeps `_securityGeneration` stable so the drained lease finishes cleanly.
      if (_disposed ||
          _locked ||
          callGen != _securityGeneration ||
          !_matchesActiveOrRotatedIdentity(callIdentity)) {
        throw const IdentityChangedException('请求期间应用已锁定或身份已切换');
      }
      if (resp.connectionClosed) {
        managed.retired = true;
        if (identical(_activeManaged, managed) && !_locked && !_disposed) {
          _activeManaged = null;
          _emitDisconnected(++_epoch, '远端已关闭安全通道', identityKey: _activeIdentityKey);
        }
      }
      return resp;
    } on PqcCoreException catch (err) {
      if (err.errorCode == 'SESSION_CLOSED' || err.errorCode == 'IO_ERROR') {
        managed.retired = true;
        if (identical(_activeManaged, managed) && !_locked && !_disposed) {
          _activeManaged = null;
          _emitDisconnected(++_epoch, err.message, identityKey: _activeIdentityKey);
        }
      }
      rethrow;
    } finally {
      _releaseLease(managed);
    }
  }

  Future<PqcHttpResponse> _sendJson({
    required String method,
    required String path,
    Object? jsonBody,
    Map<String, String> headers = const <String, String>{},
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

  Future<T> _runWithRouteFailover<T>({
    required String expectedIdentityKey,
    required int expectedGeneration,
    required Future<T> Function() action,
    bool Function()? isCancelled,
    bool Function()? isPaused,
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
          await Future<void>.delayed(Duration(milliseconds: delayMs));
        }
        _requireSameIdentity(expectedIdentityKey, expectedGeneration);
        if (isCancelled?.call() == true) {
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        final reconnected = await failoverAndReconnect();
        _requireSameIdentity(expectedIdentityKey, expectedGeneration);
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
    final cleanLabel = keyLabel.trim();
    if (cleanLabel.isEmpty || isTempHandshakeKeyLabel(cleanLabel)) {
      throw ArgumentError.value(keyLabel, 'keyLabel', '正式设备备注不能为空且不能使用「$kTempHandshakeLabelPrefix」前缀');
    }
    final oldManaged = _requireManagedChannel();
    final oldPrincipal = _currentPrincipal ?? (throw const ConnectionFailedException('当前会话缺少已验证设备身份'));
    final oldKeyId = oldPrincipal.keyId, oldIdentityKey = _activeIdentityKey;
    final oldSpki = oldManaged.channel.verifiedSpkiSha256, startGen = _securityGeneration;
    final newBundle = _ffi.generateDeviceKeys();
    if (newBundle.keyId.toLowerCase() == oldKeyId.toLowerCase()) {
      throw const PqcCoreException(errorCode: 'CRYPTO_ERROR', message: '新生成密钥与当前密钥冲突，已中止换钥');
    }
    var serverKeyAttempted = false, persisted = false;
    PqcConnectOutcome? dialedOutcome;
    Future<void> Function()? dialedCloser;
    bool stillBound() => !_disposed && !_locked && _securityGeneration == startGen &&
        _activeManaged != null && !_activeManaged!.retired && _activeManaged!.channel.verifiedSpkiSha256 == oldSpki;
    try {
      serverKeyAttempted = true;
      final newRec = await addDeviceKey(
        keyLabel: cleanLabel, ed25519PubB64: newBundle.ed25519PubB64, mldsa65PubB64: newBundle.mldsa65PubB64,
      );
      if (!stillBound() || !identical(_activeManaged, oldManaged)) throw const IdentityChangedException('换钥期间应用已锁定或身份已切换');
      final route = oldManaged.channel.routeKind;
      final dialed = await _dialVerifiedEndpoint(
        endpoint: EndpointAddress.parse(oldManaged.channel.endpoint), routeKind: route, serverSpkiSha256: oldSpki,
        expectedServerMldsa65Sha256: oldManaged.channel.serverMldsa65Sha256, keys: newBundle, proxyMode: _lastProxyMode,
        timeout: route == PqRouteKind.lanDirect ? lanProbeTimeout : wanConnectTimeout, expectedEpoch: _epoch,
      );
      dialedOutcome = dialed.outcome;
      dialedCloser = dialed.bridgeCloser;
      if (dialedOutcome.principal == null || dialedOutcome.keyId.toLowerCase() != newBundle.keyId.toLowerCase()) {
        throw const PqcCoreException(errorCode: 'AUTH_REJECTED', message: '新密钥握手验通结果异常，已中止换钥');
      }
      if (!stillBound() || !identical(_activeManaged, oldManaged)) throw const IdentityChangedException('换钥期间应用已锁定或身份已切换');
      onRotationPairReady?.call(oldSpki, oldKeyId, newBundle.keyId);
      await persistNewBundle(newBundle);
      persisted = true;
      final cur = _activeManaged;
      if (!stillBound() || (cur != null && cur.channel.verifiedSpkiSha256 != oldSpki)) {
        _ffi.closeSession(dialedOutcome.channel.sessionHandle);
        dialedOutcome = null;
        await _closeBridgeCloser(dialedCloser);
        dialedCloser = null;
        return DeviceKeyRotationResult(
          oldKeyId: oldKeyId, newBundle: newBundle, newKeyRecord: newRec,
          oldKeyDeleted: false, oldKeyDeletionDeferred: false, routeSnapshot: _snapshot,
        );
      }
      final newId = _composeIdentityKey(oldSpki, newBundle.keyId);
      final newManaged = _ManagedChannel(channel: dialedOutcome.channel, identityKey: newId, bridgeCloser: dialedCloser);
      final transferred = dialedOutcome;
      dialedOutcome = null;
      dialedCloser = null;
      bool sameNewIdentity() => stillBound() && _activeIdentityKey == newId &&
          _currentPrincipal?.keyId.toLowerCase() == newBundle.keyId.toLowerCase();
      final toDrain = <_ManagedChannel>{
        if (!oldManaged.closed) oldManaged,
        if (cur != null && !cur.closed && cur.identityKey == oldIdentityKey) cur,
        ..._retiredChannels.where((c) => !c.closed && c.identityKey == oldIdentityKey),
      }.toList(growable: false);
      _rotatedIdentityAliases[oldIdentityKey] = newId;
      _activeManaged = newManaged;
      _currentPrincipal = transferred.principal;
      _sessionToken = transferred.sessionToken;
      _activeIdentityKey = newId;
      _lastServerSpkiSha256 = oldSpki;
      _lastServerMldsa65Sha256 = transferred.channel.serverMldsa65Sha256;
      _loopbackProxy.rebindActiveIdentityKey(oldIdentityKey, newId);
      if (!_rotationController.isClosed) _rotationController.add((oldIdentityKey: oldIdentityKey, newIdentityKey: newId));
      _emitConnectedSnapshot(channel: transferred.channel, epoch: ++_epoch, identityKey: newId);
      for (final ch in toDrain) { ch.retired = true; }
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
      if (dialedOutcome != null) _ffi.closeSession(dialedOutcome.channel.sessionHandle);
      await _closeBridgeCloser(dialedCloser);
      if (!persisted && serverKeyAttempted && stillBound() && !err.toString().contains('LOCAL_KEY_UNCERTAIN')) {
        await _deleteDeviceKeyIdempotent(newBundle.keyId).catchError((_) {});
      } else if (persisted && rollbackPersistedBundle != null) {
        await rollbackPersistedBundle(newBundle);
      }
      rethrow;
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
    T Function(Map<String, dynamic>) decode,
  ) async {
    final resp = await _sendJson(method: 'GET', path: path);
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
  Future<SystemEndpointsInfo> fetchSystemEndpoints({bool persistLanCache = false}) async {
    final ch = _requireChannel();
    final resp = await _sendJson(method: 'GET', path: '/drive/v1/system/endpoints');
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
      await _persistDiscoveredLanEndpoints(info.lanEndpoints, expectedGeneration: _securityGeneration);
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
  Future<GatewayFileEntry> stat(String path) async {
    final encoded = Uri.encodeComponent(path);
    final resp = await _executeHttp(
      method: 'HEAD',
      path: '/drive/v1/fs/content?path=$encoded',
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
    );
    _ensureStatus(resp, const <int>{200}, '上传分片 #$chunkIndex');
  }

  @override
  Future<void> completeChunkedUpload(String uploadId) async {
    _requireHex32Id(uploadId, 'uploadId');
    final resp = await _sendJson(
      method: 'POST',
      path: '/drive/v1/uploads/$uploadId/complete',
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
          action: listTasks,
          isCancelled: isCancelled,
          isPaused: isPaused,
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
          await failoverAndReconnect();
          _requireSameIdentity(identityKey, startGen);
          if (isCancelled?.call() == true) {
            throw const TransferCancelledException();
          }
          if (isPaused?.call() == true) {
            throw const TransferPausedException();
          }
        }
        final init = await initChunkedUpload(
          targetPath: targetPath,
          totalBytes: totalBytes,
          chunkBytes: chunkBytes,
          expectedSha256Hex: fullSha,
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
          throw const TransferCancelledException();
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
            action: () => uploadChunk(
              uploadId: uploadId,
              chunkIndex: chunkIndex,
              bytes: chunk,
              chunkSha256Hex: chunkSha,
            ),
            isCancelled: isCancelled,
            isPaused: isPaused,
          );
        } on TransferCancelledException {
          await tryDeleteTaskBestEffort(uploadId);
          rethrow;
        }
        offset += chunk.length;
        chunkIndex++;
        onProgress?.call(offset, totalBytes);
      }
      if (isCancelled?.call() == true) {
        await tryDeleteTaskBestEffort(uploadId);
        throw const TransferCancelledException();
      }
      if (isPaused?.call() == true) {
        throw const TransferPausedException();
      }
      // Reconcile ambiguous completeChunkedUpload POST rather than blindly replaying.
      try {
        await completeChunkedUpload(uploadId);
      } on Object catch (err) {
        _requireSameIdentity(identityKey, startGen);
        if (isCancelled?.call() == true) {
          await tryDeleteTaskBestEffort(uploadId);
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        if (!_isTransientRouteError(err)) rethrow;
        final reconnected = await failoverAndReconnect();
        _requireSameIdentity(identityKey, startGen);
        if (isCancelled?.call() == true) {
          await tryDeleteTaskBestEffort(uploadId);
          throw const TransferCancelledException();
        }
        if (isPaused?.call() == true) {
          throw const TransferPausedException();
        }
        if (reconnected == null) rethrow;
        final tasks = await listTasks();
        final stillExists = tasks.any((t) => t.taskId == uploadId);
        if (stillExists) {
          if (isCancelled?.call() == true) {
            await tryDeleteTaskBestEffort(uploadId);
            throw const TransferCancelledException();
          }
          if (isPaused?.call() == true) {
            throw const TransferPausedException();
          }
          await completeChunkedUpload(uploadId);
        } else {
          final remoteStat = await stat(targetPath);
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
    while (changed && lineage.length < 16) {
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
    if (!(await staging.partFile.exists() && await staging.metaFile.exists())) {
      for (final predKey in candidateKeys.skip(1)) {
        final predStaging = downloadStagingPaths(
          targetFile: targetFile,
          remotePath: remotePath,
          identityKey: predKey,
        );
        if (await predStaging.partFile.exists() &&
            await predStaging.metaFile.exists()) {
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

    final initialStat = await _runWithRouteFailover(
      expectedIdentityKey: identityKey,
      expectedGeneration: startGen,
      action: () => stat(remotePath),
      isCancelled: isCancelled,
      isPaused: isPaused,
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

    if (await partFile.exists() && await metaFile.exists()) {
      try {
        final meta =
            jsonDecode(await metaFile.readAsString()) as Map<String, dynamic>;
        final sameIdentity = meta['identity_key'] == stagingIdentityKey;
        final samePath = meta['remote_path'] == remotePath;
        final sameSize = meta['expected_size'] == totalSize;
        final sameMode = meta['snapshot_reliable'] == snapshotReliable;
        final sameStrong = snapshotReliable &&
            trackedEtag != null &&
            meta['strong_etag'] == trackedEtag;
        final sameWeakSha = !snapshotReliable &&
            trackedSha256 != null &&
            meta['content_sha256'] == trackedSha256;
        final savedSha = meta['content_sha256'];
        final savedShaStr = savedSha is String && savedSha.isNotEmpty
            ? savedSha.toLowerCase()
            : null;
        final shaCompatible = trackedSha256 == null ||
            savedShaStr == null ||
            savedShaStr == trackedSha256;
        final existingLen = await partFile.length();
        if (sameIdentity &&
            samePath &&
            sameSize &&
            sameMode &&
            shaCompatible &&
            (sameStrong || sameWeakSha) &&
            existingLen > 0 &&
            existingLen < totalSize) {
          trackedSha256 ??= savedShaStr;
          offset = existingLen;
        }
      } on Object {
        offset = 0;
      }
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
            action: () => readRange(
              path: remotePath,
              offset: offset,
              length: want,
              ifRange: sendIfRange,
            ),
            isCancelled: isCancelled,
            isPaused: isPaused,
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
        if (resSha != null &&
            trackedSha256 == null &&
            _hex64Pattern.hasMatch(resSha)) {
          trackedSha256 = resSha;
          await _writeMetaAtomic(metaFile, <String, Object?>{
            'remote_path': remotePath,
            'expected_size': totalSize,
            'strong_etag': trackedEtag,
            'content_sha256': trackedSha256,
            'snapshot_reliable': snapshotReliable,
            'identity_key': stagingIdentityKey,
          });
        }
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
          await raf.close();
          raf = await partFile.open(mode: FileMode.write);
          offset = 0;
          snapshotReliable = res.snapshotReliable;
          trackedEtag = snapshotReliable ? res.strongEtag : null;
          if (immutableCallerSha != null) {
            if (res.contentSha256 != null &&
                res.contentSha256!.toLowerCase() != immutableCallerSha) {
              throw const SftpMetadataException('远端文件版本已变更且摘要与预期不符，已中止下载');
            }
            trackedSha256 = immutableCallerSha;
          } else {
            trackedSha256 = res.contentSha256;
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
          if (await partFile.exists()) await partFile.delete();
          if (await metaFile.exists()) await metaFile.delete();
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
      }) =>
          readRange(
        path: remotePath,
        offset: offset,
        length: length,
        ifRange: ifRange,
      ),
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
  Future<List<ServerTaskRecord>> listTasks() =>
      _listJson('/drive/v1/tasks', 'tasks', '获取未完成任务列表', ServerTaskRecord.fromJson);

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
