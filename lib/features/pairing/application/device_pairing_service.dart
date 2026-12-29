import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/auth_keys/application/auth_key_controller.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway/domain/drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/pairing_payload.dart';

/// Prepared temporary QR pairing session on old device A.
@immutable
final class PreparedPairingSession {
  const PreparedPairingSession({
    required this.tempKeyId,
    required this.tempKeyLabel,
    required this.pairingUri,
    required this.baselineKeyIds,
    required this.wanIncluded,
    required this.lanEndpointsIncluded,
  });
  final String tempKeyId;
  final String tempKeyLabel;
  final String pairingUri;
  final Set<String> baselineKeyIds;
  final bool wanIncluded;
  final List<String> lanEndpointsIncluded;
}

/// Completion event observed while old device A polls `listDeviceKeys()`.
@immutable
final class PairingCompletionInfo {
  const PairingCompletionInfo({
    this.joinedDevice,
    required this.tempKeyRemovedByPeer,
    this.cleanupConfirmed = true,
  });
  final DeviceKeyRecord? joinedDevice;
  final bool tempKeyRemovedByPeer;
  final bool cleanupConfirmed;

  String get summaryText {
    final dev = joinedDevice;
    if (dev == null) return '临时握手密钥已被新设备使用并销毁，请确认授权设备列表';
    final shortId = dev.keyId.length >= 8 ? dev.keyId.substring(0, 8) : dev.keyId;
    return '新设备「${dev.keyLabel}」（$shortId）已接入并完成正式密钥轮换';
  }
}

/// Coordinates old device A's temporary QR handshake key (`wire_protocol_v1.md` §5.3).
final class PairingTempKeyCoordinator {
  PairingTempKeyCoordinator({
    required this._gateway,
    required this._keyGenerator,
    DateTime Function()? clock,
    @visibleForTesting this.allowLoopbackForTesting = false,
  }) : _clock = clock ?? DateTime.now;

  final DriveGatewayAdapter _gateway;
  final PqcKeyGeneratorFn _keyGenerator;
  final DateTime Function() _clock;
  final bool allowLoopbackForTesting;

  String? _tempKeyId;
  String? _originSpki;
  String? _originKeyId;
  Set<String> _baselineKeyIds = const <String>{};
  bool _destroyed = false;
  bool _destroyRequested = false;
  Future<void> _serial = Future<void>.value();

  String? get tempKeyId => _tempKeyId;
  bool get isDestroyed => _destroyed;

  Future<T> _runSerialized<T>(Future<T> Function() action) {
    final prev = _serial;
    final done = Completer<void>();
    _serial = done.future;
    return prev.then((_) => action()).whenComplete(done.complete);
  }

  bool _sameOrigin() =>
      _gateway.routeSnapshot.isConnected &&
      _gateway.activeChannel?.verifiedSpkiSha256.trim().toLowerCase() == _originSpki &&
      _gateway.currentPrincipal?.keyId.trim().toLowerCase() == _originKeyId;

  Future<PreparedPairingSession> prepareSession({required SftpSettings currentSettings}) =>
      _runSerialized(() async {
        final channel = _gateway.activeChannel;
        if (channel == null || !_gateway.routeSnapshot.isConnected) {
          throw StateError('尚未连接服务端，请先连接后再生成配对二维码');
        }
        _originSpki = channel.verifiedSpkiSha256.trim().toLowerCase();
        _originKeyId = _gateway.currentPrincipal?.keyId.trim().toLowerCase();

        // Trigger #2: refresh live LAN endpoints before generating QR.
        List<String> serverLan = const <String>[];
        var fetchedFresh = false;
        try {
          serverLan = (await _gateway.fetchSystemEndpoints(persistLanCache: true)).lanEndpoints;
          fetchedFresh = true;
        } on Object {
          // Fall back to cached LAN endpoints and WAN bootstrap.
        }
        final baseline = (await _gateway.listDeviceKeys()).map((k) => k.keyId.toLowerCase()).toSet();
        var wan = currentSettings.effectiveWanEndpoint.trim();
        final pool = <String>[...(fetchedFresh ? serverLan : currentSettings.cachedLanEndpoints)];
        final activeEp = EndpointAddress.tryParse(channel.endpoint);
        if (activeEp != null) {
          if (channel.routeKind == PqRouteKind.lanDirect || activeEp.isRfc1918Ipv4) {
            pool.add(activeEp.toAddressString());
          } else if (wan.isEmpty) {
            wan = activeEp.toAddressString();
          }
        }
        final validLan = allowLoopbackForTesting
            ? pool.where((r) {
                final ep = EndpointAddress.tryParse(r);
                return ep != null && (ep.isRfc1918Ipv4 || ep.isLoopbackOrUnspecified);
              }).toSet().toList(growable: false)
            : EndpointAddress.filterPrivateLanEndpoints(pool);

        if (_destroyRequested) throw StateError('生成配对码前已取消');
        if (!_sameOrigin()) throw const IdentityChangedException('生成配对码期间服务端或身份已切换');

        final tempBundle = _keyGenerator();
        final edPub = decodeStrictBase64WithLength(tempBundle.ed25519PubB64, kEd25519PubKeyBytes);
        final mlPub = decodeStrictBase64WithLength(tempBundle.mldsa65PubB64, kMldsa65PubKeyBytes);
        if (edPub == null || mlPub == null) throw const FormatException('临时公钥编码异常');
        // Record locally derived candidate ID BEFORE POST so lost responses still trigger cleanup.
        _tempKeyId = computeDeviceKeyIdFromPubs(ed25519PubRaw: edPub, mldsa65PubRaw: mlPub);
        _baselineKeyIds = baseline;
        _destroyed = false;

        Uint8List? edBytes;
        Uint8List? mlBytes;
        try {
          final reg = await _gateway.addDeviceKey(
            keyLabel: formatTempHandshakeLabel(_clock()),
            ed25519PubB64: tempBundle.ed25519PubB64,
            mldsa65PubB64: tempBundle.mldsa65PubB64,
          );
          if (_destroyRequested || !_sameOrigin()) {
            throw const IdentityChangedException('注册临时握手密钥期间已取消或服务端已切换');
          }
          edBytes = _decodeTempSeed(tempBundle.ed25519SeedB64);
          mlBytes = _decodeTempSeed(tempBundle.mldsa65SeedB64);
          final uri = PairingPayload.encodeUri(
            wanEndpoint: wan,
            lanEndpoints: validLan,
            serverSpkiSha256: channel.verifiedSpkiSha256,
            serverMldsa65Sha256: channel.serverMldsa65Sha256,
            ed25519Seed32: edBytes,
            mldsa65Seed32: mlBytes,
            // ignore: invalid_use_of_visible_for_testing_member
            allowLoopbackForTesting: allowLoopbackForTesting,
          );
          return PreparedPairingSession(
            tempKeyId: reg.keyId,
            tempKeyLabel: reg.keyLabel,
            pairingUri: uri,
            baselineKeyIds: Set<String>.unmodifiable(baseline),
            wanIncluded: wan.isNotEmpty,
            lanEndpointsIncluded: validLan,
          );
        } catch (_) {
          await _destroyUnlocked();
          rethrow;
        } finally {
          edBytes?.fillRange(0, edBytes.length, 0);
          mlBytes?.fillRange(0, mlBytes.length, 0);
        }
      });

  Future<PairingCompletionInfo?> pollForCompletion() async {
    final tid = _tempKeyId;
    if (tid == null || _originSpki == null || _destroyed || !_sameOrigin()) return null;
    final keys = await _gateway.listDeviceKeys();
    if (!_sameOrigin()) return null;
    final tidLower = tid.toLowerCase();
    final joined = <DeviceKeyRecord>[];
    var tempPresent = false;
    for (final rec in keys) {
      final id = rec.keyId.toLowerCase();
      if (id == tidLower) {
        tempPresent = true;
      } else if (!_baselineKeyIds.contains(id) && !isTempHandshakeKeyLabel(rec.keyLabel)) {
        joined.add(rec);
      }
    }
    if (tempPresent) return null;
    return PairingCompletionInfo(
      joinedDevice: joined.length == 1 ? joined.first : null,
      tempKeyRemovedByPeer: true,
      cleanupConfirmed: await destroyTempKeyIdempotent(),
    );
  }

  Future<bool> destroyTempKeyIdempotent() {
    _destroyRequested = true;
    return _runSerialized(_destroyUnlocked);
  }

  Future<bool> _destroyUnlocked() async {
    final tid = _tempKeyId;
    if (tid == null || _destroyed) return true;
    if (_originSpki == null ||
        _gateway.activeChannel?.verifiedSpkiSha256.toLowerCase() != _originSpki) {
      return false;
    }
    try {
      await _gateway.deleteDeviceKey(tid);
      _destroyed = true;
      return true;
    } on PqcCoreException catch (err) {
      if (err.httpStatus == 404) {
        _destroyed = true;
        return true;
      }
      return false;
    } on Object {
      return false;
    }
  }
}

/// Runs new-device B pairing + bridge-burning on an isolated temporary gateway.
Future<DeviceKeyRotationResult> pairNewDeviceFromUri({
  required String rawUri,
  required String deviceLabel,
  required DriveGatewayAdapter gateway,
  DriveGatewayAdapter Function()? tempGatewayFactory,
  required AuthKeyController authKeys,
  required SettingsController settingsCtrl,
  required PqcKeyDeriverFn keyDeriver,
  NetworkProxyMode proxyMode = NetworkProxyMode.bypassVpnForLan,
  String? currentPasscodeIfProtected,
  String? expectedOldKeyId,
  String? expectedOldIdentityId,
  bool requireNoExistingPqcKey = false,
  void Function(DeviceKeyRotationResult result)? onCommitted,
  @visibleForTesting bool allowLoopbackForTesting = false,
  @visibleForTesting bool allowSharedGatewayForTesting = false,
}) async {
  final cleanLabel = deviceLabel.trim();
  if (cleanLabel.isEmpty || isTempHandshakeKeyLabel(cleanLabel)) {
    throw const FormatException('设备备注不能为空，且不能使用「$kTempHandshakeLabelPrefix」前缀');
  }
  if (!settingsCtrl.tryAcquirePairingTransaction()) {
    throw StateError('已有正在进行的配对操作，请稍候重试');
  }
  DriveGatewayAdapter? tempGw;
  final ownsTemp = tempGatewayFactory != null;
  var committed = false;
  try {
    if (tempGatewayFactory == null && !allowSharedGatewayForTesting) {
      throw StateError('无法创建独立临时配对通道，已中止配对以保护当前会话');
    }
    // ignore: invalid_use_of_visible_for_testing_member
    final payload = PairingPayload.parseUri(rawUri, allowLoopbackForTesting: allowLoopbackForTesting);
    final String edSeedB64, mlSeedB64;
    try {
      edSeedB64 = payload.encodeEd25519SeedB64();
      mlSeedB64 = payload.encodeMldsa65SeedB64();
    } finally {
      payload.zeroize();
    }
    final derived = keyDeriver(ed25519SeedB64: edSeedB64, mldsa65SeedB64: mlSeedB64);
    tempGw = tempGatewayFactory?.call() ?? gateway;
    final snap = await tempGw.connectWithTemporaryBundle(
      temporaryBundle: DevicePqcKeyBundle(
        keyId: derived.keyId,
        ed25519SeedB64: edSeedB64,
        ed25519PubB64: derived.ed25519PubB64,
        mldsa65SeedB64: mlSeedB64,
        mldsa65PubB64: derived.mldsa65PubB64,
      ),
      wanEndpoint: payload.wanEndpoint.isEmpty ? null : payload.wanEndpoint,
      lanEndpoints: payload.lanEndpoints,
      serverSpkiSha256: payload.serverSpkiSha256,
      expectedServerMldsa65Sha256: payload.serverMldsa65Sha256,
      proxyMode: proxyMode,
    );
    if (!snap.isConnected) throw StateError(snap.lastError ?? '无法通过配对二维码连接到服务端');
    final rotation = await tempGw.rotateOwnDeviceKey(
      keyLabel: cleanLabel,
      persistNewBundle: (newBundle) async {
        final prev = await settingsCtrl.savePairingConfig(
          wanEndpoint: payload.wanEndpoint,
          qrLanEndpoints: payload.lanEndpoints,
          serverSpkiSha256: payload.serverSpkiSha256,
          serverMldsa65Sha256: payload.serverMldsa65Sha256,
          expectedOldKeyId: expectedOldIdentityId ?? expectedOldKeyId,
          expectedNewKeyId: newBundle.keyId,
          proxyMode: proxyMode,
          allowLoopbackForTesting: allowLoopbackForTesting,
        );
        try {
          await authKeys.commitRotatedPqcBundle(
            newBundle: newBundle,
            expectedOldKeyId: expectedOldKeyId,
            requireNoExistingPqcKey: requireNoExistingPqcKey,
            currentPasscode: currentPasscodeIfProtected,
          );
          committed = true;
        } on Object catch (err) {
          try {
            await settingsCtrl.restorePairingConfig(prev.prevSettings, prev.prevSynced);
          } on Object catch (restoreErr) {
            throw StateError('写入新密钥失败且恢复原连接配置失败，请检查设置中的服务端地址与指纹：$err / $restoreErr');
          }
          rethrow;
        }
      },
    );
    onCommitted?.call(rotation);
    return rotation;
  } finally {
    settingsCtrl.clearPairedTransition();
    settingsCtrl.releasePairingTransaction();
    if (tempGw != null) {
      await (ownsTemp ? tempGw.dispose() : (!committed ? tempGw.lockAndZeroize() : Future<void>.value()));
    }
  }
}

Uint8List _decodeTempSeed(String b64) {
  final Uint8List raw;
  try {
    raw = base64Decode(b64.trim());
  } on FormatException {
    throw const FormatException('临时密钥种子编码非法');
  }
  if (raw.length != 32) {
    raw.fillRange(0, raw.length, 0);
    throw const FormatException('临时密钥种子长度异常');
  }
  return raw;
}
