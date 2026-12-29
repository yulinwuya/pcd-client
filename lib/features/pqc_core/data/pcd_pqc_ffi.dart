import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';

export 'package:sftp_cloud_drive/core/errors/app_errors.dart' show PqcCoreException;

final class PqcConnectOutcome {
  const PqcConnectOutcome({
    required this.channel,
    required this.keyId,
    required this.sessionToken,
    required this.sessionReused,
    this.principal,
  });

  final PinnedPqChannel channel;
  final String keyId;
  final String sessionToken;
  final bool sessionReused;

  /// Populated strictly on fresh `/auth/verify` (never fabricated on reuse).
  final AuthPrincipal? principal;
}

final class PqcHttpResponse {
  const PqcHttpResponse({
    required this.status,
    required this.headers,
    this.bodyBytes,
    required this.bytesWritten,
    this.sha256Hex,
    required this.connectionClosed,
    this.ifRange200Oversized = false,
  });

  final int status;
  final Map<String, String> headers;
  final Uint8List? bodyBytes;
  final int bytesWritten;
  final String? sha256Hex;
  final bool connectionClosed;
  final bool ifRange200Oversized;

  String? header(String name) => headers[name.toLowerCase()];

  String get bodyUtf8 =>
      bodyBytes == null ? '' : utf8.decode(bodyBytes!, allowMalformed: false);

  Map<String, dynamic> get bodyJson {
    final decoded = jsonDecode(bodyUtf8);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Expected JSON object response');
    }
    return decoded;
  }
}

typedef _PcdVersionNative = Pointer<Char> Function();
typedef _PcdVersionDart = Pointer<Char> Function();

typedef _PcdFreeStringNative = Void Function(Pointer<Char> ptr);
typedef _PcdFreeStringDart = void Function(Pointer<Char> ptr);

typedef _PcdGenKeysNative = Pointer<Char> Function();
typedef _PcdGenKeysDart = Pointer<Char> Function();

typedef _PcdJsonArgNative = Pointer<Char> Function(Pointer<Char> arg);
typedef _PcdJsonArgDart = Pointer<Char> Function(Pointer<Char> arg);

typedef _PcdHttpReqNative = Pointer<Char> Function(
  Uint64 handleId,
  Pointer<Char> reqJson,
);
typedef _PcdHttpReqDart = Pointer<Char> Function(
  int handleId,
  Pointer<Char> reqJson,
);

typedef _PcdCloseNative = Int32 Function(Uint64 handleId);
typedef _PcdCloseDart = int Function(int handleId);

typedef _PcdZeroizeAllNative = Int32 Function();
typedef _PcdZeroizeAllDart = int Function();

typedef _CallocNative = Pointer<Void> Function(IntPtr nmemb, IntPtr size);
typedef _CallocDart = Pointer<Void> Function(int nmemb, int size);

typedef _FreeNative = Void Function(Pointer<Void> ptr);
typedef _FreeDart = void Function(Pointer<Void> ptr);

T _requireField<T>(Map<String, dynamic> json, String key) {
  if (!json.containsKey(key) || json[key] is! T) {
    throw FormatException('Missing or invalid required field "$key" in native response');
  }
  return json[key] as T;
}

/// Minimal zero-codegen `dart:ffi` binding to `libpcd_pqc_core.so`.
/// Enforces strict anti-dummy field validation, handle cleanup on partial
/// failure, single-encode input zeroization, and optional worker-isolate I/O.
final class PcdPqcFfi {
  PcdPqcFfi({DynamicLibrary? library, this.libraryPath})
      : _lib = library ?? _openDefaultLibrary(libraryPath) {
    _version = _lib.lookupFunction<_PcdVersionNative, _PcdVersionDart>('pcd_version');
    _freeString =
        _lib.lookupFunction<_PcdFreeStringNative, _PcdFreeStringDart>('pcd_free_string');
    _generateDeviceKeys =
        _lib.lookupFunction<_PcdGenKeysNative, _PcdGenKeysDart>('pcd_generate_device_keys');
    _deriveDeviceKeys =
        _lib.lookupFunction<_PcdJsonArgNative, _PcdJsonArgDart>('pcd_derive_device_keys');
    _computeKeyId =
        _lib.lookupFunction<_PcdJsonArgNative, _PcdJsonArgDart>('pcd_compute_key_id');
    _connectAndAuth =
        _lib.lookupFunction<_PcdJsonArgNative, _PcdJsonArgDart>('pcd_connect_and_auth');
    _httpRequest =
        _lib.lookupFunction<_PcdHttpReqNative, _PcdHttpReqDart>('pcd_http_request');
    _sessionClose =
        _lib.lookupFunction<_PcdCloseNative, _PcdCloseDart>('pcd_session_close');
    _zeroizeAll =
        _lib.lookupFunction<_PcdZeroizeAllNative, _PcdZeroizeAllDart>('pcd_zeroize_all');
  }

  final DynamicLibrary _lib;
  final String? libraryPath;
  late final _PcdVersionDart _version;
  late final _PcdFreeStringDart _freeString;
  late final _PcdGenKeysDart _generateDeviceKeys;
  late final _PcdJsonArgDart _deriveDeviceKeys;
  late final _PcdJsonArgDart _computeKeyId;
  late final _PcdJsonArgDart _connectAndAuth;
  late final _PcdHttpReqDart _httpRequest;
  late final _PcdCloseDart _sessionClose;
  late final _PcdZeroizeAllDart _zeroizeAll;

  static DynamicLibrary _openDefaultLibrary(String? explicitPath) {
    final envPath = Platform.environment['PCD_PQC_CORE_LIB'];
    final candidate =
        explicitPath ?? (envPath != null && envPath.isNotEmpty ? envPath : null);
    if (candidate != null) {
      return DynamicLibrary.open(candidate);
    }
    if (Platform.isAndroid || Platform.isLinux) {
      return DynamicLibrary.open('libpcd_pqc_core.so');
    }
    throw PqcCoreException(
      errorCode: 'CORE_UNAVAILABLE',
      message: 'libpcd_pqc_core is not configured on platform ${Platform.operatingSystem}',
    );
  }

  String _consumeOwnedCString(Pointer<Char> ptr) {
    if (ptr == nullptr) {
      throw const PqcCoreException(
        errorCode: 'FFI_NULL',
        message: 'Native PQC core returned null pointer',
      );
    }
    try {
      return _readUtf8NullTerminated(ptr);
    } finally {
      _freeString(ptr);
    }
  }

  static String _readUtf8NullTerminated(Pointer<Char> ptr) {
    final u8 = ptr.cast<Uint8>();
    var len = 0;
    while (u8[len] != 0) {
      len++;
    }
    if (len == 0) return '';
    return utf8.decode(u8.asTypedList(len), allowMalformed: false);
  }

  /// Single-encode helper allocating C UTF-8 buffer and zeroizing Dart's copy.
  static ({Pointer<Char> ptr, int byteLen}) _allocUtf8CString(String text) {
    final bytes = utf8.encode(text);
    final ptr = _callocBytes(bytes.length + 1);
    try {
      final dst = ptr.asTypedList(bytes.length + 1);
      dst.setRange(0, bytes.length, bytes);
      dst[bytes.length] = 0;
      return (ptr: ptr.cast<Char>(), byteLen: bytes.length);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  static void _freeInputCString(Pointer<Char> ptr, int byteLen) {
    if (ptr == nullptr) return;
    final dst = ptr.cast<Uint8>().asTypedList(byteLen + 1);
    dst.fillRange(0, dst.length, 0);
    _libcFree(ptr.cast<Void>());
  }

  static final _CallocDart _libcCalloc = _lookupCalloc();
  static final _FreeDart _libcFree = _lookupFree();

  static Pointer<Uint8> _callocBytes(int count) {
    final p = _libcCalloc(count, 1);
    if (p == nullptr) {
      throw const OutOfMemoryError();
    }
    return p.cast<Uint8>();
  }

  static _CallocDart _lookupCalloc() {
    final lib = Platform.isWindows
        ? DynamicLibrary.open('msvcrt.dll')
        : DynamicLibrary.process();
    return lib.lookupFunction<_CallocNative, _CallocDart>('calloc');
  }

  static _FreeDart _lookupFree() {
    final lib = Platform.isWindows
        ? DynamicLibrary.open('msvcrt.dll')
        : DynamicLibrary.process();
    return lib.lookupFunction<_FreeNative, _FreeDart>('free');
  }

  String version() => _consumeOwnedCString(_version());

  Map<String, dynamic> _parseAndCheck(String jsonText) {
    final decoded = jsonDecode(jsonText);
    if (decoded is! Map<String, dynamic>) {
      throw const PqcCoreException(
        errorCode: 'FFI_BAD_JSON',
        message: 'Native PQC core returned non-object JSON',
      );
    }
    if (decoded['ok'] != true) {
      throw PqcCoreException(
        errorCode: decoded['error_code'] as String? ?? 'UNKNOWN_ERROR',
        message: decoded['error_message'] as String? ?? 'PQC core operation failed',
        negotiatedKexGroup: decoded['negotiated_kex_group'] as String?,
        httpStatus: decoded['http_status'] as int?,
      );
    }
    return decoded;
  }

  DevicePqcKeyBundle generateDeviceKeys() {
    final json = _parseAndCheck(_consumeOwnedCString(_generateDeviceKeys()));
    return DevicePqcKeyBundle(
      keyId: _requireField<String>(json, 'key_id'),
      ed25519SeedB64: _requireField<String>(json, 'ed25519_seed_b64'),
      ed25519PubB64: _requireField<String>(json, 'ed25519_pub_b64'),
      mldsa65SeedB64: _requireField<String>(json, 'mldsa65_seed_b64'),
      mldsa65PubB64: _requireField<String>(json, 'mldsa65_pub_b64'),
    );
  }

  ({String keyId, String ed25519PubB64, String mldsa65PubB64}) deriveDeviceKeys({
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
  }) {
    final payload = jsonEncode(<String, String>{
      'ed25519_seed_b64': ed25519SeedB64,
      'mldsa65_seed_b64': mldsa65SeedB64,
    });
    final alloc = _allocUtf8CString(payload);
    try {
      final json = _parseAndCheck(_consumeOwnedCString(_deriveDeviceKeys(alloc.ptr)));
      return (
        keyId: _requireField<String>(json, 'key_id'),
        ed25519PubB64: _requireField<String>(json, 'ed25519_pub_b64'),
        mldsa65PubB64: _requireField<String>(json, 'mldsa65_pub_b64'),
      );
    } finally {
      _freeInputCString(alloc.ptr, alloc.byteLen);
    }
  }

  String computeKeyId({
    required String ed25519PubB64,
    required String mldsa65PubB64,
  }) {
    final payload = jsonEncode(<String, String>{
      'ed25519_pub_b64': ed25519PubB64,
      'mldsa65_pub_b64': mldsa65PubB64,
    });
    final alloc = _allocUtf8CString(payload);
    try {
      final json = _parseAndCheck(_consumeOwnedCString(_computeKeyId(alloc.ptr)));
      return _requireField<String>(json, 'key_id');
    } finally {
      _freeInputCString(alloc.ptr, alloc.byteLen);
    }
  }

  PqcConnectOutcome connectAndAuth({
    required String dialHost,
    required int dialPort,
    required String endpointDisplay,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
    bool useBridge = false,
    String? bridgeAuthTokenHex,
    int timeoutMs = 8000,
    String? existingSessionToken,
  }) {
    if (useBridge) {
      final tok = bridgeAuthTokenHex?.trim() ?? '';
      if (!RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(tok)) {
        throw const PqcCoreException(
          errorCode: 'BRIDGE_TOKEN_INVALID',
          message: 'DirectTunnelBridge 16-byte hex token missing or malformed',
        );
      }
    }
    final payload = jsonEncode(<String, Object?>{
      'dial_host': dialHost,
      'dial_port': dialPort,
      'use_bridge': useBridge,
      'bridge_auth_token_hex': ?bridgeAuthTokenHex,
      'endpoint_display': endpointDisplay,
      'route_kind': routeKind.wireValue,
      'server_spki_sha256': serverSpkiSha256,
      if (expectedServerMldsa65Sha256 != null &&
          expectedServerMldsa65Sha256.isNotEmpty)
        'expected_server_mldsa65_sha256': expectedServerMldsa65Sha256,
      'ed25519_seed_b64': ed25519SeedB64,
      'mldsa65_seed_b64': mldsa65SeedB64,
      'timeout_ms': timeoutMs,
      if (existingSessionToken != null && existingSessionToken.isNotEmpty)
        'existing_session_token': existingSessionToken,
    });
    final alloc = _allocUtf8CString(payload);
    int? provisionalHandle;
    try {
      final json = _parseAndCheck(_consumeOwnedCString(_connectAndAuth(alloc.ptr)));
      provisionalHandle = _requireField<int>(json, 'session_handle');
      final verifiedSpki = _requireField<String>(json, 'verified_spki_sha256');
      final serverMldsaSha = _requireField<String>(json, 'server_mldsa65_sha256');
      final tofu = _requireField<bool>(json, 'server_mldsa65_tofu');
      final protocolVersion = _requireField<String>(json, 'protocol_version');
      final negotiatedKex = _requireField<String>(json, 'negotiated_kex_group');
      final negotiatedKexId = _requireField<int>(json, 'negotiated_kex_group_id');
      final mldsaVerified = _requireField<bool>(json, 'server_mldsa_verified');
      final endpoint = _requireField<String>(json, 'endpoint');
      final keyId = _requireField<String>(json, 'key_id');
      final sessionReused = _requireField<bool>(json, 'session_reused');
      final sessionToken = _requireField<String>(json, 'session_token');
      if (sessionToken.isEmpty) {
        throw const FormatException('Native core returned empty session_token');
      }

      AuthPrincipal? principal;
      if (!sessionReused) {
        final keyLabel = _requireField<String>(json, 'key_label');
        final expires = _requireField<int>(json, 'session_expires_unix_ms');
        if (expires <= 0) {
          throw const FormatException('Native core returned invalid session_expires_unix_ms');
        }
        principal = AuthPrincipal(
          keyId: keyId,
          keyLabel: keyLabel,
          spkiVerified: true,
          sessionExpiresUnixMs: expires,
        );
      }

      final channel = PinnedPqChannel(
        endpoint: endpoint,
        routeKind: routeKind,
        verifiedSpkiSha256: verifiedSpki,
        serverMldsa65Sha256: serverMldsaSha,
        negotiatedKexGroup: negotiatedKex,
        negotiatedKexGroupId: negotiatedKexId,
        protocolVersion: protocolVersion,
        serverMldsaVerified: mldsaVerified,
        sessionHandle: provisionalHandle,
        serverMldsa65Tofu: tofu,
      );
      final outcome = PqcConnectOutcome(
        channel: channel,
        keyId: keyId,
        sessionToken: sessionToken,
        sessionReused: sessionReused,
        principal: principal,
      );
      provisionalHandle = null; // Ownership transferred to caller.
      return outcome;
    } finally {
      if (provisionalHandle != null) {
        closeSession(provisionalHandle);
      }
      _freeInputCString(alloc.ptr, alloc.byteLen);
    }
  }

  /// Non-blocking wrapper executing `connectAndAuth` on a background isolate
  /// (shares the process-global Rust `SessionRegistry`).
  Future<PqcConnectOutcome> connectAndAuthAsync({
    required String dialHost,
    required int dialPort,
    required String endpointDisplay,
    required PqRouteKind routeKind,
    required String serverSpkiSha256,
    String? expectedServerMldsa65Sha256,
    required String ed25519SeedB64,
    required String mldsa65SeedB64,
    bool useBridge = false,
    String? bridgeAuthTokenHex,
    int timeoutMs = 8000,
    String? existingSessionToken,
  }) {
    final path = libraryPath;
    return Isolate.run(() {
      final worker = PcdPqcFfi(libraryPath: path);
      return worker.connectAndAuth(
        dialHost: dialHost,
        dialPort: dialPort,
        endpointDisplay: endpointDisplay,
        routeKind: routeKind,
        serverSpkiSha256: serverSpkiSha256,
        expectedServerMldsa65Sha256: expectedServerMldsa65Sha256,
        ed25519SeedB64: ed25519SeedB64,
        mldsa65SeedB64: mldsa65SeedB64,
        useBridge: useBridge,
        bridgeAuthTokenHex: bridgeAuthTokenHex,
        timeoutMs: timeoutMs,
        existingSessionToken: existingSessionToken,
      );
    });
  }

  PqcHttpResponse httpRequest({
    required int sessionHandle,
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    int timeoutMs = 15000,
  }) {
    final payload = jsonEncode(<String, Object?>{
      'method': method,
      'path': path,
      'headers': headers,
      if (bodyBytes != null) 'body_b64': base64Encode(bodyBytes),
      'body_file_path': ?bodyFilePath,
      'response_file_path': ?responseFilePath,
      'compute_response_sha256': computeResponseSha256,
      'timeout_ms': timeoutMs,
    });
    final alloc = _allocUtf8CString(payload);
    try {
      final json = _parseAndCheck(_consumeOwnedCString(_httpRequest(sessionHandle, alloc.ptr)));
      final status = _requireField<int>(json, 'status');
      final rawHeaders = _requireField<Map<String, dynamic>>(json, 'headers');
      final parsedHeaders = <String, String>{};
      for (final entry in rawHeaders.entries) {
        if (entry.value is! String) {
          throw const FormatException('Malformed HTTP header value in native response');
        }
        parsedHeaders[entry.key.toLowerCase()] = entry.value as String;
      }
      final bodyB64 = json['body_b64'];
      if (bodyB64 != null && bodyB64 is! String) {
        throw const FormatException('Malformed body_b64 in native response');
      }
      return PqcHttpResponse(
        status: status,
        headers: parsedHeaders,
        bodyBytes: bodyB64 != null ? base64Decode(bodyB64 as String) : null,
        bytesWritten: _requireField<int>(json, 'bytes_written'),
        sha256Hex: json['sha256_hex'] is String ? json['sha256_hex'] as String : null,
        connectionClosed: _requireField<bool>(json, 'connection_closed'),
        ifRange200Oversized: _requireField<bool>(json, 'if_range_200_oversized'),
      );
    } finally {
      _freeInputCString(alloc.ptr, alloc.byteLen);
    }
  }

  /// Non-blocking wrapper executing `httpRequest` on a background isolate.
  Future<PqcHttpResponse> httpRequestAsync({
    required int sessionHandle,
    required String method,
    required String path,
    Map<String, String> headers = const <String, String>{},
    Uint8List? bodyBytes,
    String? bodyFilePath,
    String? responseFilePath,
    bool computeResponseSha256 = false,
    int timeoutMs = 15000,
  }) {
    final libPath = libraryPath;
    return Isolate.run(() {
      final worker = PcdPqcFfi(libraryPath: libPath);
      return worker.httpRequest(
        sessionHandle: sessionHandle,
        method: method,
        path: path,
        headers: headers,
        bodyBytes: bodyBytes,
        bodyFilePath: bodyFilePath,
        responseFilePath: responseFilePath,
        computeResponseSha256: computeResponseSha256,
        timeoutMs: timeoutMs,
      );
    });
  }

  int closeSession(int handleId) => _sessionClose(handleId);

  int zeroizeAll() => _zeroizeAll();
}
