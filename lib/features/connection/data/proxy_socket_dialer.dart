import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';

enum CustomProxyType {
  socks5,
  httpConnect,
}

/// Parsed user-configured explicit proxy (`socks5://host:port` or `http://host:port`).
/// Bare `host:port` defaults to SOCKS5.
@immutable
final class CustomProxyConfig {
  const CustomProxyConfig({
    required this.type,
    required this.endpoint,
  });

  final CustomProxyType type;
  final EndpointAddress endpoint;

  static CustomProxyConfig? tryParse(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return null;
    if (trimmed.contains('@')) return null; // Credentials in proxy URL are not supported.
    final lower = trimmed.toLowerCase();
    final CustomProxyType type;
    final String rest;
    if (lower.startsWith('socks5://') || lower.startsWith('socks5h://')) {
      type = CustomProxyType.socks5;
      rest = trimmed.substring(trimmed.indexOf('://') + 3);
    } else if (lower.startsWith('http://')) {
      type = CustomProxyType.httpConnect;
      rest = trimmed.substring(7);
    } else if (trimmed.contains('://')) {
      return null;
    } else {
      type = CustomProxyType.socks5;
      rest = trimmed;
    }
    if (rest.contains('/')) return null;
    final endpoint = EndpointAddress.tryParse(rest);
    if (endpoint == null) return null;
    return CustomProxyConfig(type: type, endpoint: endpoint);
  }

  String toDisplayString() {
    final scheme = type == CustomProxyType.socks5 ? 'socks5' : 'http';
    return '$scheme://${endpoint.toAddressString()}';
  }
}

/// Handle returned by the Android native non-VPN physical-network TCP bridge.
final class DirectTunnelHandle {
  const DirectTunnelHandle({
    required this.tunnelId,
    required this.bridgePort,
    required this.onClose,
    this.authToken,
  });

  final String tunnelId;
  final int bridgePort;
  final Future<void> Function() onClose;

  /// Mandatory 16-byte random handshake token (32 hex chars) authenticating the
  /// loopback client to the native Android bridge socket.
  final String? authToken;
}

/// Strict Fail-Closed validator for the 16-byte (32-hex) DirectTunnelBridge token.
Uint8List validateAndDecodeBridgeAuthToken(String? authHex) {
  final trimmed = authHex?.trim() ?? '';
  if (trimmed.length != 32 || !RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(trimmed)) {
    throw const ConnectionFailedException(
      '物理网卡桥接握手令牌缺失或格式非法（要求 32 位 hex / 16 字节），已 Fail-Closed 拒连',
    );
  }
  return _decodeHexToken(trimmed);
}

/// Platform bridge opening TCP tunnels bound to Android `NET_CAPABILITY_NOT_VPN`
/// physical networks (Wi-Fi / Ethernet / Cellular) with `Proxy.NO_PROXY`.
abstract interface class DirectTunnelBridge {
  Future<DirectTunnelHandle?> openTunnel({
    required String host,
    required int port,
    required bool isLan,
    required Duration timeout,
  });
}

final class MethodChannelDirectTunnelBridge implements DirectTunnelBridge {
  MethodChannelDirectTunnelBridge({MethodChannel? channel})
      : _channel = channel ??
            const MethodChannel(AppDefaults.directSocketChannelName);

  final MethodChannel _channel;

  @override
  Future<DirectTunnelHandle?> openTunnel({
    required String host,
    required int port,
    required bool isLan,
    required Duration timeout,
  }) async {
    try {
      final invokeTimeout = timeout + const Duration(seconds: 2);
      final invokeFuture = _channel.invokeMapMethod<String, dynamic>(
        'openDirectTunnel',
        <String, Object>{
          'host': host,
          'port': port,
          'isLan': isLan,
          'timeoutMs': timeout.inMilliseconds.clamp(150, 30000),
        },
      );
      final Map<String, dynamic>? result;
      try {
        result = await invokeFuture.timeout(invokeTimeout);
      } on TimeoutException catch (err) {
        unawaited(
          invokeFuture.then((lateResult) async {
            final lateId = lateResult?['tunnelId'] as String?;
            if (lateId != null && lateId.isNotEmpty) {
              try {
                await _channel.invokeMethod<void>('closeDirectTunnel', lateId);
              } on Object {
                // Best-effort cleanup of late bridge tunnel.
              }
            }
          }, onError: (Object _) {}),
        );
        throw ConnectionFailedException(
          '物理网卡直连桥响应超时（$host:$port）',
          cause: err,
        );
      }
      if (result == null) {
        return null;
      }
      if (result['supported'] != true) {
        final reason = result['reason'] as String?;
        if (reason == 'no_non_vpn_network') {
          throw ConnectionFailedException(
            '未检测到可用的非 VPN 物理网络（$host:$port），已阻止流量回退至 VPN',
          );
        }
        throw ConnectionFailedException(
          '物理网卡直连桥当前不可用（reason=${reason ?? 'unknown'}），已阻止流量回退普通网络',
        );
      }
      final tunnelId = result['tunnelId'] as String?;
      final bridgePort = result['bridgePort'] as int?;
      final authToken = result['authToken'] as String?;
      if (tunnelId == null ||
          tunnelId.isEmpty ||
          bridgePort == null ||
          !EndpointAddress.isValidPort(bridgePort)) {
        if (tunnelId != null && tunnelId.isNotEmpty) {
          try {
            await _channel.invokeMethod<void>('closeDirectTunnel', tunnelId);
          } on Object {
            // Best-effort cleanup.
          }
        }
        throw ConnectionFailedException(
          '物理网卡桥接返回无效隧道句柄（$host:$port），已阻止降级放行',
        );
      }
      Future<void> closeTunnel() async {
        try {
          await _channel.invokeMethod<void>('closeDirectTunnel', tunnelId);
        } on Object {
          // Best-effort cleanup.
        }
      }
      try {
        validateAndDecodeBridgeAuthToken(authToken);
      } on Object {
        await closeTunnel();
        rethrow;
      }
      return DirectTunnelHandle(
        tunnelId: tunnelId,
        bridgePort: bridgePort,
        authToken: authToken!.trim(),
        onClose: closeTunnel,
      );
    } on MissingPluginException {
      // Non-Android / unit test environment without native MethodChannel.
      return null;
    } on PlatformException catch (err) {
      throw ConnectionFailedException(
        '物理网卡直连失败（$host:$port）：${err.message ?? err.code}',
        cause: err,
      );
    }
  }
}

Uint8List _decodeHexToken(String hex) {
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

/// Returns whether a connection to [target] should bypass system VPN/proxy
/// and bind directly to the underlying physical network interface.
bool shouldBypassVpn({
  required NetworkProxyMode mode,
  required EndpointAddress target,
  bool isLanRoute = false,
}) {
  return switch (mode) {
    NetworkProxyMode.bypassVpnForLan => target.isPrivateLanIp || isLanRoute,
    NetworkProxyMode.forceDirectAll => true,
    NetworkProxyMode.followSystemOrProxy => false,
  };
}

/// Dialer opening [SSHSocket] according to [NetworkProxyMode] and optional
/// explicit SOCKS5 / HTTP CONNECT proxy settings.
final class SftpSocketDialer {
  SftpSocketDialer({
    DirectTunnelBridge? directTunnelBridge,
  }) : _directTunnelBridge =
            directTunnelBridge ?? MethodChannelDirectTunnelBridge();

  final DirectTunnelBridge _directTunnelBridge;

  Future<SSHSocket> dial({
    required EndpointAddress target,
    required NetworkProxyMode proxyMode,
    required String customProxyRaw,
    required Duration timeout,
    bool isLanRoute = false,
  }) async {
    final deadline = DateTime.now().add(timeout);
    Duration remaining() {
      final left = deadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw ConnectionFailedException('连接超时（${target.toAddressString()}）');
      }
      return left;
    }

    if (shouldBypassVpn(
      mode: proxyMode,
      target: target,
      isLanRoute: isLanRoute,
    )) {
      final tunnel = await _directTunnelBridge.openTunnel(
        host: target.host,
        port: target.port,
        isLan: isLanRoute || target.isPrivateLanIp,
        timeout: remaining(),
      );
      if (tunnel != null) {
        Uint8List? tokenBytes;
        Socket? loopback;
        try {
          // Validate mandatory 16-byte (32-hex) token BEFORE connecting loopback.
          tokenBytes = validateAndDecodeBridgeAuthToken(tunnel.authToken);
          // Ownership transfers to _WrappedSshSocket on success; destroyed on catch.
          // ignore: close_sinks
          loopback = await Socket.connect(
            '127.0.0.1',
            tunnel.bridgePort,
            timeout: remaining(),
          );
          loopback.setOption(SocketOption.tcpNoDelay, true);
          loopback.add(tokenBytes);
          await loopback.flush();
          final connected = loopback;
          loopback = null;
          return _WrappedSshSocket(
            socket: connected,
            onCloseExtra: tunnel.onClose,
            description: 'direct-tunnel(${target.toAddressString()})',
          );
        } on Object {
          loopback?.destroy();
          await tunnel.onClose();
          rethrow;
        } finally {
          tokenBytes?.fillRange(0, tokenBytes.length, 0);
        }
      }
      // Fallback only when the platform channel is absent (non-Android / unit tests).
      return SSHSocket.connect(target.host, target.port, timeout: remaining());
    }

    if (proxyMode == NetworkProxyMode.followSystemOrProxy &&
        customProxyRaw.trim().isNotEmpty) {
      final proxy = CustomProxyConfig.tryParse(customProxyRaw);
      if (proxy == null) {
        throw ConnectionFailedException(
          '自定义代理格式非法：$customProxyRaw（支持 socks5://host:port 或 http://host:port）',
        );
      }
      return switch (proxy.type) {
        CustomProxyType.socks5 => _dialViaSocks5(
            proxy: proxy.endpoint,
            target: target,
            remaining: remaining,
          ),
        CustomProxyType.httpConnect => _dialViaHttpConnect(
            proxy: proxy.endpoint,
            target: target,
            remaining: remaining,
          ),
      };
    }

    return SSHSocket.connect(target.host, target.port, timeout: remaining());
  }

  /// Pure Dart RFC 1928 SOCKS5 (no-auth) tunnel handshake preserving any
  /// coalesced server bytes arriving in the same TCP packet.
  Future<SSHSocket> _dialViaSocks5({
    required EndpointAddress proxy,
    required EndpointAddress target,
    required Duration Function() remaining,
  }) async {
    final socket = await Socket.connect(
      proxy.host,
      proxy.port,
      timeout: remaining(),
    );
    final reader = _SocketBufferedReader(socket);
    try {
      socket.setOption(SocketOption.tcpNoDelay, true);
      // Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth).
      socket.add(const <int>[0x05, 0x01, 0x00]);
      await socket.flush();

      final greetReply = await reader.readExact(2, timeout: remaining());
      if (greetReply[0] != 0x05 || greetReply[1] != 0x00) {
        throw ConnectionFailedException(
          'SOCKS5 代理不支持无认证握手（reply=${greetReply[0]}/${greetReply[1]}）',
        );
      }

      final request = BytesBuilder(copy: false)
        ..add(const <int>[0x05, 0x01, 0x00]); // VER, CMD=CONNECT, RSV=0
      final parsedIp = InternetAddress.tryParse(target.host);
      if (parsedIp != null && parsedIp.type == InternetAddressType.IPv4) {
        request
          ..addByte(0x01)
          ..add(parsedIp.rawAddress);
      } else if (parsedIp != null && parsedIp.type == InternetAddressType.IPv6) {
        request
          ..addByte(0x04)
          ..add(parsedIp.rawAddress);
      } else {
        final domainBytes = utf8.encode(target.host);
        if (domainBytes.length > 255) {
          throw const ConnectionFailedException('SOCKS5 目标域名长度超过 255 字节');
        }
        request
          ..addByte(0x03)
          ..addByte(domainBytes.length)
          ..add(domainBytes);
      }
      request
        ..addByte((target.port >> 8) & 0xff)
        ..addByte(target.port & 0xff);
      socket.add(request.takeBytes());
      await socket.flush();

      final respHeader = await reader.readExact(4, timeout: remaining());
      if (respHeader[0] != 0x05) {
        throw ConnectionFailedException('SOCKS5 响应版本异常：${respHeader[0]}');
      }
      if (respHeader[1] != 0x00) {
        throw ConnectionFailedException(
          'SOCKS5 代理拒绝连接（代码 ${respHeader[1]}）',
        );
      }
      final atyp = respHeader[3];
      switch (atyp) {
        case 0x01:
          await reader.readExact(4 + 2, timeout: remaining());
        case 0x04:
          await reader.readExact(16 + 2, timeout: remaining());
        case 0x03:
          final lenByte = await reader.readExact(1, timeout: remaining());
          await reader.readExact(lenByte[0] + 2, timeout: remaining());
        default:
          throw ConnectionFailedException('SOCKS5 响应地址类型未知：$atyp');
      }

      return _WrappedSshSocket(
        socket: socket,
        stream: reader.releaseRemainingStream(),
        description: 'socks5(${proxy.toAddressString()}->${target.toAddressString()})',
      );
    } on Object {
      await reader.dispose();
      await socket.close();
      rethrow;
    }
  }

  /// Pure Dart HTTP CONNECT tunnel handshake preserving any coalesced trailing
  /// server banner bytes after `\r\n\r\n`.
  Future<SSHSocket> _dialViaHttpConnect({
    required EndpointAddress proxy,
    required EndpointAddress target,
    required Duration Function() remaining,
  }) async {
    final socket = await Socket.connect(
      proxy.host,
      proxy.port,
      timeout: remaining(),
    );
    final reader = _SocketBufferedReader(socket);
    try {
      socket.setOption(SocketOption.tcpNoDelay, true);
      final authority = target.toAddressString();
      final req = 'CONNECT $authority HTTP/1.1\r\nHost: $authority\r\n\r\n';
      socket.add(ascii.encode(req));
      await socket.flush();

      final headerBytes = await reader.readUntilDelimiter(
        const <int>[0x0d, 0x0a, 0x0d, 0x0a],
        maxBytes: 16 * 1024,
        timeout: remaining(),
      );
      final headerText = ascii.decode(headerBytes, allowInvalid: true);
      final firstLine = headerText.split('\r\n').first;
      final ok = RegExp(r'^HTTP/1\.[01]\s+200(?:\s|$)').hasMatch(firstLine);
      if (!ok) {
        throw ConnectionFailedException('HTTP CONNECT 代理拒绝连接：$firstLine');
      }

      return _WrappedSshSocket(
        socket: socket,
        stream: reader.releaseRemainingStream(),
        description:
            'http-connect(${proxy.toAddressString()}->${target.toAddressString()})',
      );
    } on Object {
      await reader.dispose();
      await socket.close();
      rethrow;
    }
  }
}

final class _SocketBufferedReader {
  _SocketBufferedReader(Socket socket) {
    _subscription = socket.listen(
      (Uint8List chunk) {
        _buffer.addAll(chunk);
        _wakeWaiter();
      },
      onError: (Object error, StackTrace stackTrace) {
        _error = error;
        _errorStack = stackTrace;
        _done = true;
        _wakeWaiter();
      },
      onDone: () {
        _done = true;
        _wakeWaiter();
      },
      cancelOnError: false,
    );
  }

  late final StreamSubscription<Uint8List> _subscription;
  final List<int> _buffer = <int>[];
  bool _done = false;
  Object? _error;
  StackTrace? _errorStack;
  Completer<void>? _waiter;
  bool _released = false;

  void _wakeWaiter() {
    final waiter = _waiter;
    _waiter = null;
    if (waiter != null && !waiter.isCompleted) {
      waiter.complete();
    }
  }

  Future<void> _waitMore(Duration timeout) async {
    if (_done) return;
    final waiter = Completer<void>();
    _waiter = waiter;
    await waiter.future.timeout(timeout);
  }

  Future<Uint8List> readExact(int count, {required Duration timeout}) async {
    final deadline = DateTime.now().add(timeout);
    while (_buffer.length < count) {
      if (_error != null) {
        Error.throwWithStackTrace(_error!, _errorStack ?? StackTrace.current);
      }
      if (_done) {
        throw const ConnectionFailedException('代理连接在握手期间提前关闭');
      }
      final left = deadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw const ConnectionFailedException('代理握手超时');
      }
      await _waitMore(left);
    }
    final out = Uint8List.fromList(_buffer.sublist(0, count));
    _buffer.removeRange(0, count);
    return out;
  }

  Future<Uint8List> readUntilDelimiter(
    List<int> delimiter, {
    required int maxBytes,
    required Duration timeout,
  }) async {
    final deadline = DateTime.now().add(timeout);
    var searchStart = 0;
    while (true) {
      final foundIdx = _indexOfSubsequence(_buffer, delimiter, searchStart);
      if (foundIdx >= 0) {
        final end = foundIdx + delimiter.length;
        final out = Uint8List.fromList(_buffer.sublist(0, end));
        _buffer.removeRange(0, end);
        return out;
      }
      if (_buffer.length > maxBytes) {
        throw const ConnectionFailedException('HTTP 代理响应头过大');
      }
      if (_error != null) {
        Error.throwWithStackTrace(_error!, _errorStack ?? StackTrace.current);
      }
      if (_done) {
        throw const ConnectionFailedException('HTTP 代理在返回响应头前关闭连接');
      }
      searchStart = (_buffer.length - delimiter.length).clamp(0, _buffer.length);
      final left = deadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw const ConnectionFailedException('HTTP 代理握手超时');
      }
      await _waitMore(left);
    }
  }

  Stream<Uint8List> releaseRemainingStream() {
    _released = true;
    final controller = StreamController<Uint8List>();
    if (_buffer.isNotEmpty) {
      controller.add(Uint8List.fromList(_buffer));
      _buffer.clear();
    }
    if (_error != null) {
      controller.addError(_error!, _errorStack);
    }
    if (_done) {
      unawaited(_subscription.cancel());
      unawaited(controller.close());
      return controller.stream;
    }

    _subscription.onData((Uint8List chunk) {
      if (!controller.isClosed) {
        controller.add(chunk);
      }
    });
    _subscription.onError((Object err, StackTrace st) {
      if (!controller.isClosed) {
        controller.addError(err, st);
      }
    });
    _subscription.onDone(() {
      if (!controller.isClosed) {
        unawaited(controller.close());
      }
    });
    controller.onCancel = () async {
      await _subscription.cancel();
    };
    return controller.stream;
  }

  Future<void> dispose() async {
    if (!_released) {
      await _subscription.cancel();
    }
  }

  static int _indexOfSubsequence(
    List<int> haystack,
    List<int> needle,
    int start,
  ) {
    final limit = haystack.length - needle.length;
    for (var i = start; i <= limit; i++) {
      var matched = true;
      for (var j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          matched = false;
          break;
        }
      }
      if (matched) return i;
    }
    return -1;
  }
}

final class _WrappedSshSocket implements SSHSocket {
  _WrappedSshSocket({
    required Socket socket,
    Stream<Uint8List>? stream,
    this._onCloseExtra,
    required this._description,
  })  : _socket = socket,
        _stream = stream ?? socket;

  final Socket _socket;
  final Stream<Uint8List> _stream;
  final Future<void> Function()? _onCloseExtra;
  final String _description;
  bool _extraClosed = false;

  Future<void> _closeExtraOnce() async {
    if (_extraClosed) return;
    _extraClosed = true;
    final fn = _onCloseExtra;
    if (fn != null) {
      await fn();
    }
  }

  @override
  Stream<Uint8List> get stream => _stream;

  @override
  StreamSink<List<int>> get sink => _socket;

  @override
  Future<void> get done => _socket.done;

  @override
  Future<void> close() async {
    try {
      await _socket.close();
    } finally {
      await _closeExtraOnce();
    }
  }

  @override
  void destroy() {
    _socket.destroy();
    unawaited(_closeExtraOnce());
  }

  @override
  Future<void> flush() async {
    await _socket.flush();
  }

  @override
  String toString() => _description;
}
