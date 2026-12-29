import 'dart:io';

import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';

/// Parsed network endpoint supporting IPv4, domain names, and bracketed IPv6
/// addresses in explicit `host:port` form (e.g. `192.168.1.6:2022`,
/// `nas.lan:2022`, `frp.example.com:6000`, `[2001:db8::1]:2022`).
@immutable
final class EndpointAddress {
  const EndpointAddress({
    required this.host,
    required this.port,
  });

  final String host;
  final int port;

  /// Parses `host:port` strictly. Throws [InvalidEndpointException] on invalid
  /// syntax, missing port, out-of-range port, or control characters.
  static EndpointAddress parse(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      throw const InvalidEndpointException('端点地址不能为空');
    }
    if (_containsControlOrWhitespace(trimmed)) {
      throw const InvalidEndpointException('端点地址不能包含空白或控制字符');
    }

    String host;
    String portStr;

    if (trimmed.startsWith('[')) {
      final closeIdx = trimmed.indexOf(']');
      if (closeIdx <= 1 ||
          closeIdx + 1 >= trimmed.length ||
          trimmed[closeIdx + 1] != ':') {
        throw InvalidEndpointException('IPv6 端点格式应为 [host]:port：$trimmed');
      }
      host = trimmed.substring(1, closeIdx);
      portStr = trimmed.substring(closeIdx + 2);
      final parsedV6 = InternetAddress.tryParse(host);
      if (parsedV6 == null || parsedV6.type != InternetAddressType.IPv6) {
        throw InvalidEndpointException('方括号内不是合法 IPv6 地址：$trimmed');
      }
      host = parsedV6.address;
    } else {
      final colonIdx = trimmed.lastIndexOf(':');
      if (colonIdx <= 0 || colonIdx >= trimmed.length - 1) {
        throw InvalidEndpointException('端点格式应为 host:port：$trimmed');
      }
      host = trimmed.substring(0, colonIdx);
      portStr = trimmed.substring(colonIdx + 1);
      if (host.contains(':')) {
        throw InvalidEndpointException('IPv6 地址请使用 [host]:port 格式：$trimmed');
      }
    }

    if (!RegExp(r'^[0-9]+$').hasMatch(portStr)) {
      throw InvalidEndpointException('端口必须为十进制数字：$portStr');
    }
    final parsedPort = int.tryParse(portStr);
    if (parsedPort == null || !isValidPort(parsedPort)) {
      throw InvalidEndpointException('端口必须在 1 到 65535 之间：$portStr');
    }

    if (host.isEmpty || host.length > 253) {
      throw InvalidEndpointException('主机名或 IP 长度非法：$host');
    }

    return EndpointAddress(host: host, port: parsedPort);
  }

  /// Returns null instead of throwing when parsing untrusted discovery entries.
  static EndpointAddress? tryParse(String raw) {
    try {
      return parse(raw);
    } on InvalidEndpointException {
      return null;
    }
  }

  static bool isValidPort(int port) => port >= 1 && port <= 65535;

  /// Returns true when the host is loopback (`127.0.0.0/8`, `::1`, `localhost`)
  /// or unspecified (`0.0.0.0`, `::`).
  bool get isLoopbackOrUnspecified {
    final lower = host.toLowerCase();
    if (lower == 'localhost' || lower.endsWith('.localhost')) return true;
    final parsed = InternetAddress.tryParse(host);
    if (parsed == null) return false;
    if (parsed.isLoopback) return true;
    final raw = parsed.rawAddress;
    if (raw.every((b) => b == 0)) return true;
    final mapped = _unwrapIpv4Mapped(raw);
    if (mapped != null) {
      return mapped[0] == 127 || mapped.every((b) => b == 0);
    }
    return false;
  }

  /// Strict private/link-local IP literal check used for untrusted discovery
  /// manifest entries (`/.sftp_endpoints.json`). Rejects public IPs, loopback,
  /// unspecified, multicast, and non-IP hostnames.
  bool get isValidLanCandidate {
    if (!isValidPort(port) || isLoopbackOrUnspecified) {
      return false;
    }
    final parsed = InternetAddress.tryParse(host);
    if (parsed == null || parsed.isMulticast) {
      return false;
    }
    final raw = parsed.rawAddress;
    if (parsed.type == InternetAddressType.IPv4) {
      return _isPrivateOrLinkLocalIpv4(raw);
    }
    final mapped = _unwrapIpv4Mapped(raw);
    if (mapped != null) {
      return _isPrivateOrLinkLocalIpv4(mapped);
    }
    // IPv6 ULA (`fc00::/7`) or link-local (`fe80::/10`).
    final b0 = raw[0];
    final b1 = raw[1];
    final isUla = (b0 & 0xfe) == 0xfc;
    final isLinkLocal = b0 == 0xfe && (b1 & 0xc0) == 0x80;
    return isUla || isLinkLocal;
  }

  /// True when this endpoint is a private/link-local IP literal.
  bool get isPrivateLanIp => isValidLanCandidate;

  /// True for internal LAN hostnames such as `nas.lan`, `host.local`, or
  /// single-label dotless hostnames like `nas`.
  bool get isInternalLanHostname {
    if (isLoopbackOrUnspecified) return false;
    if (InternetAddress.tryParse(host) != null) return false;
    final lower = host.toLowerCase();
    return !lower.contains('.') ||
        lower.endsWith('.local') ||
        lower.endsWith('.lan');
  }

  /// Accepts both private/link-local IP literals (`192.168.1.6:2022`) AND
  /// valid non-loopback domain/hostnames with explicit port (`nas.lan:2022`,
  /// `junlin-ubuntu.local:2022`, `junlin-ubuntu:2022`, `lan.myhome.com:2022`).
  /// Rejects loopback (`localhost`, `127.x`, `::1`, `::ffff:127.0.0.1`),
  /// unspecified (`0.0.0.0`, `::`), and missing/invalid ports.
  bool get isValidUserLanEndpoint {
    if (!isValidPort(port) || isLoopbackOrUnspecified) {
      return false;
    }
    final parsed = InternetAddress.tryParse(host);
    if (parsed != null) {
      return isValidLanCandidate;
    }
    // Reject bare numeric strings like `12345:2022` or invalid hostname chars.
    if (RegExp(r'^[0-9.]+$').hasMatch(host)) {
      return false;
    }
    return isValidHostnameSyntax(host);
  }

  static bool isValidHostnameSyntax(String value) {
    if (value.isEmpty || value.length > 253) return false;
    final labels = value.split('.');
    final labelRegex = RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$');
    for (final label in labels) {
      if (!labelRegex.hasMatch(label)) return false;
    }
    return true;
  }

  /// Merges [extraEndpoint] (when it is a valid user LAN `IP:port` or
  /// `domain:port`) to the head of [existing] LAN endpoints, deduplicating
  /// case-insensitively and discarding malformed or loopback addresses.
  static List<String> mergeLanCacheEndpoints({
    required List<String> existing,
    String? extraEndpoint,
    int maxEntries = 16,
  }) {
    final seen = <String>{};
    final merged = <String>[];

    void addIfValidLan(String raw) {
      final parsed = tryParse(raw);
      if (parsed == null || !parsed.isValidUserLanEndpoint) return;
      final normalized = parsed.toAddressString();
      if (seen.add(normalized.toLowerCase()) && merged.length < maxEntries) {
        merged.add(normalized);
      }
    }

    if (extraEndpoint != null && extraEndpoint.trim().isNotEmpty) {
      addIfValidLan(extraEndpoint);
    }
    for (final raw in existing) {
      addIfValidLan(raw);
    }
    return List<String>.unmodifiable(merged);
  }

  /// True strictly for RFC 1918 private IPv4 literals (`10.0.0.0/8`,
  /// `172.16.0.0/12`, `192.168.0.0/16`) with valid port `1..65535`.
  bool get isRfc1918Ipv4 {
    if (!isValidPort(port) || isLoopbackOrUnspecified) return false;
    final parsed = InternetAddress.tryParse(host);
    if (parsed == null || parsed.type != InternetAddressType.IPv4) return false;
    final o = parsed.rawAddress;
    return o[0] == 10 ||
        (o[0] == 172 && o[1] >= 16 && o[1] <= 31) ||
        (o[0] == 192 && o[1] == 168);
  }

  /// Strictly filters server-advertised LAN endpoints (`GET /drive/v1/system/endpoints`)
  /// to RFC 1918 private IPv4 literals with valid ports (1..65535), excluding
  /// link-local `169.254.0.0/16`, IPv6, loopback, public IPs, and hostnames.
  static List<String> filterPrivateLanEndpoints(
    Iterable<String> rawEndpoints, {
    int maxEntries = 16,
  }) {
    final seen = <String>{};
    final out = <String>[];
    for (final raw in rawEndpoints) {
      final parsed = tryParse(raw);
      if (parsed == null || !parsed.isRfc1918Ipv4) continue;
      final normalized = parsed.toAddressString();
      if (seen.add(normalized.toLowerCase()) && out.length < maxEntries) {
        out.add(normalized);
      }
    }
    return List<String>.unmodifiable(out);
  }

  static bool _isPrivateOrLinkLocalIpv4(List<int> o) {
    if (o.length != 4) return false;
    if (o[0] == 10) return true;
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] == 192 && o[1] == 168) return true;
    if (o[0] == 169 && o[1] == 254) return true;
    return false;
  }

  static List<int>? _unwrapIpv4Mapped(List<int> raw) {
    if (raw.length != 16) return null;
    for (var i = 0; i < 10; i++) {
      if (raw[i] != 0) return null;
    }
    if (raw[10] != 0xff || raw[11] != 0xff) return null;
    return raw.sublist(12, 16);
  }

  String toAddressString() {
    if (host.contains(':')) {
      return '[$host]:$port';
    }
    return '$host:$port';
  }

  @override
  String toString() => toAddressString();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is EndpointAddress &&
        other.host.toLowerCase() == host.toLowerCase() &&
        other.port == port;
  }

  @override
  int get hashCode => Object.hash(host.toLowerCase(), port);

  static bool _containsControlOrWhitespace(String value) {
    for (var i = 0; i < value.length; i++) {
      final unit = value.codeUnitAt(i);
      if (unit <= 0x20 || unit == 0x7f) {
        return true;
      }
    }
    return false;
  }
}
