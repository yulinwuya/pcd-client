import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';

/// Parsed representation of `/.sftp_endpoints.json` maintained by SFTPGo host.
@immutable
final class SftpEndpointsManifest {
  const SftpEndpointsManifest({
    required this.schemaVersion,
    required this.sftpPort,
    required this.lanIpv4,
    required this.lanEndpoints,
    this.hostname,
    this.updatedAt,
  });

  /// Maximum LAN candidates accepted from a single discovery manifest.
  static const int maxLanCandidates = 16;

  final int schemaVersion;
  final int sftpPort;
  final List<String> lanIpv4;
  final List<EndpointAddress> lanEndpoints;
  final String? hostname;
  final DateTime? updatedAt;

  /// Parses JSON text safely. Returns `null` when JSON is corrupted, not an
  /// object, declares an unsupported schema version, or omits/corrupts the
  /// required `sftp_port` (fail-closed: never fabricates `2022`).
  static SftpEndpointsManifest? tryParseJson(String jsonText) {
    final Object? decoded;
    try {
      decoded = jsonDecode(jsonText);
    } on FormatException {
      return null;
    }
    if (decoded is! Map<Object?, Object?>) {
      return null;
    }

    final schemaRaw = decoded['schema_version'];
    if (schemaRaw is! int || schemaRaw != 1) {
      return null;
    }

    final portRaw = decoded['sftp_port'];
    if (portRaw is! int || !EndpointAddress.isValidPort(portRaw)) {
      return null;
    }
    final sftpPort = portRaw;

    final seenIps = <String>{};
    final lanIpv4 = <String>[];
    final ipv4Raw = decoded['lan_ipv4'];
    if (ipv4Raw is List<Object?>) {
      for (final item in ipv4Raw) {
        if (item is! String) continue;
        final trimmed = item.trim();
        final candidate = EndpointAddress.tryParse(
          trimmed.contains(':') ? '[$trimmed]:$sftpPort' : '$trimmed:$sftpPort',
        );
        if (candidate != null && candidate.isValidLanCandidate) {
          if (seenIps.add(candidate.host.toLowerCase())) {
            lanIpv4.add(candidate.host);
            if (lanIpv4.length >= maxLanCandidates) break;
          }
        }
      }
    }

    final seenEndpoints = <String>{};
    final lanEndpoints = <EndpointAddress>[];
    void addCandidate(EndpointAddress? ep) {
      if (ep == null || !ep.isValidLanCandidate) return;
      if (lanEndpoints.length >= maxLanCandidates) return;
      final key = ep.toAddressString().toLowerCase();
      if (seenEndpoints.add(key)) {
        lanEndpoints.add(ep);
      }
    }

    final endpointsRaw = decoded['lan_endpoints'];
    if (endpointsRaw is List<Object?>) {
      for (final item in endpointsRaw) {
        if (item is! String) continue;
        addCandidate(EndpointAddress.tryParse(item));
      }
    }

    // Derive endpoints from validated `lan_ipv4` + required `sftp_port` when
    // `lan_endpoints` is absent or yielded no valid private LAN entries.
    if (lanEndpoints.isEmpty && lanIpv4.isNotEmpty) {
      for (final ip in lanIpv4) {
        final formatted = ip.contains(':') ? '[$ip]:$sftpPort' : '$ip:$sftpPort';
        addCandidate(EndpointAddress.tryParse(formatted));
      }
    }

    final hostnameRaw = decoded['hostname'];
    final hostname = hostnameRaw is String && hostnameRaw.trim().isNotEmpty
        ? hostnameRaw.trim()
        : null;

    final updatedAtRaw = decoded['updated_at'];
    final updatedAt =
        updatedAtRaw is String ? DateTime.tryParse(updatedAtRaw) : null;

    return SftpEndpointsManifest(
      schemaVersion: schemaRaw,
      sftpPort: sftpPort,
      lanIpv4: List<String>.unmodifiable(lanIpv4),
      lanEndpoints: List<EndpointAddress>.unmodifiable(lanEndpoints),
      hostname: hostname,
      updatedAt: updatedAt,
    );
  }
}
