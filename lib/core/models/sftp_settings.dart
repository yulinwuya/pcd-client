import 'package:flutter/foundation.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';

enum DriveViewMode { list, grid }

enum DriveSortField { name, modifiedTime, size }

/// Controls how SFTP sockets interact with system VPNs and explicit proxies.
enum NetworkProxyMode {
  /// Default (recommended): LAN endpoints bypass VPN via Android physical
  /// network; remote FRP endpoints follow system routing.
  bypassVpnForLan,

  /// Both LAN and remote connections bind directly to non-VPN physical network.
  forceDirectAll,

  /// Follow system VPN (e.g. Tailscale/WireGuard) or explicit SOCKS5/HTTP proxy.
  followSystemOrProxy,
}

/// Controls the visual color theme independently of OS appearance.
enum AppThemeMode {
  system,
  light,
  dark,
}

/// Controls when an enabled passcode-encrypted private key locks again.
enum AppLockRelockPolicy {
  /// Lock whenever the application process starts.
  onAppLaunch,

  /// Also re-lock after staying in background for at least 1 minute.
  afterOneMinuteInBackground,
}

/// Non-secret user settings stored in `SharedPreferences`.
///
/// Private keys and passcode envelopes are NEVER stored in this object or in
/// `SharedPreferences`.
@immutable
final class SftpSettings {
  const SftpSettings({
    this.username = AppDefaults.defaultUsername,
    this.frpEndpoint = '',
    this.expectedHostKeyFingerprint = AppDefaults.defaultHostKeyFingerprint,
    this.showHiddenFiles = false,
    this.viewMode = DriveViewMode.grid,
    this.sortField = DriveSortField.name,
    this.sortAscending = true,
    this.cachedLanEndpoints = const <String>[],
    this.onboardingCompleted = false,
    this.networkProxyMode = NetworkProxyMode.bypassVpnForLan,
    this.customProxy = '',
    this.appLockRelockPolicy = AppLockRelockPolicy.onAppLaunch,
    this.themeMode = AppThemeMode.system,
    this.pqcServerSpkiSha256 = '',
    this.pqcServerMldsa65Sha256 = '',
    this.pqcWanEndpoint = '',
    this.hasExplicitPqcWan = false,
  });

  final String username;

  /// Optional FRP remote relay address (`host:port` or `[ipv6]:port`).
  /// Empty string means FRP is NOT configured (LAN-only mode).
  final String frpEndpoint;

  final String expectedHostKeyFingerprint;
  final bool showHiddenFiles;
  final DriveViewMode viewMode;
  final DriveSortField sortField;
  final bool sortAscending;

  /// Unified list of LAN direct endpoints (supports both `IP:port` and
  /// `domain:port`, e.g. `192.168.1.6:8443`, `nas.lan:8443`).
  final List<String> cachedLanEndpoints;

  final bool onboardingCompleted;
  final NetworkProxyMode networkProxyMode;
  final String customProxy;
  final AppLockRelockPolicy appLockRelockPolicy;
  final AppThemeMode themeMode;

  /// v1.2.0 additive PQC transport configuration (stored in `pqc.*` keys so
  /// all v1.0.0/v1.1.0 keys remain untouched).
  final String pqcServerSpkiSha256;
  final String pqcServerMldsa65Sha256;
  final String pqcWanEndpoint;

  /// True once `pqc.wan_endpoint` has been explicitly written (even as `''`),
  /// preventing a user-cleared WAN endpoint from reverting to legacy `sftp.frp_endpoint`.
  final bool hasExplicitPqcWan;

  /// Effective WAN bootstrap address preferring explicit `pqc.wan_endpoint`
  /// (respecting explicit empty clear) while degrading to v1.1.0 `sftp.frp_endpoint`
  /// solely before the user saves the v1.2 WAN field.
  String get effectiveWanEndpoint {
    final pqc = pqcWanEndpoint.trim();
    if (hasExplicitPqcWan) return pqc;
    return pqc.isNotEmpty ? pqc : frpEndpoint.trim();
  }

  /// Canonical server identity string matching `PqcDriveGatewayAdapter`
  /// (`<spkiHex>` when configured, combined with `|<keyId>` by callers).
  String get serverIdentityKey {
    final spki = pqcServerSpkiSha256.trim().toLowerCase();
    if (spki.isNotEmpty) {
      return spki;
    }
    return '$username|$expectedHostKeyFingerprint';
  }

  SftpSettings copyWith({
    String? username,
    String? frpEndpoint,
    String? expectedHostKeyFingerprint,
    bool? showHiddenFiles,
    DriveViewMode? viewMode,
    DriveSortField? sortField,
    bool? sortAscending,
    List<String>? cachedLanEndpoints,
    bool? onboardingCompleted,
    NetworkProxyMode? networkProxyMode,
    String? customProxy,
    AppLockRelockPolicy? appLockRelockPolicy,
    AppThemeMode? themeMode,
    String? pqcServerSpkiSha256,
    String? pqcServerMldsa65Sha256,
    String? pqcWanEndpoint,
    bool? hasExplicitPqcWan,
  }) {
    return SftpSettings(
      username: username ?? this.username,
      frpEndpoint: frpEndpoint ?? this.frpEndpoint,
      expectedHostKeyFingerprint:
          expectedHostKeyFingerprint ?? this.expectedHostKeyFingerprint,
      showHiddenFiles: showHiddenFiles ?? this.showHiddenFiles,
      viewMode: viewMode ?? this.viewMode,
      sortField: sortField ?? this.sortField,
      sortAscending: sortAscending ?? this.sortAscending,
      cachedLanEndpoints: cachedLanEndpoints ?? this.cachedLanEndpoints,
      onboardingCompleted: onboardingCompleted ?? this.onboardingCompleted,
      networkProxyMode: networkProxyMode ?? this.networkProxyMode,
      customProxy: customProxy ?? this.customProxy,
      appLockRelockPolicy: appLockRelockPolicy ?? this.appLockRelockPolicy,
      themeMode: themeMode ?? this.themeMode,
      pqcServerSpkiSha256: pqcServerSpkiSha256 ?? this.pqcServerSpkiSha256,
      pqcServerMldsa65Sha256:
          pqcServerMldsa65Sha256 ?? this.pqcServerMldsa65Sha256,
      pqcWanEndpoint: pqcWanEndpoint ?? this.pqcWanEndpoint,
      hasExplicitPqcWan: hasExplicitPqcWan ?? this.hasExplicitPqcWan,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is SftpSettings &&
        other.username == username &&
        other.frpEndpoint == frpEndpoint &&
        other.expectedHostKeyFingerprint == expectedHostKeyFingerprint &&
        other.showHiddenFiles == showHiddenFiles &&
        other.viewMode == viewMode &&
        other.sortField == sortField &&
        other.sortAscending == sortAscending &&
        other.onboardingCompleted == onboardingCompleted &&
        other.networkProxyMode == networkProxyMode &&
        other.customProxy == customProxy &&
        other.appLockRelockPolicy == appLockRelockPolicy &&
        other.themeMode == themeMode &&
        other.pqcServerSpkiSha256 == pqcServerSpkiSha256 &&
        other.pqcServerMldsa65Sha256 == pqcServerMldsa65Sha256 &&
        other.pqcWanEndpoint == pqcWanEndpoint &&
        other.hasExplicitPqcWan == hasExplicitPqcWan &&
        listEquals(other.cachedLanEndpoints, cachedLanEndpoints);
  }

  @override
  int get hashCode => Object.hash(
        username,
        frpEndpoint,
        expectedHostKeyFingerprint,
        showHiddenFiles,
        viewMode,
        sortField,
        sortAscending,
        onboardingCompleted,
        networkProxyMode,
        customProxy,
        appLockRelockPolicy,
        themeMode,
        pqcServerSpkiSha256,
        pqcServerMldsa65Sha256,
        pqcWanEndpoint,
        hasExplicitPqcWan,
        Object.hashAll(cachedLanEndpoints),
      );
}
