import 'dart:async';
import 'dart:io';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/foundation.dart';

@immutable
final class NetworkChangeEvent {
  const NetworkChangeEvent({
    required this.ipChanged,
    required this.localIps,
  });

  final bool ipChanged;
  final List<String> localIps;
}

typedef LocalIpLister = Future<List<String>> Function();

/// Watches OS connectivity transitions (Wi-Fi <-> cellular <-> offline) AND
/// detects local interface IP changes while filtering out virtual tunnel
/// jitter (`tun`/`ppp`/`utun`) and ephemeral global IPv6 churn.
final class ConnectivityMonitor {
  ConnectivityMonitor({
    Connectivity? connectivity,
    LocalIpLister? localIpLister,
    this.ipPollInterval = const Duration(seconds: 12),
  })  : _connectivity = connectivity ?? Connectivity(),
        _localIpLister = localIpLister ?? defaultLocalIpLister;

  final Connectivity _connectivity;
  final LocalIpLister _localIpLister;
  final Duration ipPollInterval;

  StreamSubscription<List<ConnectivityResult>>? _subscription;
  Timer? _pollTimer;
  void Function(NetworkChangeEvent event)? _onChanged;
  String? _lastConnectivitySig;
  String? _lastLocalIpSig;
  bool _pollingPaused = false;

  static Future<List<String>> defaultLocalIpLister() async {
    try {
      final interfaces = await NetworkInterface.list(
        includeLinkLocal: false,
        includeLoopback: false,
      );
      final ips = <String>{};
      for (final iface in interfaces) {
        final lowerName = iface.name.toLowerCase();
        if (lowerName.startsWith('tun') ||
            lowerName.startsWith('ppp') ||
            lowerName.startsWith('utun')) {
          continue;
        }
        for (final addr in iface.addresses) {
          if (addr.isLoopback || addr.isLinkLocal || addr.address.isEmpty) {
            continue;
          }
          // Skip global IPv6 addresses to avoid churning on Android temporary
          // privacy addresses (RFC 4941/8981); keep IPv4 and stable ULA IPv6.
          if (addr.type == InternetAddressType.IPv6 && !_isUlaIpv6(addr)) {
            continue;
          }
          ips.add(addr.address);
        }
      }
      final sorted = ips.toList()..sort();
      return sorted;
    } on Object {
      return const <String>[];
    }
  }

  static bool _isUlaIpv6(InternetAddress addr) {
    final raw = addr.rawAddress;
    if (raw.length != 16) return false;
    return (raw[0] & 0xfe) == 0xfc;
  }

  Future<void> start(void Function(NetworkChangeEvent event) onChanged) async {
    await dispose();
    _onChanged = onChanged;
    _pollingPaused = false;
    try {
      final initialResults = await _connectivity.checkConnectivity();
      _lastConnectivitySig = _connectivitySignature(initialResults);
    } on Object {
      _lastConnectivitySig = null;
    }
    final initialIps = await _localIpLister();
    _lastLocalIpSig = _ipSignature(initialIps);

    _subscription = _connectivity.onConnectivityChanged.listen((results) async {
      final connSig = _connectivitySignature(results);
      final connChanged = connSig != _lastConnectivitySig;
      _lastConnectivitySig = connSig;

      final ips = await _localIpLister();
      final ipSig = _ipSignature(ips);
      final ipChanged = ipSig != _lastLocalIpSig;
      _lastLocalIpSig = ipSig;

      if (connChanged || ipChanged) {
        _onChanged?.call(
          NetworkChangeEvent(
            ipChanged: ipChanged,
            localIps: ips,
          ),
        );
      }
    });

    _startPollTimerIfNeeded();
  }

  void _startPollTimerIfNeeded() {
    _pollTimer?.cancel();
    _pollTimer = null;
    if (_pollingPaused || ipPollInterval <= Duration.zero || _onChanged == null) {
      return;
    }
    _pollTimer = Timer.periodic(ipPollInterval, (_) async {
      final cb = _onChanged;
      if (cb != null) {
        await checkLocalIpChangeNow(cb);
      }
    });
  }

  /// Stops periodic IP polling while the app is backgrounded to save battery.
  void pausePolling() {
    _pollingPaused = true;
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  /// Resumes periodic IP polling on return to foreground and triggers one
  /// immediate check.
  void resumePolling() {
    if (!_pollingPaused) return;
    _pollingPaused = false;
    _startPollTimerIfNeeded();
    final cb = _onChanged;
    if (cb != null) {
      unawaited(checkLocalIpChangeNow(cb));
    }
  }

  /// Exposed helper for testing IP-change detection deterministically.
  Future<bool> checkLocalIpChangeNow(
    void Function(NetworkChangeEvent event) onChanged,
  ) async {
    final ips = await _localIpLister();
    final ipSig = _ipSignature(ips);
    if (ipSig == _lastLocalIpSig) return false;
    _lastLocalIpSig = ipSig;
    onChanged(
      NetworkChangeEvent(
        ipChanged: true,
        localIps: ips,
      ),
    );
    return true;
  }

  String _connectivitySignature(List<ConnectivityResult> results) {
    final sorted = results.map((r) => r.name).toList()..sort();
    return sorted.join(',');
  }

  String _ipSignature(List<String> ips) {
    final sorted = ips.toList()..sort();
    return sorted.join('|');
  }

  Future<void> dispose() async {
    _onChanged = null;
    await _subscription?.cancel();
    _subscription = null;
    _pollTimer?.cancel();
    _pollTimer = null;
  }
}
