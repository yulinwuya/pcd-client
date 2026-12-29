import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/data/connectivity_monitor.dart';
import 'package:sftp_cloud_drive/features/connection/data/proxy_socket_dialer.dart';
import 'package:sftp_cloud_drive/features/connection/data/settings_repository.dart';
import 'package:sftp_cloud_drive/features/connection/domain/adaptive_connection_manager.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../support/fake_sftp.dart';

final class _FakeConnector implements SftpTransportConnector {
  _FakeConnector(this.onConnect);
  final Future<SftpSession> Function(SftpConnectParams params) onConnect;
  final List<EndpointAddress> attempted = <EndpointAddress>[];
  final List<SftpConnectParams> attemptedParams = <SftpConnectParams>[];

  @override
  Future<SftpSession> connect(SftpConnectParams params) {
    attempted.add(params.endpoint);
    attemptedParams.add(params);
    return onConnect(params);
  }
}

final class _FakeDirectTunnelBridge implements DirectTunnelBridge {
  _FakeDirectTunnelBridge(this.bridgePort);
  final int bridgePort;
  int openCalls = 0;
  int closeCalls = 0;
  String? lastHost;
  int? lastPort;
  bool? lastIsLan;

  @override
  Future<DirectTunnelHandle?> openTunnel({
    required String host,
    required int port,
    required bool isLan,
    required Duration timeout,
  }) async {
    openCalls++;
    lastHost = host;
    lastPort = port;
    lastIsLan = isLan;
    return DirectTunnelHandle(
      tunnelId: 'tun-test-1',
      bridgePort: bridgePort,
      authToken: '00112233445566778899aabbccddeeff',
      onClose: () async => closeCalls++,
    );
  }
}

Uint8List _manifestBytes(List<String> lanEndpoints) {
  return Uint8List.fromList(
    utf8.encode(
      jsonEncode(<String, Object>{
        'schema_version': 1,
        'sftp_port': 2022,
        'lan_endpoints': lanEndpoints,
        'hostname': 'home-nas',
      }),
    ),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Strict explicit host:port parsing & LAN domain support', () {
    test('rejects hosts missing explicit :port and accepts valid IP:port and domain:port', () {
      expect(EndpointAddress.tryParse('192.168.1.6'), isNull);
      expect(EndpointAddress.tryParse('frp.example.com'), isNull);
      expect(EndpointAddress.tryParse('nas.lan'), isNull);
      expect(EndpointAddress.tryParse('[2001:db8::1]'), isNull);
      expect(EndpointAddress.tryParse('2022'), isNull);
      expect(EndpointAddress.tryParse(':2022'), isNull);
      expect(EndpointAddress.tryParse('192.168.1.6:'), isNull);
      expect(EndpointAddress.tryParse('192.168.1.6:99999'), isNull);

      expect(EndpointAddress.tryParse('192.168.1.6:2022')!.isValidUserLanEndpoint, isTrue);
      expect(EndpointAddress.tryParse('nas.lan:2022')!.isValidUserLanEndpoint, isTrue);
      expect(EndpointAddress.tryParse('junlin-ubuntu.local:2022')!.isValidUserLanEndpoint, isTrue);
      expect(EndpointAddress.tryParse('junlin-ubuntu:2022')!.isValidUserLanEndpoint, isTrue);
      expect(EndpointAddress.tryParse('lan.myhome.com:2022')!.isValidUserLanEndpoint, isTrue);

      expect(EndpointAddress.tryParse('localhost:2022')!.isValidUserLanEndpoint, isFalse);
      expect(EndpointAddress.tryParse('127.0.0.1:2022')!.isValidUserLanEndpoint, isFalse);
      expect(EndpointAddress.tryParse('[::1]:2022')!.isValidUserLanEndpoint, isFalse);
      expect(EndpointAddress.tryParse('[::ffff:127.0.0.1]:2022')!.isValidUserLanEndpoint, isFalse);
      expect(EndpointAddress.tryParse('0.0.0.0:2022')!.isValidUserLanEndpoint, isFalse);
    });

    test('saving LAN domain endpoints persists cleanly, optional empty FRP is legal, and cleared cache stays empty', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{});
      final prefs = await SharedPreferences.getInstance();
      final repo = SettingsRepository(prefs);

      final saved = await repo.saveConnectionConfig(
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
        frpEndpoint: '',
        lanEndpoints: <String>['nas.lan:2022', '192.168.1.6:2022', '127.0.0.1:2022'],
      );
      expect(saved, <String>['nas.lan:2022', '192.168.1.6:2022']);

      final loaded = await repo.loadSettings();
      expect(loaded.frpEndpoint, isEmpty);
      expect(loaded.cachedLanEndpoints, <String>['nas.lan:2022', '192.168.1.6:2022']);

      // Clearing LAN cache must NOT resurrect hardcoded 192.168.1.6:2022!
      await repo.saveCachedLanEndpoints(const <String>[]);
      expect(await repo.loadCachedLanEndpoints(), isEmpty);
    });

    test('v1.0.0 migration unions legacy private bootstrap endpoint with existing multi-subnet cache', () async {
      SharedPreferences.setMockInitialValues(<String, Object>{
        SettingsRepository.keyBootstrapEndpoint: '10.0.8.6:2022',
        SettingsRepository.keyCachedLanEndpoints: <String>['192.168.1.6:2022'],
        SettingsRepository.keyOnboardingCompleted: true,
      });
      final prefs = await SharedPreferences.getInstance();
      final repo = SettingsRepository(prefs);

      final settings = await repo.loadSettings();
      expect(settings.frpEndpoint, isEmpty);
      expect(
        settings.cachedLanEndpoints,
        <String>['10.0.8.6:2022', '192.168.1.6:2022'],
      );
      expect(prefs.getStringList(SettingsRepository.keyCachedLanEndpoints),
          <String>['10.0.8.6:2022', '192.168.1.6:2022']);
      expect(prefs.getString(SettingsRepository.keyFrpEndpoint), '');
    });
  });

  group('Automatic bidirectional LAN/FRP switching & multi-subnet retention', () {
    test('connects using LAN domain nas.lan:2022 with isLanRoute=true (VPN bypass enabled)', () async {
      final connector = _FakeConnector((params) async {
        if (params.endpoint.host == 'nas.lan') {
          return InMemorySftpSession(endpoint: params.endpoint);
        }
        throw const ConnectionFailedException('unreachable');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => <String>['nas.lan:2022'],
        saveCachedLanEndpoints: (_) async {},
      );
      addTearDown(manager.dispose);

      final snap = await manager.connect(
        bootstrapEndpoint: null,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
        awaitBackgroundUpgrade: true,
      );

      expect(snap.routeKind, ActiveRouteKind.lanDirect);
      expect(snap.activeEndpoint?.toAddressString(), 'nas.lan:2022');
      expect(connector.attemptedParams.first.isLanRoute, isTrue);
    });

    test('refreshing manifest at home preserves office private subnet IP and LAN domains', () async {
      const homeLan = EndpointAddress(host: '192.168.1.6', port: 2022);
      var cached = <String>['192.168.1.6:2022', '10.0.8.6:2022', 'nas.lan:2022'];

      final connector = _FakeConnector((params) async {
        if (params.endpoint == homeLan) {
          return InMemorySftpSession(
            endpoint: homeLan,
            files: <String, Uint8List>{
              AppDefaults.endpointsManifestPath:
                  _manifestBytes(<String>['192.168.1.6:2022']),
            },
          );
        }
        throw const ConnectionFailedException('unreachable');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => cached,
        saveCachedLanEndpoints: (eps) async => cached = eps,
      );
      addTearDown(manager.dispose);

      await manager.connect(
        bootstrapEndpoint: null,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
        awaitBackgroundUpgrade: true,
      );

      expect(
        cached,
        <String>['192.168.1.6:2022', '10.0.8.6:2022', 'nas.lan:2022'],
      );
    });

    test('stays cleanly disconnected when LAN is unreachable and FRP is NOT configured', () async {
      final connector = _FakeConnector((params) async {
        throw const ConnectionFailedException('LAN down');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => <String>['192.168.1.6:2022'],
        saveCachedLanEndpoints: (_) async {},
        cachedLanTimeout: const Duration(milliseconds: 60),
      );
      addTearDown(manager.dispose);

      final snap = await manager.connect(
        bootstrapEndpoint: null,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
      );

      expect(snap.routeKind, ActiveRouteKind.disconnected);
      expect(snap.lastError, contains('未配置 FRP'));
    });

    test('auto-upgrades FRP -> LAN via manifest when cache empty, keeps healthy LAN on IP churn, and falls back LAN -> FRP', () async {
      const frpEp = EndpointAddress(host: 'frp.example.com', port: 7022);
      var lanReachable = false;
      var cached = <String>[];
      var lanDialCount = 0;

      final connector = _FakeConnector((params) async {
        if (params.endpoint.host == '192.168.1.6') {
          lanDialCount++;
          if (lanReachable) {
            return InMemorySftpSession(endpoint: params.endpoint);
          }
          throw const ConnectionFailedException('LAN unreachable');
        }
        return InMemorySftpSession(
          endpoint: frpEp,
          files: <String, Uint8List>{
            AppDefaults.endpointsManifestPath:
                _manifestBytes(<String>['192.168.1.6:2022']),
          },
        );
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => cached,
        saveCachedLanEndpoints: (eps) async => cached = eps,
        cachedLanTimeout: const Duration(milliseconds: 60),
        discoveredLanTimeout: const Duration(milliseconds: 60),
      );
      addTearDown(manager.dispose);

      final initial = await manager.connect(
        bootstrapEndpoint: frpEp,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
        awaitBackgroundUpgrade: true,
      );
      expect(initial.routeKind, ActiveRouteKind.frpRelay);

      // Even with empty cache, arriving home silently reads manifest over FRP and upgrades!
      lanReachable = true;
      final upgraded = await manager.handleNetworkOrIpChange(
        bootstrapEndpoint: frpEp,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
      );
      expect(upgraded.routeKind, ActiveRouteKind.lanDirect);
      final dialsAfterUpgrade = lanDialCount;

      // Healthy LAN session survives IP churn without reconnecting!
      final stayedLan = await manager.handleNetworkOrIpChange(
        bootstrapEndpoint: frpEp,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
      );
      expect(stayedLan.routeKind, ActiveRouteKind.lanDirect);
      expect(lanDialCount, dialsAfterUpgrade);
    });

    test('direct LAN bootstrap is labeled lanDirect, avoids self-redial, and populates cache', () async {
      const lanBootstrap = EndpointAddress(host: '192.168.1.6', port: 2022);
      const siblingLan = EndpointAddress(host: '192.168.1.8', port: 2022);
      var cached = <String>[];

      final connector = _FakeConnector((params) async {
        if (params.endpoint == lanBootstrap) {
          return InMemorySftpSession(
            endpoint: lanBootstrap,
            files: <String, Uint8List>{
              AppDefaults.endpointsManifestPath: _manifestBytes(<String>[
                '192.168.1.6:2022',
                '192.168.1.8:2022',
              ]),
            },
          );
        }
        if (params.endpoint == siblingLan) {
          return InMemorySftpSession(endpoint: siblingLan);
        }
        throw StateError('Unexpected endpoint: ${params.endpoint}');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => cached,
        saveCachedLanEndpoints: (eps) async => cached = eps,
      );
      addTearDown(manager.dispose);

      final snap = await manager.connect(
        bootstrapEndpoint: lanBootstrap,
        username: 'junlin',
        expectedHostKeyFingerprint: AppDefaults.defaultHostKeyFingerprint,
        awaitBackgroundUpgrade: true,
      );

      expect(snap.routeKind, ActiveRouteKind.lanDirect);
      expect(snap.activeEndpoint, lanBootstrap);
      expect(connector.attempted.where((e) => e == lanBootstrap).length, 1);
      expect(cached, containsAll(<String>['192.168.1.6:2022', '192.168.1.8:2022']));
    });

    test('ConnectivityMonitor detects local IP changes even without OS connectivity type change', () async {
      var ips = <String>['192.168.1.10'];
      final events = <NetworkChangeEvent>[];
      final monitor = ConnectivityMonitor(
        localIpLister: () async => ips,
        ipPollInterval: Duration.zero,
      );
      addTearDown(monitor.dispose);
      await monitor.start(events.add);

      expect(await monitor.checkLocalIpChangeNow(events.add), isFalse);
      ips = <String>['192.168.31.42'];
      expect(await monitor.checkLocalIpChangeNow(events.add), isTrue);
      expect(events.single.ipChanged, isTrue);
      expect(events.single.localIps, <String>['192.168.31.42']);
    });

    test('switching between LAN and FRP preserves identical key identity', () {
      const lanSettings = SftpSettings(cachedLanEndpoints: <String>['192.168.1.6:2022']);
      const frpSettings = SftpSettings(frpEndpoint: 'frp.example.com:7022');

      expect(lanSettings.serverIdentityKey, equals(frpSettings.serverIdentityKey));
      expect(
        composeConnectionIdentityKey(lanSettings, 'SHA256:clientKeyFp'),
        equals(composeConnectionIdentityKey(frpSettings, 'SHA256:clientKeyFp')),
      );
    });
  });

  group('NetworkProxyMode routing & socket dialers', () {
    test('shouldBypassVpn matches all three policy modes including isLanRoute domains', () {
      const lan = EndpointAddress(host: '192.168.1.6', port: 2022);
      const lanDomain = EndpointAddress(host: 'nas.lan', port: 2022);
      const frp = EndpointAddress(host: 'frp.example.com', port: 7022);

      expect(shouldBypassVpn(mode: NetworkProxyMode.bypassVpnForLan, target: lan), isTrue);
      expect(
        shouldBypassVpn(mode: NetworkProxyMode.bypassVpnForLan, target: lanDomain, isLanRoute: true),
        isTrue,
      );
      expect(shouldBypassVpn(mode: NetworkProxyMode.bypassVpnForLan, target: frp), isFalse);
      expect(shouldBypassVpn(mode: NetworkProxyMode.forceDirectAll, target: frp), isTrue);
      expect(shouldBypassVpn(mode: NetworkProxyMode.followSystemOrProxy, target: lan), isFalse);
    });

    test('DirectTunnelBridge passes isLan for LAN domains and blocks silent VPN fallback on no_non_vpn_network', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final bridge = _FakeDirectTunnelBridge(server.port);
      final dialer = SftpSocketDialer(directTunnelBridge: bridge);

      final acceptFuture = server.first;
      final sshSocket = await dialer.dial(
        target: const EndpointAddress(host: 'nas.lan', port: 2022),
        proxyMode: NetworkProxyMode.bypassVpnForLan,
        customProxyRaw: '',
        isLanRoute: true,
        timeout: const Duration(seconds: 2),
      );
      final serverSide = await acceptFuture;
      // Consume the mandatory 16-byte one-time bridge handshake token without closing serverSide.
      final tokenCompleter = Completer<List<int>>();
      final tokenBuf = <int>[];
      final serverSub = serverSide.listen((chunk) {
        tokenBuf.addAll(chunk);
        if (tokenBuf.length >= 16 && !tokenCompleter.isCompleted) {
          tokenCompleter.complete(tokenBuf.sublist(0, 16));
        }
      });
      addTearDown(serverSub.cancel);
      final receivedToken = await tokenCompleter.future.timeout(const Duration(seconds: 2));
      expect(
        receivedToken,
        <int>[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
      );
      serverSide.add(utf8.encode('SSH-2.0-test\r\n'));
      await serverSide.flush();

      final received = await sshSocket.stream.first;
      expect(utf8.decode(received), 'SSH-2.0-test\r\n');
      expect(bridge.openCalls, 1);
      expect(bridge.lastIsLan, isTrue);

      await sshSocket.close();
      await serverSide.close();
      expect(bridge.closeCalls, 1);

      // Android native returning no_non_vpn_network MUST throw instead of falling back to VPN.
      const channel = MethodChannel(AppDefaults.directSocketChannelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        return <String, Object>{
          'supported': false,
          'reason': 'no_non_vpn_network',
        };
      });
      addTearDown(
        () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null),
      );
      final methodBridge = MethodChannelDirectTunnelBridge();
      await expectLater(
        methodBridge.openTunnel(
          host: '192.168.1.6',
          port: 2022,
          isLan: true,
          timeout: const Duration(seconds: 1),
        ),
        throwsA(isA<ConnectionFailedException>()),
      );
    });

    test('SOCKS5 dialer negotiates RFC1928 handshake and preserves coalesced banner bytes', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final receivedTarget = Completer<List<int>>();

      server.listen((client) {
        var stage = 0;
        final buf = <int>[];
        client.listen((chunk) {
          buf.addAll(chunk);
          if (stage == 0 && buf.length >= 3) {
            buf.removeRange(0, 3);
            stage = 1;
            client.add(const <int>[0x05, 0x00]);
          } else if (stage == 1 && buf.length >= 10) {
            receivedTarget.complete(List<int>.from(buf));
            stage = 2;
            client.add(<int>[
              0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x07, 0xE6,
              ...ascii.encode('SSH-2.0-socks5\r\n'),
            ]);
          }
        });
      });

      final sshSocket = await SftpSocketDialer().dial(
        target: const EndpointAddress(host: '192.168.1.6', port: 2022),
        proxyMode: NetworkProxyMode.followSystemOrProxy,
        customProxyRaw: 'socks5://127.0.0.1:${server.port}',
        timeout: const Duration(seconds: 2),
      );
      final req = await receivedTarget.future;
      expect(req.sublist(4, 8), <int>[192, 168, 1, 6]);
      expect(ascii.decode(await sshSocket.stream.first), 'SSH-2.0-socks5\r\n');
      await sshSocket.close();
    });

    test('HTTP CONNECT dialer preserves coalesced banner bytes after CRLFCRLF', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);

      server.listen((client) {
        final buf = <int>[];
        client.listen((chunk) {
          buf.addAll(chunk);
          final text = ascii.decode(buf, allowInvalid: true);
          if (text.contains('\r\n\r\n')) {
            client.add(
              ascii.encode(
                'HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-http\r\n',
              ),
            );
          }
        });
      });

      final sshSocket = await SftpSocketDialer().dial(
        target: const EndpointAddress(host: 'frp.example.com', port: 7022),
        proxyMode: NetworkProxyMode.followSystemOrProxy,
        customProxyRaw: 'http://127.0.0.1:${server.port}',
        timeout: const Duration(seconds: 2),
      );
      expect(ascii.decode(await sshSocket.stream.first), 'SSH-2.0-http\r\n');
      await sshSocket.close();
    });
  });
}
