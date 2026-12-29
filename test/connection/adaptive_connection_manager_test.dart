import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/connection/domain/adaptive_connection_manager.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_transport.dart';
import 'package:sftp_cloud_drive/features/drive/application/drive_controller.dart';

import '../support/fake_drive_gateway_adapter.dart';
import '../support/fake_sftp.dart';

typedef FakeHandler = Future<SftpSession> Function(SftpConnectParams params);

final class ScriptedConnector implements SftpTransportConnector {
  ScriptedConnector(this.handler);
  final FakeHandler handler;
  final List<SftpConnectParams> attempts = <SftpConnectParams>[];

  @override
  Future<SftpSession> connect(SftpConnectParams params) {
    attempts.add(params);
    return handler(params);
  }
}

Uint8List _manifestBytes(List<String> lanEndpoints, {String hostname = 'junlin-ubuntu'}) {
  return Uint8List.fromList(
    utf8.encode(
      jsonEncode(<String, Object>{
        'schema_version': 1,
        'sftp_port': 2022,
        'lan_ipv4': lanEndpoints.map((e) => e.split(':').first).toList(),
        'lan_endpoints': lanEndpoints,
        'hostname': hostname,
        'updated_at': '2026-12-25T23:54:27+08:00',
      }),
    ),
  );
}

void main() {
  const frpEndpoint = EndpointAddress(host: 'frp.example.com', port: 6000);
  const lanEndpoint = EndpointAddress(host: '192.168.1.6', port: 2022);
  const expectedFp = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

  group('AdaptiveConnectionManager', () {
    test('Step A connects directly via cached LAN within 350ms offline and caches ONLY verified endpoints', () async {
      List<String> cached = <String>['192.168.1.6:2022'];
      final savedCalls = <List<String>>[];

      final connector = ScriptedConnector((params) async {
        if (params.endpoint == lanEndpoint) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
          return InMemorySftpSession(
            endpoint: lanEndpoint,
            files: <String, Uint8List>{
              AppDefaults.endpointsManifestPath: _manifestBytes(<String>[
                '192.168.1.6:2022',
                '192.168.1.9:2022', // Unreachable sibling must NOT be cached
              ]),
            },
          );
        }
        if (params.endpoint.host == '192.168.1.9') {
          await Future<void>.delayed(const Duration(milliseconds: 500));
          return InMemorySftpSession(endpoint: params.endpoint);
        }
        throw const ConnectionFailedException('FRP unreachable (offline internet)');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => cached,
        saveCachedLanEndpoints: (eps) async {
          savedCalls.add(eps);
          cached = eps;
        },
        cachedLanTimeout: const Duration(milliseconds: 350),
        discoveredLanTimeout: const Duration(milliseconds: 120),
      );
      addTearDown(manager.dispose);

      final snap = await manager.connect(
        bootstrapEndpoint: frpEndpoint,
        username: 'junlin',
        expectedHostKeyFingerprint: expectedFp,
        awaitBackgroundUpgrade: true,
      );

      expect(snap.routeKind, ActiveRouteKind.lanDirect);
      expect(snap.activeEndpoint, lanEndpoint);
      expect(
        connector.attempts.where((a) => a.endpoint == frpEndpoint),
        isEmpty,
      );
      expect(savedCalls, isNotEmpty);
      expect(cached, <String>['192.168.1.6:2022']);
      expect(cached, isNot(contains('192.168.1.9:2022')));
    });

    test('FRP -> LAN hot-swap preserves real DriveController path/entries and holds old FRP session until lease releases', () async {
      List<String> cached = <String>['192.168.1.50:2022'];
      InMemorySftpSession? frpSession;
      InMemorySftpSession? newLanSession;

      final connector = ScriptedConnector((params) async {
        if (params.endpoint.host == '192.168.1.50') {
          await Future<void>.delayed(const Duration(milliseconds: 600));
          return InMemorySftpSession(endpoint: params.endpoint);
        }
        if (params.endpoint == frpEndpoint) {
          frpSession = InMemorySftpSession(
            endpoint: frpEndpoint,
            directories: <String>{'/', '/Photos', '/Photos/2026'},
            files: <String, Uint8List>{
              AppDefaults.endpointsManifestPath:
                  _manifestBytes(<String>['192.168.1.6:2022']),
              '/Photos/2026/sunset.jpg': Uint8List.fromList(<int>[1, 2, 3, 4]),
            },
          );
          return frpSession!;
        }
        if (params.endpoint == lanEndpoint) {
          await Future<void>.delayed(const Duration(milliseconds: 40));
          newLanSession = InMemorySftpSession(
            endpoint: lanEndpoint,
            directories: <String>{'/', '/Photos', '/Photos/2026'},
            files: <String, Uint8List>{
              '/Photos/2026/sunset.jpg': Uint8List.fromList(<int>[1, 2, 3, 4]),
            },
          );
          return newLanSession!;
        }
        throw const ConnectionFailedException('Unexpected endpoint');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => cached,
        saveCachedLanEndpoints: (eps) async => cached = eps,
        cachedLanTimeout: const Duration(milliseconds: 120),
        discoveredLanTimeout: const Duration(milliseconds: 400),
      );
      final fakeGateway = FakeDriveGatewayAdapter(
        directories: <String>{'/', '/Photos', '/Photos/2026'},
        files: <String, Uint8List>{
          '/Photos/2026/sunset.jpg': Uint8List.fromList(<int>[1, 2, 3, 4]),
        },
      );
      addTearDown(fakeGateway.dispose);
      final container = ProviderContainer(
        overrides: [
          adaptiveConnectionManagerProvider.overrideWithValue(manager),
          driveGatewayAdapterProvider.overrideWithValue(fakeGateway),
        ],
      );
      addTearDown(container.dispose);

      final initialSnap = await manager.connect(
        bootstrapEndpoint: frpEndpoint,
        username: 'junlin',
        expectedHostKeyFingerprint: expectedFp,
        awaitBackgroundUpgrade: false,
      );
      expect(initialSnap.routeKind, ActiveRouteKind.frpRelay);

      // Navigate real DriveController to `/Photos/2026` on FRP.
      await container.read(driveControllerProvider.notifier).navigateTo('/Photos/2026');
      expect(container.read(driveControllerProvider).currentPath, '/Photos/2026');
      expect(
        container.read(driveControllerProvider).entries.map((e) => e.name),
        contains('sunset.jpg'),
      );

      final inFlightLease = manager.acquireActiveLease();
      expect(inFlightLease.routeKind, ActiveRouteKind.frpRelay);

      await manager.activeBackgroundUpgrade;

      // Verify hot-swap completed while DriveController preserved path & entries.
      expect(manager.state.routeKind, ActiveRouteKind.lanDirect);
      expect(manager.state.activeEndpoint, lanEndpoint);
      expect(container.read(driveControllerProvider).currentPath, '/Photos/2026');
      expect(
        container.read(driveControllerProvider).entries.map((e) => e.name),
        contains('sunset.jpg'),
      );

      // Old FRP session stays open until active lease releases.
      expect(frpSession!.isClosed, isFalse);
      inFlightLease.release();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(frpSession!.isClosed, isTrue);
      expect(newLanSession!.isClosed, isFalse);
    });

    test('anti-spoofing: rejects mismatched LAN fingerprint, keeps FRP, and cache write failure never leaks LAN session', () async {
      List<String> cached = <String>[];
      var cacheWrites = 0;

      final connector = ScriptedConnector((params) async {
        if (params.endpoint == frpEndpoint) {
          return InMemorySftpSession(
            endpoint: frpEndpoint,
            files: <String, Uint8List>{
              AppDefaults.endpointsManifestPath:
                  _manifestBytes(<String>['192.168.1.6:2022']),
            },
          );
        }
        if (params.endpoint == lanEndpoint) {
          throw const HostKeyVerificationException(
            expectedFingerprint: expectedFp,
            actualFingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            hostKeyType: 'ssh-ed25519',
            endpoint: '192.168.1.6:2022',
          );
        }
        throw const ConnectionFailedException('Unexpected endpoint');
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => cached,
        saveCachedLanEndpoints: (eps) async {
          cacheWrites++;
          cached = eps;
        },
      );
      addTearDown(manager.dispose);

      final snap = await manager.connect(
        bootstrapEndpoint: frpEndpoint,
        username: 'junlin',
        expectedHostKeyFingerprint: expectedFp,
        awaitBackgroundUpgrade: true,
      );

      expect(snap.routeKind, ActiveRouteKind.frpRelay);
      expect(snap.rejectedLanEndpoints, <String>['192.168.1.6:2022']);
      expect(cacheWrites, 0);
      expect(cached, isEmpty);

      // Cache write failure during verified LAN upgrade must still succeed cleanly.
      final goodLan = InMemorySftpSession(endpoint: lanEndpoint);
      final throwingCacheManager = AdaptiveConnectionManager(
        connector: ScriptedConnector((params) async {
          if (params.endpoint == frpEndpoint) {
            return InMemorySftpSession(
              endpoint: frpEndpoint,
              files: <String, Uint8List>{
                AppDefaults.endpointsManifestPath:
                    _manifestBytes(<String>['192.168.1.6:2022']),
              },
            );
          }
          return goodLan;
        }),
        loadCachedLanEndpoints: () async => const <String>[],
        saveCachedLanEndpoints: (_) async => throw StateError('disk full'),
      );
      addTearDown(throwingCacheManager.dispose);

      final upgraded = await throwingCacheManager.connect(
        bootstrapEndpoint: frpEndpoint,
        username: 'junlin',
        expectedHostKeyFingerprint: expectedFp,
        awaitBackgroundUpgrade: true,
      );
      expect(upgraded.routeKind, ActiveRouteKind.lanDirect);
      expect(goodLan.isClosed, isFalse);
    });

    test('closes late-completing timed-out probes and revokes old session immediately on identity change', () async {
      final lateSession = InMemorySftpSession(endpoint: lanEndpoint);
      final connector = ScriptedConnector((params) async {
        if (params.endpoint == lanEndpoint) {
          await Future<void>.delayed(const Duration(milliseconds: 220));
          return lateSession;
        }
        return InMemorySftpSession(endpoint: frpEndpoint);
      });

      final manager = AdaptiveConnectionManager(
        connector: connector,
        loadCachedLanEndpoints: () async => <String>['192.168.1.6:2022'],
        saveCachedLanEndpoints: (_) async {},
        cachedLanTimeout: const Duration(milliseconds: 50),
      );
      addTearDown(manager.dispose);

      final snap = await manager.connect(
        bootstrapEndpoint: frpEndpoint,
        username: 'junlin',
        expectedHostKeyFingerprint: expectedFp,
        identityKey: 'id-v1',
        awaitBackgroundUpgrade: true,
      );
      expect(snap.routeKind, ActiveRouteKind.frpRelay);

      // Wait for late LAN probe to complete -> must be closed immediately.
      await Future<void>.delayed(const Duration(milliseconds: 250));
      expect(lateSession.isClosed, isTrue);

      // Identity change immediately forbids acquiring leases against old session.
      await manager.invalidateForIdentityChange();
      expect(
        () => manager.acquireActiveLease(),
        throwsA(isA<ConnectionFailedException>()),
      );
    });
  });
}
