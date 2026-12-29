import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/features/connection/domain/sftp_endpoints_manifest.dart';

void main() {
  group('SftpEndpointsManifest', () {
    test('parses exact production /.sftp_endpoints.json sample', () {
      const sample = '''
{
  "schema_version": 1,
  "sftp_port": 2022,
  "lan_ipv4": ["192.168.1.6"],
  "lan_endpoints": ["192.168.1.6:2022"],
  "hostname": "junlin-ubuntu",
  "updated_at": "2026-12-25T23:54:27+08:00"
}
''';

      final manifest = SftpEndpointsManifest.tryParseJson(sample);
      expect(manifest, isNotNull);
      expect(manifest!.schemaVersion, 1);
      expect(manifest.sftpPort, 2022);
      expect(manifest.lanIpv4, <String>['192.168.1.6']);
      expect(
        manifest.lanEndpoints,
        const <EndpointAddress>[EndpointAddress(host: '192.168.1.6', port: 2022)],
      );
      expect(manifest.hostname, 'junlin-ubuntu');
      expect(manifest.updatedAt, isNotNull);
    });

    test('deduplicates multi-NIC entries and filters loopback, public IPv4, IPv4-mapped loopback, and invalid ports', () {
      const sample = '''
{
  "schema_version": 1,
  "sftp_port": 2022,
  "lan_ipv4": ["192.168.1.6", "127.0.0.1", "0.0.0.0", "8.8.8.8", "10.0.0.8", "192.168.1.6"],
  "lan_endpoints": [
    "127.0.0.1:2022",
    "0.0.0.0:2022",
    "8.8.8.8:2022",
    "[::ffff:127.0.0.1]:2022",
    "192.168.1.6:0",
    "192.168.1.6:70000",
    "192.168.1.6:2022",
    "10.0.0.8:2222",
    "192.168.1.6:2022",
    "[::1]:2022",
    "[fe80::1]:2022",
    "bad-endpoint"
  ]
}
''';

      final manifest = SftpEndpointsManifest.tryParseJson(sample);
      expect(manifest, isNotNull);
      expect(manifest!.lanIpv4, <String>['192.168.1.6', '10.0.0.8']);
      expect(
        manifest.lanEndpoints.map((e) => e.toAddressString()).toList(),
        <String>['192.168.1.6:2022', '10.0.0.8:2222', '[fe80::1]:2022'],
      );
    });

    test('derives lan_endpoints from lan_ipv4 + valid sftp_port when lan_endpoints is missing', () {
      const sample = '''
{
  "schema_version": 1,
  "sftp_port": 2222,
  "lan_ipv4": ["192.168.31.10", "127.0.0.1", "10.1.2.3"]
}
''';

      final manifest = SftpEndpointsManifest.tryParseJson(sample);
      expect(manifest, isNotNull);
      expect(
        manifest!.lanEndpoints.map((e) => e.toAddressString()).toList(),
        <String>['192.168.31.10:2222', '10.1.2.3:2222'],
      );
    });

    test('fail-closed: rejects manifest missing or declaring invalid sftp_port (never fabricates 2022)', () {
      expect(
        SftpEndpointsManifest.tryParseJson(
          '{"schema_version": 1, "lan_ipv4": ["192.168.1.6"]}',
        ),
        isNull,
      );
      expect(
        SftpEndpointsManifest.tryParseJson(
          '{"schema_version": 1, "sftp_port": 0, "lan_ipv4": ["192.168.1.6"]}',
        ),
        isNull,
      );
      expect(
        SftpEndpointsManifest.tryParseJson(
          '{"schema_version": 1, "sftp_port": "2022", "lan_ipv4": ["192.168.1.6"]}',
        ),
        isNull,
      );
      expect(
        SftpEndpointsManifest.tryParseJson(
          '{"schema_version": 1, "sftp_port": 70000, "lan_ipv4": ["192.168.1.6"]}',
        ),
        isNull,
      );
    });

    test('returns null on corrupted JSON, non-object JSON, or unknown schema_version', () {
      expect(SftpEndpointsManifest.tryParseJson('{broken'), isNull);
      expect(SftpEndpointsManifest.tryParseJson('[]'), isNull);
      expect(
        SftpEndpointsManifest.tryParseJson('{"schema_version": 99, "sftp_port": 2022}'),
        isNull,
      );
      expect(
        SftpEndpointsManifest.tryParseJson('{"sftp_port": 2022}'),
        isNull,
      );
    });
  });
}
