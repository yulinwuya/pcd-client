import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/device_keys_page.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/weblogin_payload.dart';

void main() {
  final samplePub32 = Uint8List.fromList(List<int>.generate(32, (i) => i + 5));
  final sampleK = base64Url.encode(samplePub32).replaceAll('=', '');
  final sampleStdB64 = base64Encode(samplePub32);
  final sampleSpki = 'a1b2c3d4' * 8;
  final otherSpki = 'deadbeef' * 8;
  final sampleMldsaPub = List<int>.filled(kMldsa65PubKeyBytes, 0x33);
  final sampleMldsaB64 = base64Encode(sampleMldsaPub);

  group('WebLoginPayload parsing & Base64 conversion', () {
    test('encodes and parses valid pcd://weblogin/v1 URI and converts k to 44-char std Base64', () {
      expect(sampleK.length, 43);
      expect(sampleStdB64.length, 44);
      expect(sampleStdB64.endsWith('='), isTrue);

      final uri = WebLoginPayload.encodeUri(
        ed25519Pub32: samplePub32,
        serverSpkiSha256: sampleSpki,
      );
      expect(uri, 'pcd://weblogin/v1?k=$sampleK&s=$sampleSpki');

      final parsed = WebLoginPayload.parseUri(uri);
      expect(parsed.ed25519PubBytes, equals(samplePub32));
      expect(parsed.ed25519PubBase64UrlNoPad, sampleK);
      expect(parsed.ed25519PubStandardB64, sampleStdB64);
      expect(parsed.serverSpkiSha256, sampleSpki);
      expect(parsed.matchesServerSpki(sampleSpki), isTrue);
      expect(parsed.matchesServerSpki(sampleSpki.toUpperCase()), isTrue);
      expect(parsed.matchesServerSpki(otherSpki), isFalse);
      expect(parsed.matchesServerSpki('not-hex'), isFalse);

      // Canonical order requires k before s; reversed order must be rejected.
      expect(
        () => WebLoginPayload.parseUri(
          'pcd://weblogin/v1?s=$sampleSpki&k=$sampleK',
        ),
        throwsA(isA<FormatException>()),
      );
      // Raw leading/trailing whitespace or newline must be rejected (UI trims manually).
      expect(
        () => WebLoginPayload.parseUri(' $uri'),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => WebLoginPayload.parseUri('$uri '),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => WebLoginPayload.parseUri('$uri\n'),
        throwsA(isA<FormatException>()),
      );
    });

    test('rejects invalid, duplicate, unknown, wrong-length, non-canonical, and pairing URIs', () {
      // Flip unused low pad bit (bit 0) on the 43rd Base64URL character.
      const b64UrlAlphabet =
          'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      final lastIdx = b64UrlAlphabet.indexOf(sampleK[42]);
      expect(lastIdx, greaterThanOrEqualTo(0));
      final badPadLastChar =
          sampleK.substring(0, 42) + b64UrlAlphabet[lastIdx ^ 1];
      expect(badPadLastChar.length, 43);

      final pairUri =
          'pcd://pair/v1?w=drive.example:8443&l=&s=$sampleSpki&m=$otherSpki&k=${base64Url.encode(List<int>.filled(64, 1)).replaceAll('=', '')}';

      expect(
        () => WebLoginPayload.parseUri(pairUri),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('扫码添加设备'),
          ),
        ),
      );

      final invalidUris = <String>[
        '',
        '   ',
        'https://weblogin/v1?k=$sampleK&s=$sampleSpki',
        'pcd://weblogin/v2?k=$sampleK&s=$sampleSpki',
        'pcd://other/v1?k=$sampleK&s=$sampleSpki',
        'pcd://weblogin/v1?',
        'pcd://weblogin/v1?k=$sampleK',
        'pcd://weblogin/v1?s=$sampleSpki',
        'pcd://weblogin/v1?k=$sampleK&s=$sampleSpki&extra=1',
        'pcd://weblogin/v1?k=$sampleK&k=$sampleK&s=$sampleSpki',
        'pcd://weblogin/v1?k=$sampleK&s=$sampleSpki&s=$sampleSpki',
        'pcd://weblogin/v1?k=$sampleK&s=${sampleSpki.toUpperCase()}',
        'pcd://weblogin/v1?k=$sampleK&s=${sampleSpki.substring(0, 63)}',
        'pcd://weblogin/v1?k=$sampleK&s=${sampleSpki}0',
        'pcd://weblogin/v1?k=$sampleK=&s=$sampleSpki',
        'pcd://weblogin/v1?k=${sampleK.substring(0, 42)}&s=$sampleSpki',
        'pcd://weblogin/v1?k=${sampleK}a&s=$sampleSpki',
        'pcd://weblogin/v1?k=$badPadLastChar&s=$sampleSpki',
        'pcd://weblogin/v1?k=$sampleK&s=$sampleSpki#frag',
        'pcd://weblogin/v1?k=$sampleK\n&s=$sampleSpki',
        'pcd://weblogin/v1?k=$sampleK &s=$sampleSpki',
        'pcd://weblogin/v1?k=$sampleK&s=$sampleSpki&',
      ];
      for (final uri in invalidUris) {
        expect(
          () => WebLoginPayload.parseUri(uri),
          throwsA(isA<FormatException>()),
          reason: 'Expected rejection for: $uri',
        );
      }

      // Guard against non-canonical trailing bits when caller supplies arbitrary char.
      final nonCanonicalPub = Uint8List(32)..fillRange(0, 32, 0);
      final canonicalZeroK = base64Url.encode(nonCanonicalPub).replaceAll('=', '');
      final nonCanonicalZeroK = '${canonicalZeroK.substring(0, 42)}B';
      expect(
        () => WebLoginPayload.parseUri(
          'pcd://weblogin/v1?k=$nonCanonicalZeroK&s=$sampleSpki',
        ),
        throwsA(isA<FormatException>()),
      );
    });
  });

  group('web_ed25519 key_id derivation & DeviceKeyRecord dual-branch validation', () {
    test('computeWebKeyId uses PCD-WEBKEY-V1\\x00 domain prefix', () {
      final expected = sha256
          .convert(<int>[...utf8.encode('PCD-WEBKEY-V1\x00'), ...samplePub32])
          .toString()
          .substring(0, 32);
      final actual = computeWebKeyId(ed25519PubRaw: samplePub32);
      expect(actual, expected);
      expect(
        verifyWebKeyIdMatchesPub(
          declaredKeyId: actual,
          ed25519PubB64: sampleStdB64,
        ),
        isTrue,
      );
      expect(
        verifyWebKeyIdMatchesPub(
          declaredKeyId: '0' * 32,
          ed25519PubB64: sampleStdB64,
        ),
        isFalse,
      );
      expect(
        verifyWebKeyIdMatchesPub(
          declaredKeyId: actual,
          ed25519PubB64: sampleK, // unpadded Base64URL must be rejected
        ),
        isFalse,
      );
    });

    test('DeviceKeyRecord.fromJson supports legacy app_pqc and strict web_ed25519 records', () {
      final appKeyId = computeDeviceKeyIdFromPubs(
        ed25519PubRaw: samplePub32,
        mldsa65PubRaw: Uint8List.fromList(sampleMldsaPub),
      );
      final legacyApp = DeviceKeyRecord.fromJson(<String, dynamic>{
        'key_id': appKeyId,
        'key_label': 'Phone',
        'ed25519_pub': sampleStdB64,
        'mldsa65_pub': sampleMldsaB64,
        'created_unix_ms': 1700000000000,
      });
      expect(legacyApp.isWebKey, isFalse);
      expect(legacyApp.keyKind, kAppPqcKeyKind);
      expect(legacyApp.scope, kAppFullKeyScope);
      expect(legacyApp.ttlMode, kPersistentKeyTtlMode);
      expect(legacyApp.expiresUnixMs, 0);

      final webKeyId = computeWebKeyId(ed25519PubRaw: samplePub32);
      final webSingle = DeviceKeyRecord.fromJson(<String, dynamic>{
        'key_id': webKeyId,
        'key_label': '网页端 (21:30)',
        'ed25519_pub': sampleStdB64,
        'mldsa65_pub': '',
        'created_unix_ms': 1700000000000,
        'key_kind': kWebEd25519KeyKind,
        'scope': kWebUploadKeyScope,
        'ttl_mode': kSingleKeyTtlMode,
        'expires_unix_ms': 1700043200000,
      });
      expect(webSingle.isWebKey, isTrue);
      expect(webSingle.isSingleTtl, isTrue);
      expect(webSingle.isWebUploadOnly, isTrue);
      expect(webSingle.mldsa65PubB64, isNull);
      expect(webSingle.expiresUnixMs, 1700043200000);

      final webNullMl = DeviceKeyRecord.fromJson(<String, dynamic>{
        'key_id': webKeyId,
        'key_label': 'Laptop',
        'ed25519_pub': sampleStdB64,
        'mldsa65_pub': null,
        'created_unix_ms': 1700000000000,
        'key_kind': kWebEd25519KeyKind,
        'scope': kWebRwKeyScope,
        'ttl_mode': kPersistentKeyTtlMode,
        'expires_unix_ms': 0,
      });
      expect(webNullMl.isWebKey, isTrue);
      expect(webNullMl.scope, kWebRwKeyScope);
      expect(webNullMl.mldsa65PubB64, isNull);
      expect(webNullMl.expiresUnixMs, 0);

      // Fail-closed: web_ed25519 must never default missing ttl_mode or expires_unix_ms.
      for (final badWeb in <Map<String, dynamic>>[
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'missing-ttl',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'null-ttl',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': null,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'missing-expires-single',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'zero-expires-single',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': 0,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'missing-expires-persistent',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebRwKeyScope,
          'ttl_mode': kPersistentKeyTtlMode,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'nonzero-expires-persistent',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebRwKeyScope,
          'ttl_mode': kPersistentKeyTtlMode,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'overflow-expires',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': kMaxSafeUnixMs + 1,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'overflow-created',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': kMaxSafeUnixMs + 1,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebRwKeyScope,
          'ttl_mode': kPersistentKeyTtlMode,
          'expires_unix_ms': 0,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'zero-created',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 0,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebRwKeyScope,
          'ttl_mode': kPersistentKeyTtlMode,
          'expires_unix_ms': 0,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'expires-not-after-created',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': 1700000000000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'expires-over-12h-limit',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': 1700000000000 + kMaxSingleWebKeyTtlMs + 1,
        },
      ]) {
        expect(
          () => DeviceKeyRecord.fromJson(badWeb),
          throwsA(isA<FormatException>()),
          reason: 'Expected rejection for: ${badWeb['key_label']}',
        );
      }

      // Tampered key_id or domain mismatch must fail.
      expect(
        () => DeviceKeyRecord.fromJson(<String, dynamic>{
          'key_id': appKeyId, // app_pqc ID on web_ed25519
          'key_label': 'bad-web',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': 1700043200000,
        }),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains('key_id'),
          ),
        ),
      );
      expect(
        () => DeviceKeyRecord.fromJson(<String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'bad-ml',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': sampleMldsaB64,
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': 1700043200000,
        }),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => DeviceKeyRecord.fromJson(<String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'bad-scope',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kAppFullKeyScope,
          'ttl_mode': kPersistentKeyTtlMode,
          'expires_unix_ms': 0,
        }),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => DeviceKeyRecord.fromJson(<String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'missing-scope',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000000000,
          'key_kind': kWebEd25519KeyKind,
          'ttl_mode': kPersistentKeyTtlMode,
          'expires_unix_ms': 0,
        }),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => DeviceKeyRecord.fromJson(<String, dynamic>{
          'key_id': appKeyId,
          'key_label': 'bad-app-scope',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': sampleMldsaB64,
          'created_unix_ms': 1700000000000,
          'key_kind': kAppPqcKeyKind,
          'scope': kWebUploadKeyScope,
        }),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => DeviceKeyRecord.fromJson(<String, dynamic>{
          'key_id': appKeyId,
          'key_label': 'bad-kind',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': sampleMldsaB64,
          'created_unix_ms': 1700000000000,
          'key_kind': 'unknown_kind',
        }),
        throwsA(isA<FormatException>()),
      );
    });

    test('PqcDriveGatewayAdapter parses full addWebKey receipt and filters includeWeb=false', () {
      final appKeyId = computeDeviceKeyIdFromPubs(
        ed25519PubRaw: samplePub32,
        mldsa65PubRaw: Uint8List.fromList(sampleMldsaPub),
      );
      final webKeyId = computeWebKeyId(ed25519PubRaw: samplePub32);
      final mixed = <Map<String, dynamic>>[
        <String, dynamic>{
          'key_id': appKeyId,
          'key_label': 'Phone',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': sampleMldsaB64,
          'created_unix_ms': 1700000000000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'Browser',
          'ed25519_pub': sampleStdB64,
          'mldsa65_pub': '',
          'created_unix_ms': 1700000001000,
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'expires_unix_ms': 1700043201000,
        },
      ];

      final appOnly = PqcDriveGatewayAdapter.parseDeviceKeysListResponse(
        <Map<String, dynamic>>[
          ...mixed,
          <String, dynamic>{'key_kind': kWebEd25519KeyKind}, // skipped before parsing
        ],
        includeWeb: false,
      );
      expect(appOnly.map((k) => k.keyId), equals(<String>[appKeyId]));

      final allKeys = PqcDriveGatewayAdapter.parseDeviceKeysListResponse(
        mixed,
        includeWeb: true,
      );
      expect(allKeys.map((k) => k.keyId), equals(<String>[appKeyId, webKeyId]));
      expect(allKeys.last.mldsa65PubB64, isNull);

      // Full valid single & persistent receipts.
      final singleRec = PqcDriveGatewayAdapter.parseAddWebKeyResponse(
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': '网页端 (21:30)',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 1700043200000,
        },
        expectedEd25519PubB64: sampleStdB64,
        expectedScope: kWebUploadKeyScope,
        expectedTtlMode: kSingleKeyTtlMode,
      );
      expect(singleRec.expiresUnixMs, 1700043200000);
      expect(singleRec.mldsa65PubB64, isNull);

      final persistentRec = PqcDriveGatewayAdapter.parseAddWebKeyResponse(
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'Office',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebRwKeyScope,
          'ttl_mode': kPersistentKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 0,
        },
        expectedEd25519PubB64: sampleStdB64,
        expectedScope: kWebRwKeyScope,
        expectedTtlMode: kPersistentKeyTtlMode,
      );
      expect(persistentRec.expiresUnixMs, 0);

      // Missing/mismatched receipt metadata must fail closed.
      for (final badReceipt in <Map<String, dynamic>>[
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'no-kind',
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'no-scope',
          'key_kind': kWebEd25519KeyKind,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'wrong-scope',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebRwKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'no-ttl',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 1700043200000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'no-expires',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'zero-expires',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 0,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'huge-expires',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 9999999999999999,
        },
        <String, dynamic>{
          'key_id': webKeyId,
          'key_label': 'over-12h-expires',
          'key_kind': kWebEd25519KeyKind,
          'scope': kWebUploadKeyScope,
          'ttl_mode': kSingleKeyTtlMode,
          'created_unix_ms': 1700000000000,
          'expires_unix_ms': 1700000000000 + kMaxSingleWebKeyTtlMs + 1,
        },
      ]) {
        expect(
          () => PqcDriveGatewayAdapter.parseAddWebKeyResponse(
            badReceipt,
            expectedEd25519PubB64: sampleStdB64,
            expectedScope: kWebUploadKeyScope,
            expectedTtlMode: kSingleKeyTtlMode,
          ),
          throwsA(isA<FormatException>()),
          reason: 'Expected rejection for: ${badReceipt['key_label']}',
        );
      }
    });

    test('formatDefaultWebKeyLabel and formatWebKeyExpiryText format cleanly', () {
      expect(
        formatDefaultWebKeyLabel(DateTime(2026, 12, 29, 9, 5)),
        '网页端 (09:05)',
      );
      final base = DateTime(2026, 12, 29, 10, 0);
      expect(
        formatWebKeyExpiryText(
          base.add(const Duration(hours: 2, minutes: 15)).millisecondsSinceEpoch,
          base,
        ),
        contains('剩余 2 小时 15 分钟'),
      );
      expect(
        formatWebKeyExpiryText(
          base.add(const Duration(minutes: 45)).millisecondsSinceEpoch,
          base,
        ),
        contains('剩余 45 分钟'),
      );
      expect(
        formatWebKeyExpiryText(
          base.subtract(const Duration(seconds: 5)).millisecondsSinceEpoch,
          base,
        ),
        contains('已到期'),
      );
      expect(
        formatWebKeyExpiryText(0, base),
        contains('异常'),
      );
      expect(
        formatWebKeyExpiryText(kMaxSafeUnixMs + 1000, base),
        contains('异常'),
      );
    });
  });
}
