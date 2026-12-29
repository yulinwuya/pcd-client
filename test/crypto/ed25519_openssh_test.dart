import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:dartssh2/dartssh2.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/features/auth_keys/domain/ed25519_key_service.dart';

void main() {
  const service = Ed25519KeyService();

  group('Ed25519KeyService', () {
    test('generates Ed25519 identity with valid OpenSSH .pub line, SHA256 fingerprint, dartssh2 PEM round-trip, and sign/verify', () async {
      final identity = await service.generateIdentity(deviceLabel: 'Pixel 9 Pro');

      final pubLine = identity.openSshPublicKeyLine;
      expect(pubLine.contains('\n'), isFalse);
      final pubParts = pubLine.split(' ');
      expect(pubParts.length, 3);
      expect(pubParts[0], 'ssh-ed25519');
      expect(pubParts[2], 'cloud-app@Pixel-9-Pro');
      final decodedBlob = base64Decode(pubParts[1]);
      expect(decodedBlob, identity.publicKeyWireBlob);

      final expectedFp =
          'SHA256:${base64Encode(sha256.convert(decodedBlob).bytes).replaceAll('=', '')}';
      expect(identity.fingerprintSha256, expectedFp);
      expect(identity.fingerprintSha256.endsWith('='), isFalse);
      expect(identity.fingerprintSha256.length, 7 + 43);

      // Verify returned public key bytes are defensively copied.
      final copy = identity.publicKeyBytes;
      copy[0] ^= 0xFF;
      expect(identity.publicKeyBytes[0], isNot(equals(copy[0])));

      final pairs = SSHKeyPair.fromPem(identity.privateKeyPem);
      expect(pairs, hasLength(1));
      expect(pairs.first, isA<OpenSSHEd25519KeyPair>());
      final sshKey = pairs.first as OpenSSHEd25519KeyPair;
      expect(sshKey.type, 'ssh-ed25519');
      expect(sshKey.publicKey, identity.publicKeyBytes);
      expect(sshKey.toPublicKey().encode(), identity.publicKeyWireBlob);

      final message = Uint8List.fromList(utf8.encode('sftpgo-ed25519-challenge'));
      final sshSig = sshKey.sign(message);
      final verifier = crypto.Ed25519();
      final verified = await verifier.verify(
        message,
        signature: crypto.Signature(
          sshSig.signature,
          publicKey: crypto.SimplePublicKey(
            identity.publicKeyBytes,
            type: crypto.KeyPairType.ed25519,
          ),
        ),
      );
      expect(verified, isTrue);

      expect(identity.toString(), isNot(contains('BEGIN OPENSSH PRIVATE KEY')));
    });

    test('host key verifier accepts exact match and rejects 1-bit tamper or wrong key type', () async {
      final identity = await service.generateIdentity(deviceLabel: 'host-test');
      final wireBlob = identity.publicKeyWireBlob;
      final expectedFp = identity.fingerprintSha256;
      final callbackFpBytes = Uint8List.fromList(utf8.encode(expectedFp));

      final ok = Ed25519KeyService.verifyServerHostKey(
        negotiatedType: 'ssh-ed25519',
        hostKeyWireBlob: wireBlob,
        callbackFingerprintUtf8: callbackFpBytes,
        expectedFingerprint: expectedFp,
      );
      expect(ok.accepted, isTrue);
      expect(ok.actualFingerprint, expectedFp);

      final tamperedBlob = Uint8List.fromList(wireBlob);
      tamperedBlob[tamperedBlob.length - 1] ^= 0x01;
      expect(
        Ed25519KeyService.verifyServerHostKey(
          negotiatedType: 'ssh-ed25519',
          hostKeyWireBlob: tamperedBlob,
          callbackFingerprintUtf8: callbackFpBytes,
          expectedFingerprint: expectedFp,
        ).accepted,
        isFalse,
      );

      expect(
        Ed25519KeyService.verifyServerHostKey(
          negotiatedType: 'ssh-ed25519',
          hostKeyWireBlob: wireBlob,
          callbackFingerprintUtf8:
              Uint8List.fromList(utf8.encode('SHA256:${'A' * 43}')),
          expectedFingerprint: expectedFp,
        ).accepted,
        isFalse,
      );

      expect(
        Ed25519KeyService.verifyServerHostKey(
          negotiatedType: 'ssh-rsa',
          hostKeyWireBlob: wireBlob,
          callbackFingerprintUtf8: callbackFpBytes,
          expectedFingerprint: expectedFp,
        ).accepted,
        isFalse,
      );
    });

    test('rejects invalid, encrypted, and public/seed-mismatched PEM without leaking key fragments', () async {
      final identity = await service.generateIdentity(deviceLabel: 'enc-test');
      final secretMarker = identity.privateKeyPem
          .split('\n')
          .where((l) => l.isNotEmpty && !l.startsWith('-----'))
          .first;

      final badPem =
          '-----BEGIN OPENSSH PRIVATE KEY-----\n$secretMarker\n-----END OPENSSH PRIVATE KEY-----';
      await expectLater(
        () => service.importOpenSshPrivateKeyPem(badPem),
        throwsA(
          isA<InvalidKeyFormatException>().having(
            (e) => e.message,
            'message',
            isNot(contains(secretMarker)),
          ),
        ),
      );

      final encContainer = _buildMinimalEncryptedOpenSshPem();
      await expectLater(
        () => service.importOpenSshPrivateKeyPem(encContainer),
        throwsA(
          isA<EncryptedKeyNotSupportedException>().having(
            (e) => e.message,
            'message',
            isNot(contains('BEGIN OPENSSH')),
          ),
        ),
      );

      final rsaHeaderPem = _buildHeaderWithKeyType('ssh-rsa');
      await expectLater(
        () => service.importOpenSshPrivateKeyPem(rsaHeaderPem),
        throwsA(isA<UnsupportedKeyTypeException>()),
      );

      // Build a container whose outer public key disagrees with the seed-derived pubkey.
      final mismatchedPem = await _buildMismatchedPubKeyPem();
      await expectLater(
        () => service.importOpenSshPrivateKeyPem(mismatchedPem),
        throwsA(isA<InvalidKeyFormatException>()),
      );
    });
  });
}

Future<String> _buildMismatchedPubKeyPem() async {
  final ed = crypto.Ed25519();
  final kp1 = await ed.newKeyPair();
  final kp2 = await ed.newKeyPair();
  final seed1 = Uint8List.fromList(await kp1.extractPrivateKeyBytes());
  final pub1 = Uint8List.fromList((await kp1.extractPublicKey()).bytes);
  final pub2 = Uint8List.fromList((await kp2.extractPublicKey()).bytes);
  final expanded1 = Uint8List(64)
    ..setRange(0, 32, seed1)
    ..setRange(32, 64, pub1);

  final outerPubBlob = Ed25519KeyService.encodePublicKeyWireBlob(pub2);

  final priv = BytesBuilder();
  void w32(BytesBuilder target, int v) =>
      target.add((ByteData(4)..setUint32(0, v, Endian.big)).buffer.asUint8List());
  void wBytes(BytesBuilder target, List<int> bytes) {
    w32(target, bytes.length);
    target.add(bytes);
  }
  void wStr(BytesBuilder target, String s) => wBytes(target, utf8.encode(s));

  w32(priv, 12345);
  w32(priv, 12345);
  wStr(priv, 'ssh-ed25519');
  wBytes(priv, pub1);
  wBytes(priv, expanded1);
  wStr(priv, 'tampered');
  var pad = 1;
  while (priv.length % 8 != 0) {
    priv.addByte(pad++);
  }

  final outer = BytesBuilder();
  outer.add(utf8.encode('openssh-key-v1\u0000'));
  wStr(outer, 'none');
  wStr(outer, 'none');
  wBytes(outer, const <int>[]);
  w32(outer, 1);
  wBytes(outer, outerPubBlob);
  wBytes(outer, priv.takeBytes());
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n${base64Encode(outer.takeBytes())}\n-----END OPENSSH PRIVATE KEY-----\n';
}

String _buildMinimalEncryptedOpenSshPem() {
  final b = BytesBuilder();
  void writeStr(String s) {
    final bytes = utf8.encode(s);
    b.add((ByteData(4)..setUint32(0, bytes.length, Endian.big)).buffer.asUint8List());
    b.add(bytes);
  }

  void writeBytes(List<int> bytes) {
    b.add((ByteData(4)..setUint32(0, bytes.length, Endian.big)).buffer.asUint8List());
    b.add(bytes);
  }

  b.add(utf8.encode('openssh-key-v1\u0000'));
  writeStr('aes256-ctr');
  writeStr('bcrypt');
  writeBytes(<int>[0, 0, 0, 4, 1, 2, 3, 4]);
  b.add((ByteData(4)..setUint32(0, 1, Endian.big)).buffer.asUint8List());
  writeBytes(<int>[0, 0, 0, 11, ...utf8.encode('ssh-ed25519')]);
  writeBytes(<int>[1, 2, 3, 4]);
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n${base64Encode(b.takeBytes())}\n-----END OPENSSH PRIVATE KEY-----\n';
}

String _buildHeaderWithKeyType(String keyType) {
  final b = BytesBuilder();
  void writeStr(String s) {
    final bytes = utf8.encode(s);
    b.add((ByteData(4)..setUint32(0, bytes.length, Endian.big)).buffer.asUint8List());
    b.add(bytes);
  }

  void writeBytes(List<int> bytes) {
    b.add((ByteData(4)..setUint32(0, bytes.length, Endian.big)).buffer.asUint8List());
    b.add(bytes);
  }

  final pubBlob = BytesBuilder();
  final typeBytes = utf8.encode(keyType);
  pubBlob.add((ByteData(4)..setUint32(0, typeBytes.length, Endian.big)).buffer.asUint8List());
  pubBlob.add(typeBytes);
  pubBlob.add((ByteData(4)..setUint32(0, 32, Endian.big)).buffer.asUint8List());
  pubBlob.add(List<int>.filled(32, 1));

  b.add(utf8.encode('openssh-key-v1\u0000'));
  writeStr('none');
  writeStr('none');
  writeBytes(const <int>[]);
  b.add((ByteData(4)..setUint32(0, 1, Endian.big)).buffer.asUint8List());
  writeBytes(pubBlob.takeBytes());
  writeBytes(<int>[1, 2, 3, 4]);
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n${base64Encode(b.takeBytes())}\n-----END OPENSSH PRIVATE KEY-----\n';
}
