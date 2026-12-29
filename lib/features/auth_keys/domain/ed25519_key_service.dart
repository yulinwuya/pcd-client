import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:dartssh2/dartssh2.dart';

import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/utils/byte_format.dart';
import 'package:sftp_cloud_drive/core/utils/constant_time.dart';

/// Represents a validated client Ed25519 identity.
///
/// Security invariant: [toString] never prints PEM or private key bytes.
final class ClientEd25519Identity {
  ClientEd25519Identity({
    required this.privateKeyPem,
    required Uint8List publicKeyBytes,
    required this.comment,
  }) : _publicKeyBytes = Uint8List.fromList(publicKeyBytes) {
    if (_publicKeyBytes.length != 32) {
      throw const InvalidKeyFormatException('Ed25519 公钥长度必须为 32 字节');
    }
  }

  final String privateKeyPem;
  final Uint8List _publicKeyBytes;
  final String comment;

  /// Defensive copy preventing callers from mutating stored public key bytes.
  Uint8List get publicKeyBytes => Uint8List.fromList(_publicKeyBytes);

  /// RFC 4253 SSH wire blob: `string("ssh-ed25519") + string(32-byte pubkey)`.
  Uint8List get publicKeyWireBlob =>
      Ed25519KeyService.encodePublicKeyWireBlob(_publicKeyBytes);

  /// Single-line OpenSSH `.pub` string: `ssh-ed25519 AAAA... cloud-app@<label>`.
  String get openSshPublicKeyLine => Ed25519KeyService.formatOpenSshPublicKey(
        publicKeyBytes: _publicKeyBytes,
        comment: comment,
      );

  /// OpenSSH SHA-256 fingerprint without `=` padding (`SHA256:<base64>`).
  String get fingerprintSha256 =>
      Ed25519KeyService.computeSha256Fingerprint(publicKeyWireBlob);

  /// Parses the private key via `dartssh2` for SSH public-key authentication.
  OpenSSHEd25519KeyPair toDartSshKeyPair() {
    final pairs = SSHKeyPair.fromPem(privateKeyPem);
    if (pairs.length != 1 || pairs.first is! OpenSSHEd25519KeyPair) {
      throw const InvalidKeyFormatException('存储的私钥不是有效的单条 ssh-ed25519 密钥');
    }
    return pairs.first as OpenSSHEd25519KeyPair;
  }

  @override
  String toString() =>
      'ClientEd25519Identity(fingerprint: $fingerprintSha256, comment: $comment)';
}

/// Pure-Dart Ed25519 key generation, OpenSSH PEM codec, full key-material
/// consistency validation, and constant-time SHA-256 host-key verification.
final class Ed25519KeyService {
  const Ed25519KeyService();

  static const String keyType = 'ssh-ed25519';
  static const String _magic = 'openssh-key-v1';
  static const String _pemType = 'OPENSSH PRIVATE KEY';
  static const int maxPemLength = 16 * 1024;

  /// Generates a fresh Ed25519 identity encoded as unencrypted `openssh-key-v1`
  /// PEM and verified round-trip through `SSHKeyPair.fromPem`, seed derivation,
  /// and sign/verify self-check.
  Future<ClientEd25519Identity> generateIdentity({
    required String deviceLabel,
  }) async {
    final algorithm = crypto.Ed25519();
    final keyPair = await algorithm.newKeyPair();
    final seed = Uint8List.fromList(await keyPair.extractPrivateKeyBytes());
    final publicKey = await keyPair.extractPublicKey();
    final pubBytes = Uint8List.fromList(publicKey.bytes);
    if (seed.length != 32 || pubBytes.length != 32) {
      throw const InvalidKeyFormatException('生成的 Ed25519 密钥字节长度异常');
    }

    final safeLabel = sanitizeDeviceLabel(deviceLabel);
    final comment = 'cloud-app@$safeLabel';
    final expandedPrivate = Uint8List(64)
      ..setRange(0, 32, seed)
      ..setRange(32, 64, pubBytes);

    final pem = _encodeOpenSshPrivateKeyPem(
      publicKeyBytes: pubBytes,
      expandedPrivateKey64: expandedPrivate,
      comment: comment,
    );

    seed.fillRange(0, seed.length, 0);
    expandedPrivate.fillRange(0, expandedPrivate.length, 0);

    return importOpenSshPrivateKeyPem(
      pem,
      fallbackDeviceLabel: safeLabel,
    );
  }

  /// Strictly imports an unencrypted `openssh-key-v1` `ssh-ed25519` PEM private
  /// key. Cross-checks outer public key blob, inner public key, private-key
  /// trailing public key, seed-derived public key, and a live sign/verify test.
  /// Never includes raw PEM text or secret fragments in thrown errors.
  Future<ClientEd25519Identity> importOpenSshPrivateKeyPem(
    String rawPem, {
    String fallbackDeviceLabel = '',
  }) async {
    if (rawPem.length > maxPemLength) {
      throw const InvalidKeyFormatException('私钥输入长度超出安全上限');
    }
    final trimmed = rawPem.trim();
    if (trimmed.isEmpty) {
      throw const InvalidKeyFormatException('私钥内容不能为空');
    }

    if (trimmed.contains('Proc-Type: 4,ENCRYPTED') ||
        trimmed.contains('BEGIN ENCRYPTED PRIVATE KEY')) {
      throw const EncryptedKeyNotSupportedException();
    }

    final normalized = trimmed.replaceAll('\r\n', '\n');
    final lines = normalized.split('\n');
    if (lines.length < 3 ||
        lines.first.trim() != '-----BEGIN $_pemType-----' ||
        lines.last.trim() != '-----END $_pemType-----') {
      throw const InvalidKeyFormatException(
        '私钥格式错误：仅支持 -----BEGIN OPENSSH PRIVATE KEY----- 封装的 OpenSSH Ed25519 私钥',
      );
    }

    final body = lines
        .sublist(1, lines.length - 1)
        .map((l) => l.trim())
        .where((l) => l.isNotEmpty)
        .join('');
    final Uint8List containerBytes;
    try {
      containerBytes = Uint8List.fromList(base64Decode(body));
    } on FormatException {
      throw const InvalidKeyFormatException('私钥 Base64 编码损坏，无法解析');
    }

    final outerPublicKey32 = _validateOpenSshContainerHeader(containerBytes);

    final List<SSHKeyPair> pairs;
    try {
      pairs = SSHKeyPair.fromPem(normalized);
    } on Object {
      throw const InvalidKeyFormatException('无法解析 OpenSSH 私钥结构，请检查是否完整或已损坏');
    }

    if (pairs.isEmpty) {
      throw const InvalidKeyFormatException('私钥文件不包含有效密钥');
    }
    if (pairs.length > 1) {
      throw const InvalidKeyFormatException('暂仅支持包含单条密钥的 OpenSSH 私钥文件');
    }

    final pair = pairs.first;
    if (pair.type != keyType || pair is! OpenSSHEd25519KeyPair) {
      throw UnsupportedKeyTypeException(pair.type);
    }
    if (pair.publicKey.length != 32 || pair.privateKey.length != 64) {
      throw const InvalidKeyFormatException('Ed25519 公私钥字节长度非法');
    }

    final seed = Uint8List.fromList(pair.privateKey.sublist(0, 32));
    final privPubCopy = Uint8List.fromList(pair.privateKey.sublist(32, 64));
    try {
      // Cross-check outer header pubkey == inner pubkey == privateKey[32..64].
      if (!constantTimeEqualsBytes(outerPublicKey32, pair.publicKey) ||
          !constantTimeEqualsBytes(pair.publicKey, privPubCopy)) {
        throw const InvalidKeyFormatException('私钥容器内外层公钥不一致，已拒绝导入');
      }

      // Derive public key directly from 32-byte seed and verify match.
      final ed25519 = crypto.Ed25519();
      final derivedPair = await ed25519.newKeyPairFromSeed(seed);
      final derivedPub =
          Uint8List.fromList((await derivedPair.extractPublicKey()).bytes);
      if (!constantTimeEqualsBytes(derivedPub, pair.publicKey)) {
        throw const InvalidKeyFormatException('私钥种子派生公钥与嵌入公钥不一致，已拒绝导入');
      }

      // Perform a sign + verify self-check via dartssh2 and cryptography.
      final challenge = Uint8List.fromList(utf8.encode('ed25519-import-self-check'));
      final signature = pair.sign(challenge).signature;
      final ok = await ed25519.verify(
        challenge,
        signature: crypto.Signature(
          signature,
          publicKey: crypto.SimplePublicKey(
            derivedPub,
            type: crypto.KeyPairType.ed25519,
          ),
        ),
      );
      if (!ok) {
        throw const InvalidKeyFormatException('私钥签名自检未通过，已拒绝导入');
      }

      final sanitizedFallback = sanitizeDeviceLabel(fallbackDeviceLabel);
      final comment = pair.comment.trim().isNotEmpty
          ? pair.comment.trim()
          : (sanitizedFallback.isNotEmpty ? 'cloud-app@$sanitizedFallback' : '');

      return ClientEd25519Identity(
        privateKeyPem: '$normalized\n',
        publicKeyBytes: derivedPub,
        comment: comment,
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
      privPubCopy.fillRange(0, privPubCopy.length, 0);
    }
  }

  /// Encodes the RFC 4253 public key wire blob for Ed25519.
  static Uint8List encodePublicKeyWireBlob(Uint8List publicKeyBytes) {
    if (publicKeyBytes.length != 32) {
      throw const InvalidKeyFormatException('Ed25519 公钥必须为 32 字节');
    }
    final writer = _SshWireWriter()
      ..writeStringUtf8(keyType)
      ..writeBytesString(publicKeyBytes);
    return writer.toBytes();
  }

  /// Formats single-line OpenSSH public key (`ssh-ed25519 AAAA... comment`).
  static String formatOpenSshPublicKey({
    required Uint8List publicKeyBytes,
    required String comment,
  }) {
    final wireBlob = encodePublicKeyWireBlob(publicKeyBytes);
    final b64 = base64Encode(wireBlob);
    final cleanComment = comment.trim().replaceAll(RegExp(r'[\r\n]+'), ' ');
    return cleanComment.isEmpty ? '$keyType $b64' : '$keyType $b64 $cleanComment';
  }

  /// Computes OpenSSH SHA-256 fingerprint without `=` padding.
  static String computeSha256Fingerprint(Uint8List publicKeyWireBlob) {
    final digest = sha256.convert(publicKeyWireBlob).bytes;
    final b64NoPad = base64Encode(digest).replaceAll('=', '');
    return 'SHA256:$b64NoPad';
  }

  /// Normalizes a user-supplied OpenSSH SHA-256 fingerprint. Returns `null`
  /// when malformed (must start with `SHA256:` and contain valid 43-char base64
  /// unpadded SHA-256 digest).
  static String? normalizeExpectedFingerprint(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith('SHA256:')) {
      return null;
    }
    final body = trimmed.substring(7).replaceAll('=', '');
    if (body.length != 43) {
      return null;
    }
    if (!RegExp(r'^[A-Za-z0-9+/]{43}$').hasMatch(body)) {
      return null;
    }
    return 'SHA256:$body';
  }

  /// Strictly verifies a server's negotiated host-key type, raw SSH wire blob,
  /// and callback fingerprint against the expected Ed25519 fingerprint using
  /// constant-time comparison.
  static ({bool accepted, String actualFingerprint}) verifyServerHostKey({
    required String negotiatedType,
    required Uint8List hostKeyWireBlob,
    required Uint8List callbackFingerprintUtf8,
    required String expectedFingerprint,
  }) {
    final actualFromBlob = computeSha256Fingerprint(hostKeyWireBlob);
    final normalizedExpected = normalizeExpectedFingerprint(expectedFingerprint);
    if (normalizedExpected == null) {
      return (accepted: false, actualFingerprint: actualFromBlob);
    }

    if (negotiatedType != keyType) {
      return (accepted: false, actualFingerprint: actualFromBlob);
    }

    final blobKeyType = _tryReadWireKeyType(hostKeyWireBlob);
    if (blobKeyType != keyType) {
      return (accepted: false, actualFingerprint: actualFromBlob);
    }

    String callbackFp;
    try {
      callbackFp = utf8
          .decode(callbackFingerprintUtf8, allowMalformed: false)
          .replaceAll('=', '');
    } on FormatException {
      return (accepted: false, actualFingerprint: actualFromBlob);
    }

    final matchesBlob = constantTimeEqualsString(actualFromBlob, normalizedExpected);
    final matchesCallback = constantTimeEqualsString(callbackFp, normalizedExpected);
    return (
      accepted: matchesBlob && matchesCallback,
      actualFingerprint: actualFromBlob,
    );
  }

  static String? _tryReadWireKeyType(Uint8List blob) {
    if (blob.length < 4) return null;
    final reader = _SshWireReader(blob);
    try {
      return reader.readUtf8String();
    } on Object {
      return null;
    }
  }

  /// Validates container header and returns the outer embedded 32-byte Ed25519
  /// public key bytes for consistency cross-checking.
  Uint8List _validateOpenSshContainerHeader(Uint8List container) {
    final reader = _SshWireReader(container);
    final magicBytes = Uint8List.fromList(utf8.encode('$_magic\u0000'));
    if (container.length < magicBytes.length + 12) {
      throw const InvalidKeyFormatException('OpenSSH 私钥头长度不足');
    }
    final actualMagic = reader.readRawBytes(magicBytes.length);
    if (!constantTimeEqualsBytes(actualMagic, magicBytes)) {
      throw const InvalidKeyFormatException('不是有效的 openssh-key-v1 私钥格式');
    }

    final String cipherName;
    final String kdfName;
    final Uint8List kdfOptions;
    final int numKeys;
    final Uint8List firstPublicBlob;
    try {
      cipherName = reader.readUtf8String();
      kdfName = reader.readUtf8String();
      kdfOptions = reader.readBytesString();
      numKeys = reader.readUint32();
      if (numKeys != 1) {
        throw const InvalidKeyFormatException('暂仅支持包含单条密钥的 OpenSSH 私钥文件');
      }
      firstPublicBlob = reader.readBytesString();
    } on CloudDriveException {
      rethrow;
    } on Object {
      throw const InvalidKeyFormatException('OpenSSH 私钥头字段损坏');
    }

    if (cipherName != 'none' || kdfName != 'none' || kdfOptions.isNotEmpty) {
      throw const EncryptedKeyNotSupportedException();
    }

    final pubReader = _SshWireReader(firstPublicBlob);
    final String pubType;
    final Uint8List pubKey32;
    try {
      pubType = pubReader.readUtf8String();
      if (pubType != keyType) {
        throw UnsupportedKeyTypeException(pubType);
      }
      pubKey32 = pubReader.readBytesString();
      if (pubKey32.length != 32 || pubReader.remaining != 0) {
        throw const InvalidKeyFormatException('私钥外层 Ed25519 公钥长度非法');
      }
    } on CloudDriveException {
      rethrow;
    } on Object {
      throw const InvalidKeyFormatException('私钥内嵌公钥字段损坏');
    }
    return Uint8List.fromList(pubKey32);
  }

  String _encodeOpenSshPrivateKeyPem({
    required Uint8List publicKeyBytes,
    required Uint8List expandedPrivateKey64,
    required String comment,
  }) {
    final publicKeyBlob = encodePublicKeyWireBlob(publicKeyBytes);
    final rand = Random.secure();
    final checkInt =
        rand.nextInt(0x7fffffff) ^ (rand.nextInt(0x7fffffff) << 1);

    final privateWriter = _SshWireWriter()
      ..writeUint32(checkInt & 0xffffffff)
      ..writeUint32(checkInt & 0xffffffff)
      ..writeStringUtf8(keyType)
      ..writeBytesString(publicKeyBytes)
      ..writeBytesString(expandedPrivateKey64)
      ..writeStringUtf8(comment);

    final currentLen = privateWriter.length;
    final padLen = (8 - (currentLen % 8)) % 8;
    for (var i = 1; i <= padLen; i++) {
      privateWriter.writeUint8(i);
    }
    final privateBlob = privateWriter.toBytes();

    final outerWriter = _SshWireWriter()
      ..writeRawBytes(Uint8List.fromList(utf8.encode('$_magic\u0000')))
      ..writeStringUtf8('none')
      ..writeStringUtf8('none')
      ..writeBytesString(Uint8List(0))
      ..writeUint32(1)
      ..writeBytesString(publicKeyBlob)
      ..writeBytesString(privateBlob);

    final outerBytes = outerWriter.toBytes();
    final b64 = base64Encode(outerBytes);
    final sb = StringBuffer()..writeln('-----BEGIN $_pemType-----');
    for (var i = 0; i < b64.length; i += 70) {
      final end = (i + 70) < b64.length ? (i + 70) : b64.length;
      sb.writeln(b64.substring(i, end));
    }
    sb.writeln('-----END $_pemType-----');
    return sb.toString();
  }
}

final class _SshWireWriter {
  final BytesBuilder _builder = BytesBuilder(copy: false);

  int get length => _builder.length;

  void writeUint8(int value) {
    _builder.addByte(value & 0xff);
  }

  void writeUint32(int value) {
    final bd = ByteData(4)..setUint32(0, value, Endian.big);
    _builder.add(bd.buffer.asUint8List());
  }

  void writeRawBytes(Uint8List bytes) {
    _builder.add(bytes);
  }

  void writeBytesString(Uint8List bytes) {
    writeUint32(bytes.length);
    _builder.add(bytes);
  }

  void writeStringUtf8(String text) {
    writeBytesString(Uint8List.fromList(utf8.encode(text)));
  }

  Uint8List toBytes() => _builder.takeBytes();
}

final class _SshWireReader {
  _SshWireReader(this._bytes);

  final Uint8List _bytes;
  int _offset = 0;

  int get remaining => _bytes.length - _offset;

  Uint8List readRawBytes(int count) {
    if (count < 0 || _offset + count > _bytes.length) {
      throw const FormatException('Unexpected EOF in SSH wire data');
    }
    final slice = Uint8List.sublistView(_bytes, _offset, _offset + count);
    _offset += count;
    return slice;
  }

  int readUint32() {
    final slice = readRawBytes(4);
    final bd = ByteData.sublistView(slice);
    return bd.getUint32(0, Endian.big);
  }

  Uint8List readBytesString() {
    final len = readUint32();
    return readRawBytes(len);
  }

  String readUtf8String() {
    final bytes = readBytesString();
    return utf8.decode(bytes, allowMalformed: false);
  }
}
