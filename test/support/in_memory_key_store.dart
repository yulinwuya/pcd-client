import 'package:sftp_cloud_drive/features/auth_keys/data/secure_key_store.dart';

/// Test-only in-memory [SecureKeyStore] kept strictly outside `lib/`.
class InMemorySecureKeyStore implements SecureKeyStore {
  InMemorySecureKeyStore([this._pem, this._envelopeJson]);

  String? _pem;
  String? _envelopeJson;
  String? _pqcBundleJson;
  String? _pqcEdSeed;
  String? _pqcMlSeed;
  String? _pqcEnvJson;
  String? _authDualEnvJson;
  final Map<String, String> _serverMldsaPins = <String, String>{};
  Object? readEnvelopeError;
  Object? readPemError;

  String? get rawPem => _pem;
  String? get rawEnvelopeJson => _envelopeJson;

  @override
  Future<String?> readPrivateKeyPem() async {
    if (readPemError != null) throw readPemError!;
    return _pem;
  }

  @override
  Future<void> writePrivateKeyPem(String pem) async {
    _pem = pem;
  }

  @override
  Future<void> deletePrivateKeyPem() async {
    _pem = null;
  }

  @override
  Future<String?> readPasscodeEnvelopeJson() async {
    if (readEnvelopeError != null) throw readEnvelopeError!;
    return _envelopeJson;
  }

  @override
  Future<void> writePasscodeEnvelopeJson(String envelopeJson) async {
    _envelopeJson = envelopeJson;
  }

  @override
  Future<void> deletePasscodeEnvelope() async {
    _envelopeJson = null;
  }

  @override
  Future<String?> readPqcBundleJson() async => _pqcBundleJson;

  @override
  Future<void> writePqcBundleJson(String bundleJson) async {
    _pqcBundleJson = bundleJson;
  }

  @override
  Future<void> deletePqcBundleJson() async {
    _pqcBundleJson = null;
  }

  @override
  Future<String?> readPqcEd25519SeedB64() async => _pqcEdSeed;

  @override
  Future<void> writePqcEd25519SeedB64(String seedB64) async {
    _pqcEdSeed = seedB64;
  }

  @override
  Future<void> deletePqcEd25519SeedB64() async {
    _pqcEdSeed = null;
  }

  @override
  Future<String?> readPqcMldsa65SeedB64() async => _pqcMlSeed;

  @override
  Future<void> writePqcMldsa65SeedB64(String seedB64) async {
    _pqcMlSeed = seedB64;
  }

  @override
  Future<void> deletePqcMldsa65SeedB64() async {
    _pqcMlSeed = null;
  }

  @override
  Future<String?> readPqcPasscodeEnvelopeJson() async => _pqcEnvJson;

  @override
  Future<void> writePqcPasscodeEnvelopeJson(String envelopeJson) async {
    _pqcEnvJson = envelopeJson;
  }

  @override
  Future<void> deletePqcPasscodeEnvelope() async {
    _pqcEnvJson = null;
  }

  @override
  Future<String?> readAuthDualEnvelopeJson() async => _authDualEnvJson;

  @override
  Future<void> writeAuthDualEnvelopeJson(String envelopeJson) async {
    _authDualEnvJson = envelopeJson;
  }

  @override
  Future<void> deleteAuthDualEnvelopeJson() async {
    _authDualEnvJson = null;
  }

  @override
  Future<String?> readServerPqcMldsa65Pin({String? serverSpkiSha256}) async {
    final k = (serverSpkiSha256 ?? '').trim().toLowerCase();
    return _serverMldsaPins[k];
  }

  @override
  Future<void> writeServerPqcMldsa65Pin(
    String hex64, {
    String? serverSpkiSha256,
  }) async {
    final k = (serverSpkiSha256 ?? '').trim().toLowerCase();
    _serverMldsaPins[k] = hex64.trim().toLowerCase();
  }
}
