import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

import 'package:sftp_cloud_drive/core/constants/app_defaults.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/endpoint_address.dart';
import 'package:sftp_cloud_drive/core/models/sftp_settings.dart';

/// Persists non-secret connection preferences and unified LAN cache endpoints
/// using field-level writes so background cache updates never clobber user edits.
///
/// Compatibility invariant (v1.0.0 -> v1.1.0): ALL 9 original key names are
/// frozen verbatim. New keys degrade gracefully to defaults when absent (`null`).
/// Never calls `prefs.clear()`.
///
/// Security invariant: Ed25519 private keys and passcode envelopes are strictly
/// excluded from `SharedPreferences` and must only use [SecureKeyStore].
final class SettingsRepository {
  SettingsRepository([SharedPreferences? prefs]) : _prefs = prefs;

  // Frozen v1.0.0 SharedPreferences keys — DO NOT rename or delete.
  static const String keyUsername = 'sftp.username';
  static const String keyBootstrapEndpoint = 'sftp.bootstrap_endpoint';
  static const String keyHostKeyFingerprint = 'sftp.host_key_fingerprint';
  static const String keyShowHiddenFiles = 'drive.show_hidden_files';
  static const String keyViewMode = 'drive.view_mode';
  static const String keySortField = 'drive.sort_field';
  static const String keySortAscending = 'drive.sort_ascending';
  static const String keyCachedLanEndpoints = 'discovery.cached_lan_endpoints';
  static const String keySyncedLanEndpoints = 'discovery.synced_lan_endpoints';
  static const String keyOnboardingCompleted = 'app.onboarding_completed';

  // v1.1.0 additive keys (optional on read; missing values use safe defaults).
  static const String keyFrpEndpoint = 'sftp.frp_endpoint';
  static const String keyNetworkProxyMode = 'network.proxy_mode';
  static const String keyCustomProxy = 'network.custom_proxy';
  static const String keyAppLockRelockPolicy = 'app.lock_relock_policy';
  static const String keyThemeMode = 'app.theme_mode';

  // v1.2.0 additive PQC transport keys (optional on read; frozen v1.0.0 keys stay untouched).
  static const String keyPqcServerSpkiSha256 = 'pqc.server_spki_sha256';
  static const String keyPqcServerMldsa65Sha256 = 'pqc.server_mldsa65_sha256';
  static const String keyPqcWanEndpoint = 'pqc.wan_endpoint';
  static const String keyPqcServerTrustBundle = 'pqc.server_trust_bundle_v1';
  static const String keyLastDownloadTreeUri = 'transfer.last_download_tree_uri';

  SharedPreferences? _prefs;

  Future<SharedPreferences> _instance() async {
    return _prefs ??= await SharedPreferences.getInstance();
  }

  Future<SftpSettings> loadSettings() async {
    final prefs = await _instance();
    final viewName = prefs.getString(keyViewMode);
    final sortName = prefs.getString(keySortField);
    final proxyModeName = prefs.getString(keyNetworkProxyMode);
    final relockPolicyName = prefs.getString(keyAppLockRelockPolicy);
    final themeModeName = prefs.getString(keyThemeMode);

    final viewMode = DriveViewMode.values.firstWhere(
      (v) => v.name == viewName,
      orElse: () => DriveViewMode.grid,
    );
    final sortField = DriveSortField.values.firstWhere(
      (s) => s.name == sortName,
      orElse: () => DriveSortField.name,
    );
    final networkProxyMode = NetworkProxyMode.values.firstWhere(
      (m) => m.name == proxyModeName,
      orElse: () => NetworkProxyMode.bypassVpnForLan,
    );
    final appLockRelockPolicy = AppLockRelockPolicy.values.firstWhere(
      (p) => p.name == relockPolicyName,
      orElse: () => AppLockRelockPolicy.onAppLaunch,
    );
    final themeMode = AppThemeMode.values.firstWhere(
      (t) => t.name == themeModeName,
      orElse: () => AppThemeMode.system,
    );

    final username = prefs.getString(keyUsername)?.trim();
    final hasLegacyBootstrapKey = prefs.containsKey(keyBootstrapEndpoint);
    final legacyBootstrap = prefs.getString(keyBootstrapEndpoint)?.trim() ?? '';
    final fingerprint = prefs.getString(keyHostKeyFingerprint)?.trim();
    final rawCached =
        prefs.getStringList(keyCachedLanEndpoints) ?? const <String>[];
    final onboardingCompleted = prefs.getBool(keyOnboardingCompleted) ?? false;

    final hasExplicitFrpKey = prefs.containsKey(keyFrpEndpoint);
    final String resolvedFrp;
    final List<String> effectiveCached;

    if (hasExplicitFrpKey) {
      resolvedFrp = prefs.getString(keyFrpEndpoint)?.trim() ?? '';
      effectiveCached = rawCached;
    } else if (hasLegacyBootstrapKey && legacyBootstrap.isNotEmpty) {
      // One-time migration from v1.0.0: classify legacy bootstrap address.
      final parsedBoot = EndpointAddress.tryParse(legacyBootstrap);
      final isLegacyLan = parsedBoot != null &&
          (parsedBoot.isPrivateLanIp || parsedBoot.isInternalLanHostname);
      if (isLegacyLan) {
        resolvedFrp = '';
        effectiveCached = EndpointAddress.mergeLanCacheEndpoints(
          existing: rawCached,
          extraEndpoint: parsedBoot.toAddressString(),
        );
        if (!await prefs.setString(keyFrpEndpoint, '')) {
          throw const KeyStorageException('迁移旧版外网配置失败');
        }
        if (!await prefs.setStringList(keyCachedLanEndpoints, effectiveCached)) {
          throw const KeyStorageException('迁移局域网候选地址失败');
        }
      } else {
        resolvedFrp = parsedBoot?.toAddressString() ?? legacyBootstrap;
        effectiveCached = rawCached;
        if (!await prefs.setString(keyFrpEndpoint, resolvedFrp)) {
          throw const KeyStorageException('迁移旧版外网引导地址失败');
        }
      }
    } else {
      resolvedFrp = '';
      // Never prefill hardcoded private LAN IP/port on fresh installs.
      effectiveCached = rawCached;
    }

    final trust = _readTrustRecord(prefs);
    return SftpSettings(
      username: (username != null && username.isNotEmpty)
          ? username
          : AppDefaults.defaultUsername,
      frpEndpoint: resolvedFrp,
      expectedHostKeyFingerprint:
          (fingerprint != null && fingerprint.isNotEmpty)
              ? fingerprint
              : AppDefaults.defaultHostKeyFingerprint,
      showHiddenFiles: prefs.getBool(keyShowHiddenFiles) ?? false,
      viewMode: viewMode,
      sortField: sortField,
      sortAscending: prefs.getBool(keySortAscending) ?? true,
      cachedLanEndpoints: effectiveCached,
      onboardingCompleted: onboardingCompleted,
      networkProxyMode: networkProxyMode,
      customProxy: prefs.getString(keyCustomProxy)?.trim() ?? '',
      appLockRelockPolicy: appLockRelockPolicy,
      themeMode: themeMode,
      pqcServerSpkiSha256: trust.pqcServerSpkiSha256,
      pqcServerMldsa65Sha256: trust.pqcServerMldsa65Sha256,
      pqcWanEndpoint: trust.pqcWanEndpoint,
      hasExplicitPqcWan: trust.hasExplicitPqcWan,
    );
  }

  static final RegExp _kHex64 = RegExp(r'^[0-9a-f]{64}$');

  void _validateTrustFields({
    required String spki,
    required String mldsa65,
    required String wan,
  }) {
    if (spki.isNotEmpty && !_kHex64.hasMatch(spki)) {
      throw const KeyStorageException('服务端 SPKI 指纹格式非法，已拒绝加载');
    }
    if (mldsa65.isNotEmpty && !_kHex64.hasMatch(mldsa65)) {
      throw const KeyStorageException('服务端 ML-DSA-65 指纹格式非法，已拒绝加载');
    }
    if (wan.isNotEmpty && EndpointAddress.tryParse(wan) == null) {
      throw const KeyStorageException('外网引导地址格式非法，已拒绝加载');
    }
  }

  ({
    String pqcServerSpkiSha256,
    String pqcServerMldsa65Sha256,
    String pqcWanEndpoint,
    bool hasExplicitPqcWan,
  }) _readTrustRecord(SharedPreferences prefs) {
    final bundleRaw = prefs.getString(keyPqcServerTrustBundle);
    if (bundleRaw != null) {
      final Object? decoded;
      try {
        decoded = jsonDecode(bundleRaw);
      } on FormatException catch (err) {
        throw KeyStorageException('服务端信任配置原子记录 JSON 损坏，已拒绝回退至空指纹', cause: err);
      }
      if (decoded is! Map<String, dynamic> ||
          decoded['spki'] is! String ||
          decoded['mldsa65'] is! String ||
          decoded['wan'] is! String ||
          decoded['has_wan'] is! bool) {
        throw const KeyStorageException('服务端信任配置原子记录字段缺失或类型异常');
      }
      final spki = (decoded['spki'] as String).trim().toLowerCase();
      final mldsa65 = (decoded['mldsa65'] as String).trim().toLowerCase();
      final wan = (decoded['wan'] as String).trim();
      _validateTrustFields(spki: spki, mldsa65: mldsa65, wan: wan);
      return (
        pqcServerSpkiSha256: spki,
        pqcServerMldsa65Sha256: mldsa65,
        pqcWanEndpoint: wan,
        hasExplicitPqcWan: decoded['has_wan'] as bool,
      );
    }
    final spki =
        prefs.getString(keyPqcServerSpkiSha256)?.trim().toLowerCase() ?? '';
    final mldsa65 =
        prefs.getString(keyPqcServerMldsa65Sha256)?.trim().toLowerCase() ?? '';
    final wan = prefs.getString(keyPqcWanEndpoint)?.trim() ?? '';
    _validateTrustFields(spki: spki, mldsa65: mldsa65, wan: wan);
    return (
      pqcServerSpkiSha256: spki,
      pqcServerMldsa65Sha256: mldsa65,
      pqcWanEndpoint: wan,
      hasExplicitPqcWan: prefs.containsKey(keyPqcWanEndpoint),
    );
  }

  Future<void> _writeTrustBundle(
    SharedPreferences prefs, {
    String? pqcServerSpkiSha256,
    String? pqcServerMldsa65Sha256,
    String? pqcWanEndpoint,
    bool? explicitHasPqcWan,
  }) async {
    final currentTrust = _readTrustRecord(prefs);
    final nextSpki = pqcServerSpkiSha256 != null
        ? pqcServerSpkiSha256.trim().toLowerCase()
        : currentTrust.pqcServerSpkiSha256;
    final nextMldsa = pqcServerMldsa65Sha256 != null
        ? pqcServerMldsa65Sha256.trim().toLowerCase()
        : currentTrust.pqcServerMldsa65Sha256;
    final nextWan = pqcWanEndpoint != null
        ? pqcWanEndpoint.trim()
        : currentTrust.pqcWanEndpoint;
    final nextHasWan = explicitHasPqcWan ??
        (pqcWanEndpoint != null ? true : currentTrust.hasExplicitPqcWan);
    _validateTrustFields(spki: nextSpki, mldsa65: nextMldsa, wan: nextWan);
    final okBundle = await prefs.setString(
      keyPqcServerTrustBundle,
      jsonEncode(<String, Object>{
        'spki': nextSpki,
        'mldsa65': nextMldsa,
        'wan': nextWan,
        'has_wan': nextHasWan,
      }),
    );
    if (!okBundle) {
      throw const KeyStorageException('保存服务端信任配置原子记录失败');
    }
    if (pqcServerSpkiSha256 != null &&
        !await prefs.setString(keyPqcServerSpkiSha256, nextSpki)) {
      throw const KeyStorageException('保存服务端 SPKI 指纹失败');
    }
    if (pqcServerMldsa65Sha256 != null &&
        !await prefs.setString(keyPqcServerMldsa65Sha256, nextMldsa)) {
      throw const KeyStorageException('保存服务端 ML-DSA-65 指纹失败');
    }
    if (explicitHasPqcWan == false && nextWan.isEmpty) {
      if (!await prefs.remove(keyPqcWanEndpoint)) {
        throw const KeyStorageException('清理外网引导地址记录失败');
      }
    } else if (pqcWanEndpoint != null &&
        !await prefs.setString(keyPqcWanEndpoint, nextWan)) {
      throw const KeyStorageException('保存外网引导地址失败');
    }
  }

  /// Saves connection settings where [frpEndpoint] is optional (empty means
  /// LAN-only mode) and [lanEndpoints] is the unified list of LAN direct
  /// addresses stored in `discovery.cached_lan_endpoints`.
  Future<List<String>> saveConnectionConfig({
    required String username,
    required String expectedHostKeyFingerprint,
    String? frpEndpoint,
    List<String>? lanEndpoints,
    bool? onboardingCompleted,
    NetworkProxyMode? networkProxyMode,
    String? customProxy,
    String? pqcServerSpkiSha256,
    String? pqcServerMldsa65Sha256,
    String? pqcWanEndpoint,
    bool? hasExplicitPqcWan,
  }) async {
    final prefs = await _instance();
    if (!await prefs.setString(keyUsername, username.trim())) {
      throw const KeyStorageException('保存用户名失败');
    }
    if (!await prefs.setString(
      keyHostKeyFingerprint,
      expectedHostKeyFingerprint.trim(),
    )) {
      throw const KeyStorageException('保存主机指纹失败');
    }
    if (onboardingCompleted != null &&
        !await prefs.setBool(keyOnboardingCompleted, onboardingCompleted)) {
      throw const KeyStorageException('保存初始化状态失败');
    }
    if (networkProxyMode != null &&
        !await prefs.setString(keyNetworkProxyMode, networkProxyMode.name)) {
      throw const KeyStorageException('保存网络代理模式失败');
    }
    if (customProxy != null &&
        !await prefs.setString(keyCustomProxy, customProxy.trim())) {
      throw const KeyStorageException('保存自定义代理失败');
    }
    if (pqcServerSpkiSha256 != null ||
        pqcServerMldsa65Sha256 != null ||
        pqcWanEndpoint != null ||
        hasExplicitPqcWan != null) {
      await _writeTrustBundle(
        prefs,
        pqcServerSpkiSha256: pqcServerSpkiSha256,
        pqcServerMldsa65Sha256: pqcServerMldsa65Sha256,
        pqcWanEndpoint: pqcWanEndpoint,
        explicitHasPqcWan: hasExplicitPqcWan,
      );
    }

    final existingCached =
        prefs.getStringList(keyCachedLanEndpoints) ?? const <String>[];
    if (frpEndpoint != null &&
        !await prefs.setString(keyFrpEndpoint, frpEndpoint.trim())) {
      throw const KeyStorageException('保存旧版外网地址失败');
    }

    final nextCached = EndpointAddress.mergeLanCacheEndpoints(
      existing: lanEndpoints ?? existingCached,
    );
    if (!await prefs.setStringList(keyCachedLanEndpoints, nextCached)) {
      throw const KeyStorageException('保存局域网候选地址失败');
    }

    return List<String>.unmodifiable(nextCached);
  }

  Future<void> saveAppLockRelockPolicy(AppLockRelockPolicy policy) async {
    final prefs = await _instance();
    if (!await prefs.setString(keyAppLockRelockPolicy, policy.name)) {
      throw const KeyStorageException('保存自动锁定策略失败');
    }
  }

  Future<void> saveThemeMode(AppThemeMode mode) async {
    final prefs = await _instance();
    if (!await prefs.setString(keyThemeMode, mode.name)) {
      throw const KeyStorageException('保存主题配色失败');
    }
  }

  Future<void> saveShowHiddenFiles(bool show) async {
    final prefs = await _instance();
    if (!await prefs.setBool(keyShowHiddenFiles, show)) {
      throw const KeyStorageException('保存隐藏文件开关失败');
    }
  }

  Future<void> saveViewMode(DriveViewMode mode) async {
    final prefs = await _instance();
    if (!await prefs.setString(keyViewMode, mode.name)) {
      throw const KeyStorageException('保存视图模式失败');
    }
  }

  Future<void> saveSort(DriveSortField field, bool ascending) async {
    final prefs = await _instance();
    if (!await prefs.setString(keySortField, field.name)) {
      throw const KeyStorageException('保存排序字段失败');
    }
    if (!await prefs.setBool(keySortAscending, ascending)) {
      throw const KeyStorageException('保存排序方向失败');
    }
  }

  Future<void> saveOnboardingCompleted(bool completed) async {
    final prefs = await _instance();
    if (!await prefs.setBool(keyOnboardingCompleted, completed)) {
      throw const KeyStorageException('保存初始化完成标记失败');
    }
  }

  Future<List<String>> loadCachedLanEndpoints() async {
    final prefs = await _instance();
    return prefs.getStringList(keyCachedLanEndpoints) ?? const <String>[];
  }

  Future<void> saveCachedLanEndpoints(List<String> endpoints) async {
    final prefs = await _instance();
    if (!await prefs.setStringList(keyCachedLanEndpoints, endpoints)) {
      throw const KeyStorageException('保存局域网候选地址失败');
    }
  }

  Future<List<String>> loadSyncedLanEndpoints() async {
    final prefs = await _instance();
    return prefs.getStringList(keySyncedLanEndpoints) ?? const <String>[];
  }

  Future<void> saveSyncedLanEndpoints(List<String> endpoints) async {
    final prefs = await _instance();
    if (!await prefs.setStringList(keySyncedLanEndpoints, endpoints)) {
      throw const KeyStorageException('保存已同步局域网地址记录失败');
    }
  }

  Future<String?> loadPqcServerSpkiSha256() async {
    final prefs = await _instance();
    final val = _readTrustRecord(prefs).pqcServerSpkiSha256;
    return val.isNotEmpty ? val : null;
  }

  Future<void> savePqcServerSpkiSha256(String hex64) async {
    final prefs = await _instance();
    await _writeTrustBundle(prefs, pqcServerSpkiSha256: hex64);
  }

  Future<String?> loadPqcServerMldsa65Sha256() async {
    final prefs = await _instance();
    final val = _readTrustRecord(prefs).pqcServerMldsa65Sha256;
    return val.isNotEmpty ? val : null;
  }

  Future<void> savePqcServerMldsa65Sha256(String hex64) async {
    final prefs = await _instance();
    await _writeTrustBundle(prefs, pqcServerMldsa65Sha256: hex64);
  }

  Future<String?> loadPqcWanEndpoint() async {
    final prefs = await _instance();
    final val = _readTrustRecord(prefs).pqcWanEndpoint;
    return val.isNotEmpty ? val : null;
  }

  Future<void> savePqcWanEndpoint(String endpoint) async {
    final prefs = await _instance();
    await _writeTrustBundle(prefs, pqcWanEndpoint: endpoint);
  }

  Future<String?> loadLastDownloadTreeUri() async {
    final prefs = await _instance();
    final val = prefs.getString(keyLastDownloadTreeUri)?.trim() ?? '';
    return val.isNotEmpty ? val : null;
  }

  Future<void> saveLastDownloadTreeUri(String treeUri) async {
    final prefs = await _instance();
    final trimmed = treeUri.trim();
    if (trimmed.isEmpty) return;
    if (!await prefs.setString(keyLastDownloadTreeUri, trimmed)) {
      throw const KeyStorageException('保存默认下载目录失败');
    }
  }
}
