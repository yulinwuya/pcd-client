import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/core/crypto/pqc_key_id.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/device_keys_page.dart';
import 'package:sftp_cloud_drive/features/pairing/data/device_security_bridge.dart';
import 'package:sftp_cloud_drive/features/pairing/domain/weblogin_payload.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/web_login_flow.dart';
import 'package:sftp_cloud_drive/features/pairing/presentation/widgets/web_login_confirm_sheet.dart';

import '../support/fake_drive_gateway_adapter.dart';

final class _RecordingSecurityBridge implements DeviceSecurityBridge {
  QrScanOutcome nextOutcome = const QrScanOutcome.cancelled();
  Future<QrScanOutcome> Function()? onScan;
  String? lastTitle;
  String? lastHint;
  String? lastPasteButtonText;

  @override
  Future<void> setFlagSecure(bool enabled) async {}

  @override
  Future<QrScanOutcome> scanQrCode({
    String? title,
    String? hint,
    String? pasteButtonText,
  }) async {
    lastTitle = title;
    lastHint = hint;
    lastPasteButtonText = pasteButtonText;
    final handler = onScan;
    if (handler != null) return handler();
    return nextOutcome;
  }

  @override
  Future<void> copySensitiveText(
    String text, {
    String label = 'pairing_link',
  }) async {}
}

final class _SpkiFakeGateway extends FakeDriveGatewayAdapter {
  _SpkiFakeGateway({
    super.principal,
    super.deviceKeys,
    required this.verifiedSpki,
  });

  String verifiedSpki;
  bool connectedOverride = true;

  @override
  GatewayRouteSnapshot get routeSnapshot => connectedOverride
      ? super.routeSnapshot
      : const GatewayRouteSnapshot(
          state: GatewayConnectionState.disconnected,
          epoch: 2,
        );

  @override
  PinnedPqChannel? get activeChannel => connectedOverride
      ? PinnedPqChannel(
          endpoint: '192.168.1.20:8443',
          routeKind: PqRouteKind.lanDirect,
          verifiedSpkiSha256: verifiedSpki,
          serverMldsa65Sha256: 'b' * 64,
          negotiatedKexGroup: 'X25519MLKEM768',
          negotiatedKexGroupId: 0x11ec,
          protocolVersion: 'TLSv1_3',
          serverMldsaVerified: true,
          sessionHandle: 1,
        )
      : null;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final spki = 'a' * 64;
  final wrongSpki = 'c' * 64;
  final edPubBytes = Uint8List.fromList(List<int>.generate(32, (i) => i + 11));
  final edPubStdB64 = base64Encode(edPubBytes);
  final webUri = WebLoginPayload.encodeUri(
    ed25519Pub32: edPubBytes,
    serverSpkiSha256: spki,
  );
  final wrongSpkiUri = WebLoginPayload.encodeUri(
    ed25519Pub32: edPubBytes,
    serverSpkiSha256: wrongSpki,
  );
  final appEdBytes = Uint8List.fromList(List<int>.filled(32, 0x21));
  final appMlBytes = Uint8List.fromList(List<int>.filled(kMldsa65PubKeyBytes, 0x22));
  final appKeyId = computeDeviceKeyIdFromPubs(
    ed25519PubRaw: appEdBytes,
    mldsa65PubRaw: appMlBytes,
  );

  testWidgets(
      'WebLoginConfirmSheet defaults to single + web_upload and submits 44-char std Base64',
      (tester) async {
    final payload = WebLoginPayload.parseUri(webUri);
    Map<String, String>? captured;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (ctx) => ElevatedButton(
              onPressed: () => showWebLoginConfirmSheet(
                ctx,
                payload: payload,
                now: DateTime(2026, 12, 29, 21, 30),
                onAuthorize: ({
                  required String keyLabel,
                  required String ed25519PubB64,
                  required String scope,
                  required String ttlMode,
                }) async {
                  captured = <String, String>{
                    'key_label': keyLabel,
                    'ed25519_pub': ed25519PubB64,
                    'scope': scope,
                    'ttl_mode': ttlMode,
                  };
                  return DeviceKeyRecord(
                    keyId: payload.keyId,
                    keyLabel: keyLabel,
                    ed25519PubB64: ed25519PubB64,
                    mldsa65PubB64: null,
                    createdUnixMs: 1700000000000,
                    keyKind: kWebEd25519KeyKind,
                    scope: scope,
                    ttlMode: ttlMode,
                  );
                },
              ),
              child: const Text('打开弹窗'),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('打开弹窗'));
    await tester.pumpAndSettle();

    // Default label + default option descriptions visible.
    final labelField =
        tester.widget<TextField>(find.byKey(const Key('web_login_label_field')));
    expect(labelField.controller?.text, '网页端 (21:30)');
    expect(find.text('单次有效'), findsOneWidget);
    expect(find.text('仅上传至 /Inbox'), findsOneWidget);

    await tester.tap(find.byKey(const Key('confirm_web_login_button')));
    await tester.pumpAndSettle();

    expect(captured, isNotNull);
    expect(captured!['key_label'], '网页端 (21:30)');
    expect(captured!['ed25519_pub'], edPubStdB64);
    expect(captured!['ed25519_pub']!.length, 44);
    expect(captured!['scope'], kWebUploadKeyScope);
    expect(captured!['ttl_mode'], kSingleKeyTtlMode);
  });

  testWidgets(
      'startWebLoginFlow passes custom scanner copy, blocks mismatched SPKI, and supports persistent + web_rw',
      (tester) async {
    final bridge = _RecordingSecurityBridge()
      ..nextOutcome = QrScanOutcome.scanned(wrongSpkiUri);
    final gateway = _SpkiFakeGateway(
      verifiedSpki: spki,
      principal: AuthPrincipal(
        keyId: appKeyId,
        keyLabel: 'Phone',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
    );
    addTearDown(gateway.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          driveGatewayAdapterProvider.overrideWithValue(gateway),
          deviceSecurityBridgeProvider.overrideWithValue(bridge),
        ],
        child: MaterialApp(
          home: Scaffold(
            body: Consumer(
              builder: (ctx, ref, _) => ElevatedButton(
                onPressed: () => startWebLoginFlow(
                  ctx,
                  ref,
                  now: DateTime(2026, 12, 29, 21, 45),
                ),
                child: const Text('扫码登录'),
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // 1. Mismatched SPKI blocked locally before any server call.
    await tester.tap(find.text('扫码登录'));
    await tester.pumpAndSettle();

    expect(bridge.lastTitle, '扫码登录网页');
    expect(bridge.lastHint, '将取景框对准电脑网页上的登录二维码');
    expect(bridge.lastPasteButtonText, '改为粘贴登录链接');
    expect(find.text(kWebLoginSpkiMismatchMessage), findsOneWidget);
    expect(gateway.addedWebKeys, isEmpty);

    await tester.tap(find.byKey(const Key('web_login_blocked_ok_button')));
    await tester.pumpAndSettle();

    // 2. Mid-scan disconnect is caught immediately after scan returns.
    bridge.onScan = () async {
      gateway.connectedOverride = false;
      return QrScanOutcome.scanned(webUri);
    };
    await tester.tap(find.text('扫码登录'));
    await tester.pumpAndSettle();
    expect(find.textContaining('连接已断开'), findsOneWidget);
    expect(gateway.addedWebKeys, isEmpty);
    await tester.tap(find.byKey(const Key('web_login_blocked_ok_button')));
    await tester.pumpAndSettle();

    // 3. Mid-scan server SPKI switch is caught immediately before showing sheet.
    gateway.connectedOverride = true;
    bridge.onScan = () async {
      gateway.verifiedSpki = wrongSpki;
      return QrScanOutcome.scanned(webUri);
    };
    await tester.tap(find.text('扫码登录'));
    await tester.pumpAndSettle();
    expect(find.text(kWebLoginSpkiMismatchMessage), findsOneWidget);
    expect(find.byKey(const Key('confirm_web_login_button')), findsNothing);
    expect(gateway.addedWebKeys, isEmpty);
    await tester.tap(find.byKey(const Key('web_login_blocked_ok_button')));
    await tester.pumpAndSettle();

    // 4. Paste fallback with trimmed valid URI, switch to persistent + web_rw + custom label.
    gateway.verifiedSpki = spki;
    bridge.onScan = null;
    bridge.nextOutcome = const QrScanOutcome.pasteFallback();
    await tester.tap(find.text('扫码登录'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const Key('paste_web_login_uri_field')),
      '  $webUri\n',
    );
    await tester.tap(find.byKey(const Key('submit_paste_web_login_uri_button')));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('web_login_label_field')),
      'Office-Browser',
    );
    await tester.ensureVisible(find.byKey(const Key('web_login_ttl_persistent')));
    await tester.tap(find.byKey(const Key('web_login_ttl_persistent')));
    await tester.ensureVisible(find.byKey(const Key('web_login_scope_rw')));
    await tester.tap(find.byKey(const Key('web_login_scope_rw')));
    await tester.ensureVisible(find.byKey(const Key('confirm_web_login_button')));
    await tester.tap(find.byKey(const Key('confirm_web_login_button')));
    await tester.pumpAndSettle();

    expect(gateway.addedWebKeys, hasLength(1));
    expect(gateway.addedWebKeys.single, <String, String>{
      'key_kind': kWebEd25519KeyKind,
      'key_label': 'Office-Browser',
      'ed25519_pub': edPubStdB64,
      'scope': kWebRwKeyScope,
      'ttl_mode': kPersistentKeyTtlMode,
    });
  });

  testWidgets(
      'DeviceKeysPage lists app and web keys separately, never marks web key as self, and revokes web key cleanly',
      (tester) async {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final webUploadKeyId = computeWebKeyId(ed25519PubRaw: edPubBytes);
    final webRwBytes = Uint8List.fromList(List<int>.generate(32, (i) => i + 50));
    final webRwKeyId = computeWebKeyId(ed25519PubRaw: webRwBytes);

    final gateway = _SpkiFakeGateway(
      verifiedSpki: spki,
      // Deliberately set currentPrincipal.keyId equal to webUploadKeyId to assert
      // a web key is NEVER misidentified as the current device key.
      principal: AuthPrincipal(
        keyId: webUploadKeyId,
        keyLabel: 'Phone',
        spkiVerified: true,
        sessionExpiresUnixMs: nowMs + 600000,
      ),
      deviceKeys: <DeviceKeyRecord>[
        DeviceKeyRecord(
          keyId: appKeyId,
          keyLabel: 'My-Phone',
          ed25519PubB64: base64Encode(appEdBytes),
          mldsa65PubB64: base64Encode(appMlBytes),
          createdUnixMs: nowMs - 60000,
        ),
        DeviceKeyRecord(
          keyId: webUploadKeyId,
          keyLabel: '网页端 (21:10)',
          ed25519PubB64: edPubStdB64,
          mldsa65PubB64: null,
          createdUnixMs: nowMs - 30000,
          keyKind: kWebEd25519KeyKind,
          scope: kWebUploadKeyScope,
          ttlMode: kSingleKeyTtlMode,
          expiresUnixMs: nowMs + const Duration(hours: 6).inMilliseconds,
        ),
        DeviceKeyRecord(
          keyId: webRwKeyId,
          keyLabel: 'Home-PC',
          ed25519PubB64: base64Encode(webRwBytes),
          mldsa65PubB64: null,
          createdUnixMs: nowMs - 10000,
          keyKind: kWebEd25519KeyKind,
          scope: kWebRwKeyScope,
          ttlMode: kPersistentKeyTtlMode,
        ),
      ],
    );
    addTearDown(gateway.dispose);

    // Default includeWeb=false excludes web keys for pairing compatibility.
    expect((await gateway.listDeviceKeys()).map((k) => k.keyId), [appKeyId]);
    gateway.listDeviceKeysIncludeWebCalls.clear();

    tester.view.physicalSize = const Size(360, 1200);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
        child: const MaterialApp(home: DeviceKeysPage()),
      ),
    );
    await tester.pumpAndSettle();

    expect(gateway.listDeviceKeysIncludeWebCalls, contains(true));
    expect(find.byKey(const Key('scan_web_login_button')), findsOneWidget);
    expect(find.text('客户端设备密钥（完整权限）'), findsOneWidget);
    expect(find.text('已授权网页密钥'), findsOneWidget);
    expect(find.text('My-Phone'), findsOneWidget);
    expect(find.text('网页端 (21:10)'), findsOneWidget);
    expect(find.text('仅上传 /Inbox'), findsOneWidget);
    expect(find.text('单次有效'), findsOneWidget);
    expect(find.textContaining('到期时间：'), findsOneWidget);
    expect(find.text('Home-PC'), findsOneWidget);
    expect(find.text('读写管理'), findsOneWidget);
    expect(find.text('长期有效'), findsOneWidget);
    expect(find.text('当前设备'), findsNothing);

    // Revoke single web key: dialog says revoke web key and never mentions last key.
    await tester.tap(find.byKey(Key('delete_device_key_$webUploadKeyId')));
    await tester.pumpAndSettle();
    expect(find.text('确认吊销网页密钥？'), findsOneWidget);
    expect(find.textContaining('最后一把密钥'), findsNothing);
    await tester.tap(find.byKey(const Key('confirm_delete_device_key_button')));
    await tester.pumpAndSettle();

    expect(gateway.deletedKeyIds, contains(webUploadKeyId));
    expect(find.text('网页端 (21:10)'), findsNothing);
    expect(find.text('Home-PC'), findsOneWidget);

    // Deleting the sole remaining app_pqc key while a web key still exists MUST warn!
    await tester.tap(find.byKey(Key('delete_device_key_$appKeyId')));
    await tester.pumpAndSettle();
    expect(find.textContaining('最后一把密钥'), findsOneWidget);
    await tester.tap(find.text('取消'));
    await tester.pumpAndSettle();
  });
}
