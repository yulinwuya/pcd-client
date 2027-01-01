import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sftp_cloud_drive/core/errors/app_errors.dart';
import 'package:sftp_cloud_drive/core/models/drive_gateway_models.dart';
import 'package:sftp_cloud_drive/core/models/remote_file_entry.dart';
import 'package:sftp_cloud_drive/features/connection/application/connection_controller.dart';
import 'package:sftp_cloud_drive/features/gateway/data/pqc_drive_gateway_adapter.dart';
import 'package:sftp_cloud_drive/features/gateway_panels/presentation/server_tasks_view.dart';
import 'package:sftp_cloud_drive/features/transfer/application/transfer_controller.dart';
import 'package:sftp_cloud_drive/features/transfer/data/download_directory_bridge.dart';
import 'package:sftp_cloud_drive/features/transfer/domain/transfer_task.dart';
import 'package:sftp_cloud_drive/features/transfer/presentation/transfer_page.dart';

import '../support/fake_drive_gateway_adapter.dart';

final class _UploadRaceGateway extends FakeDriveGatewayAdapter {
  _UploadRaceGateway({super.initialSnapshot});

  final List<String?> seenExistingUploadIds = <String?>[];
  int uploadCallCount = 0;
  int nextUploadSeq = 1;
  Completer<void>? chunkGate;
  bool throwIoAfterGate = false;
  bool failOnceWithUploadId = false;

  @override
  Future<int> uploadFileWithResume({
    required File localFile,
    required String targetPath,
    required String identityKey,
    int chunkBytes = 4 * 1024 * 1024,
    String? existingUploadId,
    bool allowInitialResume = false,
    String? expectedSourceSha256Hex,
    void Function(String uploadId)? onUploadIdAssigned,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    uploadCallCount++;
    seenExistingUploadIds.add(existingUploadId);
    final uploadId = (nextUploadSeq++).toString().padLeft(32, 'a');
    onUploadIdAssigned?.call(uploadId);
    onProgress?.call(128, 256);

    if (failOnceWithUploadId) {
      failOnceWithUploadId = false;
      throw const PqcCoreException(
        errorCode: 'IO_ERROR',
        message: 'simulated transient upload failure',
      );
    }

    if (chunkGate != null) {
      await chunkGate!.future;
    }

    if (throwIoAfterGate) {
      throw const PqcCoreException(
        errorCode: 'IO_ERROR',
        message: 'race error during cancel',
      );
    }
    if (isCancelled?.call() == true) {
      await deleteTask(uploadId);
      throw const TransferCancelledException();
    }
    onProgress?.call(256, 256);
    return 256;
  }
}

void main() {
  late Directory tmpDir;
  late File sampleFile;

  setUp(() async {
    tmpDir = await Directory.systemTemp.createTemp('transfer_cancel_test_');
    sampleFile = File('${tmpDir.path}${Platform.pathSeparator}payload.bin');
    await sampleFile.writeAsBytes(List<int>.filled(256, 7));
  });

  tearDown(() async {
    if (await tmpDir.exists()) {
      await tmpDir.delete(recursive: true);
    }
  });

  test('TransferTask getters preserve isActive/isFinished and expose actionable/history views', () {
    TransferTask task(TransferStatus status) => TransferTask(
          id: status.name,
          direction: TransferDirection.upload,
          fileName: 'a.bin',
          remotePath: '/a.bin',
          localPath: '/tmp/a.bin',
          totalBytes: 10,
          transferredBytes: 5,
          speedBytesPerSecond: 0,
          status: status,
          createdAt: DateTime(2026),
        );

    expect(task(TransferStatus.failed).isActive, isFalse);
    expect(task(TransferStatus.failed).isFinished, isTrue);
    expect(task(TransferStatus.failed).isActionableLocal, isTrue);
    expect(task(TransferStatus.failed).isHistoryRecord, isFalse);
    expect(task(TransferStatus.cancelled).isActionableLocal, isFalse);
    expect(task(TransferStatus.cancelled).isHistoryRecord, isTrue);
    expect(task(TransferStatus.completed).isHistoryRecord, isTrue);
  });

  test('failed upload cancel deletes remote uploadId, clears metadata, double-cancel preserves completed, and retry resets bytes and uploadId', () async {
    final gateway = _UploadRaceGateway()..failOnceWithUploadId = true;
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);

    final ctrl = container.read(transferControllerProvider.notifier);
    await ctrl.enqueueUpload(
      localPath: sampleFile.path,
      targetRemoteDir: '/',
      expectedIdentityKey: 'test-identity',
    );
    await Future<void>.delayed(const Duration(milliseconds: 80));

    final failed = container.read(transferControllerProvider).single;
    expect(failed.status, TransferStatus.failed);
    expect(failed.serverUploadId, isNotNull);
    final oldUploadId = failed.serverUploadId!;

    ctrl.cancelTask(failed.id);
    await Future<void>.delayed(const Duration(milliseconds: 50));

    final cancelled = container.read(transferControllerProvider).single;
    expect(cancelled.status, TransferStatus.cancelled);
    expect(cancelled.serverUploadId, isNull);
    expect(cancelled.uploadSourceSha256Hex, isNull);
    expect(cancelled.errorMessage, isNull);
    expect(cancelled.transferredBytes, 0);
    expect(gateway.deletedTaskIds, contains(oldUploadId));

    ctrl.retryOrResumeTask(failed.id);
    await Future<void>.delayed(const Duration(milliseconds: 80));

    final completed = container.read(transferControllerProvider).single;
    expect(completed.status, TransferStatus.completed);
    expect(gateway.seenExistingUploadIds.last, isNull);
    expect(gateway.uploadCallCount, 2);

    ctrl.cancelTask(completed.id);
    expect(container.read(transferControllerProvider).single.status, TransferStatus.completed);
  });

  test('running upload exception racing with cancel stays cancelled and cleans server uploadId', () async {
    final gate = Completer<void>();
    final gateway = _UploadRaceGateway()
      ..chunkGate = gate
      ..throwIoAfterGate = true;
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);

    final ctrl = container.read(transferControllerProvider.notifier);
    await ctrl.enqueueUpload(
      localPath: sampleFile.path,
      targetRemoteDir: '/',
      expectedIdentityKey: 'test-identity',
    );
    await Future<void>.delayed(const Duration(milliseconds: 50));

    final running = container.read(transferControllerProvider).single;
    final uploadId = running.serverUploadId!;
    ctrl.cancelTask(running.id);
    gate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 50));

    final after = container.read(transferControllerProvider).single;
    expect(after.status, TransferStatus.cancelled);
    expect(after.serverUploadId, isNull);
    expect(gateway.deletedTaskIds.where((id) => id == uploadId).length, 1);
  });

  test('removing cancelled app-owned staged upload deletes staged file', () async {
    final staged = File('${tmpDir.path}${Platform.pathSeparator}staged_share.bin');
    await staged.writeAsBytes(List<int>.filled(64, 9));
    final gateway = _UploadRaceGateway()..failOnceWithUploadId = true;
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);

    final ctrl = container.read(transferControllerProvider.notifier);
    await ctrl.enqueueUpload(
      localPath: staged.path,
      targetRemoteDir: '/',
      deleteLocalSourceOnFinish: true,
      expectedIdentityKey: 'test-identity',
    );
    await Future<void>.delayed(const Duration(milliseconds: 80));
    final failed = container.read(transferControllerProvider).single;
    ctrl.cancelTask(failed.id);
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(await staged.exists(), isTrue);

    ctrl.removeHistoryTask(failed.id);
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(await staged.exists(), isFalse);
  });

  test('empty identityKey fails closed on enqueue without starting upload or deleteTask', () async {
    final gateway = _UploadRaceGateway(
      initialSnapshot: const GatewayRouteSnapshot(
        state: GatewayConnectionState.lanDirect,
        epoch: 1,
        activeEndpoint: '127.0.0.1:8443',
        identityKey: '',
        negotiatedKexGroup: 'X25519MLKEM768',
        spkiVerified: true,
        serverMldsaVerified: true,
        fsStrongSnapshot: true,
      ),
    );
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);

    final ctrl = container.read(transferControllerProvider.notifier);
    await expectLater(
      ctrl.enqueueUpload(
        localPath: sampleFile.path,
        targetRemoteDir: '/',
      ),
      throwsA(isA<IdentityChangedException>()),
    );
    expect(gateway.uploadCallCount, 0);
    expect(gateway.deletedTaskIds, isEmpty);
  });

  testWidgets('TransferPage keeps failed task in local tab, supports single history removal, and clears completed + cancelled together', (tester) async {
    final gateway = _UploadRaceGateway();
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);

    late String cancelId;
    late String doneId;
    await tester.runAsync(() async {
      gateway.failOnceWithUploadId = true;
      await ctrl.enqueueUpload(
        localPath: sampleFile.path,
        targetRemoteDir: '/fail',
        overrideFileName: 'fail.bin',
        expectedIdentityKey: 'test-identity',
      );
      for (var i = 0; i < 40; i++) {
        final found = container
            .read(transferControllerProvider)
            .where((t) => t.fileName == 'fail.bin' && t.status == TransferStatus.failed);
        if (found.isNotEmpty) break;
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }

      await ctrl.enqueueUpload(
        localPath: sampleFile.path,
        targetRemoteDir: '/done',
        overrideFileName: 'done.bin',
        expectedIdentityKey: 'test-identity',
      );
      for (var i = 0; i < 40; i++) {
        final found = container
            .read(transferControllerProvider)
            .where((t) => t.fileName == 'done.bin' && t.status == TransferStatus.completed);
        if (found.isNotEmpty) break;
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }

      gateway.failOnceWithUploadId = true;
      await ctrl.enqueueUpload(
        localPath: sampleFile.path,
        targetRemoteDir: '/cancel',
        overrideFileName: 'cancel.bin',
        expectedIdentityKey: 'test-identity',
      );
      for (var i = 0; i < 40; i++) {
        final found = container
            .read(transferControllerProvider)
            .where((t) => t.fileName == 'cancel.bin' && t.status == TransferStatus.failed);
        if (found.isNotEmpty) break;
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      cancelId = container
          .read(transferControllerProvider)
          .firstWhere((t) => t.fileName == 'cancel.bin')
          .id;
      doneId = container
          .read(transferControllerProvider)
          .firstWhere((t) => t.fileName == 'done.bin')
          .id;
      ctrl.cancelTask(cancelId);
      await Future<void>.delayed(const Duration(milliseconds: 20));
    });

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(home: TransferPage()),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('本机（1）'), findsOneWidget);
    expect(find.text('已完成（2）'), findsOneWidget);
    expect(find.text('fail.bin'), findsOneWidget);
    expect(find.byTooltip('取消'), findsOneWidget);
    expect(find.byTooltip('继续 / 重试'), findsOneWidget);

    await tester.tap(find.text('已完成（2）'));
    await tester.pumpAndSettle();
    expect(find.byKey(Key('remove_history_task_$cancelId')), findsOneWidget);
    await tester.tap(find.byKey(Key('remove_history_task_$cancelId')));
    await tester.pumpAndSettle();
    expect(find.byKey(Key('remove_history_task_$cancelId')), findsNothing);
    expect(find.byKey(Key('remove_history_task_$doneId')), findsOneWidget);

    await tester.tap(find.byKey(const Key('clear_history_tasks_button')));
    await tester.pumpAndSettle();
    expect(find.text('已完成（0）'), findsOneWidget);
    expect(find.text('本机（1）'), findsOneWidget);
  });

  testWidgets('ServerTasksView hides invalid buttons and surfaces 409 conflict message on delete', (tester) async {
    final uploadId = '1' * 32;
    final failedDlId = '2' * 32;
    final activeDlId = '3' * 32;
    final gateway = FakeDriveGatewayAdapter(
      principal: AuthPrincipal(
        keyId: 'a' * 32,
        keyLabel: 'phone-a',
        spkiVerified: true,
        sessionExpiresUnixMs: DateTime.now().millisecondsSinceEpoch + 600000,
      ),
      tasks: <ServerTaskRecord>[
        ServerTaskRecord(
          taskId: uploadId,
          taskKind: ServerTaskKind.clientUpload,
          keyId: 'a' * 32,
          keyLabel: 'phone-a',
          targetPath: '/Uploads/big.mp4',
          totalBytes: 1000,
          transferredBytes: 200,
          chunkBytes: 4 * 1024 * 1024,
          status: ServerTaskStatus.active,
          updatedUnixMs: 1798450000000,
        ),
        ServerTaskRecord(
          taskId: failedDlId,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: 'b' * 32,
          keyLabel: 'tablet-b',
          targetPath: '/Downloads/bad.iso',
          totalBytes: 2000,
          transferredBytes: 100,
          status: ServerTaskStatus.failed,
          updatedUnixMs: 1798450000000,
        ),
        ServerTaskRecord(
          taskId: activeDlId,
          taskKind: ServerTaskKind.offlineDownload,
          keyId: 'b' * 32,
          keyLabel: 'tablet-b',
          targetPath: '/Downloads/ok.iso',
          totalBytes: 2000,
          transferredBytes: 500,
          status: ServerTaskStatus.active,
          updatedUnixMs: 1798450000000,
        ),
      ],
    )..deleteTaskError = const PqcCoreException(
        errorCode: 'HTTP_409',
        message: 'conflict',
        httpStatus: 409,
      );
    addTearDown(gateway.dispose);

    await tester.pumpWidget(
      ProviderScope(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
        child: const MaterialApp(home: Scaffold(body: ServerTasksView())),
      ),
    );
    await tester.pump(const Duration(milliseconds: 100));
    await tester.pump(const Duration(milliseconds: 100));

    expect(
      find.text('分片上传未完成（需在原发起设备继续，或点击下方清理残留）'),
      findsOneWidget,
    );
    expect(find.byKey(Key('pause_server_task_$uploadId')), findsNothing);
    expect(find.byKey(Key('resume_server_task_$uploadId')), findsNothing);
    expect(find.byKey(Key('resume_server_task_$failedDlId')), findsNothing);
    expect(find.byKey(Key('pause_server_task_$activeDlId')), findsOneWidget);

    await tester.tap(find.byKey(Key('delete_server_task_$uploadId')));
    await tester.pump(const Duration(milliseconds: 100));
    await tester.tap(find.byKey(const Key('confirm_delete_server_task_button')));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('任务正在提交合并，请稍后重试'), findsOneWidget);
  });

  test('cancelling failed download A preserves staging files owned by running same-path download B', () async {
    final dlGate = Completer<void>();
    final gateway = _DownloadOwnershipGateway(dlGate: dlGate);
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);

    final entry = RemoteFileEntry(
      name: 'shared.bin',
      fullPath: '/shared.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-1-128-100-100"',
    );
    gateway.failOnce = true;
    await ctrl.enqueueDownload(entry, expectedIdentityKey: 'test-identity');
    await Future<void>.delayed(const Duration(milliseconds: 60));
    final failedA = container.read(transferControllerProvider).single;
    expect(failedA.status, TransferStatus.failed);

    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: File(failedA.localPath),
      remotePath: failedA.remotePath,
      identityKey: failedA.identityKey,
    );
    await staging.partFile.parent.create(recursive: true);
    await staging.partFile.writeAsBytes(List<int>.filled(16, 1));
    await staging.metaFile.writeAsString(
      '{"identity_key":"${failedA.identityKey}","remote_path":"${failedA.remotePath}"}',
    );

    await ctrl.enqueueDownload(entry, expectedIdentityKey: 'test-identity');
    await Future<void>.delayed(const Duration(milliseconds: 40));
    ctrl.cancelTask(failedA.id);
    await Future<void>.delayed(const Duration(milliseconds: 40));

    expect(await staging.partFile.exists(), isTrue);
    expect(await staging.metaFile.exists(), isTrue);
    dlGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 40));
  });

  test('changed-source retry cleans up superseded remote uploadId', () async {
    final gateway = _UploadRaceGateway()..failOnceWithUploadId = true;
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);

    await ctrl.enqueueUpload(
      localPath: sampleFile.path,
      targetRemoteDir: '/',
      expectedIdentityKey: 'test-identity',
    );
    await Future<void>.delayed(const Duration(milliseconds: 60));
    final failed = container.read(transferControllerProvider).single;
    final oldId = failed.serverUploadId!;

    await sampleFile.writeAsBytes(List<int>.filled(256, 42));
    ctrl.retryOrResumeTask(failed.id);
    await Future<void>.delayed(const Duration(milliseconds: 80));

    expect(gateway.deletedTaskIds, contains(oldId));
  });

  test('pause-to-cancel race removes deterministic .part and .meta.json when stagingPath is null', () async {
    final pauseGate = Completer<void>();
    final gateway = _PauseCancelDownloadGateway(pauseGate: pauseGate);
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);

    final entry = RemoteFileEntry(
      name: 'paused_cancel.bin',
      fullPath: '/paused_cancel.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-9-128-100-100"',
    );
    await ctrl.enqueueDownload(entry, expectedIdentityKey: 'test-identity');
    await Future<void>.delayed(const Duration(milliseconds: 30));
    final task = container.read(transferControllerProvider).single;
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: File(task.localPath),
      remotePath: task.remotePath,
      identityKey: task.identityKey,
    );
    await staging.partFile.parent.create(recursive: true);
    await staging.partFile.writeAsBytes(List<int>.filled(32, 9));
    await staging.metaFile.writeAsString(
      '{"identity_key":"${task.identityKey}","remote_path":"${task.remotePath}"}',
    );

    ctrl.cancelTask(task.id);
    pauseGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 60));

    final updated = container.read(transferControllerProvider).single;
    expect(updated.status, TransferStatus.cancelled);
    expect(await staging.partFile.exists(), isFalse);
    expect(await staging.metaFile.exists(), isFalse);
  });

  test('gateway rebuild while transfers run resets concurrency slot accounting', () async {
    final oldGate = Completer<void>();
    final newGate = Completer<void>();
    var activeGateway = _BlockingUploadGateway(gate: oldGate);
    final gatewayNotifier = ValueNotifier<FakeDriveGatewayAdapter>(activeGateway);
    final container = ProviderContainer(
      overrides: [
        driveGatewayAdapterProvider.overrideWith((ref) {
          void listener() => ref.invalidateSelf();
          gatewayNotifier.addListener(listener);
          ref.onDispose(() => gatewayNotifier.removeListener(listener));
          return gatewayNotifier.value;
        }),
      ],
    );
    addTearDown(container.dispose);
    addTearDown(gatewayNotifier.dispose);

    final ctrl1 = container.read(transferControllerProvider.notifier);
    await ctrl1.enqueueUpload(
      localPath: sampleFile.path,
      targetRemoteDir: '/',
      overrideFileName: 'a.bin',
      expectedIdentityKey: 'test-identity',
    );
    await ctrl1.enqueueUpload(
      localPath: sampleFile.path,
      targetRemoteDir: '/',
      overrideFileName: 'b.bin',
      expectedIdentityKey: 'test-identity',
    );
    await Future<void>.delayed(const Duration(milliseconds: 30));

    activeGateway = _BlockingUploadGateway(gate: newGate);
    gatewayNotifier.value = activeGateway;
    await Future<void>.delayed(const Duration(milliseconds: 20));
    final ctrl2 = container.read(transferControllerProvider.notifier);
    await ctrl2.enqueueUpload(
      localPath: sampleFile.path,
      targetRemoteDir: '/',
      overrideFileName: 'c.bin',
      expectedIdentityKey: 'test-identity',
    );
    await Future<void>.delayed(const Duration(milliseconds: 40));

    expect(
      container.read(transferControllerProvider).single.status,
      TransferStatus.running,
    );
    oldGate.complete();
    newGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 40));
  });

  test('cross-provider rebuild serializes replacement download until prior SAF export finishes', () async {
    final oldExportEntered = Completer<void>();
    final oldExportRelease = Completer<void>();
    final newDlEntered = Completer<void>();
    final bridge = _GatedDownloadBridge(
      oldExportEntered: oldExportEntered,
      oldExportRelease: oldExportRelease,
    );
    final gatewayNotifier = ValueNotifier<FakeDriveGatewayAdapter>(
      _ExportBarrierGateway(newDlEntered: newDlEntered),
    );
    final container = ProviderContainer(
      overrides: [
        downloadDirectoryBridgeProvider.overrideWithValue(bridge),
        driveGatewayAdapterProvider.overrideWith((ref) {
          void listener() => ref.invalidateSelf();
          gatewayNotifier.addListener(listener);
          ref.onDispose(() => gatewayNotifier.removeListener(listener));
          return gatewayNotifier.value;
        }),
      ],
    );
    addTearDown(container.dispose);
    addTearDown(gatewayNotifier.dispose);

    const dest = DownloadDestination(
      uriOrPath: 'content://tree/test',
      displayName: 'TestTree',
      isSafTree: true,
    );
    final entry = RemoteFileEntry(
      name: 'saf_barrier.bin',
      fullPath: '/saf_barrier.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-10-128-100-100"',
    );
    final ctrl1 = container.read(transferControllerProvider.notifier);
    await ctrl1.enqueueDownload(
      entry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    await oldExportEntered.future;

    // Rebuild TransferController while old SAF export still owns staging file.
    gatewayNotifier.value = _ExportBarrierGateway(
      newDlEntered: newDlEntered,
      isSecond: true,
    );
    await Future<void>.delayed(const Duration(milliseconds: 20));
    final ctrl2 = container.read(transferControllerProvider.notifier);
    await ctrl2.enqueueDownload(
      entry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(newDlEntered.isCompleted, isFalse);

    oldExportRelease.complete();
    await newDlEntered.future;
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(container.read(transferControllerProvider).single.status, TransferStatus.completed);
  });

  test('cancelled download waiting on prior SAF export wakes immediately without stalling slot', () async {
    final oldExportEntered = Completer<void>();
    final oldExportRelease = Completer<void>();
    final newDlEntered = Completer<void>();
    final bridge = _GatedDownloadBridge(
      oldExportEntered: oldExportEntered,
      oldExportRelease: oldExportRelease,
    );
    final gatewayNotifier = ValueNotifier<FakeDriveGatewayAdapter>(
      _ExportBarrierGateway(newDlEntered: newDlEntered),
    );
    final container = ProviderContainer(
      overrides: [
        downloadDirectoryBridgeProvider.overrideWithValue(bridge),
        driveGatewayAdapterProvider.overrideWith((ref) {
          void listener() => ref.invalidateSelf();
          gatewayNotifier.addListener(listener);
          ref.onDispose(() => gatewayNotifier.removeListener(listener));
          return gatewayNotifier.value;
        }),
      ],
    );
    addTearDown(container.dispose);
    addTearDown(gatewayNotifier.dispose);

    const dest = DownloadDestination(
      uriOrPath: 'content://tree/test',
      displayName: 'TestTree',
      isSafTree: true,
    );
    final entry = RemoteFileEntry(
      name: 'saf_cancel_wait.bin',
      fullPath: '/saf_cancel_wait.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-10-128-100-100"',
    );
    final ctrl1 = container.read(transferControllerProvider.notifier);
    await ctrl1.enqueueDownload(
      entry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    await oldExportEntered.future;

    final blockerGate = Completer<void>();
    final ctrl2Gw = _ExportBarrierGateway(
      newDlEntered: newDlEntered,
      isSecond: true,
      blockerGate: blockerGate,
    );
    gatewayNotifier.value = ctrl2Gw;
    await Future<void>.delayed(const Duration(milliseconds: 20));
    final ctrl2 = container.read(transferControllerProvider.notifier);
    await ctrl2.enqueueDownload(
      entry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    final taskId = container.read(transferControllerProvider).single.id;
    // Occupy the remaining concurrent slot (maxConcurrentTransfers == 2) with a blocker,
    // and enqueue a third independent file that can run only if the cancelled waiter frees its slot.
    final blockerEntry = RemoteFileEntry(
      name: 'slot_blocker.bin',
      fullPath: '/slot_blocker.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-blocker"',
    );
    final independentEntry = RemoteFileEntry(
      name: 'slot_reused.bin',
      fullPath: '/slot_reused.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-reused"',
    );
    await ctrl2.enqueueDownload(
      blockerEntry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    await ctrl2.enqueueDownload(
      independentEntry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    ctrl2.cancelTask(taskId);
    await Future<void>.delayed(const Duration(milliseconds: 60));
    final tasks = container.read(transferControllerProvider);
    expect(tasks.firstWhere((t) => t.id == taskId).status, TransferStatus.cancelled);
    expect(tasks.firstWhere((t) => t.remotePath == '/slot_reused.bin').status, TransferStatus.completed);
    expect(newDlEntered.isCompleted, isFalse);

    blockerGate.complete();
    oldExportRelease.complete();
    await Future<void>.delayed(const Duration(milliseconds: 40));
  });

  test('controller retries cancelled download using HEAD-established SHA-256 after metadata deletion', () async {
    final established = 'c' * 64;
    final gateway = _DigestLatchGateway(establishedSha: established);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_ctrl_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);
    final entry = RemoteFileEntry(
      name: 'head_digest.bin',
      fullPath: '/head_digest.bin',
      isDirectory: false,
      sizeBytes: 64,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-strong"',
    );
    await ctrl.enqueueDownload(
      entry,
      expectedIdentityKey: 'test-identity',
      destination: DownloadDestination(
        uriOrPath: tmpDir.path,
        displayName: 'tmp',
        isSafTree: false,
      ),
    );
    await gateway.firstStarted.future;
    final task = container.read(transferControllerProvider).single;
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: File(task.stagingPath ?? task.localPath),
      remotePath: task.remotePath,
      identityKey: task.identityKey,
    );
    expect(await staging.metaFile.exists(), isTrue);
    ctrl.cancelTask(task.id);
    gateway.firstGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(container.read(transferControllerProvider).single.status, TransferStatus.cancelled);
    expect(await staging.metaFile.exists(), isFalse);
    expect(container.read(transferControllerProvider).single.expectedContentSha256Hex, established);

    ctrl.retryOrResumeTask(task.id);
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(gateway.receivedExpectedDigests, <String?>[null, established]);
    expect(container.read(transferControllerProvider).single.status, TransferStatus.completed);
  });

  test('cancelling queued download preserves existing metadata SHA-256 across retry', () async {
    final trusted = 'd' * 64;
    final blockerGate = Completer<void>();
    final gateway = _QueuedDigestRetryGateway(blockerGate: blockerGate);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_queued_sha_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);
    final dest = DownloadDestination(
      uriOrPath: tmpDir.path,
      displayName: 'tmp',
      isSafTree: false,
    );

    // Fill both transfer slots (maxConcurrentTransfers == 2).
    for (var i = 1; i <= 2; i++) {
      await ctrl.enqueueDownload(
        RemoteFileEntry(
          name: 'blk_$i.bin',
          fullPath: '/blk_$i.bin',
          isDirectory: false,
          sizeBytes: 64,
          modifiedAt: DateTime.utc(2026, 12, 27),
          snapshotReliable: true,
          strongEtag: '"blk-$i"',
        ),
        expectedIdentityKey: 'test-identity',
        destination: dest,
      );
    }

    final targetEntry = RemoteFileEntry(
      name: 'queued_sha.bin',
      fullPath: '/queued_sha.bin',
      isDirectory: false,
      sizeBytes: 64,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-strong"',
    );
    await ctrl.enqueueDownload(
      targetEntry,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    final queuedTask = container
        .read(transferControllerProvider)
        .firstWhere((t) => t.remotePath == '/queued_sha.bin');
    expect(queuedTask.status, TransferStatus.queued);

    // Seed metadata at the exact deterministic path owned by queuedTask.
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: File(queuedTask.stagingPath ?? queuedTask.localPath),
      remotePath: queuedTask.remotePath,
      identityKey: queuedTask.identityKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    await staging.metaFile.writeAsString(
      '{"identity_key":"${queuedTask.identityKey}","remote_path":"/queued_sha.bin",'
      '"expected_size":64,"snapshot_reliable":true,"strong_etag":"\\"v1-strong\\"",'
      '"content_sha256":"$trusted"}',
    );

    // Cancel while still queued; cleanup must preserve trusted digest before deleting metaFile.
    ctrl.cancelTask(queuedTask.id);
    await Future<void>.delayed(const Duration(milliseconds: 60));
    final cancelledTask = container
        .read(transferControllerProvider)
        .firstWhere((t) => t.id == queuedTask.id);
    expect(cancelledTask.status, TransferStatus.cancelled);
    expect(await staging.metaFile.exists(), isFalse);
    expect(cancelledTask.expectedContentSha256Hex, trusted);

    blockerGate.complete();
    ctrl.retryOrResumeTask(queuedTask.id);
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(gateway.targetExpectedDigests, <String?>[trusted]);
    expect(
      container
          .read(transferControllerProvider)
          .firstWhere((t) => t.id == queuedTask.id)
          .status,
      TransferStatus.completed,
    );
  });

  test('cancelling queued download keeps unreadable or malformed metadata file intact', () async {
    final blockerGate = Completer<void>();
    final gateway = _QueuedDigestRetryGateway(blockerGate: blockerGate);
    final tmpDir = await Directory.systemTemp.createTemp('pcd_keep_meta_');
    addTearDown(() async {
      if (await tmpDir.exists()) await tmpDir.delete(recursive: true);
    });
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);
    final dest = DownloadDestination(
      uriOrPath: tmpDir.path,
      displayName: 'tmp',
      isSafTree: false,
    );

    for (var i = 1; i <= 2; i++) {
      await ctrl.enqueueDownload(
        RemoteFileEntry(
          name: 'blk_$i.bin',
          fullPath: '/blk_$i.bin',
          isDirectory: false,
          sizeBytes: 64,
          modifiedAt: DateTime.utc(2026, 12, 27),
          snapshotReliable: true,
          strongEtag: '"blk-$i"',
        ),
        expectedIdentityKey: 'test-identity',
        destination: dest,
      );
    }

    await ctrl.enqueueDownload(
      RemoteFileEntry(
        name: 'corrupt_meta.bin',
        fullPath: '/corrupt_meta.bin',
        isDirectory: false,
        sizeBytes: 64,
        modifiedAt: DateTime.utc(2026, 12, 27),
        snapshotReliable: true,
        strongEtag: '"v1-strong"',
      ),
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    final queuedTask = container
        .read(transferControllerProvider)
        .firstWhere((t) => t.remotePath == '/corrupt_meta.bin');
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: File(queuedTask.stagingPath ?? queuedTask.localPath),
      remotePath: queuedTask.remotePath,
      identityKey: queuedTask.identityKey,
    );
    await staging.metaFile.parent.create(recursive: true);
    await staging.metaFile.writeAsString('{unparseable-json');

    ctrl.cancelTask(queuedTask.id);
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(await staging.metaFile.exists(), isTrue);
    expect(
      container
          .read(transferControllerProvider)
          .firstWhere((t) => t.id == queuedTask.id)
          .status,
      TransferStatus.cancelled,
    );
    blockerGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 40));
  });

  test('cancelling active SAF exports immediately frees both transfer slots and retry path barrier', () async {
    final bridge = _ImmediateCancelExportBridge();
    final gateway = _ExportBarrierGateway(newDlEntered: Completer<void>());
    final container = ProviderContainer(
      overrides: [
        downloadDirectoryBridgeProvider.overrideWithValue(bridge),
        driveGatewayAdapterProvider.overrideWithValue(gateway),
      ],
    );
    addTearDown(container.dispose);

    const dest = DownloadDestination(
      uriOrPath: 'content://tree/test',
      displayName: 'TestTree',
      isSafTree: true,
    );
    final ctrl = container.read(transferControllerProvider.notifier);
    final entry1 = RemoteFileEntry(
      name: 'hung_1.bin',
      fullPath: '/hung_1.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"h1"',
    );
    final entry2 = RemoteFileEntry(
      name: 'hung_2.bin',
      fullPath: '/hung_2.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"h2"',
    );
    await ctrl.enqueueDownload(
      entry1,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    await ctrl.enqueueDownload(
      entry2,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    await bridge.bothEntered.future.timeout(const Duration(seconds: 2));

    final initialTasks = container.read(transferControllerProvider);
    final task1 = initialTasks.firstWhere((t) => t.remotePath == '/hung_1.bin');
    final task2 = initialTasks.firstWhere((t) => t.remotePath == '/hung_2.bin');
    ctrl.cancelTask(task1.id);
    ctrl.cancelTask(task2.id);

    final deadline = DateTime.now().add(const Duration(seconds: 2));
    while (DateTime.now().isBefore(deadline)) {
      final tasks = container.read(transferControllerProvider);
      if (tasks.every((t) => t.isFinished)) break;
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(
      container
          .read(transferControllerProvider)
          .firstWhere((t) => t.id == task1.id)
          .status,
      TransferStatus.cancelled,
    );
    expect(
      container
          .read(transferControllerProvider)
          .firstWhere((t) => t.id == task2.id)
          .status,
      TransferStatus.cancelled,
    );

    // Retry the same remote path immediately after cancellation settles.
    bridge.failNext = false;
    await ctrl.enqueueDownload(
      entry1,
      expectedIdentityKey: 'test-identity',
      destination: dest,
    );
    final retryDeadline = DateTime.now().add(const Duration(seconds: 2));
    while (DateTime.now().isBefore(retryDeadline)) {
      final tasks = container.read(transferControllerProvider);
      if (tasks.any((t) => t.remotePath == '/hung_1.bin' && t.status == TransferStatus.completed)) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(
      container
          .read(transferControllerProvider)
          .any((t) => t.remotePath == '/hung_1.bin' && t.status == TransferStatus.completed),
      isTrue,
    );
  });

  test('distinct remote staging cleanup does not wait on unrelated download sharing localPath', () async {
    final longGate = Completer<void>();
    final gateway = _DistinctPathDownloadGateway(longGate: longGate);
    final container = ProviderContainer(
      overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
    );
    addTearDown(container.dispose);
    final ctrl = container.read(transferControllerProvider.notifier);

    final entryA = RemoteFileEntry(
      name: 'same_name.bin',
      fullPath: '/dir_a/same_name.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-20-128-100-100"',
    );
    final entryB = RemoteFileEntry(
      name: 'same_name.bin',
      fullPath: '/dir_b/same_name.bin',
      isDirectory: false,
      sizeBytes: 128,
      modifiedAt: DateTime.utc(2026, 12, 27),
      snapshotReliable: true,
      strongEtag: '"v1-1-21-128-100-100"',
    );
    gateway.failNext = true;
    await ctrl.enqueueDownload(entryA, expectedIdentityKey: 'test-identity');
    await Future<void>.delayed(const Duration(milliseconds: 40));
    final failedA = container.read(transferControllerProvider).single;
    final stagingA = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: File(failedA.localPath),
      remotePath: failedA.remotePath,
      identityKey: failedA.identityKey,
    );
    await stagingA.partFile.parent.create(recursive: true);
    await stagingA.partFile.writeAsBytes(List<int>.filled(16, 1));
    await stagingA.metaFile.writeAsString(
      '{"identity_key":"${failedA.identityKey}","remote_path":"${failedA.remotePath}"}',
    );

    // Long-running B shares localPath but targets a different remote path.
    await ctrl.enqueueDownload(entryB, expectedIdentityKey: 'test-identity');
    for (var i = 0; i < 40 && !gateway.bEntered; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(gateway.bEntered, isTrue);
    ctrl.cancelTask(failedA.id);
    for (var i = 0; i < 40 && (await stagingA.partFile.exists() || await stagingA.metaFile.exists()); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }

    expect(await stagingA.partFile.exists(), isFalse);
    expect(await stagingA.metaFile.exists(), isFalse);
    longGate.complete();
    await Future<void>.delayed(const Duration(milliseconds: 40));
  });

  test('cancelled download throwing TransferCancelledException or IO_ERROR deletes deterministic staging files', () async {
    for (final mode in <String>['cancelled', 'io_race']) {
      final gate = Completer<void>();
      final gateway = _CancelDeleteDownloadGateway(gate: gate, mode: mode);
      final container = ProviderContainer(
        overrides: [driveGatewayAdapterProvider.overrideWithValue(gateway)],
      );
      addTearDown(container.dispose);
      final ctrl = container.read(transferControllerProvider.notifier);

      final entry = RemoteFileEntry(
        name: 'del_$mode.bin',
        fullPath: '/del_$mode.bin',
        isDirectory: false,
        sizeBytes: 128,
        modifiedAt: DateTime.utc(2026, 12, 27),
        snapshotReliable: true,
        strongEtag: '"v1-1-11-128-100-100"',
      );
      await ctrl.enqueueDownload(entry, expectedIdentityKey: 'test-identity');
      await Future<void>.delayed(const Duration(milliseconds: 30));
      final task = container.read(transferControllerProvider).single;
      final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
        targetFile: File(task.localPath),
        remotePath: task.remotePath,
        identityKey: task.identityKey,
      );
      await staging.partFile.parent.create(recursive: true);
      await staging.partFile.writeAsBytes(List<int>.filled(16, 4));
      await staging.metaFile.writeAsString(
        '{"identity_key":"${task.identityKey}","remote_path":"${task.remotePath}"}',
      );

      ctrl.cancelTask(task.id);
      gate.complete();
      await Future<void>.delayed(const Duration(milliseconds: 60));

      expect(container.read(transferControllerProvider).single.status, TransferStatus.cancelled);
      expect(await staging.partFile.exists(), isFalse);
      expect(await staging.metaFile.exists(), isFalse);
    }
  });
}

final class _ImmediateCancelExportBridge implements DownloadDirectoryBridge {
  final Map<String, Completer<({String exportedUri, String fileName, String displayName})>>
      _pending =
      <String, Completer<({String exportedUri, String fileName, String displayName})>>{};
  final Completer<void> bothEntered = Completer<void>();
  bool failNext = true;

  @override
  Future<DownloadDestination?> pickDirectory({String? initialTreeUri}) async =>
      null;

  @override
  Future<({String exportedUri, String fileName, String displayName})> exportFileToTree({
    required String exportId,
    required String sourcePath,
    required String treeUri,
    required String fileName,
    String? mimeType,
  }) {
    if (!failNext) {
      return Future<({String exportedUri, String fileName, String displayName})>.value((
        exportedUri: '$treeUri/$fileName',
        fileName: fileName,
        displayName: 'TestTree/$fileName',
      ));
    }
    final completer =
        Completer<({String exportedUri, String fileName, String displayName})>();
    _pending[exportId] = completer;
    if (_pending.length == 2 && !bothEntered.isCompleted) {
      bothEntered.complete();
    }
    return completer.future;
  }

  @override
  Future<void> cancelExport(String exportId) async {
    final pending = _pending.remove(exportId);
    if (pending != null && !pending.isCompleted) {
      pending.completeError(
        PlatformException(code: 'EXPORT_CANCELLED', message: 'Export cancelled'),
      );
    }
  }

  @override
  Future<void> releaseTreeUri(String treeUri) async {}
}

final class _GatedDownloadBridge implements DownloadDirectoryBridge {
  _GatedDownloadBridge({
    required this.oldExportEntered,
    required this.oldExportRelease,
  });

  final Completer<void> oldExportEntered;
  final Completer<void> oldExportRelease;
  int _exportCount = 0;

  @override
  Future<DownloadDestination?> pickDirectory({String? initialTreeUri}) async =>
      null;

  @override
  Future<({String exportedUri, String fileName, String displayName})>
      exportFileToTree({
    required String exportId,
    required String sourcePath,
    required String treeUri,
    required String fileName,
    String? mimeType,
  }) async {
    _exportCount++;
    if (_exportCount == 1) {
      if (!oldExportEntered.isCompleted) oldExportEntered.complete();
      await oldExportRelease.future;
    }
    return (
      exportedUri: '$treeUri/$fileName',
      fileName: fileName,
      displayName: 'TestTree/$fileName',
    );
  }

  @override
  Future<void> cancelExport(String exportId) async {}

  @override
  Future<void> releaseTreeUri(String treeUri) async {}
}

final class _ExportBarrierGateway extends FakeDriveGatewayAdapter {
  _ExportBarrierGateway({
    required this.newDlEntered,
    this.isSecond = false,
    this.blockerGate,
  });

  final Completer<void> newDlEntered;
  final bool isSecond;
  final Completer<void>? blockerGate;

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    if (remotePath == '/slot_blocker.bin' && blockerGate != null) {
      await blockerGate!.future;
    } else if (isSecond &&
        remotePath != '/slot_reused.bin' &&
        !newDlEntered.isCompleted) {
      newDlEntered.complete();
    }
    await targetFile.parent.create(recursive: true);
    await targetFile.writeAsBytes(List<int>.filled(128, isSecond ? 2 : 1));
    return 128;
  }
}

final class _DistinctPathDownloadGateway extends FakeDriveGatewayAdapter {
  _DistinctPathDownloadGateway({required this.longGate});

  final Completer<void> longGate;
  bool failNext = false;
  bool bEntered = false;

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    if (failNext) {
      failNext = false;
      throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'fail a');
    }
    bEntered = true;
    await longGate.future;
    await targetFile.parent.create(recursive: true);
    await targetFile.writeAsBytes(List<int>.filled(128, 3));
    return 128;
  }
}

final class _CancelDeleteDownloadGateway extends FakeDriveGatewayAdapter {
  _CancelDeleteDownloadGateway({
    required this.gate,
    required this.mode,
  });

  final Completer<void> gate;
  final String mode;

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    await gate.future;
    if (mode == 'cancelled') {
      throw const TransferCancelledException();
    }
    throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'race error');
  }
}

final class _PauseCancelDownloadGateway extends FakeDriveGatewayAdapter {
  _PauseCancelDownloadGateway({required this.pauseGate});

  final Completer<void> pauseGate;

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    await pauseGate.future;
    throw const TransferPausedException();
  }
}

final class _BlockingUploadGateway extends FakeDriveGatewayAdapter {
  _BlockingUploadGateway({required this.gate});

  final Completer<void> gate;

  @override
  Future<int> uploadFileWithResume({
    required File localFile,
    required String targetPath,
    required String identityKey,
    int chunkBytes = 4 * 1024 * 1024,
    String? existingUploadId,
    bool allowInitialResume = false,
    String? expectedSourceSha256Hex,
    void Function(String uploadId)? onUploadIdAssigned,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    await gate.future;
    if (isCancelled?.call() == true) {
      throw const TransferCancelledException();
    }
    return 256;
  }
}

final class _DownloadOwnershipGateway extends FakeDriveGatewayAdapter {
  _DownloadOwnershipGateway({required this.dlGate});

  final Completer<void> dlGate;
  bool failOnce = false;

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    if (failOnce) {
      failOnce = false;
      throw const PqcCoreException(errorCode: 'IO_ERROR', message: 'dl failed');
    }
    await dlGate.future;
    await targetFile.writeAsBytes(List<int>.filled(128, 2));
    return 128;
  }
}

final class _DigestLatchGateway extends FakeDriveGatewayAdapter {
  _DigestLatchGateway({required this.establishedSha});

  final String establishedSha;
  final Completer<void> firstStarted = Completer<void>();
  final Completer<void> firstGate = Completer<void>();
  final List<String?> receivedExpectedDigests = <String?>[];
  var _calls = 0;

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    _calls++;
    receivedExpectedDigests.add(expectedContentSha256Hex);
    final staging = PqcDriveGatewayAdapter.downloadStagingPaths(
      targetFile: targetFile,
      remotePath: remotePath,
      identityKey: identityKey,
    );
    if (_calls == 1) {
      await staging.metaFile.parent.create(recursive: true);
      await staging.metaFile.writeAsString(
        '{"identity_key":"$identityKey","remote_path":"$remotePath",'
        '"content_sha256":"$establishedSha"}',
      );
      onDigestEstablished?.call(establishedSha);
      if (!firstStarted.isCompleted) firstStarted.complete();
      await firstGate.future;
      if (await staging.metaFile.exists()) await staging.metaFile.delete();
      throw const TransferCancelledException();
    }
    await targetFile.parent.create(recursive: true);
    await targetFile.writeAsBytes(List<int>.filled(64, 7));
    return 64;
  }
}

final class _QueuedDigestRetryGateway extends FakeDriveGatewayAdapter {
  _QueuedDigestRetryGateway({required this.blockerGate});

  final Completer<void> blockerGate;
  final List<String?> targetExpectedDigests = <String?>[];

  @override
  Future<int> downloadFileWithResume({
    required String remotePath,
    required File targetFile,
    required String identityKey,
    String? expectedContentSha256Hex,
    bool Function()? isCancelled,
    bool Function()? isPaused,
    void Function(void Function() listener)? registerStopListener,
    void Function(void Function() listener)? unregisterStopListener,
    void Function(String sha256Hex)? onDigestEstablished,
    void Function(int transferredBytes, int totalBytes)? onProgress,
  }) async {
    if (remotePath.startsWith('/blk_')) {
      await blockerGate.future;
      await targetFile.parent.create(recursive: true);
      await targetFile.writeAsBytes(List<int>.filled(64, 1));
      return 64;
    }
    targetExpectedDigests.add(expectedContentSha256Hex);
    await targetFile.parent.create(recursive: true);
    await targetFile.writeAsBytes(List<int>.filled(64, 2));
    return 64;
  }
}
