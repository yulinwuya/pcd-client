import 'package:sftp_cloud_drive/core/errors/app_errors.dart';

/// Cooperative cancellation / pause controller checked before open, between
/// chunks, during failover backoff, and before final atomic commit.
final class TransferCancelToken {
  bool _isCancelled = false;
  bool _isPaused = false;

  bool get isCancelled => _isCancelled;
  bool get isPaused => _isPaused;

  void cancel() {
    _isCancelled = true;
  }

  void pause() {
    _isPaused = true;
  }

  void throwIfStopped() {
    if (_isCancelled) {
      throw const TransferCancelledException();
    }
    if (_isPaused) {
      throw const TransferPausedException();
    }
  }
}
