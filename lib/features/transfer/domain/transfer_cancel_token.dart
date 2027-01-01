import 'package:sftp_cloud_drive/core/errors/app_errors.dart';

/// Cooperative cancellation / pause controller checked before open, between
/// chunks, during failover backoff, and before final atomic commit.
final class TransferCancelToken {
  bool _isCancelled = false;
  bool _isPaused = false;
  final List<void Function()> _stopListeners = <void Function()>[];

  bool get isCancelled => _isCancelled;
  bool get isPaused => _isPaused;
  bool get isStopped => _isCancelled || _isPaused;

  void addStopListener(void Function() listener) {
    if (_isCancelled || _isPaused) {
      listener();
      return;
    }
    if (!_stopListeners.contains(listener)) {
      _stopListeners.add(listener);
    }
  }

  void removeStopListener(void Function() listener) {
    _stopListeners.remove(listener);
  }

  void _notifyStopListeners() {
    if (_stopListeners.isEmpty) return;
    final snapshot = List<void Function()>.from(_stopListeners);
    _stopListeners.clear();
    for (final listener in snapshot) {
      listener();
    }
  }

  void cancel() {
    if (_isCancelled) return;
    _isCancelled = true;
    _notifyStopListeners();
  }

  void pause() {
    if (_isPaused) return;
    _isPaused = true;
    _notifyStopListeners();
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
