import 'package:material_ui/material_ui.dart';
import 'package:qr/qr.dart';

/// Pure-Dart crisp QR matrix renderer with standard 4-module quiet zone so any
/// phone camera decodes reliably even under dim or glossy screens.
class PairingQrView extends StatelessWidget {
  const PairingQrView({
    required this.data,
    this.size = 240,
    super.key,
  });

  final String data;
  final double size;

  @override
  Widget build(BuildContext context) {
    QrImage? qrImage;
    Object? encodeErr;
    for (final level in const <QrErrorCorrectLevel>[
      QrErrorCorrectLevel.medium,
      QrErrorCorrectLevel.low,
    ]) {
      try {
        qrImage = QrImage(QrCode(payload: QrPayload.fromString(data), errorCorrectLevel: level));
        break;
      } on Object catch (err) {
        encodeErr = err;
      }
    }
    if (qrImage == null) {
      return SizedBox(width: size, height: size, child: Center(child: Text('二维码生成失败：$encodeErr')));
    }
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: Colors.white,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: const Color(0x1F000000), width: 0.8),
      ),
      clipBehavior: Clip.antiAlias,
      child: CustomPaint(size: Size.square(size), painter: _QrMatrixPainter(qrImage)),
    );
  }
}

final class _QrMatrixPainter extends CustomPainter {
  const _QrMatrixPainter(this.qrImage);
  final QrImage qrImage;

  @override
  void paint(Canvas canvas, Size size) {
    canvas.drawRect(Offset.zero & size, Paint()..color = Colors.white);
    final count = qrImage.moduleCount;
    final moduleSize = size.shortestSide / (count + 8);
    final originX = (size.width - moduleSize * count) / 2;
    final originY = (size.height - moduleSize * count) / 2;
    final darkPaint = Paint()..color = Colors.black..isAntiAlias = false;
    for (var row = 0; row < count; row++) {
      for (var col = 0; col < count; col++) {
        if (qrImage.isDark(row, col)) {
          canvas.drawRect(
            Rect.fromLTWH(originX + col * moduleSize, originY + row * moduleSize, moduleSize + 0.3, moduleSize + 0.3),
            darkPaint,
          );
        }
      }
    }
  }

  @override
  bool shouldRepaint(covariant _QrMatrixPainter old) => old.qrImage != qrImage;
}
