import 'dart:typed_data';

/// Constant-time equality helpers to avoid timing side channels on fingerprints
/// and loopback session tokens.
bool constantTimeEqualsBytes(Uint8List a, Uint8List b) {
  var diff = a.length ^ b.length;
  final maxLen = a.length > b.length ? a.length : b.length;
  for (var i = 0; i < maxLen; i++) {
    final av = i < a.length ? a[i] : 0;
    final bv = i < b.length ? b[i] : 0;
    diff |= av ^ bv;
  }
  return diff == 0;
}

bool constantTimeEqualsString(String a, String b) {
  final aUnits = a.codeUnits;
  final bUnits = b.codeUnits;
  var diff = aUnits.length ^ bUnits.length;
  final maxLen = aUnits.length > bUnits.length ? aUnits.length : bUnits.length;
  for (var i = 0; i < maxLen; i++) {
    final av = i < aUnits.length ? aUnits[i] : 0;
    final bv = i < bUnits.length ? bUnits[i] : 0;
    diff |= av ^ bv;
  }
  return diff == 0;
}
