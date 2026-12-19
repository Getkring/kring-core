// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:typed_data';

/// Base64url without padding, as used throughout the protocol.
String b64urlEncode(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

final _b64url = RegExp(r'^[A-Za-z0-9_-]*$');

/// Strict, canonical decoding: url-safe alphabet, no padding, no stray low bits. The web client uses the same
/// rule, so a value cannot verify on one platform and fail on another.
Uint8List b64urlDecode(String s) {
  if (!_b64url.hasMatch(s) || s.length % 4 == 1) throw const FormatException('Invalid base64url');
  final out = base64Url.decode(s.padRight(s.length + (4 - s.length % 4) % 4, '='));
  if (b64urlEncode(out) != s) throw const FormatException('Non-canonical base64url');
  return out;
}
