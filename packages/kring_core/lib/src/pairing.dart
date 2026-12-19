// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'b64.dart';
import 'padding.dart';

/// QR pairing of the web dashboard (like WhatsApp Web).
///
/// The browser shows `kring-pair:<pairId>.<secret>`. The secret travels only optically from screen to phone; the
/// phone encrypts the circle key with it and sends the package via the server. The server never sees the secret.
class PairingCode {
  PairingCode(this.pairId, this.secret, [this.fingerprint]);
  final String pairId;
  final Uint8List secret;

  /// Fingerprint of the browser's keys (keyFingerprint): the phone adds the web dashboard to the roster only with
  /// exactly those keys, so the server cannot substitute a key of its own.
  final String? fingerprint;

  static const prefix = 'kring-pair:';

  @override
  String toString() => '$prefix$pairId.${b64urlEncode(secret)}${fingerprint == null ? '' : '.$fingerprint'}';

  static PairingCode? tryParse(String s) {
    final m = RegExp(r'^kring-pair:([A-Za-z0-9_-]{8,64})\.([A-Za-z0-9_-]{43})(?:\.([A-Za-z0-9_-]{22}))?$').firstMatch(s.trim());
    if (m == null) return null;
    final secret = b64urlDecode(m.group(2)!);
    return secret.length == 32 ? PairingCode(m.group(1)!, secret, m.group(3)) : null;
  }
}

/// Longest life of a session-only pairing of the web dashboard (the default: the browser keeps its keys in memory only).
///
/// Three parties enforce it independently, so a browser that closes without saying goodbye still leaves the circle:
/// the browser ends its own session, the server signs the web device out, and the phone that paired it writes this
/// deadline as `exp` (ms since epoch) in the roster entry that admits the viewer; every phone removes a viewer whose
/// `exp` has passed ([webViewerExpired]). A remembered browser has no deadline. Mirror: WEB_SESSION_MS in web/js/proto.js.
const webSessionMax = Duration(hours: 12);

/// Has a viewer admitted with [exp] (the `exp` of its roster entry) outlived its session at [nowMs]? An entry without a
/// valid `exp` (a remembered browser, or one paired by an older app) never expires this way.
bool webViewerExpired(Object? exp, int nowMs) => exp is int && exp > 0 && nowMs >= exp;

final _aead = Xchacha20.poly1305Aead();

Uint8List _aad(String pairId) => Uint8List.fromList(utf8.encode('kring-pair1|$pairId'));

/// Encrypts [payload] for the browser that showed [code].
Future<String> sealPairing(PairingCode code, Map<String, Object?> payload) async {
  final box = await _aead.encrypt(
    pad(utf8.encode(jsonEncode(payload))),
    secretKey: SecretKey(code.secret),
    nonce: _aead.newNonce(),
    aad: _aad(code.pairId),
  );
  return b64urlEncode([...box.nonce, ...box.cipherText, ...box.mac.bytes]);
}

Future<Map<String, Object?>> openPairing(PairingCode code, String blob) async {
  final b = b64urlDecode(blob);
  if (b.length < 24 + 16) throw const FormatException('Pairing package too short');
  final box = SecretBox(b.sublist(24, b.length - 16), nonce: b.sublist(0, 24), mac: Mac(b.sublist(b.length - 16)));
  final plain = await _aead.decrypt(box, secretKey: SecretKey(code.secret), aad: _aad(code.pairId));
  return (jsonDecode(utf8.decode(unpad(Uint8List.fromList(plain)))) as Map).cast<String, Object?>();
}
