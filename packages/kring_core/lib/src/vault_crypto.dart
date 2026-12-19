// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'b64.dart';
import 'padding.dart';

// Personal vault encryption (docs/SPEC.md, section 11):
// - vault key: 32 random bytes per person (account), created on a device, never seen by the server;
// - record names: HMAC under that key, so the server cannot tell which record is what ("privacy", "day 2026-11-10");
// - content: XChaCha20-Poly1305 with the name as AAD (a blob cannot be put back under another name), padded to a power
//   of two (at least 256 bytes) so the size reveals little;
// - escrow: the same vault key encrypted with a circle key, so a member who admits your new phone automatically gives
//   it back to you.
final _aead = Xchacha20.poly1305Aead();

Uint8List newVaultKey() {
  final r = Random.secure();
  return Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)));
}

/// Opaque 22-character name of a record or day block.
Future<String> vaultName(List<int> key, String label) async {
  final mac = await Hmac.sha256().calculateMac(utf8.encode('kring-vault1|name|$label'), secretKey: SecretKey(key));
  return b64urlEncode(mac.bytes.sublist(0, 16));
}

/// Pads to a power of two (at least [paddingBlock]).
Uint8List padPow2(List<int> data) {
  var size = paddingBlock;
  while (size < data.length + 1) {
    size *= 2;
  }
  return pad(data, size);
}

/// Encrypts [plain] (already compressed) under [name]: nonce (24) || ct || tag (16).
Future<Uint8List> sealVault(List<int> key, String name, List<int> plain) async {
  final box = await _aead.encrypt(padPow2(plain), secretKey: SecretKey(key), aad: utf8.encode('kring-vault1|$name'));
  return Uint8List.fromList([...box.nonce, ...box.cipherText, ...box.mac.bytes]);
}

Future<Uint8List> openVault(List<int> key, String name, List<int> sealed) async {
  if (sealed.length < 24 + 16) throw const FormatException('too short');
  final box = SecretBox(sealed.sublist(24, sealed.length - 16), nonce: sealed.sublist(0, 24), mac: Mac(sealed.sublist(sealed.length - 16)));
  final plain = await _aead.decrypt(box, secretKey: SecretKey(key), aad: utf8.encode('kring-vault1|$name'));
  return unpad(Uint8List.fromList(plain));
}

/// Vault key encrypted with the circle key of [epoch] (escrow).
Future<String> sealEscrow(List<int> circleKey, String circle, int epoch, List<int> vaultKey) async {
  final box = await _aead.encrypt(vaultKey, secretKey: SecretKey(circleKey), aad: utf8.encode('kring-vault-escrow1|$circle|$epoch'));
  return b64urlEncode([...box.nonce, ...box.cipherText, ...box.mac.bytes]);
}

Future<Uint8List> openEscrow(List<int> circleKey, String circle, int epoch, String sealed) async {
  final b = b64urlDecode(sealed);
  if (b.length != 24 + 32 + 16) throw const FormatException('invalid escrow');
  final box = SecretBox(b.sublist(24, 56), nonce: b.sublist(0, 24), mac: Mac(b.sublist(56)));
  return Uint8List.fromList(await _aead.decrypt(box, secretKey: SecretKey(circleKey), aad: utf8.encode('kring-vault-escrow1|$circle|$epoch')));
}

/// Escrow v2: the vault key in two halves. The escrow (under the circle key) holds only vault key ⊕ [share]; the server
/// keeps [share] and releases it only to the owner's own, proven devices. So a circle member alone (or an ex-member
/// with an old circle key) cannot open your vault, and neither can the server alone. An old app cannot open a v2 block
/// (different AAD), so it never accepts a wrong key.
Future<String> sealEscrow2(List<int> circleKey, String circle, int epoch, List<int> vaultKey, List<int> share) async {
  final box = await _aead.encrypt(xorKey(vaultKey, share), secretKey: SecretKey(circleKey), aad: utf8.encode('kring-vault-escrow2|$circle|$epoch'));
  return b64urlEncode([...box.nonce, ...box.cipherText, ...box.mac.bytes]);
}

Future<Uint8List> openEscrow2(List<int> circleKey, String circle, int epoch, String sealed, List<int> share) async {
  final b = b64urlDecode(sealed);
  if (b.length != 24 + 32 + 16) throw const FormatException('invalid escrow');
  final box = SecretBox(b.sublist(24, 56), nonce: b.sublist(0, 24), mac: Mac(b.sublist(56)));
  return xorKey(await _aead.decrypt(box, secretKey: SecretKey(circleKey), aad: utf8.encode('kring-vault-escrow2|$circle|$epoch')), share);
}

/// XOR of two 32-byte keys.
Uint8List xorKey(List<int> a, List<int> b) {
  if (a.length != 32 || b.length != 32) throw const FormatException('key must be 32 bytes');
  return Uint8List.fromList([for (var i = 0; i < 32; i++) a[i] ^ b[i]]);
}
