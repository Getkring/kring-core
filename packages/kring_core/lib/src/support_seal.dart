// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:io' show gzip;

import 'package:cryptography/cryptography.dart';

import 'b64.dart';
import 'inflate.dart';
import 'keybox.dart';

/// Hands one day of data to support at the user's request, sealed so the server cannot read it.
///
/// The app encrypts the day (points, timeline, engine logs) with the support public key (sealed box: ephemeral X25519 +
/// XChaCha20-Poly1305, gzipped first). The server stores only the sealed block; only whoever holds the support
/// private key can open it (docs/SPEC.md, section 15, says who that is). The support code is in the AAD, binding a block to exactly one bundle.
/// Format: "ks1." + b64url(ephPk 32 || nonce 24 || ct || tag 16).
const supportSealPrefix = 'ks1.';

final _aead = Xchacha20.poly1305Aead();

List<int> _aad(String code) => utf8.encode('kring-support1|$code');

Future<SecretKey> _key(List<int> shared, List<int> ephPk, List<int> recipientPk) async {
  final h = await Sha256().hash([...utf8.encode('kring-support1'), ...shared, ...ephPk, ...recipientPk]);
  return SecretKey(h.bytes);
}

/// Seals [data] (JSON-encodable) for the support key, bound to [code].
Future<String> sealForSupport({required List<int> supportPk, required String code, required Object? data}) async {
  final plain = gzip.encode(utf8.encode(jsonEncode(data)));
  final eph = await X25519().newKeyPair();
  final ephPk = (await eph.extractPublicKey()).bytes;
  final shared = await X25519().sharedSecretKey(keyPair: eph, remotePublicKey: SimplePublicKey(supportPk, type: KeyPairType.x25519));
  final box = await _aead.encrypt(
    plain,
    secretKey: await _key(await shared.extractBytes(), ephPk, supportPk),
    nonce: _aead.newNonce(),
    aad: _aad(code),
  );
  return supportSealPrefix + b64urlEncode([...ephPk, ...box.nonce, ...box.cipherText, ...box.mac.bytes]);
}

/// Opens a sealed block with the support private key.
Future<Object?> openSupportSeal({required DeviceKeyPair support, required String code, required String sealed}) async {
  if (!sealed.startsWith(supportSealPrefix)) throw const FormatException('Not a support block');
  final b = b64urlDecode(sealed.substring(supportSealPrefix.length));
  if (b.length < 32 + 24 + 16) throw const FormatException('Support block too short');
  final ephPk = b.sublist(0, 32);
  final shared = await X25519().sharedSecretKey(
    keyPair: await X25519().newKeyPairFromSeed(support.privateKey),
    remotePublicKey: SimplePublicKey(ephPk, type: KeyPairType.x25519),
  );
  final plain = await _aead.decrypt(
    SecretBox(b.sublist(56, b.length - 16), nonce: b.sublist(32, 56), mac: Mac(b.sublist(b.length - 16))),
    secretKey: await _key(await shared.extractBytes(), ephPk, support.publicKey),
    aad: _aad(code),
  );
  // anyone can seal a block for support: unpack it bounded
  return jsonDecode(utf8.decode(inflateBounded(plain, max: 16 << 20)));
}
