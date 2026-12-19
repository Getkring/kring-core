// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// A key box built on a low-order ephemeral key has an all-zero shared secret: anyone can compute its box key. Such a
// box is refused by an explicit check, the same on every platform (web/test/keybox-low-order.test.js, Crypto.kt).
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

/// The eight encodings of low-order points on Curve25519 below 2^255 (RFC 7748 section 6.1, "small order").
final lowOrder = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
];

Uint8List hex(String s) => Uint8List.fromList([for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)]);

void main() {
  const circle = '018f3a2e-0000-7000-8000-000000000001';
  const device = '018f3a2e-0000-7000-8000-0000000000aa';

  test('a box forged with a low-order ephemeral key is refused, although its AEAD tag is valid', () async {
    final me = await DeviceKeyPair.generate();
    final aead = Xchacha20.poly1305Aead();
    for (final h in lowOrder) {
      final eph = hex(h);
      // what an attacker computes without any secret: the shared secret is 32 zero bytes
      final k = await Sha256().hash([...utf8.encode('kring-box1'), ...Uint8List(32), ...eph, ...me.publicKey]);
      final box = await aead.encrypt(Uint8List(32)..fillRange(0, 32, 7),
          secretKey: SecretKey(k.bytes), nonce: aead.newNonce(), aad: utf8.encode('kring-box1|$circle|3|$device'));
      final forged = b64urlEncode([...eph, ...box.nonce, ...box.cipherText, ...box.mac.bytes]);
      await expectLater(openKeyBox(me: me, circle: circle, epoch: 3, device: device, box: forged), throwsA(isA<FormatException>()), reason: h);
    }
  });

  test('sealing to a low-order recipient key is refused too', () async {
    for (final h in lowOrder) {
      await expectLater(sealKeyBox(recipientPk: hex(h), circle: circle, epoch: 1, device: device, key: Uint8List(32)), throwsA(isA<FormatException>()), reason: h);
    }
  });

  test('an honest box still opens', () async {
    final me = await DeviceKeyPair.generate();
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final box = await sealKeyBox(recipientPk: me.publicKey, circle: circle, epoch: 2, device: device, key: key);
    expect(await openKeyBox(me: me, circle: circle, epoch: 2, device: device, box: box), key);
  });
}
