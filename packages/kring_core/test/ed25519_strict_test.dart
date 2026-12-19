// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// One strict Ed25519 rule for Dart and web : canonical A and R, S < L, A not of small order, cofactorless
// equation compared byte for byte. The crafted signatures below (made with noble in JS) are where libraries disagree;
// tool/vector.dart puts the same cases in web/test/core-vector.json, so web/test/roster-vector.test.js checks the browser decides
// the same.
import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  final file = jsonDecode(File('test/fixtures/ed25519_cases.json').readAsStringSync()) as Map<String, dynamic>;
  final msg = b64urlDecode(file['msg'] as String);
  final cases = (file['cases'] as Map).cast<String, Map<String, dynamic>>();

  for (final c in cases.entries) {
    final v = c.value;
    test('${c.key} (${v['note']}): ${v['ok'] == true ? 'accepted' : 'rejected'}', () async {
      expect(await verifySignature(v['pk'] as String, msg, v['sig'] as String), v['ok']);
    });
  }

  test('the library alone accepts some crafted signatures that the strict rule rejects', () async {
    Future<bool> lib(String name) {
      final v = cases[name]!;
      return Ed25519().verify(msg, signature: Signature(b64urlDecode(v['sig'] as String), publicKey: SimplePublicKey(b64urlDecode(v['pk'] as String), type: KeyPairType.ed25519)));
    }

    // small-order key with S = 0: valid for every message in the library
    expect(await lib('smallOrderKey'), isTrue);
    expect(await lib('negR'), isTrue, reason: 'the library compares only x');
    expect(await verifySignature(cases['smallOrderKey']!['pk'] as String, msg, cases['smallOrderKey']!['sig'] as String), isFalse);
    expect(await verifySignature(cases['negR']!['pk'] as String, msg, cases['negR']!['sig'] as String), isFalse);
  });

  test('ordinary keys and signatures: accepted, any changed byte rejected', () async {
    for (var i = 0; i < 20; i++) {
      final kp = await SignKeyPair.generate();
      final m = [...msg, i];
      final s = await kp.sign(m);
      expect(await verifySignature(kp.pk, m, s), isTrue);
      final bad = b64urlDecode(s)..[i] ^= 1;
      expect(await verifySignature(kp.pk, m, b64urlEncode(bad)), isFalse);
      expect(await verifySignature(kp.pk, [...m, 0], s), isFalse);
    }
  });
}
