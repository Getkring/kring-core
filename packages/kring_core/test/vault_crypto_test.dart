// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Vault: encrypted, opaque names, padded, escrow only with the right circle key.
import 'dart:convert';
import 'dart:typed_data';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  test('round trip; name is opaque and stable; size padded', () async {
    final k = newVaultKey();
    final n = await vaultName(k, 'privacy');
    expect(n, hasLength(22));
    expect(n, await vaultName(k, 'privacy'));
    expect(n, isNot(await vaultName(newVaultKey(), 'privacy')), reason: 'different key, different name');
    final plain = utf8.encode('{"v":{"kring-x":"hidden"}}');
    final sealed = await sealVault(k, n, plain);
    expect(sealed.length, 24 + 256 + 16);
    expect(utf8.decode(sealed, allowMalformed: true).contains('hidden'), isFalse);
    expect(await openVault(k, n, sealed), plain);
    // restored under a different name, or with a different key: rejected
    await expectLater(openVault(k, await vaultName(k, 'meta'), sealed), throwsA(anything));
    await expectLater(openVault(newVaultKey(), n, sealed), throwsA(anything));
    expect((await sealVault(k, n, List.filled(300, 1))).length, 24 + 512 + 16);
  });

  test('escrow: only with the circle key of that circle and epoch', () async {
    final vk = newVaultKey();
    final ck = Uint8List.fromList(List.filled(32, 4));
    final e = await sealEscrow(ck, 'kring-a', 3, vk);
    expect(await openEscrow(ck, 'kring-a', 3, e), vk);
    await expectLater(openEscrow(ck, 'kring-a', 4, e), throwsA(anything));
    await expectLater(openEscrow(ck, 'kring-b', 3, e), throwsA(anything));
    await expectLater(openEscrow(Uint8List(32), 'kring-a', 3, e), throwsA(anything));
  });

  test('escrow v2: only with the circle key and the server\'s half; an old app never accepts it', () async {
    final ck = Uint8List.fromList(List.filled(32, 9)), vk = Uint8List.fromList(List.generate(32, (i) => i)), share = Uint8List.fromList(List.generate(32, (i) => 200 - i));
    final e = await sealEscrow2(ck, 'kring-a', 3, vk, share);
    expect(await openEscrow2(ck, 'kring-a', 3, e, share), vk);
    // a circle member without the server's half: only garbage
    final guess = await openEscrow2(ck, 'kring-a', 3, e, Uint8List(32));
    expect(guess, isNot(vk));
    // the server without the circle key: nothing
    await expectLater(openEscrow2(Uint8List(32), 'kring-a', 3, e, share), throwsA(anything));
    // an old app (v1) cannot open a v2 blob, so never a wrong key
    await expectLater(openEscrow(ck, 'kring-a', 3, e), throwsA(anything));
    // and vice versa: v1 does not open as v2
    await expectLater(openEscrow2(ck, 'kring-a', 3, await sealEscrow(ck, 'kring-a', 3, vk), share), throwsA(anything));
  });
}
