// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  test('install code: stable, hashed, never the raw id', () async {
    final a = await installCode('a1b2c3d4e5f60718');
    expect(a, await installCode(' a1b2c3d4e5f60718 '));
    expect(a, isNot(contains('a1b2c3d4e5f60718')));
    expect(a, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
    final h = await Sha256().hash(utf8.encode('kring-install1|a1b2c3d4e5f60718'));
    expect(a, b64urlEncode(h.bytes).replaceAll('=', ''));
    expect(await installCode('b1b2c3d4e5f60718'), isNot(a));
  });

  test('unusable id: no code', () async {
    expect(await installCode(null), isNull);
    expect(await installCode(''), isNull);
    expect(await installCode('kort'), isNull);
    expect(await installCode('9774d56d682e549c'), isNull); // old emulators
  });
}
