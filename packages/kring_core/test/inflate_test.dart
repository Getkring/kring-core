// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// unpacking data from the network is bounded; a gzip bomb fails cleanly instead of exhausting
// memory.
import 'dart:convert';
import 'dart:io';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  test('unpacks gzip and zlib like the codecs do', () {
    final text = utf8.encode('kring ' * 10000);
    expect(inflateBounded(gzip.encode(text)), text);
    expect(inflateBounded(zlib.encode(text), gzip: false), text);
    expect(inflateBounded(gzip.encode(<int>[])), isEmpty);
  });

  test('a gzip bomb stops at the limit with a FormatException, and the limit itself is allowed', () {
    final bomb = gzip.encode(List.filled(80 << 20, 0));
    expect(bomb.length, lessThan(200 << 10));
    expect(() => inflateBounded(bomb), throwsA(isA<FormatException>()));
    expect(() => inflateBounded(bomb, max: 1 << 20), throwsA(isA<FormatException>()));
    expect(inflateBounded(gzip.encode(List.filled(1 << 20, 7)), max: 1 << 20), hasLength(1 << 20));
  });

  test('corrupt data is a FormatException, never another error', () {
    expect(() => inflateBounded([1, 2, 3, 4]), throwsA(isA<FormatException>()));
    expect(() => inflateBounded(utf8.encode('not gzip at all, just text')), throwsA(isA<FormatException>()));
  });

  test('a sealed support block that unpacks beyond 16 MiB is refused', () async {
    final support = await DeviceKeyPair.generate();
    final small = await sealForSupport(supportPk: support.publicKey, code: 'ABC', data: {'x': 'y'});
    expect(await openSupportSeal(support: support, code: 'ABC', sealed: small), {'x': 'y'});
    final big = await sealForSupport(supportPk: support.publicKey, code: 'ABC', data: {'x': 'y' * (17 << 20)});
    await expectLater(openSupportSeal(support: support, code: 'ABC', sealed: big), throwsA(isA<FormatException>()));
  });
}
