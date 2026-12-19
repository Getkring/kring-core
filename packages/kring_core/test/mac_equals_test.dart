// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

void main() {
  test('equal strings are equal', () {
    expect(macEquals('abcDEF-_09', 'abcDEF-_09'), isTrue);
    expect(macEquals('', ''), isTrue);
  });
  test('one differing character anywhere is a mismatch', () {
    const e = 'kc1_abcdefghijklmnopqrstuvwxyz012345';
    for (var i = 0; i < e.length; i++) {
      final bad = e.replaceRange(i, i + 1, e[i] == 'x' ? 'y' : 'x');
      expect(macEquals(bad, e), isFalse, reason: 'position $i');
    }
  });
  test('length, case and non-strings', () {
    expect(macEquals('abc', 'abcd'), isFalse);
    expect(macEquals('abcd', 'abc'), isFalse);
    expect(macEquals('ABC', 'abc'), isFalse);
    expect(macEquals(null, 'abc'), isFalse);
    expect(macEquals(123, '123'), isFalse);
    expect(macEquals(['abc'], 'abc'), isFalse);
  });
}
