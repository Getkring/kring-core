// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// macEquals: the browser's comparison of received MACs and commitments, the same cases as
// packages/kring_core/test/mac_equals_test.dart.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { macEquals } from '../js/roster.js';

test('equal strings are equal', () => {
  assert.equal(macEquals('abcDEF-_09', 'abcDEF-_09'), true);
  assert.equal(macEquals('', ''), true);
});

test('one differing character anywhere is a mismatch', () => {
  const e = 'kc1_abcdefghijklmnopqrstuvwxyz012345';
  for (let i = 0; i < e.length; i++) {
    const bad = e.slice(0, i) + (e[i] === 'x' ? 'y' : 'x') + e.slice(i + 1);
    assert.equal(macEquals(bad, e), false, `position ${i}`);
  }
});

test('length, case and non-strings', () => {
  assert.equal(macEquals('abc', 'abcd'), false);
  assert.equal(macEquals('abcd', 'abc'), false);
  assert.equal(macEquals('ABC', 'abc'), false);
  for (const v of [null, undefined, 123, ['abc'], { toString: () => 'abc' }]) assert.equal(macEquals(v, 'abc'), false);
});

test('roster.js and keys.js compare MACs only through macEquals', async () => {
  const { readFileSync } = await import('node:fs');
  for (const f of ['roster.js', 'keys.js']) {
    const src = readFileSync(new URL(`../js/${f}`, import.meta.url), 'utf8');
    assert.doesNotMatch(src, /[!=]==?\s*(?:keyCommitment|keyAnchorMac|enrollMac)\(/, f);
    assert.doesNotMatch(src, /(?:keyCommitment|keyAnchorMac|enrollMac)\([^)]*\)\s*[!=]==?/, f);
  }
});
