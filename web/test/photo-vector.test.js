// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Profile photos: the browser accepts and drops exactly the photos Dart does (cases and verdicts from
// packages/kring_core/tool/photo_cases.dart via core-vector.json).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cleanPhoto, PHOTO_MAX_BYTES, photoMime } from '../js/proto.js';

const v = JSON.parse(readFileSync(new URL('./core-vector.json', import.meta.url), 'utf8')).photos;

test('vector holds the photo cases', () => {
  assert.ok(Object.keys(v.cases).length >= 25);
  assert.equal(v.maxBytes, PHOTO_MAX_BYTES);
  assert.ok(Object.values(v.cases).some((c) => c.mime) && Object.values(v.cases).some((c) => !c.mime));
});

for (const [name, c] of Object.entries(v.cases)) {
  test(`photo "${name}": ${c.mime ?? 'dropped'} as in Dart`, () => {
    const got = cleanPhoto(c.raw);
    assert.equal(got?.mime ?? null, c.mime);
    if (got) {
      assert.equal(got.bytes.length, atob(c.raw).length);
      assert.equal(photoMime(got.bytes), c.mime);
    }
  });
}

test('never throws on junk', () => {
  for (const raw of [undefined, null, 0, NaN, {}, [], () => 1, Symbol.iterator, '\u0000', 'é'.repeat(8), '=', '====', 'A'.repeat(3)]) {
    assert.equal(cleanPhoto(raw), null);
  }
});

test('a smaller limit can be asked for', () => {
  const raw = v.cases.jpeg.raw;
  assert.ok(cleanPhoto(raw, 600));
  assert.equal(cleanPhoto(raw, 599), null);
});
