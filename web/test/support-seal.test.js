// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Opening a sealed day in the browser: same result as the Dart code.
// Vector made with sealForSupport() from packages/kring_core (key only for this test).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { gunzipBounded, openSupportSeal, parseSupportKey, SEAL_MAX_BYTES } from '../js/support-seal.js';

const v = JSON.parse(readFileSync(new URL('./support-seal-vector.json', import.meta.url), 'utf8'));

test('opens a blob from Dart', async () => {
  assert.deepEqual(await openSupportSeal(parseSupportKey(v.key), v.code, v.sealed), v.data);
});

test('wrong key or other code: rejected', async () => {
  const other = parseSupportKey(v.key).slice();
  other[5] ^= 1; // not byte 0: X25519 ignores its lowest bits (clamping)
  await assert.rejects(openSupportSeal(other, v.code, v.sealed), /wrong_key/);
  await assert.rejects(openSupportSeal(parseSupportKey(v.key), 'KR-OTHER', v.sealed), /wrong_key/);
  await assert.rejects(openSupportSeal(parseSupportKey(v.key), v.code, 'no block'), /not_sealed/);
  assert.throws(() => parseSupportKey('too short'), /bad_key/);
});

// Technical log attached to a question: fully sealed, bound to "log:<sid>".
const log = JSON.parse(readFileSync(new URL('./support-log-vector.json', import.meta.url), 'utf8'));

test('sealed log from the app: opens with log:<sid>, not with another label', async () => {
  assert.deepEqual(await openSupportSeal(parseSupportKey(log.key), `log:${log.sid}`, log.sealed), log.data);
  await assert.rejects(openSupportSeal(parseSupportKey(log.key), 'log:other', log.sealed), /wrong_key/);
});

// Anyone can seal a block for the support key, so the opener must not unpack without a bound (as inflateBounded in Dart).
async function gzip(bytes) {
  return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());
}

test('unpacking stops at the bound: a small block that unpacks to more is refused', async () => {
  assert.equal(SEAL_MAX_BYTES, 16 << 20);
  const bomb = await gzip(new Uint8Array(SEAL_MAX_BYTES + 1));
  assert.ok(bomb.length < 64 * 1024, 'the packed block is small');
  await assert.rejects(gunzipBounded(bomb), /too_large/);
  assert.equal((await gunzipBounded(await gzip(new Uint8Array(SEAL_MAX_BYTES)))).length, SEAL_MAX_BYTES);
  assert.equal((await gunzipBounded(await gzip(new Uint8Array(100)), 100)).length, 100);
  await assert.rejects(gunzipBounded(await gzip(new Uint8Array(101)), 100), /too_large/);
});
