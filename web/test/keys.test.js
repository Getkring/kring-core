// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Epoch labels: the browser decides exactly like the app. The cases come from
// packages/kring_core/tool/epoch_fixture.dart (checked against Dart by test/key_epoch_test.dart there).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { b64urlDecode } from '../js/proto.js';
import { keyCommitment, newSignSeed, rosterEntry, signPublic, verifyRoster } from '../js/roster.js';
import { epochRelabels, provenEpoch } from '../js/keys.js';

const fx = JSON.parse(readFileSync(new URL('./epoch-fixture.json', import.meta.url)));
// the same cases freshly generated from the Dart code by CI (tool/vector.dart), so the two cannot drift apart
const vectorFile = new URL('./core-vector.json', import.meta.url);
const fresh = existsSync(vectorFile) ? JSON.parse(readFileSync(vectorFile)).epochs : null;

for (const [source, set] of [['fixture', fx], ['vector', fresh]]) {
  if (!set) continue;
  for (const c of set.cases) {
    test(`same decision as the app (${source}): ${c.name}`, () => {
      const verify = Object.fromEntries(Object.entries(c.verify ?? {}).map(([e, k]) => [e, b64urlDecode(k)]));
      const st = verifyRoster(set.circle, c.entries, { keys: verify });
      assert.equal(st.ok, true, st.problems?.join());
      const keys = Object.fromEntries(Object.entries(c.keys).map(([e, k]) => [e, b64urlDecode(k)]));
      const proven = Object.fromEntries(Object.entries(keys).map(([e, k]) => [e, provenEpoch(st, k)]));
      assert.deepEqual(proven, c.proven);
      assert.deepEqual({ ...epochRelabels(st, keys, c.link ?? []) }, c.relabels);
    });
  }
}

test('the server label of a web join moves to the epoch of the signed invite entry; a forged chain proves nothing', () => {
  const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5e';
  const seed = newSignSeed();
  const key = new Uint8Array(32).fill(1);
  let st = verifyRoster(circle, []);
  const log = [];
  const put = (op, fields) => {
    log.push(rosterEntry(st, op, 'A', fields, { seed }));
    st = verifyRoster(circle, log);
  };
  put('create', { dev: 'A', box: 'x', sig: signPublic(seed), role: 'admin' });
  put('invite', { ipk: signPublic(newSignSeed()), uses: 1, role: 'member', e: 1, kc: keyCommitment(circle, 1, key) });
  assert.equal(st.ok, true);
  assert.deepEqual({ ...epochRelabels(st, { 1000000: key }) }, { 1000000: 1 });
  const forged = verifyRoster(circle, log, { trustedHead: 'elsewhere' });
  assert.equal(forged.anchorMissing, true);
  assert.equal(provenEpoch(forged, key), null);
  assert.deepEqual({ ...epochRelabels(forged, { 1000000: key }) }, {});
});
