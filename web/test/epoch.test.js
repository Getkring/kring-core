// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// In the browser: a signed invite entry with an unbounded `e` moves the epoch-1 key
// up to that label (web/js/keys.js, same as keybox.dart). Fails now; passes once `e` is bounded by the roster.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keyCommitment, newSignSeed, rosterEntry, signPublic, verifyRoster } from '../js/roster.js';
import { epochRelabels } from '../js/keys.js';

test('an invite entry cannot move a key above the epochs the roster vouches for', () => {
  const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a78';
  const a = newSignSeed(), m = newSignSeed();
  const k1 = new Uint8Array(32).fill(7);
  let st = verifyRoster(circle, []);
  const log = [];
  const put = (op, by, seed, fields) => {
    log.push(rosterEntry(st, op, by, fields, { seed }));
    st = verifyRoster(circle, log);
  };
  put('create', 'A', a, { dev: 'A', box: 'x', sig: signPublic(a), role: 'admin' });
  put('add', 'A', a, { dev: 'M', box: 'y', sig: signPublic(m), role: 'member' });
  // a member (or an app that took a server label into its own invite) names 2,000,000 for the epoch-1 key
  put('invite', 'M', m, { ipk: signPublic(newSignSeed()), uses: 1, role: 'member', e: 2000000, kc: keyCommitment(circle, 2000000, k1) });
  assert.equal(st.ok, true, st.problems?.join());
  assert.deepEqual({ ...epochRelabels(st, { 1: k1 }) }, {});
});
