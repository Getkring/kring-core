// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Variants of known circle-book attacks in the browser. Uses only
// API that already existed before the fixes, so this file runs against the old code and fails there.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { b64urlEncode } from '../js/proto.js';
import { entryHash, keyBoxMessage, keyBoxTrusted, newSignSeed, rosterEntry, sign, signPublic, verifyRoster } from '../js/roster.js';

const circle = '01a1c220-0000-7000-8000-0000000000c3';
const dev = (n) => {
  const seed = newSignSeed();
  return { id: `01a1c511-0000-7000-8000-0000000000${n}`, seed, sig: signPublic(seed), box: b64urlEncode(new Uint8Array(32).fill(Number.parseInt(n, 16))) };
};
const keys = (d) => ({ dev: d.id, box: d.box, sig: d.sig });
function book() {
  const log = [];
  return {
    log,
    get st() { return verifyRoster(circle, log); },
    put(op, by, fields, opts = {}) {
      const e = rosterEntry(verifyRoster(circle, log), op, by.id, fields, { seed: by.seed, ...opts });
      log.push(e);
      return e;
    },
  };
}

test('a forged book without the trusted head yields no members', () => {
  const a = dev('a1'), evil = dev('e1');
  const inviteSeed = newSignSeed();
  const real = book();
  real.put('create', a, { ...keys(a), role: 'admin' });
  const inv = real.put('invite', a, { ipk: signPublic(inviteSeed), uses: 1, role: 'member' });
  const fake = book();
  fake.put('create', evil, { ...keys(evil), role: 'admin' });
  fake.put('invite', evil, { ipk: signPublic(inviteSeed), uses: 1 });
  const st = verifyRoster(circle, fake.log, { trustedHead: entryHash(inv) });
  assert.deepEqual(Object.keys(st.members), []);
});

test('an unverified enrollment with epoch 1,000,000 does not block a real rotation', () => {
  const a = dev('a1'), evil = dev('e1');
  const log = [];
  // a enrolls without the verifier holding the key; then the server enrolls with a huge epoch
  log.push(rosterEntry(verifyRoster(circle, log), 'enroll', a.id, { ...keys(a), e: 1, mac: 'AAAA' }, { seed: a.seed }));
  log.push(rosterEntry(verifyRoster(circle, log), 'enroll', evil.id, { ...keys(evil), e: 1000000, mac: 'AAAA' }, { seed: evil.seed }));
  log.push(rosterEntry(verifyRoster(circle, log), 'remove', evil.id, { dev: a.id }, { seed: evil.seed }));
  const st = verifyRoster(circle, log);
  assert.ok(st.members[a.id], 'an unverified server device removed a member');
  assert.ok(st.epoch < 1000000, 'epoch of an unverified enrollment counts');
});

test('key boxes from a removed member for epochs 2, 3 and 99 are not trusted', () => {
  const a = dev('a1'), b = dev('b1'), c = dev('c1');
  const bk = book();
  bk.put('create', a, { ...keys(a), role: 'admin' });
  bk.put('add', a, { ...keys(b), role: 'member' });
  bk.put('add', a, { ...keys(c), role: 'member' });
  bk.put('keys', a, { e: 2, to: [a.id, b.id, c.id] });
  bk.put('remove', a, { dev: b.id });
  const st = bk.st;
  for (const e of [2, 3, 99]) {
    const box = b64urlEncode(new Uint8Array(80).fill(e));
    assert.equal(keyBoxTrusted(st, circle, e, c.id, box, b.id, sign(b.seed, keyBoxMessage(circle, e, c.id, box))), false, `epoch ${e}`);
  }
});

test('a joiner cannot make itself admin via an invite; a watch removes nobody', () => {
  const a = dev('a1'), b = dev('b1'), w = dev('d1'), j = dev('f1');
  const inviteSeed = newSignSeed();
  const bk = book();
  bk.put('create', a, { ...keys(a), role: 'admin' });
  bk.put('add', a, { ...keys(b), role: 'member' });
  bk.put('add', a, { ...keys(w), role: 'watch', of: a.id });
  bk.put('invite', a, { ipk: signPublic(inviteSeed), uses: 1, role: 'member' });
  bk.put('add', j, { ...keys(j), role: 'admin', inv: signPublic(inviteSeed) }, { inviteSeed, selfSeed: j.seed });
  bk.put('remove', w, { dev: b.id });
  const st = bk.st;
  assert.equal(st.members[j.id]?.role, 'member');
  assert.ok(st.members[b.id], 'watch removed a member');
});
