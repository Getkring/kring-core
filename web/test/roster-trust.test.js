// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The browser keeps no roster of its own, so the server could later show it an older branch of the roster (from before
// a removal) in which the removed member is still in and hands out a key. advancedTrust() moves the browser's anchor to
// each head it verified, so such a branch trusts nobody, while the honest roster keeps growing as before.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { b64urlEncode } from '../js/proto.js';
import { advancedTrust, entryHash, keyBoxMessage, keyBoxTrusted, newSignSeed, rosterAnchored, rosterEntry, sign, signPublic, verifyRoster } from '../js/roster.js';

const circle = '01a1c220-0000-7000-8000-0000000000c1';
const dev = (n) => {
  const seed = newSignSeed();
  return { id: `01a1c511-0000-7000-8000-${String(n).padStart(12, '0')}`, seed, sig: signPublic(seed), box: b64urlEncode(new Uint8Array(32).fill(n)) };
};
const keysOf = (d) => ({ dev: d.id, box: d.box, sig: d.sig });
const put = (log, op, by, fields) => {
  log.push(rosterEntry(verifyRoster(circle, log), op, by.id, fields, { seed: by.seed }));
  return log;
};

function scene() {
  const phone = dev(1), m = dev(2), web = dev(3);
  const log = [];
  put(log, 'create', phone, { ...keysOf(phone), role: 'admin' });
  put(log, 'add', phone, { ...keysOf(m), role: 'member' });
  // the phone pairs the browser: it hands over its head, then adds the browser
  const trust = { n: 1, head: entryHash(log[1]) };
  put(log, 'add', phone, { ...keysOf(web), role: 'viewer' });
  return { phone, m, web, log, trust };
}

test('the anchor moves to each verified head; an older branch from before a removal then trusts nobody', () => {
  const { phone, m, web, log, trust } = scene();
  const fork = log.slice(); // the server keeps this branch aside
  put(log, 'remove', phone, { dev: m.id });
  put(log, 'keys', phone, { e: 2, to: [phone.id, web.id] });
  const st = verifyRoster(circle, log, { trustedHead: trust.head });
  const next = advancedTrust(st, trust, web.id);
  assert.deepEqual(next, { n: 4, head: st.head });
  // the older branch: m still a member, writing the next key for the browser
  put(fork, 'keys', m, { e: 2, to: [phone.id, m.id, web.id] });
  const box = 'AAAA';
  const sig = sign(m.seed, keyBoxMessage(circle, 2, web.id, box));
  const before = verifyRoster(circle, fork, { trustedHead: trust.head });
  assert.equal(keyBoxTrusted(before, circle, 2, web.id, box, m.id, sig), true, 'without moving the anchor the old branch is accepted');
  const after = verifyRoster(circle, fork, { trustedHead: next.head });
  assert.equal(after.anchorMissing, true);
  assert.equal(rosterAnchored(after, next.head), false);
  assert.equal(keyBoxTrusted(after, circle, 2, web.id, box, m.id, sig), false);
  // the honest roster keeps verifying from the new anchor
  put(log, 'add', phone, { ...keysOf(dev(4)), role: 'member' });
  assert.equal(verifyRoster(circle, log, { trustedHead: next.head }).ok, true);
});

test('the anchor stays where it is when the roster is not clean', () => {
  const { phone, web, log, trust } = scene();
  const st = verifyRoster(circle, log, { trustedHead: trust.head });
  assert.equal(advancedTrust(st, trust, dev(9).id), null, 'not listing this browser');
  assert.equal(advancedTrust(st, null, web.id), null, 'no anchor yet');
  assert.equal(advancedTrust(st, { n: st.n, head: st.head }, web.id), null, 'already there');
  // a rejected entry (garbage) blocks it
  const bad = [...log, { b: '{"v":1}', s: {} }];
  assert.equal(advancedTrust(verifyRoster(circle, bad, { trustedHead: trust.head }), trust, web.id), null);
  // an enrolment this browser could not check by key must not become trusted by moving the anchor
  const old = [];
  const e = dev(5);
  old.push(rosterEntry(verifyRoster(circle, old), 'enroll', e.id, { ...keysOf(e), e: 1, mac: 'x' }, { seed: e.seed }));
  put(old, 'enroll', phone, { ...keysOf(phone), e: 1, mac: 'y' });
  const ost = verifyRoster(circle, old, { trustedHead: entryHash(old[0]) });
  assert.equal(advancedTrust(ost, { n: 0, head: entryHash(old[0]) }, phone.id), null);
});
