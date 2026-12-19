// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The roster rules from the security audit (December 2026), in the browser: same outcome as roster_attacks_test.dart.
// The regression books are shared with Dart (packages/kring_core/test/fixtures/roster_books_v1.json).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64urlDecode, b64urlEncode, openChecked, sealEnvelope } from '../js/proto.js';
import {
  circleCode, entryHash, keyAnchorMac, keyBoxMessage, keyBoxTrusted, keyCommitment, newSignSeed, rosterAnchored, rosterEntry, sign, signPublic, verifyRoster,
} from '../js/roster.js';

const books = JSON.parse(readFileSync(new URL('../../packages/kring_core/test/fixtures/roster_books_v1.json', import.meta.url)));
const fixtureCircle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const circle = '01a1c220-0000-7000-8000-0000000000c1';

const dev = (id) => {
  const seed = newSignSeed();
  return { id, seed, sig: signPublic(seed), box: b64urlEncode(new Uint8Array(32).fill(id.length)) };
};
const keysOf = (d) => ({ dev: d.id, box: d.box, sig: d.sig });

/** A roster written step by step, as devices would. */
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

for (const [name, f] of Object.entries(books)) {
  test(`Dart fixture "${name}" verifies with the same head, code, epoch and members`, () => {
    const keys = Object.fromEntries(Object.entries(f.keys || {}).map(([e, k]) => [e, b64urlDecode(k)]));
    const st = verifyRoster(fixtureCircle, f.entries, { keys });
    assert.equal(st.ok, true, st.problems.join());
    assert.equal(st.head, f.head);
    assert.equal(circleCode(fixtureCircle, st.n, st.head), f.code);
    assert.equal(st.epoch, f.epoch);
    assert.deepEqual(Object.keys(st.members).sort(), Object.keys(f.members).sort());
    for (const [d, m] of Object.entries(f.members)) {
      assert.equal(st.members[d].verified, m.verified, d);
      assert.equal(st.members[d].role, m.role, d);
    }
    const viaLink = verifyRoster(fixtureCircle, f.entries, { trustedHead: f.head });
    assert.equal(viaLink.ok, true, viaLink.problems.join());
  });
}

test('a trusted head that is missing from the roster trusts nobody', () => {
  const a = dev('a'), evil = dev('evil');
  const real = book();
  real.put('create', a, { ...keysOf(a), role: 'admin' });
  const head = entryHash(real.log[0]);
  const fake = book();
  fake.put('create', evil, { ...keysOf(evil), role: 'admin' });
  const st = verifyRoster(circle, fake.log, { trustedHead: head });
  assert.equal(st.anchorMissing, true);
  assert.deepEqual(Object.keys(st.members), []);
  assert.equal(rosterAnchored(st, head), false);
});

test('an unverified enrolment cannot raise the epoch, remove others or seal', () => {
  const evil = dev('evil');
  const b = book();
  const k1 = new Uint8Array(32).fill(1);
  // the server's own device enrols claiming epoch 1,000,000 without proof of a key we hold
  b.put('enroll', evil, { ...keysOf(evil), e: 1000000, mac: 'x' });
  b.put('remove', evil, { dev: 'someone' });
  b.put('confirm', evil, { ...keysOf(evil), seal: true });
  const st = verifyRoster(circle, b.log, { keys: { 1: k1 } });
  assert.equal(st.epoch, 0, 'epoch raised by an unverified enrolment');
  assert.equal(st.enrollOpen, true, 'sealed by an unverified device');
});

test('a removed member may only hand out keys for epochs before its removal', () => {
  const a = dev('a'), b = dev('b'), me = dev('me');
  const r = book();
  r.put('create', a, { ...keysOf(a), role: 'admin' });
  r.put('add', a, { ...keysOf(b), role: 'member' });
  r.put('add', a, { ...keysOf(me), role: 'member' });
  r.put('keys', a, { e: 2, to: [a.id, b.id, me.id] });
  r.put('remove', a, { dev: b.id });
  const st = r.st;
  assert.equal(st.rekeyPending, true);
  const boxSig = (by, epoch) => sign(by.seed, keyBoxMessage(circle, epoch, me.id, 'box'));
  assert.equal(keyBoxTrusted(st, circle, 2, me.id, 'box', b.id, boxSig(b, 2)), false, 'the keys entry of epoch 2 names A as author');
  assert.equal(keyBoxTrusted(st, circle, 3, me.id, 'box', b.id, boxSig(b, 3)), false);
  assert.equal(keyBoxTrusted(st, circle, 99, me.id, 'box', a.id, boxSig(a, 99)), false, 'far ahead of the roster');
  assert.equal(keyBoxTrusted(st, circle, 3, me.id, 'box', a.id, boxSig(a, 3)), true);
  assert.equal(keyBoxTrusted(st, circle, 2, me.id, 'box', a.id, boxSig(a, 2)), true);
});

test('the inviter fixes the role; a self-declared admin is a member; a watch cannot remove anyone', () => {
  const a = dev('a'), c = dev('c'), w = dev('w');
  const r = book();
  r.put('create', a, { ...keysOf(a), role: 'admin' });
  const inv = newSignSeed();
  r.put('invite', a, { ipk: signPublic(inv), uses: 2, role: 'child' });
  r.put('add', c, { ...keysOf(c), role: 'admin', inv: signPublic(inv) }, { inviteSeed: inv, selfSeed: c.seed });
  r.put('add', a, { ...keysOf(w), role: 'watch' });
  r.put('remove', w, { dev: c.id });
  const st = r.st;
  assert.equal(st.members[c.id].role, 'child');
  assert.ok(st.members[c.id], 'removed by a watch');
  assert.equal(st.ignored.length, 1);
});

test('a float entry number and a back-dated join on an expired invite are rejected', () => {
  const a = dev('a'), c = dev('c');
  const r = book();
  r.put('create', a, { ...keysOf(a), role: 'admin' });
  const inv = newSignSeed();
  const t0 = Date.now();
  r.put('invite', a, { ipk: signPublic(inv), uses: 1, exp: t0 + 1000, role: 'member' });
  // a later entry moves the roster's time forward
  const s1 = r.st;
  const later = JSON.stringify({ v: 1, c: circle, n: s1.n + 1, prev: s1.head, t: t0 + 3 * 86400000, op: 'keys', by: a.id, e: 2, to: [a.id] });
  r.log.push({ b: later, s: { by: sign(a.seed, new TextEncoder().encode(`kring-roster1|${later}`)) } });
  const st = r.st;
  const body = JSON.stringify({ v: 1, c: circle, n: st.n + 1, prev: st.head, t: t0, op: 'add', by: c.id, ...keysOf(c), role: 'member', inv: signPublic(inv) });
  const msg = new TextEncoder().encode(`kring-roster1|${body}`);
  r.log.push({ b: body, s: { inv: sign(inv, msg), self: sign(c.seed, msg) } });
  assert.equal(r.st.members[c.id], undefined, 'back-dated join accepted');
  const s2 = r.st;
  const floatBody = `{"v":1,"c":"${circle}","n":${s2.n + 1}.0,"prev":"${s2.head}","t":${t0},"op":"remove","by":"${a.id}","dev":"${a.id}"}`;
  r.log.push({ b: floatBody, s: { by: sign(a.seed, new TextEncoder().encode(`kring-roster1|${floatBody}`)) } });
  assert.ok(r.st.members[a.id], 'entry with n written as a float accepted');
});

test('keys such as __proto__ and constructor are plain keys, not members', () => {
  const a = dev('a');
  const r = book();
  r.put('create', a, { ...keysOf(a), role: 'admin' });
  const st = r.st;
  assert.equal(st.members.constructor, undefined);
  assert.equal(st.ever.__proto__, undefined);
  assert.equal(keyBoxTrusted(st, circle, 1, a.id, 'box', 'constructor', 'x'), false);
});

test('a key anchor anchors a roster for a browser that holds the genuine key; the readable commitment does not', () => {
  const a = dev('a');
  const r = book();
  r.put('create', a, { ...keysOf(a), role: 'admin' });
  const k2 = new Uint8Array(32).fill(2);
  const st = r.st;
  const ka = { 2: keyAnchorMac(k2, circle, { n: st.n + 1, prev: st.head, by: a.id, epoch: 2, under: 2 }) };
  r.put('keys', a, { e: 2, to: [a.id], kc: keyCommitment(circle, 2, k2), ka });
  assert.equal(rosterAnchored(r.st, null, { 2: k2 }), true);
  assert.equal(rosterAnchored(r.st, null, { 2: new Uint8Array(32).fill(9) }), false);
  assert.equal(rosterAnchored(r.st, null, {}), false);
  const old = book();
  old.put('create', a, { ...keysOf(a), role: 'admin' });
  old.put('keys', a, { e: 2, to: [a.id], kc: keyCommitment(circle, 2, k2) });
  assert.equal(rosterAnchored(old.st, null, { 2: k2 }), false);
});

// The attack: the server builds its own roster and copies the readable commitment and the key anchors of
// the genuine one into it. A browser that holds the genuine key but no trusted head must not take it as anchored.
test('a forged roster with the copied commitment and key anchors is not anchored, its key box not trusted', () => {
  const a = dev('a'), web = dev('web'), evil = dev('evil');
  const k2 = new Uint8Array(32).fill(2);
  const real = book();
  real.put('create', a, { ...keysOf(a), role: 'admin' });
  real.put('add', a, { ...keysOf(web), role: 'viewer' });
  const st = real.st;
  const ka = { 2: keyAnchorMac(k2, circle, { n: st.n + 1, prev: st.head, by: a.id, epoch: 2, under: 2 }) };
  const kc = keyCommitment(circle, 2, k2);
  real.put('keys', a, { e: 2, to: [a.id, web.id], kc, ka });
  assert.equal(rosterAnchored(real.st, null, { 2: k2 }), true);
  const fake = book();
  fake.put('create', evil, { ...keysOf(evil), role: 'admin' });
  fake.put('add', evil, { ...keysOf(web), role: 'viewer' });
  fake.put('keys', evil, { e: 2, to: [evil.id, web.id], kc, ka });
  const anchored = rosterAnchored(fake.st, null, { 2: k2 });
  assert.equal(anchored, false);
  const sig = sign(evil.seed, keyBoxMessage(circle, 3, web.id, 'box'));
  assert.equal(anchored && keyBoxTrusted(fake.st, circle, 3, web.id, 'box', evil.id, sig, 2), false);
});

test('a malformed signature field is a forgery; base64 must be canonical', () => {
  const key = new Uint8Array(32).fill(5);
  const e = sealEnvelope({ circle, sender: 's', epoch: 1, seq: 1, type: 'status' }, { t: 1, _s: 'x' }, key);
  assert.equal(openChecked(e, key, null).proof, 'invalid');
  assert.throws(() => b64urlDecode('AB=='));
  assert.throws(() => b64urlDecode('AB+/'));
  assert.throws(() => b64urlDecode('AR')); // non-zero trailing bits
  assert.deepEqual([...b64urlDecode('AQ')], [1]);
});
