// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Roster: the browser verifies exactly like the app (Dart). The data comes from
// packages/kring_core/tool/roster_fixture.dart.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64urlDecode, openChecked, sealEnvelope } from '../js/proto.js';
import {
  circleCode, companionsOf, entryHash, inviteAnchor, keyBoxTrusted, keyFingerprint, newSignSeed, rosterEntry, signPublic, verifyRoster, WATCH,
} from '../js/roster.js';

const fx = JSON.parse(readFileSync(new URL('./roster-fixture.json', import.meta.url)));
const keys = { 3: b64urlDecode(fx.key3) };

test('roster from the app: same result in the browser', () => {
  const st = verifyRoster(fx.circle, fx.entries, { keys });
  assert.equal(st.ok, true, st.problems.join());
  assert.deepEqual(Object.keys(st.members).sort(), [...fx.members].sort());
  assert.equal(st.head, fx.head);
  assert.equal(circleCode(fx.circle, st.n, st.head), fx.code);
  assert.equal(st.epoch, 4);
});

test('without the circle key: enrolment cannot be verified, unless trusted via pairing', () => {
  // A enrolled with a key we do not have: A is not confirmed, and what A signed afterwards (invite) does not count
  assert.equal(verifyRoster(fx.circle, fx.entries).ok, false);
  assert.equal(verifyRoster(fx.circle, fx.entries, { trustedHead: entryHash(fx.entries[0]) }).ok, true);
});

test('key box and fingerprint as in the app', () => {
  const st = verifyRoster(fx.circle, fx.entries, { keys });
  assert.equal(keyBoxTrusted(st, fx.circle, 4, 'W', 'BOX', fx.keybox.by, fx.keybox.sig), true);
  assert.equal(keyBoxTrusted(st, fx.circle, 4, 'W', 'ANDERS', fx.keybox.by, fx.keybox.sig), false);
  assert.equal(keyBoxTrusted(st, fx.circle, 4, 'W', 'BOX', 'SERVER', fx.keybox.sig), false);
  assert.equal(keyFingerprint(st.members.W.box, st.members.W.sig), fx.fp);
  assert.equal(inviteAnchor(fx.entries, fx.invite.ipk, fx.invite.short), 1);
  assert.equal(inviteAnchor(fx.entries, fx.invite.ipk, 'AAAAAAAAAAAAAAAAAAAAAA'), null);
});

test('entry from the server without a member signature: rejected', () => {
  const st = verifyRoster(fx.circle, fx.entries, { keys });
  const evil = newSignSeed();
  const e = rosterEntry(st, 'add', 'EVIL', { dev: 'EVIL', box: 'x', sig: signPublic(evil) }, { seed: evil });
  const bad = verifyRoster(fx.circle, [...fx.entries, e], { keys });
  assert.equal(bad.ok, false);
  assert.equal(bad.members.EVIL, undefined);
  // by a member from the roster (W is an observer, but still a member): valid
  const tampered = { ...fx.entries[2], b: fx.entries[2].b.replace('"role":"member"', '"role":"admin"') };
  assert.equal(verifyRoster(fx.circle, [fx.entries[0], fx.entries[1], tampered], { keys }).ok, false);
});

test('a forged entry does not lock the roster (same as the app)', () => {
  const st = verifyRoster(fx.circle, fx.entries, { keys });
  const evil = newSignSeed();
  const fake = rosterEntry(st, 'add', 'A', { dev: 'EVIL', box: 'x', sig: signPublic(evil) }, { seed: evil });
  const out = verifyRoster(fx.circle, [...fx.entries, fake, { b: 'geen json', s: {} }], { keys });
  assert.equal(out.members.EVIL, undefined);
  assert.equal(out.head, st.head);
  assert.equal(out.rejected.length, 2);
  assert.deepEqual(out.overruled, [entryHash(fake)]);
  assert.equal(Object.keys(out.members).length, Object.keys(st.members).length);
});

test('messages from the app: verify the signature', () => {
  const key = b64urlDecode(fx.env.key);
  const good = openChecked(fx.env.signed, key, fx.env.pk);
  assert.equal(good.proof, 'valid');
  assert.deepEqual(good.payload, { t: 1, b: 77.5, naam: 'Zoë' });
  // another member signed on behalf of A
  assert.equal(openChecked(fx.env.forged, key, fx.env.pk).proof, 'invalid');
  assert.equal(openChecked(fx.env.plain, key, fx.env.pk).proof, 'unsigned');
  assert.equal(openChecked(fx.env.signed, key, null).proof, 'unknownKey');
});

test('messages from the browser: sign and verify ourselves', () => {
  const key = b64urlDecode(fx.env.key);
  const seed = newSignSeed();
  const e = sealEnvelope({ circle: fx.circle, sender: 'W', epoch: 1, seq: 9, type: 'event' }, { k: 'view', t: 1 }, key, seed);
  assert.equal(openChecked(e, key, signPublic(seed)).proof, 'valid');
  assert.equal(openChecked(e, key, signPublic(newSignSeed())).proof, 'invalid');
  const empty = sealEnvelope({ circle: fx.circle, sender: 'W', epoch: 1, seq: 10, type: 'event' }, {}, key, seed);
  assert.deepEqual(openChecked(empty, key, signPublic(seed)), { payload: {}, proof: 'valid' });
});

test('watch: standalone, only the admin links it to themselves (same as the app)', () => {
  const sa = newSignSeed(), sb = newSignSeed(), sw = newSignSeed();
  const keysOf = (d, s) => ({ dev: d, box: 'BOX' + d, sig: signPublic(s) });
  const log = [];
  const next = (e) => { log.push(e); return verifyRoster('C', log); };
  let st = verifyRoster('C', []);
  st = next(rosterEntry(st, 'create', 'A', { ...keysOf('A', sa), role: 'admin' }, { seed: sa }));
  st = next(rosterEntry(st, 'add', 'A', { ...keysOf('B', sb), role: 'member' }, { seed: sa }));
  // A pairs a standalone watch (child without a phone)
  st = next(rosterEntry(st, 'add', 'A', { ...keysOf('W', sw), role: WATCH }, { seed: sa }));
  assert.equal(st.ok, true, st.problems.join());
  assert.equal(st.members.W.role, WATCH);
  assert.deepEqual(companionsOf(st), {});
  // A cannot attach it to B
  assert.deepEqual(companionsOf(verifyRoster('C', [...log, rosterEntry(st, 'link', 'A', { dev: 'W', of: 'B' }, { seed: sa })])), {});
  // B cannot pull the child's watch over to themselves either
  assert.deepEqual(companionsOf(verifyRoster('C', [...log, rosterEntry(st, 'link', 'B', { dev: 'W', of: 'B' }, { seed: sb })])), {});
  // A (who manages it) links it to themselves, and unlinks it again
  st = next(rosterEntry(st, 'link', 'A', { dev: 'W', of: 'A' }, { seed: sa }));
  assert.deepEqual(companionsOf(st), { W: 'A' });
  st = next(rosterEntry(st, 'link', 'A', { dev: 'W', of: null }, { seed: sa }));
  assert.deepEqual(companionsOf(st), {});
  // a watch adds nobody
  assert.equal(verifyRoster('C', [...log, rosterEntry(st, 'add', 'W', { ...keysOf('X', newSignSeed()), role: 'member' }, { seed: sw })]).members.X, undefined);
  // B leaves: the watch (managed by A) stays
  st = next(rosterEntry(st, 'remove', 'A', { dev: 'B' }, { seed: sa }));
  assert.equal(st.ok, true, st.problems.join());
  assert.deepEqual(Object.keys(st.members).sort(), ['A', 'W']);
  // A leaves (themselves): takes their watch along
  st = next(rosterEntry(st, 'remove', 'A', { dev: 'A' }, { seed: sa }));
  assert.deepEqual(Object.keys(st.members), []);
});

test('envelope from the watch (Kotlin = Dart bytes) opens and is signed', () => {
  const v = JSON.parse(readFileSync(new URL('../../apps/wear/core/src/test/resources/wear-vector.json', import.meta.url)));
  const r = openChecked(v.sos, b64urlDecode(v.key), v.pk);
  assert.equal(r.proof, 'valid');
  assert.equal(r.payload.via, 'watch');
});
