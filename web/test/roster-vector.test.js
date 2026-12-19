// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Cross test: the browser decides exactly like Dart about the same roster and the same signatures. The cases
// and Dart's verdicts come from packages/kring_core/tool/roster_cases.dart via core-vector.json (packages/kring_core/tool/vector.dart).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64urlDecode } from '../js/proto.js';
import { circleCode, commitmentAnchor, rosterAnchored, verifyRoster, verifySig } from '../js/roster.js';

const v = JSON.parse(readFileSync(new URL('./core-vector.json', import.meta.url), 'utf8'));

/** The same summary as summary() in roster_cases.dart. */
function summary(st) {
  const sorted = (xs) => [...xs].sort();
  const members = {};
  for (const d of sorted(Object.keys(st.members))) {
    const m = st.members[d];
    members[d] = [m.box, m.sig, m.role, m.addedBy, m.n, m.verified, m.of ?? null];
  }
  const keyEntries = {};
  for (const [e, k] of Object.entries(st.keyEntries)) keyEntries[e] = [k.by, sorted(k.to), k.kc, k.n];
  const invites = {};
  for (const [ipk, i] of Object.entries(st.invites)) invites[ipk] = [i.by, i.uses, i.used, i.exp, i.n, i.role];
  return {
    hashes: st.hashes,
    rejected: st.rejected.map((r) => [r.hash, r.n]),
    ignored: st.ignored.map((r) => r.n),
    members,
    ever: sorted(Object.keys(st.ever)),
    removed: sorted(st.removed),
    removedEpoch: { ...st.removedEpoch },
    epoch: st.epoch,
    claimedEpoch: st.claimedEpoch,
    enrollOpen: st.enrollOpen,
    minEnrollEpoch: st.minEnrollEpoch,
    lastRemoveN: st.lastRemoveN,
    lastT: st.lastT,
    anchorMissing: st.anchorMissing,
    keyEntries,
    invites,
    code: st.head == null ? '' : circleCode(st.circle, st.n, st.head),
  };
}

test('vector holds the roster cases', () => assert.ok(Object.keys(v.roster.cases).length >= 20));

for (const [name, c] of Object.entries(v.roster.cases)) {
  test(`roster "${name}": same verdict as Dart`, () => {
    const keys = {};
    for (const [e, k] of Object.entries(c.keys)) keys[e] = b64urlDecode(k);
    const st = verifyRoster(v.roster.circle, c.entries, { keys, trustedHead: c.trustedHead });
    // -0 and 0 are the same number for Dart; compare as JSON
    assert.deepEqual(JSON.parse(JSON.stringify(summary(st))), c.expect);
  });
}

// Which `keys` entry anchors a roster for a device that holds these circle keys; Dart's verdict per case.
test('vector holds the key anchor cases', () => assert.ok(Object.keys(v.anchors.cases).length >= 15));

for (const [name, c] of Object.entries(v.anchors.cases)) {
  test(`key anchor "${name}": ${c.anchor ? 'anchored' : 'not anchored'} as in Dart`, () => {
    const held = {};
    for (const [e, k] of Object.entries(c.held)) held[e] = b64urlDecode(k);
    const st = verifyRoster(v.anchors.circle, c.entries);
    assert.equal(commitmentAnchor(st, held), c.anchor);
    assert.equal(rosterAnchored(st, null, held), c.anchor != null);
  });
}

for (const [name, c] of Object.entries(v.ed25519.cases)) {
  test(`Ed25519 "${name}": ${c.ok ? 'accepted' : 'rejected'} as in Dart`, () => {
    assert.equal(verifySig(c.pk, b64urlDecode(v.ed25519.msg), c.sig), c.ok);
  });
}

// Torsion in A and R, small-order keys, non-canonical encodings and sums where noble's incomplete addition
// degenerates; each verdict is Dart's (ed25519_strict.dart).
test('Ed25519 torsion cases: every verdict equals Dart', () => {
  assert.ok(v.ed25519.torsion.length >= 200);
  const wrong = v.ed25519.torsion.filter((c) => verifySig(c.pk, b64urlDecode(c.msg), c.sig) !== c.ok).map((c) => c.note);
  assert.deepEqual(wrong, []);
});

test('a roster written by an earlier version of the rules stays valid in the browser (same chain, code and members)', () => {
  const f = JSON.parse(readFileSync(new URL('../../packages/kring_core/test/fixtures/roster_book_v0.json', import.meta.url), 'utf8'));
  const st = verifyRoster(f.circle, f.entries);
  assert.equal(st.ok, true, st.problems.join());
  assert.equal(st.entries.length, f.entries.length);
  assert.equal(st.head, f.head);
  assert.equal(circleCode(f.circle, st.n, st.head), f.code);
  assert.equal(st.epoch, f.epoch);
  assert.deepEqual(Object.keys(st.members).sort(), Object.keys(f.members).sort());
  for (const [d, m] of Object.entries(f.members)) {
    const x = st.members[d];
    assert.deepEqual([x.role, x.n, x.verified, x.of ?? null], [m.role, m.n, m.verified, m.of], d);
  }
  // the confirmed phone keeps the manager that added it
  assert.equal(st.members['0190a1b2-0000-7000-8000-000000000004'].addedBy, '0190a1b2-0000-7000-8000-000000000001');
  assert.deepEqual(st.ignored.map((r) => r.reason), ['linked_by_confirmer']);
});
