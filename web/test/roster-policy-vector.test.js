// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Cross test: the browser judges a roster exactly like Dart's local policy (roster_policy.dart): which entries are
// suspect, which devices are, and which key boxes are trusted. Cases and Dart's verdicts come from
// packages/kring_core/tool/policy_cases.dart via core-vector.json (packages/kring_core/tool/vector.dart).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keyBoxTrusted, rosterPolicy, verifyRoster } from '../js/roster.js';

const v = JSON.parse(readFileSync(new URL('./core-vector.json', import.meta.url), 'utf8'));

test('vector holds the policy cases', () => assert.ok(Object.keys(v.policy.cases).length >= 19));

for (const [name, c] of Object.entries(v.policy.cases)) {
  test(`policy "${name}": same verdict as Dart`, () => {
    const st = verifyRoster(v.policy.circle, c.entries);
    const p = rosterPolicy(st);
    const suspect = {};
    for (const d of Object.keys(p.suspect).sort()) suspect[d] = p.suspect[d];
    assert.deepEqual({ acts: p.acts.map((a) => [a.n, a.op, a.by, a.dev, a.epoch, a.reason]), suspect }, c.expect);
    for (const b of c.boxes) {
      assert.equal(keyBoxTrusted(st, v.policy.circle, b.epoch, b.device, 'box', b.by, b.sig), b.trusted, `box ${b.epoch} by ${b.by}`);
    }
  });
}
