// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Cross test: the browser reads invites, joins and revocations exactly like Dart, and reaches the same verdict on
// when the circle key must be replaced. Cases and Dart's verdicts come from packages/kring_core/tool/invite_cases.dart
// via core-vector.json (packages/kring_core/tool/vector.dart).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { invitesOf, inviteRotationDue, verifyRoster } from '../js/roster.js';

const v = JSON.parse(readFileSync(new URL('./core-vector.json', import.meta.url), 'utf8')).invites;
const HOUR = 3600 * 1000;

test('vector holds the invite cases', () => assert.ok(Object.keys(v.cases).length >= 10));

for (const [name, c] of Object.entries(v.cases)) {
  test(`invites "${name}": same members, revocations and rotation as Dart`, () => {
    const st = verifyRoster(v.circle, c.entries);
    assert.deepEqual(Object.keys(st.members).sort(), c.members);
    assert.deepEqual([...st.revokedInvites].sort(), c.revoked);
    const invites = invitesOf(st).map((i) => ({
      ipk: i.ipk, by: i.by, uses: i.uses, n: i.n, created: i.created, deadline: i.deadline, revoked: i.revoked,
      joined: i.joined.map((j) => [j.device, j.t]), keyedAfter: i.keyedAfter, keyless: i.keyless,
    }));
    assert.deepEqual(invites, c.invites);
    for (const [q, due] of Object.entries(c.due)) {
      const [who, hours] = q.split('@');
      assert.equal(inviteRotationDue(st, v.who[who], v.t0 + Math.round(Number(hours) * HOUR)), due, q);
    }
  });
}
