// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Cross test (strict Ed25519 on envelopes): the browser opens and judges the same envelopes exactly like Dart.
// Cases and Dart's verdicts come from packages/kring_core/tool/message_cases.dart via core-vector.json (packages/kring_core/tool/vector.dart).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64urlDecode, messageVerdict, openChecked } from '../js/proto.js';
import { carriedOver, verifyRoster } from '../js/roster.js';
import { ed25519 } from '../vendor/noble-2.js';

const v = JSON.parse(readFileSync(new URL('./core-vector.json', import.meta.url), 'utf8')).messages;
const roster = verifyRoster(v.circle, v.roster, { keys: Object.fromEntries(Object.entries(v.keys).map(([e, k]) => [e, b64urlDecode(k)])) });
/** As strictRoster() in main.js. */
const strict = !!roster && (roster.anchorMissing || !roster.enrollOpen);

test('vector holds the message cases', () => {
  assert.ok(Object.keys(v.cases).length >= 15);
  assert.equal(strict, v.strict);
});

for (const [name, c] of Object.entries(v.cases)) {
  test(`message "${name}": ${c.verdict} as in Dart`, () => {
    if (c.pkFromRoster) assert.equal(roster.ever[c.envelope.sender]?.sig ?? null, c.pk ?? null, 'same sender key from the roster');
    const { payload, proof } = openChecked(c.envelope, b64urlDecode(c.key), c.pk ?? null);
    assert.equal(proof, c.proof);
    const verdict = messageVerdict({
      proof, strict, type: c.envelope.type, epoch: c.envelope.epoch, seq: c.envelope.seq, pinEpoch: c.pinEpoch,
      carriedOver: carriedOver(roster, c.envelope.sender), history: c.history, newestSeq: c.newestSeq,
    });
    assert.equal(verdict, c.verdict);
    assert.deepEqual(payload, c.payload);
  });
}

test('the library default would have taken a small-order key (why envelopes use the strict check)', () => {
  const c = v.cases.sigSmallOrderKey;
  const sig = b64urlDecode('AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
  let lenient = false;
  try { lenient = ed25519.verify(sig, new Uint8Array([1, 2, 3]), b64urlDecode(c.pk)); } catch { /* rejected */ }
  assert.equal(lenient, true);
  assert.equal(c.proof, 'invalid');
});
