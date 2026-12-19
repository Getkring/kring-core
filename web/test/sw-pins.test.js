// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The bytes of a published loader never change (sw-3.js MIGRATION RULE). deploy/sw-pins.txt pins every web/sw*.js;
// deploy.sh and deploy/web-release.sh refuse a tree that differs. This test fails in CI as soon as a loader byte changes
// (also a line ending or a comment) or a loader is added without a pin.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const web = new URL('../', import.meta.url);
const pinsText = readFileSync(new URL('../../deploy/sw-pins.txt', import.meta.url), 'utf8');
const pins = new Map(
  pinsText.split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l && !l.startsWith('#')).map((l) => {
    const m = l.match(/^([0-9a-f]{64}) {2}(sw(?:-\d+)?\.js)$/);
    assert.ok(m, `malformed pin line: ${l}`);
    return [m[2], m[1]];
  }),
);
const hex = (b) => createHash('sha256').update(b).digest('hex');

test('every web/sw*.js is pinned in deploy/sw-pins.txt and matches its pin byte for byte', () => {
  const loaders = readdirSync(web).filter((n) => /^sw(-\d+)?\.js$/.test(n)).sort();
  assert.deepEqual(loaders, ['sw-2.js', 'sw-3.js', 'sw.js']);
  for (const n of loaders) {
    assert.ok(pins.has(n), `${n} has no pin`);
    assert.equal(hex(readFileSync(new URL(n, web))), pins.get(n), `web/${n} changed: browsers running it treat the update as an attack and wipe the keys`);
  }
  for (const n of pins.keys()) assert.ok(loaders.includes(n), `pinned loader ${n} is gone: every published loader must keep being served`);
});

test('the pins agree with the earlier pin of the live sw.js and with sw-3.js from 1bb9731 (the reviewed bytes)', () => {
  // an earlier test pinned sw.js as base64url
  // The two git references below exist only in the private Kring repository. Without them (as in the public tree) the
  // comparison with those commits is skipped; the pins themselves are still checked by the first test.
  assert.equal(Buffer.from(pins.get('sw.js'), 'hex').toString('base64url'), 'PnuWc1_OdcWaFGndh_q_Pteu72OpHmiIDXUsflPp27E');
  const git = (ref) => spawnSync('git', ['show', ref], { cwd: new URL('../../', import.meta.url), maxBuffer: 1 << 24 });
  const live = git('live/20261215-1142:web/sw.js');
  const fixed = git('1bb9731:web/sw-3.js');
  if (live.status === 0) assert.equal(hex(live.stdout), pins.get('sw.js'), 'the pin of sw.js is not what live/20261215-1142 serves');
  if (fixed.status === 0) assert.equal(hex(fixed.stdout), pins.get('sw-3.js'), 'the pin of sw-3.js is not the reviewed version from 1bb9731');
});

test('sw-3.js is the loader guard.js registers, and it is pinned', () => {
  assert.match(readFileSync(new URL('js/guard.js', web), 'utf8'), /const SW_URL = '\/sw-3\.js';/);
  assert.ok(pins.has('sw-3.js'));
});
