// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Circle book in the browser versus Dart. Same input as
// packages/kring_core/test/envelope_regress_test.dart; the expected outcome is what Dart decides (or, where Dart
// itself is wrong, what both should decide). A failing test here shows a difference that still exists.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { b64urlEncode } from '../js/proto.js';
import { newSignSeed, rosterEntry, signPublic, verifyRoster, verifySig, WATCH } from '../js/roster.js';

const circle = '01a1c220-0000-7000-8000-0000000000c1';
const dM = '01a1c511-0000-7000-8000-000000000001';
const dA = '01a1c511-0000-7000-8000-000000000002';
const fixtures = JSON.parse(String.raw`
{"newCircleFakeCreate":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"role\":\"admin\"}","s":{"by":"0gpz21_5x5lblNNNNEkl3FWDUPmg2m147USynl6NcD_qIqu2D5jICv_9-fAoSmPUudUSrk-57LaZt2CSHBYeBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"role\":\"admin\"}","s":{"by":"VbEx5CAIsJoOJlWQUxb4YgeJKje5878l-VFg-ff0v2lpY9cksv79dHH8b0fhA3arGgJADgzYvd4dgenI8z7FBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"GUCJbNxKBpxJgLk-VrrK69mwnlaveBjTlqDXhZoevqg\",\"t\":1765800000000,\"op\":\"add\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"role\":\"member\"}","s":{"by":"jADDj7mV6zulHjK10xZINS2ala79Pi4zSIzngfeiFaTfh09-093_qhkESIcZYninqral_oATvnx9HP1G6KnQBA"}}],"oldCircleFakeCreate":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"role\":\"admin\"}","s":{"by":"0gpz21_5x5lblNNNNEkl3FWDUPmg2m147USynl6NcD_qIqu2D5jICv_9-fAoSmPUudUSrk-57LaZt2CSHBYeBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000002\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"e\":1,\"mac\":\"kQbiOqepv7qR6-0n3yZKwmitv5xQwk3IHww2c4IPf84\"}","s":{"by":"oGCTX-ZcWzHtiwLI7CXbFHi3IsPN-lPB0TwO70XJjrjKhBwW_mPrGTht2aCaSZiRAt8oOw46Y-t558h5mCISCw"}}],"enrollNumberBox":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"box\":123,\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"e\":50,\"mac\":\"x\"}","s":{"by":"goccFsST4teD7qycmJkOhZBzJJuZf2ha43ccgq8_8EsWaMCANgfBzfNECbdJ2WJRAbTMGurqyIheE56-uIh2CQ"}}],"enrollHugeT":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":100000000000000000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"box\":\"NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ\",\"sig\":\"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4\",\"e\":50,\"mac\":\"x\"}","s":{"by":"eOaILdht7P7wNdK5CR4Sj9AzVvWXMcSE0th4fMfK_U7ZzMTm0NPbe6WWa2_rSLN6kSTl6gMcM5zH9e8C_M8pAg"}}],"enrollZip215":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"e\":1,\"mac\":\"cejEOEXWpK5cwNiHMP8jqkxfMs4l16LSBi0pKQGEPRM\"}","s":{"by":"FYZm0czWV3rRmVEmjCziCfHbGKDuOpt79GQbf-uhu6B4S5wDW5La0thh0UtIOcxGL_dQhoC7axVD_WKdnCINAg"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"CsNL38bTmeQnzqrBtX6NE5IasMXoCXnOMJenEFyiDyY\",\"t\":1765800000000,\"op\":\"enroll\",\"by\":\"01a1c511-0000-7000-8000-0000000000ee\",\"dev\":\"01a1c511-0000-7000-8000-0000000000ee\",\"box\":\"NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ\",\"sig\":\"7v_______________________________________38\",\"e\":50,\"mac\":\"x\"}","s":{"by":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}],"addNestedFloat":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"role\":\"admin\"}","s":{"by":"VbEx5CAIsJoOJlWQUxb4YgeJKje5878l-VFg-ff0v2lpY9cksv79dHH8b0fhA3arGgJADgzYvd4dgenI8z7FBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"GUCJbNxKBpxJgLk-VrrK69mwnlaveBjTlqDXhZoevqg\",\"t\":1765800000000,\"op\":\"add\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"role\":\"member\",\"meta\":{\"e\":1.5}}","s":{"by":"VUNXtWnlZ086i8RDF5iKc2bfKo3sWtNuH9CU2guWD9Z0eMKE-tlSydqQzq2WqvIzpDzBbKErwAf84pCJoPT3DA"}}],"keysBigEpoch":[{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":0,\"prev\":null,\"t\":1765800000000,\"op\":\"create\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000001\",\"box\":\"EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI\",\"sig\":\"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc\",\"role\":\"admin\"}","s":{"by":"VbEx5CAIsJoOJlWQUxb4YgeJKje5878l-VFg-ff0v2lpY9cksv79dHH8b0fhA3arGgJADgzYvd4dgenI8z7FBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":1,\"prev\":\"GUCJbNxKBpxJgLk-VrrK69mwnlaveBjTlqDXhZoevqg\",\"t\":1765800000000,\"op\":\"add\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"dev\":\"01a1c511-0000-7000-8000-000000000002\",\"box\":\"IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM\",\"sig\":\"oJql9HpnWYAv-VX43C0qFKXJnSO-l_hkEn_5ODRVpPA\",\"role\":\"member\"}","s":{"by":"jADDj7mV6zulHjK10xZINS2ala79Pi4zSIzngfeiFaTfh09-093_qhkESIcZYninqral_oATvnx9HP1G6KnQBA"}},{"b":"{\"v\":1,\"c\":\"01a1c220-0000-7000-8000-0000000000c1\",\"n\":2,\"prev\":\"hWCa86G5wIDqFryUFD6mmNPsfWN0Yc1zaRodfo254XM\",\"t\":1765800000000,\"op\":\"keys\",\"by\":\"01a1c511-0000-7000-8000-000000000001\",\"e\":9007199254740993,\"to\":[\"01a1c511-0000-7000-8000-000000000001\",\"01a1c511-0000-7000-8000-000000000002\"]}","s":{"by":"mzp5g9WW4bWFu4Wy-g0QZAj8lyO5noLH3KQl483EbZHMlD0SiTFMstasQo3NvlG4Rx6w4Ei5QHJ-l2kwFPYzAA"}}]}
`);
const run = (name) => verifyRoster(circle, fixtures[name], { keys: { 1: new Uint8Array(32).fill(1) } });
const members = (st) => Object.keys(st.members).sort();

test('new circle: a fake create without box at the front does not replace the whole book (Dart: M and A)', () => {
  assert.deepEqual(members(run('newCircleFakeCreate')), [dM, dA]);
});

test('old circle: a fake create without box at the front does not replace the whole book', () => {
  assert.deepEqual(members(run('oldCircleFakeCreate')), [dM, dA]);
});

test('server enrollment with a number as box: rejected as in Dart', () => {
  assert.deepEqual(members(run('enrollNumberBox')), [dM]);
});

test('enrollment with t outside 64 bits: rejected as in Dart', () => {
  assert.deepEqual(members(run('enrollHugeT')), [dM]);
});

test('ZIP-215: non-canonical identity key: rejected as in Dart', () => {
  assert.deepEqual(members(run('enrollZip215')), [dM]);
});

test('ZIP-215: verifySig accepts no non-canonical key or R (Dart: false)', () => {
  const nc = new Uint8Array(32); nc[0] = 0xee; nc.fill(0xff, 1, 31); nc[31] = 0x7f;
  const id = new Uint8Array(32); id[0] = 1;
  const sig = (r) => { const s = new Uint8Array(64); s.set(r); return b64urlEncode(s); };
  const msg = new TextEncoder().encode('hello');
  assert.equal(verifySig(b64urlEncode(id), msg, sig(nc)), false, 'non-canonical R');
  assert.equal(verifySig(b64urlEncode(nc), msg, sig(id)), false, 'non-canonical key');
});

test('member entry with a meaningless nested float: accepted as in Dart', () => {
  assert.deepEqual(members(run('addNestedFloat')), [dM, dA]);
});

test('keys entry with epoch above 2^53: rejected (Dart and JS read a different number)', () => {
  assert.deepEqual(Object.keys(run('keysBigEpoch').keyEntries), []);
});

test('another member cannot take over a child watch with confirm', () => {
  const mk = (id) => { const seed = newSignSeed(); return { id, seed, sig: signPublic(seed), box: b64urlEncode(new Uint8Array(32).fill(id.length)) }; };
  const p = mk(dM), x = mk(dA), w = mk('01a1c511-0000-7000-8000-0000000000d1');
  const log = [];
  const put = (op, by, fields) => log.push(rosterEntry(verifyRoster(circle, log), op, by.id, fields, { seed: by.seed }));
  const keys = (d) => ({ dev: d.id, box: d.box, sig: d.sig });
  put('create', p, { ...keys(p), role: 'admin' });
  put('add', p, { ...keys(x), role: 'member' });
  put('add', p, { ...keys(w), role: WATCH, of: p.id });
  put('confirm', x, keys(w));
  put('link', x, { dev: w.id, of: x.id });
  const st = verifyRoster(circle, log);
  assert.equal(st.members[w.id].addedBy, p.id);
  assert.equal(st.members[w.id].of, p.id);
});
