// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// verifySig (web/js/proto.js) edge cases that the shared fixture (ed25519_edge_cases.json) does not list:
// S >= L (malleability: [S+L]B = [S]B) and a non-canonical encoding of R. Same rule as ed25519_strict.dart.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '../vendor/noble-2.js';
import { b64urlEncode, verifySig } from '../js/proto.js';

const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const P = (1n << 255n) - 19n;
const le = (b) => b.reduceRight((x, v) => (x << 8n) | BigInt(v), 0n);
const bytes = (n) => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));

test('-ED-1: S >= L is refused (S + L verifies the same equation)', () => {
  let maleable = 0;
  for (let i = 0; i < 64; i++) {
    const sk = ed25519.utils.randomPrivateKey();
    const pk = ed25519.getPublicKey(sk);
    const msg = Uint8Array.of(i, 1, 2, 3);
    const sig = ed25519.sign(msg, sk);
    assert.equal(verifySig(b64urlEncode(pk), msg, b64urlEncode(sig)), true);
    const s2 = le(sig.subarray(32)) + L;
    if (s2 >= 1n << 256n) continue;
    maleable++;
    const bad = Uint8Array.from(sig);
    bad.set(bytes(s2), 32);
    assert.equal(verifySig(b64urlEncode(pk), msg, b64urlEncode(bad)), false, `S + L accepted (case ${i})`);
  }
  assert.ok(maleable > 50);
});

test('-ED-2: R = identity is accepted only in its canonical encoding (y = 1), never as y = 1 + p', async () => {
  const sha512 = ed25519.CURVE.hash;
  const a = 1234567890123456789n;
  const A = ed25519.ExtendedPoint.BASE.multiply(a).toRawBytes();
  const msg = Uint8Array.of(9, 9, 9);
  for (const [rY, ok] of [[1n, true], [1n + P, false]]) {
    const R = bytes(rY);
    const k = le(sha512(Uint8Array.from([...R, ...A, ...msg]))) % L;
    const S = (k * a) % L; // [S]B - [k]A = identity
    const sig = Uint8Array.from([...R, ...bytes(S)]);
    assert.equal(verifySig(b64urlEncode(A), msg, b64urlEncode(sig)), ok, `R y=${rY === 1n ? '1' : '1+p'}`);
  }
});
