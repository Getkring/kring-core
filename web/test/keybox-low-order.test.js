// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// A key box built on a low-order ephemeral key has an all-zero shared secret: anyone can compute its box key. The
// browser refuses such a box, like the app (packages/kring_core/test/keybox_low_order_test.dart).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256, x25519, xchacha20poly1305 } from '../vendor/noble-2.js';
import { b64urlEncode, openKeyBox } from '../js/proto.js';

const lowOrder = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
];
const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
const circle = '018f3a2e-0000-7000-8000-000000000001';
const device = '018f3a2e-0000-7000-8000-0000000000aa';

test('a box with a low-order ephemeral key is refused before anything is decrypted', () => {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  for (const h of lowOrder) {
    const box = new Uint8Array(32 + 24 + 32 + 16);
    box.set(hex(h), 0);
    assert.throws(() => openKeyBox(priv, circle, 3, device, b64urlEncode(box)), Error, h);
  }
});

test('an honest box still opens', () => {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);
  // sealed here as keybox.dart does it (the browser only opens boxes)
  const enc = new TextEncoder();
  const eph = crypto.getRandomValues(new Uint8Array(32));
  const ephPk = x25519.getPublicKey(eph);
  const pk = x25519.getPublicKey(priv);
  const k = sha256(Uint8Array.from([...enc.encode('kring-box1'), ...x25519.getSharedSecret(eph, pk), ...ephPk, ...pk]));
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  const ct = xchacha20poly1305(k, nonce, enc.encode(`kring-box1|${circle}|2|${device}`)).encrypt(key);
  const box = b64urlEncode(Uint8Array.from([...ephPk, ...nonce, ...ct]));
  assert.deepEqual([...openKeyBox(priv, circle, 2, device, box)], [...key]);
});
