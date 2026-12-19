// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Opens a sealed day from a support bundle in the browser, as openSupportSeal() in
// packages/kring_core/lib/src/support_seal.dart. The private key comes from a file the support person picks; it stays
// in this tab and never goes to the server.
// Format: "ks1." + b64url(ephPk 32 || nonce 24 || ct || tag 16), gzipped JSON.
import { sha256, x25519, xchacha20poly1305 } from '../vendor/noble-2.js';
import { b64urlDecode } from './proto.js';

const enc = new TextEncoder();
export const SEAL_PREFIX = 'ks1.';

/** Private key from the contents of support-private.key (b64url, 32 bytes). */
export function parseSupportKey(text) {
  let k;
  try { k = b64urlDecode(String(text || '').trim()); } catch { throw new Error('bad_key'); }
  if (k.length !== 32) throw new Error('bad_key');
  return k;
}

/** Largest unpacked day (bytes); the same bound as openSupportSeal() in Dart. Anyone can seal a block for the support key. */
export const SEAL_MAX_BYTES = 16 << 20;

/** Unpacks gzip and stops with 'too_large' as soon as the output passes [max], before holding all of it. */
export async function gunzipBounded(bytes, max = SEAL_MAX_BYTES) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      await reader.cancel().catch(() => {});
      throw new Error('too_large');
    }
    parts.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** Decrypts [sealed] for [code] with [priv]; returns the day's JSON. */
export async function openSupportSeal(priv, code, sealed) {
  if (!String(sealed).startsWith(SEAL_PREFIX)) throw new Error('not_sealed');
  const b = b64urlDecode(sealed.slice(SEAL_PREFIX.length));
  if (b.length < 32 + 24 + 16) throw new Error('too_short');
  const ephPk = b.subarray(0, 32);
  const pub = x25519.getPublicKey(priv);
  const shared = x25519.getSharedSecret(priv, ephPk);
  const key = sha256(new Uint8Array([...enc.encode('kring-support1'), ...shared, ...ephPk, ...pub]));
  let plain;
  try {
    plain = xchacha20poly1305(key, b.subarray(32, 56), enc.encode(`kring-support1|${code}`)).decrypt(b.subarray(56));
  } catch {
    throw new Error('wrong_key'); // wrong key, or the blob belongs to another code
  }
  return JSON.parse(new TextDecoder().decode(await gunzipBounded(plain)));
}
