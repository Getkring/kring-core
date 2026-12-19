// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Kring protocol for the browser; mirrors packages/kring_core (Dart): envelope format, AAD, padding, strict Ed25519,
// message rules, invites, pairing and key boxes.
import { ed25519, sha256, x25519, xchacha20poly1305 } from '../vendor/noble-2.js';

const enc = new TextEncoder();
const dec = new TextDecoder();
/** Like utf8.decode in Dart: malformed UTF-8 throws, never replaced silently. */
const strictDec = new TextDecoder('utf-8', { fatal: true });

/**
 * Strict canonical base64url without padding, as in b64.dart: anything else throws, so each value has exactly one
 * spelling.
 */
export function b64urlDecode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('Invalid base64url');
  let t = s.replace(/-/g, '+').replace(/_/g, '/');
  while (t.length % 4) t += '=';
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64urlEncode(out) !== s) throw new Error('Non-canonical base64url');
  return out;
}

export function b64urlEncode(u8) {
  let bin = '';
  for (const b of u8) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const aad = (e) =>
  enc.encode(`kring1|${e.id}|${e.circle}|${e.sender}|${e.epoch}|${e.seq}|${e.type}`);

export function unpad(u8) {
  let i = u8.length - 1;
  while (i >= 0 && u8[i] === 0) i--;
  if (i < 0 || u8[i] !== 0x80) throw new Error('invalid padding');
  return u8.subarray(0, i);
}

/** Decrypts an envelope; throws if the key or metadata do not match. */
export function openEnvelope(e, key) {
  const body = b64urlDecode(e.body);
  if (body.length < 40) throw new Error('envelope too short');
  const plain = xchacha20poly1305(key, body.subarray(0, 24), aad(e)).decrypt(body.subarray(24));
  const p = JSON.parse(dec.decode(unpad(plain)));
  delete p._s;
  return p;
}

const SIGNED_TAIL = /"_s":"([A-Za-z0-9_-]{86})"\}$/;
const senderMessage = (e, json) => {
  const a = aad(e), t = enc.encode(json), tag = enc.encode('kring-env1|');
  const out = new Uint8Array(tag.length + a.length + 1 + t.length);
  out.set(tag);
  out.set(a, tag.length);
  out[tag.length + a.length] = 0x7c;
  out.set(t, tag.length + a.length + 1);
  return out;
};

// Strict Ed25519, a line-by-line port of ed25519_strict.dart. The rule: A and R canonical (y < p, no
// negative zero), S < L, A not of small order, cofactorless: encode([S]B - [k]A) must equal R byte for byte. Library
// defaults differ (ZIP-215, cofactored), and the bundled noble's point addition is incomplete (it degenerates to
// (0:0:0:0) for two points that differ by a 4-torsion point), so no library point arithmetic is used here: only the
// complete extended twisted Edwards formulas (add-2008-hwcd-3 with k = 2d, dbl-2008-hwcd), exactly as in Dart.
const P = (1n << 255n) - 19n;
const ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const mod = (a) => {
  const r = a % P;
  return r < 0n ? r + P : r;
};
const pow = (b, e) => {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
};
const D = mod(-121665n * pow(121666n, P - 2n));
const D2 = (D * 2n) % P;
const SQRT_M1 = pow(2n, (P - 1n) >> 2n);
const ZERO = [0n, 1n, 1n, 0n];

/** Complete addition of extended points [X, Y, Z, T]; valid for every pair, including torsion and the identity. */
function padd([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = mod((y1 - x1) * (y2 - x2)), b = mod((y1 + x1) * (y2 + x2));
  const c = mod(mod(t1 * D2) * t2), d = mod(z1 * z2 * 2n);
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function pdbl([x, y, z]) {
  const a = mod(x * x), b = mod(y * y), c = mod(z * z * 2n);
  const h = a + b, s = mod(x + y), e = mod(h - s * s), g = a - b, f = c + g;
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

const pneg = ([x, y, z, t]) => [mod(-x), y, z, mod(-t)];
const isZero = ([x, y, z]) => mod(x) === 0n && mod(y - z) === 0n;

function pencode([x, y, z]) {
  const zi = pow(z, P - 2n);
  const ax = mod(x * zi);
  let v = mod(y * zi);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (ax & 1n) out[31] |= 0x80;
  return out;
}

const le = (b) => {
  let x = 0n;
  for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]);
  return x;
};

/** RFC 8032 5.1.3 decoding, strict: null for y >= p, a non-square, or x = 0 with the sign bit set. */
function pdecode(bytes) {
  const sign = bytes[31] >> 7;
  const yb = Uint8Array.from(bytes);
  yb[31] &= 0x7f;
  const y = le(yb);
  if (y >= P) return null;
  const yy = (y * y) % P, u = mod(yy - 1n), v = mod(D * yy + 1n);
  const v3 = (((v * v) % P) * v) % P;
  let x = mod(mod(u * v3) * pow(mod(u * mod(mod(v3 * v3) * v)), (P - 5n) >> 3n));
  const vxx = mod(mod(v * x) * x);
  if (vxx !== u) {
    if (vxx !== mod(-u)) return null;
    x = mod(x * SQRT_M1);
  }
  if (x === 0n && sign === 1) return null;
  if (Number(x & 1n) !== sign) x = P - x;
  return [x, y, 1n, mod(x * y)];
}

const nibble = (k, i) => Number((k >> BigInt(4 * i)) & 15n);

/** j * 16^i * B for i < 64, j < 16: [S]B in 64 additions. Built on first use. */
let baseTable = null;
function mulBase(k) {
  if (!baseTable) {
    let b = pdecode(Uint8Array.from([0x58, ...new Array(31).fill(0x66)]));
    baseTable = [];
    for (let i = 0; i < 64; i++) {
      const row = [ZERO, b];
      for (let j = 2; j < 16; j++) row.push(padd(row[j - 1], b));
      baseTable.push(row);
      b = padd(row[15], b);
    }
  }
  let r = ZERO;
  for (let i = 0; i < 64; i++) {
    const n = nibble(k, i);
    if (n) r = padd(r, baseTable[i][n]);
  }
  return r;
}

/** Per public key: its small multiples, or null if not acceptable (not canonical, or of small order). Bounded. */
const keyCache = new Map();
function keyTable(pk) {
  const id = String.fromCharCode(...pk);
  if (keyCache.has(id)) return keyCache.get(id);
  let table = null;
  const a = pdecode(pk);
  if (a && !isZero(pdbl(pdbl(pdbl(a))))) {
    table = [ZERO, a];
    for (let j = 2; j < 16; j++) table.push(padd(table[j - 1], a));
  }
  if (keyCache.size >= 256) keyCache.delete(keyCache.keys().next().value);
  keyCache.set(id, table);
  return table;
}

function mulTable(table, k) {
  let r = ZERO;
  for (let i = 63; i >= 0; i--) {
    r = pdbl(pdbl(pdbl(pdbl(r))));
    const n = nibble(k, i);
    if (n) r = padd(r, table[n]);
  }
  return r;
}

/** Verifies a base64url signature by a base64url key over msg (bytes) with the strict rule above; never throws. */
export function verifySig(pk, msg, sig) {
  try {
    if (typeof pk !== 'string' || typeof sig !== 'string') return false;
    const p = b64urlDecode(pk), s = b64urlDecode(sig);
    if (p.length !== 32 || s.length !== 64) return false;
    const r = s.subarray(0, 32), S = le(s.subarray(32));
    if (S >= ORDER) return false;
    const table = keyTable(p);
    if (!table) return false;
    const hm = new Uint8Array(64 + msg.length);
    hm.set(r);
    hm.set(p, 32);
    hm.set(msg, 64);
    const k = le(ed25519.CURVE.hash(hm)) % ORDER;
    const got = pencode(padd(mulBase(S), pneg(mulTable(table, k))));
    return got.every((x, i) => x === r[i]);
  } catch {
    return false;
  }
}

/**
 * Decrypts and checks the sender against its roster key, like openChecked() in cipher.dart.
 * proof: valid | invalid | unknownKey | unsigned. A malformed signature field is invalid, never unsigned.
 */
export function openChecked(e, key, senderPk) {
  const body = b64urlDecode(e.body);
  if (body.length < 40) throw new Error('Envelope too short');
  const json = strictDec.decode(unpad(xchacha20poly1305(key, body.subarray(0, 24), aad(e)).decrypt(body.subarray(24))));
  const payload = JSON.parse(json);
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Envelope payload is not an object');
  const claimed = Object.prototype.hasOwnProperty.call(payload, '_s');
  delete payload._s;
  const m = SIGNED_TAIL.exec(json);
  if (!m) return { payload, proof: claimed ? 'invalid' : 'unsigned' };
  if (!senderPk) return { payload, proof: 'unknownKey' };
  let original = json.slice(0, m.index);
  original = original.endsWith(',') ? `${original.slice(0, -1)}}` : `${original}}`;
  // the same strict check as roster entries and as Dart (no ZIP-215, no small-order keys, cofactorless)
  const ok = verifySig(senderPk, senderMessage(e, original), m[1]);
  return { payload, proof: ok ? 'valid' : 'invalid' };
}

/**
 * Types where only the newest message per sender counts, as newestOnlyTypes in message_rules.dart.
 */
export const NEWEST_ONLY = new Set(['profile']);

/**
 * What to do with an opened envelope: 'accept' | 'ignore' | 'forged' | 'pointsBefore'. Exactly
 * messageVerdict() in packages/kring_core/lib/src/message_rules.dart; web/test/message-vector.test.js checks both
 * against the same cases. pinEpoch: epoch of the sender's first signed message (null: never signed). newestSeq: highest
 * seq of a signed message of this type from this sender.
 */
export function messageVerdict({ proof, strict, type, epoch, seq, pinEpoch = null, carriedOver = false, history = false, newestSeq = null }) {
  if (proof === 'invalid') return 'forged';
  if (newestSeq != null && NEWEST_ONLY.has(type) && seq < newestSeq) return 'ignore';
  switch (proof) {
    case 'valid':
      return 'accept';
    case 'unknownKey':
      return strict ? 'ignore' : 'accept';
    case 'unsigned':
      if (pinEpoch == null) return strict ? 'ignore' : 'accept';
      if (!(epoch < pinEpoch)) return 'forged';
      if (strict && !carriedOver) return 'forged';
      if (type === 'profile' || type === 'circle' || type === 'place') return 'accept';
      if (history && type === 'loc_batch') return 'pointsBefore';
      return 'ignore';
    default:
      return 'forged';
  }
}

/** `…#j=<circle>.<code>.<key>` → { circleId, code, key } or null. */
export function parseInvite(input) {
  const m = /j=([0-9a-fA-F-]{36})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{22}))?/.exec(input || '');
  if (!m) return null;
  try {
    const key = b64urlDecode(m[3]);
    if (key.length !== 32) return null;
    const seed = m[4] ? b64urlDecode(m[4]) : null;
    if (seed && seed.length !== 32) return null;
    // roster: one-time invitation key + short hash of the invitation entry
    return { circleId: m[1].toLowerCase(), code: m[2], key, inviteSeed: seed, entryHash: seed ? m[5] : null };
  } catch {
    return null;
  }
}

/** Largest profile photo (decoded bytes), as photoMaxBytes in photo.dart. */
export const PHOTO_MAX_BYTES = 40 * 1024;
const PHOTO_MIN_BYTES = 32;
const PHOTO_B64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** Image type by the first bytes, as photoMime() in photo.dart: JPEG, PNG or WebP, otherwise null. */
export function photoMime(b) {
  if (!b || b.length < 12) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a) return 'image/png';
  if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  return null;
}

/**
 * A profile photo from another member, as photoBytes() in photo.dart: only a string of padded standard base64 that
 * decodes to a small JPEG, PNG or WebP. Returns { mime, bytes }, or null (the initial on the member's colour stays).
 */
export function cleanPhoto(raw, maxBytes = PHOTO_MAX_BYTES) {
  if (typeof raw !== 'string') return null;
  const n = raw.length;
  if (n === 0 || n % 4 !== 0 || n > Math.floor((maxBytes + 2) / 3) * 4 || !PHOTO_B64.test(raw)) return null;
  let bin;
  try {
    bin = atob(raw);
  } catch {
    return null;
  }
  if (bin.length < PHOTO_MIN_BYTES || bin.length > maxBytes) return null;
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const mime = photoMime(bytes);
  return mime ? { mime, bytes } : null;
}

/** Pads to 256-byte blocks, as pad() in padding.dart. */
export function pad(u8, block = 256) {
  const out = new Uint8Array(Math.ceil((u8.length + 1) / block) * block);
  out.set(u8);
  out[u8.length] = 0x80;
  return out;
}

/** UUIDv7, as uuid7.dart. */
export function uuid7(ms = Date.now()) {
  const b = crypto.getRandomValues(new Uint8Array(16));
  for (let i = 0; i < 6; i++) b[i] = Math.floor(ms / 2 ** (8 * (5 - i))) & 0xff;
  b[6] = 0x70 | (b[6] & 0x0f);
  b[8] = 0x80 | (b[8] & 0x3f);
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Encrypts an envelope, as CircleCipher.seal(). */
export function sealEnvelope({ circle, sender, epoch, seq, type }, payload, key, signSeed) {
  const e = { v: 1, id: uuid7(), circle, sender, epoch, seq, type };
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  let json = JSON.stringify(payload);
  if (signSeed) {
    const sig = b64urlEncode(ed25519.sign(senderMessage(e, json), signSeed));
    json = `${json.slice(0, -1)}${json === '{}' ? '' : ','}"_s":"${sig}"}`;
  }
  const ct = xchacha20poly1305(key, nonce, aad(e)).encrypt(pad(enc.encode(json)));
  const body = new Uint8Array(24 + ct.length);
  body.set(nonce);
  body.set(ct, 24);
  return { ...e, body: b64urlEncode(body) };
}

/**
 * Longest life of a session-only pairing (ms). Mirror of webSessionMax in packages/kring_core/lib/src/pairing.dart
 * (compared through the shared vector, key `webSession`); the server uses the same span.
 */
export const WEB_SESSION_MS = 12 * 3600 * 1000;

/** Mirror of webViewerExpired (pairing.dart): has a viewer whose roster entry carries `exp` outlived its session? */
export const webViewerExpired = (exp, nowMs) => Number.isInteger(exp) && exp > 0 && nowMs >= exp;

/** Opens the pairing package the phone sends after scanning the QR code. */
export function openPairing(pairId, secret, blob) {
  const b = b64urlDecode(blob);
  const plain = xchacha20poly1305(secret, b.subarray(0, 24), enc.encode(`kring-pair1|${pairId}`)).decrypt(b.subarray(24));
  return JSON.parse(dec.decode(unpad(plain)));
}

// ------------------------------------------------- key boxes (rotation)
// As keybox.dart: ephemeral X25519 + XChaCha20-Poly1305.

export function newDeviceKeyPair() {
  const priv = x25519.utils.randomPrivateKey();
  return { priv, pub: x25519.getPublicKey(priv) };
}

export const devicePublicKey = (priv) => x25519.getPublicKey(priv);

function boxKey(shared, ephPk, recipientPk) {
  return sha256(new Uint8Array([...enc.encode('kring-box1'), ...shared, ...ephPk, ...recipientPk]));
}

const boxAad = (circle, epoch, device) => enc.encode(`kring-box1|${circle}|${epoch}|${device}`);

export function openKeyBox(priv, circle, epoch, device, box) {
  const b = b64urlDecode(box);
  if (b.length < 72) throw new Error('Key package too short');
  const ephPk = b.subarray(0, 32);
  const shared = x25519.getSharedSecret(priv, ephPk);
  // all zeros = a low-order key: the "secret" is known to everyone (same check as _boxKey in keybox.dart)
  if (shared.length !== 32 || shared.every((x) => x === 0)) throw new Error('Key box with a low-order key');
  const k = boxKey(shared, ephPk, x25519.getPublicKey(priv));
  return xchacha20poly1305(k, b.subarray(32, 56), boxAad(circle, epoch, device)).decrypt(b.subarray(56));
}
