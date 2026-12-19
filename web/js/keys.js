// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Epoch labels of circle keys. Mirror of the epoch functions in packages/kring_core/lib/src/keybox.dart: the
// same input gives the same decision (test/keys.test.js runs the Dart fixture).
import { keyCommitment, macEquals } from './roster.js';

/** Highest epoch label accepted from a roster entry (int4 on the server). */
export const MAX_EPOCH = 0x7fffffff;

const body = (e) => {
  try {
    const b = JSON.parse(e.b);
    return b && typeof b === 'object' && !Array.isArray(b) ? b : {};
  } catch {
    return {};
  }
};

/** Highest epoch a signed `invite` entry may name, given the highest epoch earlier `enroll`/`keys` entries name. */
export const inviteEpochCap = (claimedBefore) => (claimedBefore > 1 ? claimedBefore : 1);

/**
 * The epoch the roster proves for key (Uint8Array), or null. Proof is a key commitment only a key holder can write:
 * first a `keys` entry, then a signed `invite` entry with `e` and `kc`, with `e` at most inviteEpochCap() at that point
 * and not an epoch whose `keys` entry commits to another key. A label from the server or a link never counts.
 */
export function provenEpoch(st, key) {
  if (!st || st.anchorMissing) return null;
  const rotations = Object.keys(st.keyEntries).map(Number).sort((a, b) => a - b);
  for (const e of rotations) {
    const kc = st.keyEntries[e].kc;
    if (kc && macEquals(kc, keyCommitment(st.circle, e, key))) return e;
  }
  let claimed = 0;
  for (const x of st.entries) {
    const b = body(x);
    if (b.op === 'invite') {
      if (Number.isInteger(b.e) && b.e >= 1 && b.e <= MAX_EPOCH && b.e <= inviteEpochCap(claimed) && st.keyEntries[b.e]?.kc == null &&
          typeof b.kc === 'string' && macEquals(b.kc, keyCommitment(st.circle, b.e, key))) return b.e;
    } else if ((b.op === 'enroll' || b.op === 'keys') && Number.isInteger(b.e) && b.e > claimed) claimed = b.e;
  }
  return null;
}

/** Highest label an unproven key from an invite link may carry: one above the highest epoch the roster names. */
export const epochCeiling = (st) => (st.claimedEpoch > 1 ? st.claimedEpoch : 1) + 1;

const sameKey = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Held keys ({ epoch: Uint8Array }) whose label the roster does not back, mapped to the epoch it proves for them:
 * { heldLabel: provenEpoch }. A key that matches its own `keys` entry stays; a key without proof is not moved, except
 * a key from an invite link (fromLink: its labels) with a server label above epochCeiling(): it moves to the lowest
 * epoch it can be, never above what the roster names, free (or holding the same key) and not committed to another key
 *. Ascending label order.
 */
export function epochRelabels(st, keys, fromLink = []) {
  const out = {};
  if (!st || st.anchorMissing) return out;
  const link = new Set([...fromLink].map(Number));
  const taken = new Set(Object.keys(keys).map(Number));
  const labels = Object.keys(keys).map(Number).sort((a, b) => a - b);
  for (const l of labels) {
    const key = keys[l];
    const own = st.keyEntries[l]?.kc;
    if (own && macEquals(own, keyCommitment(st.circle, l, key))) continue;
    const e = provenEpoch(st, key);
    if (e !== null) {
      if (e !== l) out[l] = e;
      continue;
    }
    const ceiling = epochCeiling(st);
    if (!link.has(l) || st.entries.length === 0 || l <= ceiling) continue;
    for (let t = 1, top = inviteEpochCap(st.claimedEpoch); t <= top; t++) {
      const there = keys[t];
      if (st.keyEntries[t]?.kc != null) continue;
      if (there ? !sameKey(there, key) : taken.has(t)) continue;
      out[l] = t;
      taken.add(t);
      break;
    }
  }
  return out;
}
