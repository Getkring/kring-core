// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// The one gate for everything this dashboard may keep on disk that is tied to a circle.
//
// A loader that replaces /sw-3.js while no dashboard is open controls this origin from then on, and any page it serves
// can read localStorage, sessionStorage (of that tab, also after a session restore), IndexedDB and the Cache API. So by
// default ("this session only") nothing tied to a circle is written to any of them: it lives in this page's memory and
// is gone with the page. Only after the explicit choice "remember this browser" (store.js) is disk used as before.
//
// What goes through this gate: the keys (store.js), dismissed SOS alarms (device id and time), the seed of the geo
// decoys (tells real region requests from decoys), map blocks and geo bundles (where someone looked). What does not:
// theme and language (appearance), the loader's own bookkeeping (guard.js) and the signed release files (sw-3.js).
let allowed = false;
const mem = new Map();

/** May circle-tied data be written to disk? Only for a remembered browser. */
export const persistAllowed = () => allowed;
export function setPersist(v) { allowed = !!v; }

/** Keys of small circle-tied values in localStorage (besides kring.v1). */
const TIED = (k) => k === 'kring.geoSeed' || k.startsWith('kring.sos.');

export function kvGet(key) {
  if (allowed) {
    try { return localStorage.getItem(key); } catch { /* storage unavailable: memory */ }
  }
  return mem.has(key) ? mem.get(key) : null;
}

export function kvSet(key, value) {
  if (allowed) {
    try { return localStorage.setItem(key, value); } catch { /* storage unavailable: memory */ }
  }
  mem.set(key, String(value));
}

/** Forget every small circle-tied value, in memory and on disk. */
export function kvWipe() {
  mem.clear();
  try {
    const keys = [];
    for (let i = 0; i < localStorage.length; i++) keys.push(localStorage.key(i));
    for (const k of keys) if (k && TIED(k)) localStorage.removeItem(k);
  } catch { /* storage unavailable */ }
}

/** Blocks kept in memory per cache in a session (map blocks are 1 MiB each). */
const MEM_ENTRIES = 96;

function memCache() {
  const m = new Map();
  const name = (k) => (typeof k === 'string' ? k : k?.url);
  return {
    match: async (k) => m.get(name(k))?.clone(),
    put: async (k, res) => {
      m.delete(name(k));
      m.set(name(k), res);
      if (m.size > MEM_ENTRIES) m.delete(m.keys().next().value);
    },
    keys: async () => [...m.keys()].map((url) => ({ url })),
    delete: async (k) => m.delete(name(k)),
  };
}

/**
 * A CacheStorage stand-in that follows the mode at every call: the real Cache API for a remembered browser, otherwise a
 * small cache in this page's memory. A mode change in a living page (pairing with "remember") takes effect at once.
 */
export function modeCaches(real = globalThis.caches) {
  const mems = new Map();
  const reals = new Map();
  const pick = (name) => {
    if (allowed && real) {
      if (!reals.has(name)) reals.set(name, Promise.resolve().then(() => real.open(name)));
      return reals.get(name);
    }
    if (!mems.has(name)) mems.set(name, memCache());
    return Promise.resolve(mems.get(name));
  };
  return {
    open: async (name) => ({
      match: async (k) => (await pick(name)).match(k),
      put: async (k, res) => (await pick(name)).put(k, res),
      keys: async () => (await pick(name)).keys(),
      delete: async (k) => (await pick(name)).delete(k),
    }),
    delete: async (name) => {
      mems.delete(name);
      reals.delete(name);
      return real ? real.delete(name) : false;
    },
  };
}
