// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// This browser's key store: token, device key pair and circle keys (one per epoch). Keys never leave the browser.
//
// Two modes (see persist.js):
//   session   the default. Everything lives in this page's memory and is gone when the tab closes or reloads; the user
//             scans the QR code again. Not sessionStorage: that is readable by whatever page a replaced loader serves in
//             the same tab, and browsers write it to disk and bring it back on "reopen closed tab" and session restore.
//   remember  an explicit choice at pairing time: localStorage['kring.v1'], as before. A replaced loader can read it.
// A browser that already held kring.v1 before this existed stays remembered and gets a one-time notice (`notice`).
// Everything in try/catch: private windows and blocked storage must not break the page.
import { b64urlDecode, b64urlEncode, devicePublicKey, newDeviceKeyPair } from './proto.js';
import { newSignSeed, signPublic } from './roster.js';
import * as persistGate from './persist.js';

const KEY = 'kring.v1';

/** [persist]: the gate this store drives (tests pass a fresh one per simulated page). */
export function createStore(persist = persistGate) {
  function read() {
    try {
      const d = JSON.parse(localStorage.getItem(KEY) || '{}');
      return d && typeof d === 'object' && !Array.isArray(d) ? d : {};
    } catch {
      return {};
    }
  }

  // after a security alarm (see guard.js): never store keys in this page again
  let locked = false;
  let mem = read();
  // remembered: this browser holds circle keys from an earlier page (chosen, or from before the choice existed)
  let remembered = Object.keys(mem.keys || {}).length > 0;
  if (!remembered) {
    // nothing paired: a leftover identity of a never-paired visit is not worth keeping on disk
    if (Object.keys(mem).length) try { localStorage.removeItem(KEY); } catch { /* nothing */ }
    mem = {};
    persist.kvWipe(); // likewise small circle-tied leftovers of an earlier remembered time
  }
  let sessionUntil = null;
  persist.setPersist(remembered);

  function write(data) {
    if (locked || !remembered) return false;
    try {
      localStorage.setItem(KEY, JSON.stringify(data));
      return true;
    } catch {
      return false;
    }
  }

  // old format { id: { k, e } } → { id: { keys: { e: k } } }
  for (const [id, v] of Object.entries(mem.keys || {})) {
    if (typeof v.k === 'string') mem.keys[id] = { keys: { [v.e || 1]: v.k } };
  }

  function wipe() {
    mem = {};
    remembered = false;
    sessionUntil = null;
    persist.setPersist(false);
    try { localStorage.removeItem(KEY); } catch { /* nothing */ }
    persist.kvWipe();
  }

  const store = {
    /** 'session' (memory only, the default) or 'remember' (localStorage). */
    get mode() { return remembered ? 'remember' : 'session'; },
    /** Remembered without ever having been asked: show the one-time notice about the new default. */
    get notice() { return remembered && mem.remember !== 1; },
    /** The explicit choice "remember this browser": from now on everything is kept in localStorage. */
    remember() {
      if (locked) return false;
      remembered = true;
      sessionUntil = null;
      mem.remember = 1;
      persist.setPersist(true);
      return write(mem);
    },
    /** Answer to the one-time notice: keep remembering. */
    keepRemembering() {
      if (!remembered) return;
      mem.remember = 1;
      write(mem);
    },
    /** When this session-only pairing ends (ms), or null. Memory only. */
    get sessionUntil() { return remembered ? null : sessionUntil; },
    setSessionUntil(ms) { sessionUntil = remembered ? null : ms; },

    get device() { return mem.device || null; },
    get token() { return mem.token || null; },
    get current() { return mem.current || null; },

    setDevice(device, token) {
      mem = { ...mem, device, token };
      write(mem);
    },
    setCurrent(id) {
      mem.current = id;
      write(mem);
    },

    /** This browser's X25519 key pair (for new circle keys). */
    boxKeys() {
      if (!mem.boxPriv) {
        mem.boxPriv = b64urlEncode(newDeviceKeyPair().priv);
        write(mem);
      }
      const priv = b64urlDecode(mem.boxPriv);
      return { priv, pub: devicePublicKey(priv) };
    },
    /** This browser's Ed25519 signing key (roster). */
    signKeys() {
      if (!mem.sigSeed) {
        mem.sigSeed = b64urlEncode(newSignSeed());
        write(mem);
      }
      const seed = b64urlDecode(mem.sigSeed);
      return { seed, pub: signPublic(seed) };
    },
    get boxUploaded() { return !!mem.boxPriv && !!mem.sigSeed && mem.boxUploaded === `${mem.boxPriv}|${mem.sigSeed}`; },
    markBoxUploaded() {
      mem.boxUploaded = `${mem.boxPriv}|${mem.sigSeed}`;
      write(mem);
    },

    /** How far we took the roster over from the phone that paired us. */
    rosterTrust(id) { return mem.trust?.[id] ?? null; },
    setRosterTrust(id, n, head) {
      mem.trust = { ...(mem.trust || {}), [id]: { n, head } };
      write(mem);
    },
    /** First signed message per sender: from then on unsigned ones no longer count. */
    signedSince(circle, sender) { return mem.signed?.[`${circle}|${sender}`] ?? null; },
    setSignedSince(circle, sender, at) {
      mem.signed = { ...(mem.signed || {}), [`${circle}|${sender}`]: at };
      write(mem);
    },
    keysOf(id) {
      const c = mem.keys?.[id];
      return Object.fromEntries(Object.entries(c?.keys || {}).map(([e, k]) => [e, b64urlDecode(k)]));
    },

    addKey(id, epoch, key) {
      mem.keys = mem.keys || {};
      const c = (mem.keys[id] = mem.keys[id] || { keys: {} });
      c.keys[epoch] = b64urlEncode(key);
      if (!mem.current) mem.current = id;
      write(mem);
    },
    /** Remembers the key from an invite link: its label came from the server, so the roster may correct it. */
    markLinkKey(id, key) {
      const c = mem.keys?.[id];
      if (!c) return;
      c.link = b64urlEncode(key);
      write(mem);
    },
    /** Labels under which this browser holds the key from its invite link. */
    linkLabels(id) {
      const c = mem.keys?.[id];
      return c?.link ? Object.keys(c.keys).filter((e) => c.keys[e] === c.link).map(Number) : [];
    },
    /** Moves a key to the epoch the roster proves for it (keys.js); never onto a different key. */
    moveKey(id, from, to) {
      const c = mem.keys?.[id];
      const k = c?.keys[from];
      if (!k || from === to || (c.keys[to] && c.keys[to] !== k)) return false;
      c.keys[to] = k;
      delete c.keys[from];
      write(mem);
      return true;
    },
    removeCircle(id) {
      if (mem.keys) delete mem.keys[id];
      if (mem.current === id) mem.current = null;
      write(mem);
    },
    /** Key for an epoch, or the newest without one. */
    key(id, epoch) {
      const c = mem.keys?.[id];
      if (!c) return null;
      const e = epoch ?? store.epoch(id);
      return c.keys[e] ? b64urlDecode(c.keys[e]) : null;
    },
    epoch(id) {
      const ks = Object.keys(mem.keys?.[id]?.keys || {}).map(Number);
      return ks.length ? Math.max(...ks) : 0;
    },
    circleIds() { return Object.keys(mem.keys || {}); },
    /** Name of whoever paired this dashboard (for "who looked"). */
    get name() { return mem.name || null; },
    setName(name) {
      mem.name = name;
      write(mem);
    },
    /** Forget this browser: wipe everything, in memory and on disk; a later pairing is session-only again. */
    clear() { wipe(); },
    /** Security alarm: wipe everything and store nothing more in this page. */
    lock() {
      locked = true;
      wipe();
    },
  };
  return store;
}

export const store = createStore();
