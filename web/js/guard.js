// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// LICENSE.md: packages/kring_core/LICENSE.md (this file is part of the public Kring core).
// Registers and watches the locked loader (service worker /sw-3.js) for the dashboard, admin and invite pages.
// A published loader never changes, so any update of the registered worker is an attack (a compromised server
// replacing the loader): we wipe the keys in this browser and show a red warning. This file is itself served
// from the signed cache.
//
// Migration: a new loader always gets a new file name. This file names the current loader (SW_URL) and the retired
// ones (RETIRED); a worker still running a retired loader is replaced, and that one update is not an attack.
// Tabs running older code do see it as one and remove the keys (their code cannot change), so this page briefly
// restores the copy it took just before migrating. The migration fails closed: the new loader is
// registered on top of the old one and the old registration only goes once the new one is active; a migration that
// keeps failing for MIGRATE_GRACE_MS wipes the keys instead of leaving them under a retired loader for good.
//
// Only one registration may exist on this origin: ours, on scope '/'. A worker on a narrower scope (e.g. /geo/, planted
// through the hole in the first loader) would win for its paths over ours, so it is removed and raises the alarm.
// The alarm itself wipes the dashboard keys (kring.v1) on every page of this origin, also /j/ and /admin/.
//
// lockLoader() also tells whether this page's code was served and verified by our loader; pairing and invites run
// only then. A first visit registers the loader, waits for it and reloads once so the
// page itself comes from the signed cache.

const SW_URL = '/sw-3.js';
// the version SW_URL reports: only this loader re-checks its cache against the signed manifest
const SW_VERSION = 3;
const RETIRED = ['/sw.js', '/sw-2.js'];
const RELOAD_FLAG = 'kring.loaderReload';
const MIGRATE_FAIL = 'kring.migrateFailedSince';
const MIGRATE_GRACE_MS = 3 * 24 * 3600 * 1000; // offline or a short outage must not cost the pairing
const KEYS = 'kring.v1'; // the dashboard's keys (store.js)
// controller when this page started: tells whether the running code was served by a loader
const startController = globalThis.navigator?.serviceWorker?.controller ?? null;
// Defense in depth for the case of a replaced loader: a published loader's bytes never change (deploy/sw-pins.txt), so reg.update() is
// free of false positives across deploys. Re-checking it while a page is open catches a server that only begins serving a
// different loader mid-session; it does not cover a replacement made while no page with this guard is open.
const REVALIDATE_MS = 5 * 60 * 1000;

let alarmed = false;
let revalidating = false;

const pathOf = (u) => {
  try {
    return new URL(u).pathname;
  } catch {
    return '';
  }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Resolves with the active worker of [reg] once it runs SW_URL, or null when that fails (e.g. no valid signed release). */
function whenActive(reg, ms) {
  const ours = () => (pathOf(reg.active?.scriptURL) === SW_URL ? reg.active : null);
  return new Promise((resolve) => {
    const done = (v) => {
      clearTimeout(timer);
      resolve(v);
    };
    const timer = setTimeout(() => resolve(ours()), ms);
    const follow = (w) => {
      if (!w) return;
      w.addEventListener('statechange', () => {
        if (w.state === 'activated') done(ours() ?? (pathOf(w.scriptURL) === SW_URL ? w : null));
        else if (w.state === 'redundant' && !reg.installing && !reg.waiting) done(ours());
      });
    };
    if (ours()) return done(reg.active);
    if (!reg.installing && !reg.waiting) return done(null); // nothing on its way: the registration did not take
    follow(reg.installing);
    follow(reg.waiting);
    reg.addEventListener('updatefound', () => follow(reg.installing));
  });
}

/** Waits up to [ms] until our loader controls this page. */
async function ourController(ms) {
  const sw = navigator.serviceWorker;
  const ours = () => pathOf(sw.controller?.scriptURL) === SW_URL;
  if (ours()) return true;
  await Promise.race([new Promise((r) => sw.addEventListener('controllerchange', r, { once: true })), sleep(ms)]);
  return ours();
}

/** Asks the controlling loader for its version and release; null when it does not answer. */
function loaderStatus(worker, ms) {
  return new Promise((resolve) => {
    const ch = new MessageChannel();
    const timer = setTimeout(() => resolve(null), ms);
    ch.port1.onmessage = (e) => {
      clearTimeout(timer);
      resolve(e.data?.t === 'kring-status' ? e.data : null);
    };
    try {
      worker.postMessage({ t: 'kring-status' }, [ch.port2]);
    } catch {
      clearTimeout(timer);
      resolve(null);
    }
  });
}

/** During a migration: undo the wipe that older tabs perform when they see the new loader (see top of file). */
function keepThroughLegacyWipe(ms) {
  let snapshot;
  try {
    snapshot = localStorage.getItem(KEYS);
  } catch {
    return;
  }
  if (!snapshot) return;
  const until = Date.now() + ms;
  const restore = (e) => {
    if (Date.now() > until) return removeEventListener('storage', restore);
    if ((e.key === KEYS || e.key === null) && !alarmed) {
      try {
        if (localStorage.getItem(KEYS) === null) localStorage.setItem(KEYS, snapshot);
      } catch { /* storage unavailable */ }
    }
  };
  addEventListener('storage', restore);
}

/** Every registration on this origin other than the one on scope '/' (see top of file). */
async function foreignRegistrations(sw) {
  if (typeof sw.getRegistrations !== 'function') return [];
  try {
    return (await sw.getRegistrations()).filter((r) => pathOf(r.scope) !== '/');
  } catch {
    return [];
  }
}

/** Remembers a failed migration; true once it has kept failing for longer than MIGRATE_GRACE_MS. */
function migrationExpired() {
  try {
    const since = Number(localStorage.getItem(MIGRATE_FAIL) || 0);
    if (!since) localStorage.setItem(MIGRATE_FAIL, String(Date.now()));
    return since > 0 && Date.now() - since > MIGRATE_GRACE_MS;
  } catch {
    return false;
  }
}

function migrationDone() {
  try { localStorage.removeItem(MIGRATE_FAIL); } catch { /* storage unavailable */ }
}

/**
 * Keeps re-checking the registered loader while this page lives. update() re-fetches the loader script and, if its bytes
 * differ from the running one, the browser fires 'updatefound' (watched below) and we alarm. A loader never changes its
 * bytes, so a normal deploy never trips this; only a server that swaps the loader does. Timers are unref'd so tests exit.
 */
function startRevalidation(reg) {
  if (revalidating) return;
  revalidating = true;
  const tick = () => { if (!alarmed) reg.update().catch(() => false); };
  try {
    const id = setInterval(tick, REVALIDATE_MS);
    if (id && typeof id.unref === 'function') id.unref();
  } catch { /* no timers available */ }
  try { addEventListener('visibilitychange', () => { if (globalThis.document?.visibilityState === 'visible') tick(); }); } catch { /* no document */ }
}

/** Reloads the page once so the loader serves it; a second time within a minute gives up (no reload loops). */
function reloadOnce(reason) {
  try {
    const last = Number(sessionStorage.getItem(RELOAD_FLAG) || 0);
    if (Date.now() - last < 60000) return { ok: false, reason };
    sessionStorage.setItem(RELOAD_FLAG, String(Date.now()));
  } catch {
    return { ok: false, reason };
  }
  location.reload();
  return new Promise(() => {}); // the page is going away
}

/**
 * Registers and watches the loader. [wipe] wipes this page's keys and session; [message] is the warning text.
 *
 * Resolves to { ok, reason, built }: ok only when this page's code came from the current loader holding a valid signed
 * release. Reasons: 'unsupported' (no service workers, e.g. private window), 'norelease' (no verified release),
 * 'uncontrolled' (loaded without the loader, e.g. hard reload), 'migrating', 'alarm'.
 */
export function lockLoader({ wipe, message }) {
  if (!('serviceWorker' in navigator) || !globalThis.isSecureContext) return Promise.resolve({ ok: false, reason: 'unsupported' });
  const alarm = (why) => {
    if (alarmed) return;
    alarmed = true;
    // the dashboard keys share this origin's storage with every page that runs this guard: always remove them here,
    // whatever the page's own wipe does
    try { localStorage.removeItem(KEYS); } catch { /* storage unavailable */ }
    try { wipe(); } catch { /* always continue with the warning */ }
    console.error(`Kring: security warning (${why})`);
    const el = document.createElement('div');
    el.setAttribute('role', 'alertdialog');
    el.setAttribute('aria-live', 'assertive');
    el.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:#b42318;color:#fff;display:flex;align-items:center;justify-content:center;padding:24px;font:16px/1.5 system-ui,sans-serif;text-align:left';
    const box = document.createElement('div');
    box.style.cssText = 'max-width:34rem';
    const h = document.createElement('h1');
    h.style.cssText = 'font-size:1.4rem;margin:0 0 .6rem';
    h.textContent = message.title;
    const p = document.createElement('p');
    p.style.margin = '0';
    p.textContent = message.body;
    box.append(h, p);
    el.append(box);
    document.body.append(el);
  };
  const sw = navigator.serviceWorker;
  sw.addEventListener('message', (e) => {
    if (e.data?.t === 'kring-tamper') alarm(`${e.data.what}${e.data.path ? `: ${e.data.path}` : ''}`);
  });
  return (async () => {
    let reg;
    let old;
    let migrating = false;
    const failed = (reason) => {
      if (migrating && migrationExpired()) alarm('migration');
      return { ok: false, reason: alarmed ? 'alarm' : reason };
    };
    try {
      const foreign = await foreignRegistrations(sw);
      if (foreign.length) {
        await Promise.all(foreign.map((r) => r.unregister().catch(() => false)));
        alarm(`foreign sw: ${foreign.map((r) => pathOf(r.scope)).join(', ')}`);
        return { ok: false, reason: 'alarm' };
      }
      // a registration still running a retired loader: the new loader is registered over it (see top of file)
      old = await sw.getRegistration('/');
      if (old && [old.installing, old.waiting, old.active].some((w) => RETIRED.includes(pathOf(w?.scriptURL)))) {
        migrating = true;
        keepThroughLegacyWipe(120000);
      }
      reg = await sw.register(SW_URL, { scope: '/', updateViaCache: 'none' });
    } catch {
      return failed(migrating ? 'migrating' : 'unsupported');
    }
    // a signed loader was already running and the server offers another; the only exception is this page's own
    // migration from a retired loader to exactly SW_URL
    const watch = () => {
      if (!reg.active) return;
      const incoming = reg.installing || reg.waiting;
      if (migrating && RETIRED.includes(pathOf(reg.active.scriptURL)) && pathOf(incoming?.scriptURL) === SW_URL) return;
      alarm('sw');
    };
    reg.addEventListener('updatefound', watch);
    if (reg.active && (reg.installing || reg.waiting)) watch();
    if (alarmed) return { ok: false, reason: 'alarm' };

    if (!(await whenActive(reg, 30000))) return failed(migrating ? 'migrating' : 'norelease');
    if (migrating) {
      // the new loader is active: only now may a separate, retired registration go (browsers normally reuse the same one)
      if (old && old !== reg && RETIRED.includes(pathOf(old.active?.scriptURL))) await old.unregister().catch(() => false);
      migrationDone();
    }
    // the code on this page must itself come from a loader; a first visit (or a hard reload) reloads once
    if (![SW_URL, ...RETIRED].includes(pathOf(startController?.scriptURL))) return reloadOnce('uncontrolled');
    // after a migration the new loader claims this page right after it activates
    if (!(await ourController(10000))) return reloadOnce('migrating');
    const st = await loaderStatus(sw.controller, 5000);
    if (!st?.built || st.v !== SW_VERSION) return { ok: false, reason: 'norelease' };
    try { sessionStorage.removeItem(RELOAD_FLAG); } catch { /* storage unavailable */ }
    if (!alarmed) startRevalidation(reg);
    return { ok: !alarmed, reason: alarmed ? 'alarm' : null, built: st.built };
  })();
}
