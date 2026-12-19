// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// guard.js (registration, migration sw.js/sw-2.js → sw-3.js, alarm) with a mock
// navigator.serviceWorker. Every case loads a fresh copy of guard.js (it reads the controller at import time).
import { test } from 'node:test';
import assert from 'node:assert/strict';

const O = 'https://app.getkring.com';
let n = 0;

function worker(path, state = 'activated') {
  return { scriptURL: O + path, state, addEventListener() {}, postMessage(msg, ports) { if (msg?.t === 'kring-status') { const p = ports?.[0]; p?.postMessage({ t: 'kring-status', v: 3, built: '2026-12-16T00:00:00.000Z' }); setTimeout(() => p?.close(), 20); } } };
}
function registration(scope, { active = null, installing = null, waiting = null } = {}) {
  const l = {};
  return {
    scope: O + scope, active, installing, waiting, unregistered: false,
    addEventListener: (t, f) => { (l[t] ||= []).push(f); },
    async unregister() { this.unregistered = true; return true; },
  };
}

/** Sets up the browser, imports a fresh guard.js and runs lockLoader. */
async function run({ controller, getRegistration, register, getRegistrations, keep, wipe }) {
  const store = keep?.map ?? new Map([['kring.v1', '{"keys":"secret"}']]);
  const storage = (m) => ({ map: m, getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), clear: () => m.clear() });
  const sw = {
    controller,
    getRegistration: getRegistration || (async () => undefined),
    getRegistrations: getRegistrations || (async () => []),
    register,
    addEventListener() {},
  };
  const nav = { serviceWorker: sw };
  Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true, writable: true });
  globalThis.isSecureContext = true;
  globalThis.localStorage = storage(store);
  globalThis.sessionStorage = storage(new Map());
  globalThis.location = { reload() { globalThis.__reloaded = true; } };
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const el = () => ({ setAttribute() {}, style: {}, append() {}, textContent: '' });
  globalThis.document = { createElement: el, body: { append() {} } };
  let wiped = false;
  const origErr = console.error;
  console.error = process.env.DBG ? origErr : () => {};
  try {
    const { lockLoader } = await import(`../js/guard.js?guard-test=${++n}`);
    const res = await Promise.race([
      lockLoader({ wipe: wipe ?? (() => { wiped = true; store.delete('kring.v1'); }), message: { title: 't', body: 'b' } }),
      new Promise((r) => setTimeout(() => r({ pending: true }), 2000)),
    ]);
    return { res, wiped, keys: store.get('kring.v1') ?? null, sw };
  } finally {
    console.error = origErr;
  }
}

test('an updated loader (same name, new content) wipes the keys and raises the alarm', async () => {
  for (const p of ['/sw-3.js', '/sw-2.js']) {
    const reg = registration('/', { active: worker(p), installing: worker(p, 'installing') });
    const { res, wiped, keys } = await run({ controller: worker(p), getRegistration: async () => reg, register: async () => reg });
    assert.equal(wiped, true, p);
    assert.equal(keys, null, p);
    assert.equal(res.ok, false, p);
  }
});

for (const from of ['/sw.js', '/sw-2.js']) {
  test(`migration from ${from} to /sw-3.js without alarm and without key loss`, async () => {
    const old = registration('/', { active: worker(from) });
    const fresh = registration('/', { active: worker('/sw-3.js') });
    const sw = await run({
      controller: worker(from),
      getRegistration: async () => old,
      register: async () => { navigator.serviceWorker.controller = worker('/sw-3.js'); return fresh; },
    });
    assert.equal(old.unregistered, true);
    assert.equal(sw.wiped, false);
    assert.equal(sw.keys, '{"keys":"secret"}');
    assert.equal(sw.res.ok, true);
  });
}

test('migration within the same registration (as in Chrome): the old loader stays until the new one is active', async () => {
  // one registration object: register() installs sw-3.js next to the active sw.js; the install fails (no signed release)
  const fresh = { ...worker('/sw-3.js', 'installing'), on: [], addEventListener(t, f) { if (t === 'statechange') this.on.push(f); } };
  const reg = registration('/', { active: worker('/sw.js'), installing: fresh });
  const { res, wiped, keys } = await run({
    controller: worker('/sw.js'),
    getRegistration: async () => reg,
    register: async () => {
      setTimeout(() => { reg.installing = null; fresh.state = 'redundant'; fresh.on.forEach((f) => f()); }, 5);
      return reg;
    },
  });
  assert.equal(reg.unregistered, false, 'the old loader must stay until the new one is active');
  assert.equal(res.ok, false);
  assert.equal(wiped, false, 'a single failed attempt (offline, outage) does not cost the pairing');
  assert.equal(keys, '{"keys":"secret"}');
});

test('a migration that keeps failing for days wipes the keys (fail closed)', async () => {
  const old = registration('/', { active: worker('/sw.js') });
  const fail = async () => { throw new TypeError('The script resource is behind a redirect, which is disallowed.'); };
  const first = await run({ controller: worker('/sw.js'), getRegistration: async () => old, register: fail });
  assert.equal(first.wiped, false);
  // the same browser four days later (localStorage keeps the first failure)
  const since = Date.now() - 4 * 24 * 3600 * 1000;
  const store = globalThis.localStorage;
  assert.ok(Number(store.getItem('kring.migrateFailedSince')) > 0, 'first failure remembered');
  store.setItem('kring.migrateFailedSince', String(since));
  const later = await run({ controller: worker('/sw.js'), getRegistration: async () => old, register: fail, keep: store });
  assert.equal(later.wiped, true);
  assert.equal(later.res.ok, false);
  assert.equal(old.unregistered, false);
});

test('an alarm wipes kring.v1 even if the page itself wipes nothing', async () => {
  const reg = registration('/', { active: worker('/sw-3.js'), installing: worker('/evil.js', 'installing') });
  const { res, keys } = await run({ controller: worker('/sw-3.js'), getRegistration: async () => reg, register: async () => reg, wipe: () => {} });
  assert.equal(res.ok, false);
  assert.equal(keys, null, 'kring.v1 stays when the page wipe does nothing');
});

test('failed migration fails open: old loader unregistered, new one not installed, keys remain', async () => {
  // e.g. the server answers /sw-2.js with a redirect (as kring.…sslip.io does), a 404 or a script that does not install
  const old = registration('/', { active: worker('/sw.js') });
  const { res, wiped, keys } = await run({
    controller: worker('/sw.js'),
    getRegistration: async () => old,
    register: async () => { throw new TypeError('The script resource is behind a redirect, which is disallowed.'); },
  });
  assert.equal(res.ok, false);
  // acceptable outcomes: the old registration is kept until the new one is active, or the keys are wiped (fail closed)
  assert.ok(!old.unregistered || wiped, `browser left without any loader while the keys stay in localStorage (unregistered=${old.unregistered}, wiped=${wiped}, keys=${keys})`);
});

test('an extra service worker with a narrower scope (e.g. /geo/ or /j/) goes unnoticed', async () => {
  // planted earlier through the hole in the old /sw.js (navigation to /geo/x.html): it keeps controlling /geo/* and /j/*
  // after the migration, because the most specific scope wins over the loader on '/'
  const reg = registration('/', { active: worker('/sw-3.js') });
  const evilGeo = registration('/geo/', { active: worker('/geo/sw.js') });
  const evilJ = registration('/j/', { active: worker('/geo/sw-j.js') });
  const { res, wiped } = await run({
    controller: worker('/sw-3.js'),
    getRegistration: async (s) => (s === '/' || s === undefined ? reg : s.startsWith('/geo/') ? evilGeo : s.startsWith('/j/') ? evilJ : reg),
    getRegistrations: async () => [reg, evilGeo, evilJ],
    register: async () => reg,
  });
  assert.ok((evilGeo.unregistered && evilJ.unregistered) || (wiped && !res.ok),
    `foreign registrations stay active (geo unregistered=${evilGeo.unregistered}, j unregistered=${evilJ.unregistered}, wiped=${wiped}, ok=${res.ok})`);
});

test('known limit: a loader replaced while no guarded page is open is not caught on the next visit', async () => {
  // A compromised server swapped /sw-3.js (same URL, same reported version) while only unguarded pages were alive. On the
  // next dashboard visit the active worker is at /sw-3.js with nothing installing/waiting, so no 'updatefound' fires and
  // the guard cannot tell it apart from the real loader (it holds no secret the server lacks). This is a known limit
  // (docs/THREAT-MODEL.md, "Loader replaced while no dashboard page is open"). The guard reports
  // ok and does NOT wipe. The test pins this limitation so a future change that claims to fix it must update this.
  const w = worker('/sw-3.js'); // stands in for the replacement: answers kring-status as the real loader would
  const reg = registration('/', { active: w });
  const { res, wiped, keys } = await run({ controller: w, getRegistration: async () => reg, register: async () => reg });
  assert.equal(res.ok, true, 'residual: an undetected same-URL replacement passes the guard');
  assert.equal(wiped, false);
  assert.equal(keys, '{"keys":"secret"}');
});

test('a session-only pairing leaves nothing for an undetected replacement; a remembered one still does', async () => {
  // The same undetected replacement as above, on the visit after a pairing through the real store.js. Session-only (the
  // default) kept the keys in the first page's memory only, so the replacement's page finds no kring.v1; after "remember
  // this browser" the old residual is back, which the UI says. Real-browser proof: k2residual-probe.mjs session|remembered.
  const storage = (m) => ({ get length() { return m.size; }, key: (i) => [...m.keys()][i] ?? null, getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), clear: () => m.clear() });
  for (const remember of [false, true]) {
    const disk = new Map();
    globalThis.localStorage = storage(disk);
    globalThis.sessionStorage = storage(new Map());
    delete globalThis.document; // store.js loads i18n.js, which expects a real document when there is one (run() sets the mock again)
    const { createStore } = await import('../js/store.js');
    const store = createStore(await import(`../js/persist.js?optionb=${++n}`));
    store.setDevice('d', 'tok');
    store.addKey('c1', 1, new Uint8Array(32).fill(5));
    if (remember) store.remember();
    const w = worker('/sw-3.js');
    const reg = registration('/', { active: w });
    const { res, wiped, keys } = await run({ controller: w, getRegistration: async () => reg, register: async () => reg, keep: { map: disk } });
    assert.equal(res.ok, true, 'the replacement still passes the guard');
    assert.equal(wiped, false);
    if (remember) assert.match(keys, /"tok"/, 'remembered: the stored key is reachable (the documented residual)');
    else assert.equal(keys, null, 'session-only: no key on disk for the replacement to read');
    assert.equal(globalThis.sessionStorage.getItem('kring.v1'), null);
  }
});

test('a loader swapped while the dashboard stays open is caught by revalidation', async () => {
  // Defense in depth: while a guarded page lives, the guard periodically (and on focus) calls reg.update(). If the server
  // begins serving a different loader, the browser fires 'updatefound' and the guard alarms, without waiting for the next
  // navigation. We drive the 'visibilitychange' path to avoid the timer.
  const listeners = new Map();
  const store = new Map([['kring.v1', '{"keys":"secret"}']]);
  const storage = (m) => ({ getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), clear: () => m.clear() });
  const updated = [];
  const reg = {
    scope: O + '/', active: worker('/sw-3.js'), installing: null, waiting: null,
    _found: [],
    addEventListener(t, f) { if (t === 'updatefound') this._found.push(f); },
    async unregister() { return true; },
    async update() { updated.push(1); this.installing = worker('/sw-3.js', 'installing'); this._found.forEach((f) => f()); },
  };
  const sw = { controller: worker('/sw-3.js'), getRegistration: async () => reg, getRegistrations: async () => [], register: async () => reg, addEventListener() {} };
  Object.defineProperty(globalThis, 'navigator', { value: { serviceWorker: sw }, configurable: true, writable: true });
  globalThis.isSecureContext = true;
  globalThis.localStorage = storage(store);
  globalThis.sessionStorage = storage(new Map());
  globalThis.location = { reload() {} };
  globalThis.addEventListener = (t, f) => { listeners.set(t, f); };
  globalThis.removeEventListener = () => {};
  const el = () => ({ setAttribute() {}, style: {}, append() {}, textContent: '' });
  globalThis.document = { createElement: el, body: { append() {} }, visibilityState: 'visible' };
  let wiped = false;
  const origErr = console.error; console.error = process.env.DBG ? origErr : () => {};
  try {
    const { lockLoader } = await import(`../js/guard.js?revalidate=${++n}`);
    const res = await lockLoader({ wipe: () => { wiped = true; store.delete('kring.v1'); }, message: { title: 't', body: 'b' } });
    assert.equal(res.ok, true, 'loads fine before the swap');
    assert.equal(wiped, false);
    const onVisible = listeners.get('visibilitychange');
    assert.ok(onVisible, 'the guard watches visibilitychange while the page is open');
    onVisible(); // the server has since swapped the loader: update() now yields a different worker
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(updated.length > 0, 'revalidation calls reg.update()');
    assert.equal(wiped, true, 'the swap detected mid-session wipes the keys');
    assert.equal(store.get('kring.v1') ?? null, null);
  } finally {
    console.error = origErr;
  }
});

test('the page only counts as verified when the controller is the cache-checking loader (version 3)', async () => {
  for (const [v, ok] of [[3, true], [2, false], [undefined, false]]) {
    const w = worker('/sw-3.js');
    w.postMessage = (msg, ports) => {
      if (msg?.t !== 'kring-status') return;
      ports?.[0]?.postMessage({ t: 'kring-status', v, built: '2026-12-16T00:00:00.000Z' });
      setTimeout(() => ports?.[0]?.close(), 20);
    };
    const reg = registration('/', { active: w });
    const { res, wiped } = await run({ controller: w, getRegistration: async () => reg, register: async () => reg });
    assert.equal(res.ok, ok, `version ${v}`);
    assert.equal(wiped, false, `version ${v}: no alarm, only not verified`);
  }
});
